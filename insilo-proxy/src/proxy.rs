use std::{
    net::SocketAddr,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    time::Instant,
};

use arc_swap::ArcSwap;
use bytes::Bytes;
use http_body_util::{BodyExt, Empty, Full};
use hyper::{body::Incoming, service::service_fn, Method, Request, Response, StatusCode};
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls::{pki_types::ServerName, ClientConfig};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::Mutex,
};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tracing::{debug, info, warn};

use crate::{
    access_log::AccessLog,
    ca::CaConfig,
    error::ProxyError,
    mitm::{client_config, server_config_for_domain},
    secret::SecretVault,
    zone::{Zone, ZoneClassifier},
};

/// Handle for hot-reloading the proxy's zone classifier and secret vault
/// at runtime without restarting the proxy or the sandboxed process.
#[derive(Clone)]
pub struct ReloadHandle {
    classifier: Arc<ArcSwap<ZoneClassifier>>,
    vault: Arc<ArcSwap<SecretVault>>,
}

impl ReloadHandle {
    /// Atomically replace the zone classifier used by all future requests.
    pub fn swap_classifier(&self, new: ZoneClassifier) {
        self.classifier.store(Arc::new(new));
    }

    /// Atomically replace the secret vault used by all future requests.
    pub fn swap_vault(&self, new: SecretVault) {
        self.vault.store(Arc::new(new));
    }

    /// Return a shared reference to the swappable classifier, suitable for
    /// passing to `DnsFilter::new()` so the DNS filter shares the same
    /// live-reloadable classifier as the proxy.
    pub fn classifier_handle(&self) -> Arc<ArcSwap<ZoneClassifier>> {
        self.classifier.clone()
    }
}

/// Maximum response body size allowed for Zone 2 (public web) traffic.
const ZONE2_MAX_BYTES: usize = 10 * 1024 * 1024; // 10 MB

/// Headers stripped from Zone 2 outbound requests (beyond what the vault strips).
const STRIP_ZONE2: &[&str] = &["cookie", "x-auth-token"];

type BoxBody = http_body_util::combinators::BoxBody<Bytes, hyper::Error>;

fn empty_body() -> BoxBody {
    Empty::<Bytes>::new()
        .map_err(|never| match never {})
        .boxed()
}

fn full_body(text: &'static str) -> BoxBody {
    Full::new(Bytes::from(text))
        .map_err(|never| match never {})
        .boxed()
}

fn error_response(status: StatusCode, body: &'static str) -> Response<BoxBody> {
    Response::builder()
        .status(status)
        .body(full_body(body))
        .unwrap()
}

/// Strip hop-by-hop headers and Zone 2 sensitive headers from an outbound request.
fn strip_proxy_headers(headers: &mut hyper::header::HeaderMap, zone: Zone) {
    for name in &[
        "connection",
        "keep-alive",
        "proxy-connection",
        "proxy-authorization",
        "te",
        "trailers",
        "transfer-encoding",
        "upgrade",
    ] {
        headers.remove(*name);
    }
    if zone == Zone::Zone2 {
        for name in STRIP_ZONE2 {
            headers.remove(*name);
        }
    }
}

/// Collect a response body, truncating Zone 2 responses that exceed the size cap.
async fn collect_response_body(body: Incoming, zone: Zone) -> Result<Bytes, ProxyError> {
    let bytes = body
        .collect()
        .await
        .map_err(|e| ProxyError::Hyper(e.to_string()))?
        .to_bytes();
    if zone == Zone::Zone2 && bytes.len() > ZONE2_MAX_BYTES {
        warn!(
            "Zone2 response too large ({} bytes), truncating",
            bytes.len()
        );
        Ok(bytes.slice(..ZONE2_MAX_BYTES))
    } else {
        Ok(bytes)
    }
}

/// Zone 1 audit: scan request path and body for real secret values (possible exfiltration).
fn audit_zone1_leaks(vault: &SecretVault, domain: &str, path: &str, body_bytes: &[u8]) {
    let mut leaked = vault.detect_leaks(path);
    if let Ok(body_str) = std::str::from_utf8(body_bytes) {
        leaked.extend(vault.detect_leaks(body_str));
        leaked.sort();
        leaked.dedup();
    }
    if !leaked.is_empty() {
        warn!(
            host = domain,
            ?leaked,
            "Zone1: real secret value in request — possible exfiltration"
        );
    }
}

/// Per-session rate limiter for Zone 2 (public web) requests.
///
/// Tracks cumulative request count and response bytes; both counters are
/// checked before forwarding each Zone 2 request.  Once a limit is exceeded
/// every subsequent Zone 2 request receives 429 Too Many Requests.
pub struct Zone2Limiter {
    max_requests: Option<u64>,
    max_bytes: Option<u64>,
    request_count: AtomicU64,
    byte_count: AtomicU64,
}

impl Zone2Limiter {
    pub fn new(max_requests: Option<u64>, max_bytes: Option<u64>) -> Self {
        Self {
            max_requests,
            max_bytes,
            request_count: AtomicU64::new(0),
            byte_count: AtomicU64::new(0),
        }
    }

    /// Increment the request counter and check both limits.
    ///
    /// Returns `Err` with a human-readable reason if this request should be
    /// blocked, `Ok(())` if it may proceed.  The counter is incremented even
    /// on success so that subsequent calls see the updated value.
    fn check_and_record_request(&self) -> Result<(), &'static str> {
        if let Some(max) = self.max_requests {
            // fetch_add returns the value *before* the increment.
            if self.request_count.fetch_add(1, Ordering::Relaxed) >= max {
                return Err("Zone 2 session request limit reached");
            }
        }
        if let Some(max) = self.max_bytes {
            if self.byte_count.load(Ordering::Relaxed) >= max {
                return Err("Zone 2 session byte limit reached");
            }
        }
        Ok(())
    }

    fn record_bytes(&self, n: u64) {
        self.byte_count.fetch_add(n, Ordering::Relaxed);
    }

    /// Snapshot of current counters for display purposes.
    pub fn counts(&self) -> (u64, u64) {
        (
            self.request_count.load(Ordering::Relaxed),
            self.byte_count.load(Ordering::Relaxed),
        )
    }
}

/// Shared proxy state (cheaply cloned per connection).
#[derive(Clone)]
struct ProxyState {
    classifier: Arc<ArcSwap<ZoneClassifier>>,
    vault: Arc<ArcSwap<SecretVault>>,
    ca: Arc<CaConfig>,
    client_cfg: Arc<ClientConfig>,
    access_log: Option<AccessLog>,
    zone2_limiter: Option<Arc<Zone2Limiter>>,
}

/// Serve one HTTP request (CONNECT tunnel or plain proxy request).
async fn serve_request(
    state: ProxyState,
    mut req: Request<Incoming>,
) -> Result<Response<BoxBody>, ProxyError> {
    let started = Instant::now();
    let host = extract_host(&req).unwrap_or_default();
    let classifier = state.classifier.load_full();
    let zone = classifier.classify_host(&host);
    let method = req.method().to_string();
    let path = req
        .uri()
        .path_and_query()
        .map(|pq| pq.to_string())
        .unwrap_or_else(|| "/".into());

    info!(method = %req.method(), uri = %req.uri(), ?zone, "proxy request");

    // Zone 3 — always block.
    if zone == Zone::Zone3 {
        warn!(host, "Zone3 request blocked");
        if let Some(log) = &state.access_log {
            log.write_blocked(zone, &method, &host, &path, "zone3_blocked", started);
        }
        return Ok(error_response(
            StatusCode::FORBIDDEN,
            "Blocked: internal/private address",
        ));
    }

    // Zone 1 — path-level allowlist check for plain HTTP.
    if zone == Zone::Zone1 && !req.method().eq(&Method::CONNECT) {
        let check_path = req
            .uri()
            .path_and_query()
            .map(|pq| pq.path())
            .unwrap_or("/");
        if !classifier.is_zone1_path_allowed(&host, check_path) {
            warn!(
                host,
                path = check_path,
                "Zone1 path not in allowlist, blocking"
            );
            if let Some(log) = &state.access_log {
                log.write_blocked(
                    zone,
                    &method,
                    &host,
                    check_path,
                    "path_not_allowed",
                    started,
                );
            }
            return Ok(error_response(
                StatusCode::FORBIDDEN,
                "Zone 1: path not in allowlist",
            ));
        }
    }

    if req.method() == Method::CONNECT {
        handle_connect(req, zone, state).await
    } else {
        // Zone 2 — only GET and HEAD for plain HTTP.
        if zone == Zone::Zone2 && req.method() != Method::GET && req.method() != Method::HEAD {
            warn!(host, method = %req.method(), "Zone2 non-GET/HEAD blocked");
            if let Some(log) = &state.access_log {
                log.write_blocked(zone, &method, &host, &path, "method_not_allowed", started);
            }
            return Ok(error_response(
                StatusCode::METHOD_NOT_ALLOWED,
                "Zone 2: only GET and HEAD are allowed",
            ));
        }

        // Zone 2 — session rate limit check.
        if zone == Zone::Zone2 {
            if let Some(limiter) = &state.zone2_limiter {
                if let Err(reason) = limiter.check_and_record_request() {
                    warn!(host, reason, "Zone2 rate limited");
                    if let Some(log) = &state.access_log {
                        log.write_blocked(zone, &method, &host, &path, "rate_limited", started);
                    }
                    return Ok(error_response(
                        StatusCode::TOO_MANY_REQUESTS,
                        "Zone 2 limit reached",
                    ));
                }
            }
        }

        // Apply secret injection (Zone 1) / auth-header stripping (Zone 2/3).
        let vault = state.vault.load_full();
        vault.inject_into_request(&mut req, zone);

        handle_plain_http(
            req,
            zone,
            vault,
            state.access_log.clone(),
            state.zone2_limiter.clone(),
            started,
        )
        .await
    }
}

/// Handle HTTP CONNECT by performing a full TLS MITM interception.
async fn handle_connect(
    req: Request<Incoming>,
    zone: Zone,
    state: ProxyState,
) -> Result<Response<BoxBody>, ProxyError> {
    // "host:port" from the CONNECT authority (e.g. "api.anthropic.com:443").
    let host = req
        .uri()
        .authority()
        .map(|a| a.to_string())
        .unwrap_or_default();
    // Bare hostname for SNI and leaf-cert generation.
    let domain = req.uri().host().unwrap_or("").to_string();
    debug!(host, ?zone, "CONNECT tunnel");

    let upstream = match TcpStream::connect(&host).await {
        Ok(s) => s,
        Err(e) => {
            warn!(host, "CONNECT: upstream connect failed: {e}");
            return Ok(error_response(
                StatusCode::BAD_GATEWAY,
                "Could not connect to upstream",
            ));
        }
    };

    // Return 200 to the client before the upgrade; then run MITM in a task.
    tokio::spawn(async move {
        match hyper::upgrade::on(req).await {
            Ok(upgraded) => {
                if let Err(e) = run_mitm(upgraded, upstream, domain, zone, state).await {
                    debug!("mitm error: {e}");
                }
            }
            Err(e) => warn!("upgrade error: {e}"),
        }
    });

    Ok(Response::builder()
        .status(StatusCode::OK)
        .body(empty_body())
        .unwrap())
}

/// Upstream sender for the inner MITM proxy loop.
///
/// - `H1`: sequential (one outstanding request per connection); wrapped in `Arc<Mutex>` so
///   the service closure (an `Fn`, called multiple times for pipelined requests) can share
///   the sender across calls.
/// - `H2`: multiplexed; `SendRequest` is `Clone`, so each request clones a handle cheaply —
///   multiple concurrent requests share the same underlying H2 connection.
#[derive(Clone)]
enum MitmSender {
    H1(Arc<Mutex<hyper::client::conn::http1::SendRequest<Full<Bytes>>>>),
    H2(hyper::client::conn::http2::SendRequest<Full<Bytes>>),
}

impl MitmSender {
    async fn send_request(
        &mut self,
        req: Request<Full<Bytes>>,
    ) -> Result<Response<Incoming>, ProxyError> {
        match self {
            MitmSender::H1(s) => s
                .lock()
                .await
                .send_request(req)
                .await
                .map_err(|e| ProxyError::Hyper(e.to_string())),
            MitmSender::H2(s) => s
                .send_request(req)
                .await
                .map_err(|e| ProxyError::Hyper(e.to_string())),
        }
    }
}

/// Perform TLS MITM on an upgraded CONNECT tunnel and proxy the inner HTTP traffic.
///
/// - Accepts TLS from the client using a forged leaf cert (client must trust our CA).
///   Advertises both H2 and HTTP/1.1 via ALPN; the client's choice drives the inner server.
/// - Connects TLS to the real upstream, verifying its certificate against system roots.
///   Negotiates H2 if upstream supports it, falls back to HTTP/1.1.
/// - Applies zone enforcement (method restriction, header stripping, secret injection)
///   uniformly to each inner request, regardless of HTTP version on either leg.
async fn run_mitm(
    upgraded: hyper::upgrade::Upgraded,
    upstream: TcpStream,
    domain: String,
    zone: Zone,
    state: ProxyState,
) -> Result<(), ProxyError> {
    // ── TLS leg 1: accept from client with a forged leaf cert ──────────────
    let server_cfg = server_config_for_domain(&state.ca, &domain)?;
    let acceptor = TlsAcceptor::from(server_cfg);
    let client_tls = acceptor
        .accept(TokioIo::new(upgraded))
        .await
        .map_err(|e| ProxyError::Hyper(format!("tls accept: {e}")))?;
    let client_is_h2 = client_tls.get_ref().1.alpn_protocol() == Some(b"h2");

    // ── TLS leg 2: connect to real upstream, verify its cert ───────────────
    let server_name = ServerName::try_from(domain.as_str())
        .map_err(|_| ProxyError::Hyper(format!("invalid server name: {domain}")))?
        .to_owned();
    let connector = TlsConnector::from(state.client_cfg.clone());
    let upstream_tls = connector
        .connect(server_name, upstream)
        .await
        .map_err(|e| ProxyError::Hyper(format!("tls connect upstream: {e}")))?;
    let upstream_is_h2 = upstream_tls.get_ref().1.alpn_protocol() == Some(b"h2");

    debug!(domain, client_is_h2, upstream_is_h2, "MITM TLS negotiated");

    // ── Build upstream sender (H2 if upstream supports it, H1 otherwise) ───
    let sender: MitmSender = if upstream_is_h2 {
        let (sender, conn) =
            hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(upstream_tls))
                .await
                .map_err(|e| ProxyError::Hyper(e.to_string()))?;
        tokio::spawn(async move {
            if let Err(e) = conn.await {
                debug!("mitm h2 upstream connection closed: {e}");
            }
        });
        MitmSender::H2(sender)
    } else {
        let (sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(upstream_tls))
            .await
            .map_err(|e| ProxyError::Hyper(e.to_string()))?;
        tokio::spawn(async move {
            if let Err(e) = conn.await {
                debug!("mitm h1 upstream connection closed: {e}");
            }
        });
        MitmSender::H1(Arc::new(Mutex::new(sender)))
    };

    // ── Inner proxy service: zone enforcement + upstream forwarding ────────
    //
    // `zone` and `upstream_is_h2` are Copy; `domain`/`vault`/`sender` are cloned
    // per-request so the closure stays `Fn` (required for concurrent H2 requests).
    let svc = service_fn(move |mut req: Request<Incoming>| {
        let domain = domain.clone();
        let vault = state.vault.load_full();
        let classifier = state.classifier.load_full();
        let access_log = state.access_log.clone();
        let zone2_limiter = state.zone2_limiter.clone();
        let mut sender = sender.clone();
        async move {
            let started = Instant::now();
            let req_path = req
                .uri()
                .path_and_query()
                .map(|pq| pq.as_str())
                .unwrap_or("/")
                .to_string();

            // Zone 2: only GET and HEAD allowed inside the tunnel.
            if zone == Zone::Zone2 && req.method() != Method::GET && req.method() != Method::HEAD {
                warn!(
                    host = domain,
                    method = %req.method(),
                    "MITM Zone2 non-GET/HEAD blocked"
                );
                if let Some(log) = &access_log {
                    log.write_blocked(
                        zone,
                        req.method().as_str(),
                        &domain,
                        &req_path,
                        "method_not_allowed",
                        started,
                    );
                }
                return Ok::<Response<BoxBody>, ProxyError>(error_response(
                    StatusCode::METHOD_NOT_ALLOWED,
                    "Zone 2: only GET and HEAD are allowed",
                ));
            }

            // Zone 2: session rate limit check.
            if zone == Zone::Zone2 {
                if let Some(limiter) = &zone2_limiter {
                    if let Err(reason) = limiter.check_and_record_request() {
                        warn!(host = domain, reason, "MITM Zone2 rate limited");
                        if let Some(log) = &access_log {
                            log.write_blocked(
                                zone,
                                req.method().as_str(),
                                &domain,
                                &req_path,
                                "rate_limited",
                                started,
                            );
                        }
                        return Ok::<Response<BoxBody>, ProxyError>(error_response(
                            StatusCode::TOO_MANY_REQUESTS,
                            "Zone 2 limit reached",
                        ));
                    }
                }
            }

            // Zone 1: path-level allowlist check inside MITM tunnel.
            if zone == Zone::Zone1 {
                let check_path = req
                    .uri()
                    .path_and_query()
                    .map(|pq| pq.path())
                    .unwrap_or("/");
                if !classifier.is_zone1_path_allowed(&domain, check_path) {
                    warn!(
                        host = domain,
                        path = check_path,
                        "MITM Zone1 path not in allowlist, blocking"
                    );
                    if let Some(log) = &access_log {
                        log.write_blocked(
                            zone,
                            req.method().as_str(),
                            &domain,
                            check_path,
                            "path_not_allowed",
                            started,
                        );
                    }
                    return Ok::<Response<BoxBody>, ProxyError>(error_response(
                        StatusCode::FORBIDDEN,
                        "Zone 1: path not in allowlist",
                    ));
                }
            }

            strip_proxy_headers(req.headers_mut(), zone);

            // Secret injection (Zone 1) / auth-header stripping (Zone 2).
            vault.inject_into_request(&mut req, zone);

            // Collect request body and fix up URI for the upstream protocol.
            let (mut parts, body) = req.into_parts();
            let body_bytes = body
                .collect()
                .await
                .map_err(|e| ProxyError::Hyper(e.to_string()))?
                .to_bytes();
            let method_str = parts.method.to_string();
            if upstream_is_h2 {
                // H2 client needs absolute-form URI so hyper derives :scheme/:authority.
                parts.uri = format!("https://{domain}{req_path}")
                    .parse()
                    .unwrap_or_else(|_| "/".parse().unwrap());
                parts.version = hyper::Version::HTTP_2;
                // Remove headers forbidden in HTTP/2 (RFC 9113 §8.2.2).
                // :authority pseudo-header is derived from the URI above.
                parts.headers.remove("host");
            } else {
                // H1 client needs origin-form URI (path only; Host header carries authority).
                parts.uri = req_path.parse().unwrap_or_else(|_| "/".parse().unwrap());
            }

            // Zone 1 audit: log every tunnelled request and scan for secret leakage.
            if zone == Zone::Zone1 {
                info!(host = domain, method = %parts.method, path = req_path, "Zone1 MITM request");
                audit_zone1_leaks(&vault, &domain, &req_path, &body_bytes);
            }

            let upstream_req = Request::from_parts(parts, Full::new(body_bytes));

            let upstream_resp = sender.send_request(upstream_req).await?;

            // Collect response body, capping Zone 2 responses.
            let (parts, body) = upstream_resp.into_parts();
            let resp_bytes = collect_response_body(body, zone).await?;

            if zone == Zone::Zone1 {
                info!(
                    host = domain,
                    status = %parts.status,
                    bytes = resp_bytes.len(),
                    "Zone1 MITM response"
                );
            }

            // Record Zone 2 response bytes toward session limit.
            if zone == Zone::Zone2 {
                if let Some(limiter) = &zone2_limiter {
                    limiter.record_bytes(resp_bytes.len() as u64);
                }
            }

            if let Some(log) = &access_log {
                log.write_request(
                    zone,
                    &method_str,
                    &domain,
                    &req_path,
                    parts.status.as_u16(),
                    resp_bytes.len(),
                    started,
                );
            }

            Ok(Response::from_parts(
                parts,
                Full::new(resp_bytes).map_err(|n| match n {}).boxed(),
            ))
        }
    });

    // ── Serve inner connection using the protocol the client negotiated ─────
    if client_is_h2 {
        hyper::server::conn::http2::Builder::new(TokioExecutor::new())
            .serve_connection(TokioIo::new(client_tls), svc)
            .await
            .map_err(|e| ProxyError::Hyper(e.to_string()))?;
    } else {
        hyper::server::conn::http1::Builder::new()
            .serve_connection(TokioIo::new(client_tls), svc)
            .await
            .map_err(|e| ProxyError::Hyper(e.to_string()))?;
    }

    Ok(())
}

/// Handle a plain (non-CONNECT) HTTP proxy request.
async fn handle_plain_http(
    mut req: Request<Incoming>,
    zone: Zone,
    vault: Arc<SecretVault>,
    access_log: Option<AccessLog>,
    zone2_limiter: Option<Arc<Zone2Limiter>>,
    started: Instant,
) -> Result<Response<BoxBody>, ProxyError> {
    let uri = req.uri().clone();

    // Build "host:port" for upstream connection; default to port 80 for HTTP.
    let host = uri.host().unwrap_or_default();
    let port = uri.port_u16().unwrap_or(80);
    let upstream = format!("{host}:{port}");

    strip_proxy_headers(req.headers_mut(), zone);

    let addr = host_to_addr(&upstream).await?;
    let stream = TcpStream::connect(addr).await.map_err(ProxyError::Io)?;
    let io = TokioIo::new(stream);

    let (mut sender, conn) = hyper::client::conn::http1::handshake(io)
        .await
        .map_err(|e| ProxyError::Hyper(e.to_string()))?;

    tokio::spawn(async move {
        if let Err(e) = conn.await {
            debug!("upstream connection error: {e}");
        }
    });

    // Rebuild request in origin-form.
    let path = uri.path_and_query().map(|p| p.as_str()).unwrap_or("/");
    let method_str = req.method().to_string();
    *req.uri_mut() = path.parse().unwrap_or_else(|_| "/".parse().unwrap());

    let (parts, body) = req.into_parts();
    let body_bytes = body
        .collect()
        .await
        .map_err(|e| ProxyError::Hyper(e.to_string()))?
        .to_bytes();

    // Zone 1 audit: log every outbound request and scan for secret leakage.
    if zone == Zone::Zone1 {
        info!(host, method = %parts.method, path, "Zone1 request");
        audit_zone1_leaks(&vault, host, path, &body_bytes);
    }

    let client_req = Request::from_parts(parts, Full::new(body_bytes));

    let upstream_resp = sender
        .send_request(client_req)
        .await
        .map_err(|e| ProxyError::Hyper(e.to_string()))?;

    let (resp_parts, body) = upstream_resp.into_parts();

    let body_bytes = collect_response_body(body, zone).await?;

    if zone == Zone::Zone1 {
        info!(host, status = %resp_parts.status, bytes = body_bytes.len(), "Zone1 response");
    }

    // Record Zone 2 response bytes toward session limit.
    if zone == Zone::Zone2 {
        if let Some(limiter) = &zone2_limiter {
            limiter.record_bytes(body_bytes.len() as u64);
        }
    }

    if let Some(log) = &access_log {
        log.write_request(
            zone,
            &method_str,
            host,
            path,
            resp_parts.status.as_u16(),
            body_bytes.len(),
            started,
        );
    }

    Ok(Response::from_parts(
        resp_parts,
        Full::new(body_bytes)
            .map_err(|never| match never {})
            .boxed(),
    ))
}

fn extract_host(req: &Request<Incoming>) -> Option<String> {
    if req.method() == Method::CONNECT {
        req.uri().authority().map(|a| a.to_string())
    } else {
        req.headers()
            .get(hyper::header::HOST)
            .and_then(|v| v.to_str().ok())
            .map(|s| s.to_string())
            .or_else(|| req.uri().authority().map(|a| a.to_string()))
    }
}

async fn host_to_addr(host: &str) -> Result<SocketAddr, ProxyError> {
    tokio::net::lookup_host(host)
        .await
        .map_err(ProxyError::Io)?
        .next()
        .ok_or_else(|| ProxyError::Io(std::io::Error::other(format!("no address for {host}"))))
}

/// Accept loop shared by `run_proxy` and `serve_on_listener`.
fn accept_loop(listener: TcpListener, state: ProxyState) {
    tokio::spawn(async move {
        loop {
            let (stream, peer) = match listener.accept().await {
                Ok(pair) => pair,
                Err(e) => {
                    warn!("accept error: {e}");
                    continue;
                }
            };
            debug!(peer = %peer, "new connection");
            let state = state.clone();
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                if let Err(e) = hyper::server::conn::http1::Builder::new()
                    .serve_connection(
                        io,
                        service_fn(move |req| {
                            let state = state.clone();
                            async move { serve_request(state, req).await }
                        }),
                    )
                    .with_upgrades()
                    .await
                {
                    debug!("connection error: {e}");
                }
            });
        }
    });
}

/// Bind a new proxy listener and start serving.  Returns the bound address.
/// Used in tests and when the caller wants to pick the address.
pub async fn run_proxy(
    bind_addr: SocketAddr,
    classifier: ZoneClassifier,
) -> Result<SocketAddr, ProxyError> {
    let listener = TcpListener::bind(bind_addr).await?;
    let addr = listener.local_addr()?;
    info!("proxy listening on {addr}");
    let state = ProxyState {
        classifier: Arc::new(ArcSwap::from_pointee(classifier)),
        vault: Arc::new(ArcSwap::from_pointee(SecretVault::default())),
        ca: Arc::new(CaConfig::generate()?),
        client_cfg: client_config()?,
        access_log: None,
        zone2_limiter: None,
    };
    accept_loop(listener, state);
    Ok(addr)
}

/// Start serving on an already-bound `TcpListener`.
/// Used by `commands::run` to avoid a second bind after fork.
///
/// Returns a [`ReloadHandle`] that can be used to hot-swap the classifier
/// and vault at runtime (e.g. on SIGHUP).
pub fn serve_on_listener(
    listener: TcpListener,
    classifier: ZoneClassifier,
    vault: Arc<SecretVault>,
    ca: Arc<CaConfig>,
    access_log: Option<AccessLog>,
    zone2_limiter: Option<Arc<Zone2Limiter>>,
) -> ReloadHandle {
    let client_cfg = client_config().expect("TLS client config failed");
    let addr = listener
        .local_addr()
        .unwrap_or_else(|_| "0.0.0.0:0".parse().unwrap());
    info!("proxy serving on {addr}");
    let classifier = Arc::new(ArcSwap::from_pointee(classifier));
    let vault = Arc::new(ArcSwap::from(vault));
    let handle = ReloadHandle {
        classifier: classifier.clone(),
        vault: vault.clone(),
    };
    let state = ProxyState {
        classifier,
        vault,
        ca,
        client_cfg,
        access_log,
        zone2_limiter,
    };
    accept_loop(listener, state);
    handle
}

#[cfg(test)]
mod tests {
    use super::*;

    fn classifier(hosts: &[&str]) -> ZoneClassifier {
        ZoneClassifier::new(hosts.iter().map(|s| s.to_string()).collect(), true)
    }

    /// One-shot HTTP/1.1 server that records the `Authorization` header from the first
    /// request and responds 200.  Returns `(port, captured_auth)`.
    ///
    /// Used to verify what the proxy actually forwarded to the upstream — the real secret
    /// (Zone 1) or nothing (Zone 2 / Zone 3 should strip).
    async fn auth_echo_server() -> (u16, Arc<Mutex<Option<String>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let captured: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
        let cap2 = captured.clone();
        tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            if let Ok((mut stream, _)) = listener.accept().await {
                let mut buf = vec![0u8; 4096];
                if let Ok(n) = stream.read(&mut buf).await {
                    let raw = String::from_utf8_lossy(&buf[..n]);
                    for line in raw.lines() {
                        if line.to_ascii_lowercase().starts_with("authorization:") {
                            let val = line["authorization:".len()..].trim().to_string();
                            *cap2.lock().await = Some(val);
                            break;
                        }
                    }
                }
                let _ = stream
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .await;
            }
        });
        (port, captured)
    }

    #[tokio::test]
    async fn proxy_binds_on_ephemeral_port() {
        let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let bound = run_proxy(addr, classifier(&[])).await.unwrap();
        assert_ne!(bound.port(), 0, "should have an assigned port");
    }

    #[tokio::test]
    async fn zone3_blocked_via_proxy() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let proxy_addr = run_proxy(addr, classifier(&[])).await.unwrap();

        let mut conn = TcpStream::connect(proxy_addr).await.unwrap();
        conn.write_all(
            b"GET http://10.0.0.1/ HTTP/1.1\r\nHost: 10.0.0.1\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
        let mut buf = Vec::new();
        conn.read_to_end(&mut buf).await.unwrap();
        let response = String::from_utf8_lossy(&buf);
        assert!(
            response.contains("403"),
            "expected 403 for Zone3 request, got: {response}"
        );
    }

    #[tokio::test]
    async fn zone2_non_get_blocked() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let proxy_addr = run_proxy(addr, classifier(&[])).await.unwrap();

        let mut conn = TcpStream::connect(proxy_addr).await.unwrap();
        conn.write_all(
            b"POST http://example.com/ HTTP/1.1\r\nHost: example.com\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
        let mut buf = Vec::new();
        conn.read_to_end(&mut buf).await.unwrap();
        let response = String::from_utf8_lossy(&buf);
        assert!(
            response.contains("405"),
            "expected 405 for Zone2 POST, got: {response}"
        );
    }

    #[tokio::test]
    async fn serve_on_listener_works() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let std_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        std_listener.set_nonblocking(true).unwrap();
        let addr = std_listener.local_addr().unwrap();
        let listener = TcpListener::from_std(std_listener).unwrap();

        let ca = Arc::new(CaConfig::generate().unwrap());
        serve_on_listener(
            listener,
            classifier(&[]),
            Arc::new(SecretVault::default()),
            ca,
            None,
            None,
        );

        let mut conn = TcpStream::connect(addr).await.unwrap();
        conn.write_all(
            b"GET http://10.0.0.1/ HTTP/1.1\r\nHost: 10.0.0.1\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
        let mut buf = Vec::new();
        conn.read_to_end(&mut buf).await.unwrap();
        let response = String::from_utf8_lossy(&buf);
        assert!(response.contains("403"), "expected 403, got: {response}");
    }

    /// Zone 1: proxy must substitute the placeholder with the real secret before
    /// forwarding to the upstream.
    ///
    /// The proxy classifies by the `Host` header, so we can use a fake Zone 1 hostname
    /// (`zone1.example.com`) while pointing the request URI at our local echo server.
    /// The echo server records whatever `Authorization` value it receives.
    #[tokio::test]
    async fn zone1_injects_secret_into_auth_header() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (echo_port, received_auth) = auth_echo_server().await;

        let secrets: std::collections::HashMap<String, String> =
            [("MY_KEY".to_string(), "real-value-abc".to_string())].into();
        let vault = Arc::new(SecretVault::from_config(&secrets));
        let cls = ZoneClassifier::new(vec!["zone1.example.com".to_string()], true);

        let std_l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        std_l.set_nonblocking(true).unwrap();
        let proxy_addr = std_l.local_addr().unwrap();
        let ca = Arc::new(CaConfig::generate().unwrap());
        serve_on_listener(
            TcpListener::from_std(std_l).unwrap(),
            cls,
            vault,
            ca,
            None,
            None,
        );

        // Host: zone1.example.com → Zone 1; URI authority points at our echo server.
        let mut conn = TcpStream::connect(proxy_addr).await.unwrap();
        let req = format!(
            "GET http://127.0.0.1:{echo_port}/ HTTP/1.1\r\n\
             Host: zone1.example.com\r\n\
             Authorization: Bearer sk-placeholder-MY_KEY\r\n\
             Connection: close\r\n\r\n"
        );
        conn.write_all(req.as_bytes()).await.unwrap();
        let mut buf = Vec::new();
        conn.read_to_end(&mut buf).await.unwrap();
        assert!(
            String::from_utf8_lossy(&buf).contains("200"),
            "echo server should respond 200"
        );

        let auth = received_auth.lock().await.clone();
        assert_eq!(
            auth.as_deref(),
            Some("Bearer real-value-abc"),
            "Zone 1: proxy must substitute placeholder with real secret"
        );
    }

    /// Zone 2: proxy must strip auth headers entirely — neither the placeholder
    /// nor the real value should reach the upstream.
    #[tokio::test]
    async fn zone2_strips_auth_header_from_upstream() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (echo_port, received_auth) = auth_echo_server().await;

        let secrets: std::collections::HashMap<String, String> =
            [("MY_KEY".to_string(), "real-value-abc".to_string())].into();
        let vault = Arc::new(SecretVault::from_config(&secrets));
        // No allowlist → public.example.com falls into Zone 2.
        let cls = ZoneClassifier::new(vec![], true);

        let std_l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        std_l.set_nonblocking(true).unwrap();
        let proxy_addr = std_l.local_addr().unwrap();
        let ca = Arc::new(CaConfig::generate().unwrap());
        serve_on_listener(
            TcpListener::from_std(std_l).unwrap(),
            cls,
            vault,
            ca,
            None,
            None,
        );

        let mut conn = TcpStream::connect(proxy_addr).await.unwrap();
        let req = format!(
            "GET http://127.0.0.1:{echo_port}/ HTTP/1.1\r\n\
             Host: public.example.com\r\n\
             Authorization: Bearer sk-placeholder-MY_KEY\r\n\
             Connection: close\r\n\r\n"
        );
        conn.write_all(req.as_bytes()).await.unwrap();
        let mut buf = Vec::new();
        conn.read_to_end(&mut buf).await.unwrap();
        assert!(
            String::from_utf8_lossy(&buf).contains("200"),
            "echo server should respond 200"
        );

        let auth = received_auth.lock().await.clone();
        assert!(
            auth.is_none(),
            "Zone 2: Authorization header must be stripped, but upstream got: {auth:?}"
        );
    }

    // ── Zone2Limiter unit tests ───────────────────────────────────────────────

    #[test]
    fn limiter_no_limits_always_allows() {
        let lim = Zone2Limiter::new(None, None);
        for _ in 0..100 {
            assert!(lim.check_and_record_request().is_ok());
        }
    }

    #[test]
    fn limiter_request_count_blocks_after_max() {
        let lim = Zone2Limiter::new(Some(3), None);
        assert!(lim.check_and_record_request().is_ok()); // 1st
        assert!(lim.check_and_record_request().is_ok()); // 2nd
        assert!(lim.check_and_record_request().is_ok()); // 3rd (last allowed)
        assert!(lim.check_and_record_request().is_err()); // 4th — blocked
        assert!(lim.check_and_record_request().is_err()); // 5th — still blocked
    }

    #[test]
    fn limiter_request_count_zero_blocks_immediately() {
        let lim = Zone2Limiter::new(Some(0), None);
        assert!(lim.check_and_record_request().is_err());
    }

    #[test]
    fn limiter_byte_limit_blocks_after_threshold() {
        let lim = Zone2Limiter::new(None, Some(100));
        assert!(lim.check_and_record_request().is_ok()); // bytes = 0, allowed
        lim.record_bytes(90);
        assert!(lim.check_and_record_request().is_ok()); // bytes = 90, still ok
        lim.record_bytes(20); // bytes = 110, now over limit
        assert!(lim.check_and_record_request().is_err()); // blocked
    }

    #[test]
    fn limiter_counts_snapshot() {
        let lim = Zone2Limiter::new(Some(5), Some(1000));
        lim.check_and_record_request().unwrap();
        lim.check_and_record_request().unwrap();
        lim.record_bytes(256);
        let (reqs, bytes) = lim.counts();
        assert_eq!(reqs, 2);
        assert_eq!(bytes, 256);
    }

    #[tokio::test]
    async fn zone2_blocked_when_request_limit_reached() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // Set up a simple echo server that always responds 200.
        let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_port = echo_listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                if let Ok((mut stream, _)) = echo_listener.accept().await {
                    tokio::spawn(async move {
                        let mut buf = vec![0u8; 4096];
                        let _ = stream.read(&mut buf).await;
                        let _ = stream
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            .await;
                    });
                }
            }
        });

        // Proxy with Zone 2 request limit = 1.
        let std_l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        std_l.set_nonblocking(true).unwrap();
        let proxy_addr = std_l.local_addr().unwrap();
        let ca = Arc::new(CaConfig::generate().unwrap());
        let limiter = Arc::new(Zone2Limiter::new(Some(1), None));
        serve_on_listener(
            TcpListener::from_std(std_l).unwrap(),
            classifier(&[]), // no allow_hosts → Zone 2
            Arc::new(SecretVault::default()),
            ca,
            None,
            Some(limiter),
        );

        // First request — should get 200 from the echo server.
        let mut conn = TcpStream::connect(proxy_addr).await.unwrap();
        let req = format!(
            "GET http://127.0.0.1:{echo_port}/ HTTP/1.1\r\nHost: public.example.com\r\nConnection: close\r\n\r\n"
        );
        conn.write_all(req.as_bytes()).await.unwrap();
        let mut buf = Vec::new();
        conn.read_to_end(&mut buf).await.unwrap();
        assert!(
            String::from_utf8_lossy(&buf).contains("200"),
            "first request should succeed"
        );

        // Second request — should be rate-limited (429).
        let mut conn2 = TcpStream::connect(proxy_addr).await.unwrap();
        conn2.write_all(req.as_bytes()).await.unwrap();
        let mut buf2 = Vec::new();
        conn2.read_to_end(&mut buf2).await.unwrap();
        assert!(
            String::from_utf8_lossy(&buf2).contains("429"),
            "second request should be rate-limited (429)"
        );
    }

    #[tokio::test]
    async fn zone1_path_allowlist_blocks_disallowed_path() {
        use crate::zone::Zone1PathRule;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // Build classifier: api.example.com is Zone 1, restricted to /allowed only.
        let path_rules = vec![Zone1PathRule {
            host: "api.example.com".to_string(),
            paths: vec!["/allowed".to_string()],
        }];
        let classifier = ZoneClassifier::new(vec!["api.example.com".to_string()], true)
            .with_zone1_path_rules(path_rules);

        let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let proxy_addr = run_proxy(addr, classifier).await.unwrap();

        // Request to allowed path — proxy will try to connect upstream (which will
        // fail since api.example.com doesn't resolve), but the 403 must NOT come
        // from the path check.  We only care that a disallowed path returns 403.
        let mut conn = TcpStream::connect(proxy_addr).await.unwrap();
        conn.write_all(
            b"GET http://api.example.com/blocked HTTP/1.1\r\nHost: api.example.com\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
        let mut buf = Vec::new();
        conn.read_to_end(&mut buf).await.unwrap();
        assert!(
            String::from_utf8_lossy(&buf).contains("403"),
            "expected 403 for Zone1 disallowed path, got: {}",
            String::from_utf8_lossy(&buf)
        );
    }
}
