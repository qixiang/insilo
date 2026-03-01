use std::{net::SocketAddr, sync::Arc};

use bytes::Bytes;
use http_body_util::{BodyExt, Empty, Full};
use hyper::{
    Method, Request, Response, StatusCode,
    body::Incoming,
    service::service_fn,
};
use hyper_util::rt::TokioIo;
use tokio::net::{TcpListener, TcpStream};
use tracing::{debug, info, warn};

use crate::{
    error::ProxyError,
    secret::SecretVault,
    zone::{Zone, ZoneClassifier},
};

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

/// Shared proxy state (cheaply cloned per connection).
#[derive(Clone)]
struct ProxyState {
    classifier: Arc<ZoneClassifier>,
    vault: Arc<SecretVault>,
}

/// Serve one HTTP request (CONNECT tunnel or plain proxy request).
async fn serve_request(
    state: ProxyState,
    mut req: Request<Incoming>,
) -> Result<Response<BoxBody>, ProxyError> {
    let host = extract_host(&req).unwrap_or_default();
    let zone = state.classifier.classify_host(&host);

    info!(method = %req.method(), uri = %req.uri(), ?zone, "proxy request");

    // Zone 3 — always block.
    if zone == Zone::Zone3 {
        warn!(host, "Zone3 request blocked");
        return Ok(error_response(StatusCode::FORBIDDEN, "Blocked: internal/private address"));
    }

    if req.method() == Method::CONNECT {
        // Zone 2 CONNECT is allowed (the inner stream is opaque without MITM).
        handle_connect(req, zone).await
    } else {
        // Zone 2 — only GET and HEAD for plain HTTP.
        if zone == Zone::Zone2 && req.method() != Method::GET && req.method() != Method::HEAD {
            warn!(host, method = %req.method(), "Zone2 non-GET/HEAD blocked");
            return Ok(error_response(
                StatusCode::METHOD_NOT_ALLOWED,
                "Zone 2: only GET and HEAD are allowed",
            ));
        }

        // Apply secret injection (Zone 1) / auth-header stripping (Zone 2/3).
        state.vault.inject_into_request(&mut req, zone);

        handle_plain_http(req, zone).await
    }
}

/// Handle HTTP CONNECT tunnelling.
async fn handle_connect(req: Request<Incoming>, zone: Zone) -> Result<Response<BoxBody>, ProxyError> {
    let host = req.uri().authority().map(|a| a.to_string()).unwrap_or_default();
    debug!(host, ?zone, "CONNECT tunnel");

    let stream = match TcpStream::connect(&host).await {
        Ok(s) => s,
        Err(e) => {
            warn!(host, "CONNECT: upstream connect failed: {e}");
            return Ok(error_response(StatusCode::BAD_GATEWAY, "Could not connect to upstream"));
        }
    };

    tokio::spawn(async move {
        match hyper::upgrade::on(req).await {
            Ok(upgraded) => {
                let mut upgraded = TokioIo::new(upgraded);
                let mut stream = stream;
                if let Err(e) = tokio::io::copy_bidirectional(&mut upgraded, &mut stream).await {
                    debug!("CONNECT tunnel closed: {e}");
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

/// Handle a plain (non-CONNECT) HTTP proxy request.
async fn handle_plain_http(mut req: Request<Incoming>, zone: Zone) -> Result<Response<BoxBody>, ProxyError> {
    let uri = req.uri().clone();

    // Build "host:port" for upstream connection; default to port 80 for HTTP.
    let host = uri.host().unwrap_or_default();
    let port = uri.port_u16().unwrap_or(80);
    let upstream = format!("{host}:{port}");

    // Strip hop-by-hop headers and additional Zone 2 sensitive headers.
    {
        let headers = req.headers_mut();
        for name in &["proxy-connection", "proxy-authorization", "te", "trailers",
                       "transfer-encoding", "upgrade"]
        {
            headers.remove(*name);
        }
        if zone == Zone::Zone2 {
            for name in STRIP_ZONE2 {
                headers.remove(*name);
            }
        }
    }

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
    *req.uri_mut() = path.parse().unwrap_or_else(|_| "/".parse().unwrap());

    let (parts, body) = req.into_parts();
    let body_bytes = body
        .collect()
        .await
        .map_err(|e| ProxyError::Hyper(e.to_string()))?
        .to_bytes();
    let client_req = Request::from_parts(parts, Full::new(body_bytes));

    let upstream_resp = sender
        .send_request(client_req)
        .await
        .map_err(|e| ProxyError::Hyper(e.to_string()))?;

    let (parts, body) = upstream_resp.into_parts();

    // Cap Zone 2 responses.
    let body_bytes = if zone == Zone::Zone2 {
        let collected = body
            .collect()
            .await
            .map_err(|e| ProxyError::Hyper(e.to_string()))?
            .to_bytes();
        if collected.len() > ZONE2_MAX_BYTES {
            warn!("Zone2 response too large ({} bytes), truncating", collected.len());
            collected.slice(..ZONE2_MAX_BYTES)
        } else {
            collected
        }
    } else {
        body.collect()
            .await
            .map_err(|e| ProxyError::Hyper(e.to_string()))?
            .to_bytes()
    };

    Ok(Response::from_parts(
        parts,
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
        classifier: Arc::new(classifier),
        vault: Arc::new(SecretVault::default()),
    };
    accept_loop(listener, state);
    Ok(addr)
}

/// Start serving on an already-bound `TcpListener`.
/// Used by `commands::run` to avoid a second bind after fork.
pub fn serve_on_listener(
    listener: TcpListener,
    classifier: ZoneClassifier,
    vault: Arc<SecretVault>,
) {
    let addr = listener.local_addr().unwrap_or_else(|_| "0.0.0.0:0".parse().unwrap());
    info!("proxy serving on {addr}");
    let state = ProxyState { classifier: Arc::new(classifier), vault };
    accept_loop(listener, state);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn classifier(hosts: &[&str]) -> ZoneClassifier {
        ZoneClassifier::new(hosts.iter().map(|s| s.to_string()).collect(), true)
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

        // Bind a std socket, convert to tokio, call serve_on_listener.
        let std_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        std_listener.set_nonblocking(true).unwrap();
        let addr = std_listener.local_addr().unwrap();
        let listener = TcpListener::from_std(std_listener).unwrap();

        serve_on_listener(listener, classifier(&[]), Arc::new(SecretVault::default()));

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
}
