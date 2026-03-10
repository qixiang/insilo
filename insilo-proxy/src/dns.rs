/// DNS filter: a minimal UDP DNS server that enforces the network allowlist.
///
/// - Allowed domains → forwarded to an upstream resolver (1.1.1.1 by default).
/// - Zone 2 enabled → any public domain that isn't explicitly blocked is allowed
///   (partial tunneling mitigation: GET-only Zone 2 limits the bandwidth).
/// - All other queries → NXDOMAIN.
///
/// In Step 9, nftables will redirect all UDP/53 from the network namespace to
/// this server so the agent cannot use an arbitrary resolver.
use std::{net::SocketAddr, sync::Arc};

use arc_swap::ArcSwap;
use hickory_proto::{
    op::{MessageType, OpCode, ResponseCode},
    serialize::binary::{BinDecodable, BinEncodable},
};
use tokio::net::UdpSocket;
use tracing::{debug, info, warn};

use crate::{
    error::ProxyError,
    zone::{Zone, ZoneClassifier},
};

const UPSTREAM_DNS: &str = "1.1.1.1:53";
const MAX_UDP_PACKET: usize = 512;

/// DNS filter server.
pub struct DnsFilter {
    classifier: Arc<ArcSwap<ZoneClassifier>>,
    upstream: SocketAddr,
}

impl DnsFilter {
    pub fn new(classifier: Arc<ArcSwap<ZoneClassifier>>) -> Self {
        Self {
            classifier,
            upstream: UPSTREAM_DNS.parse().unwrap(),
        }
    }

    pub fn with_upstream(mut self, upstream: SocketAddr) -> Self {
        self.upstream = upstream;
        self
    }

    /// Determine whether a DNS query for `name` should be forwarded or refused.
    fn should_allow(&self, name: &str) -> bool {
        // Strip trailing dot from FQDN.
        let name = name.trim_end_matches('.');
        let classifier = self.classifier.load();
        let zone = classifier.classify_host(name);
        match zone {
            Zone::Zone1 | Zone::Zone2 => true,
            Zone::Zone3 => false,
        }
    }
}

/// Bind a DNS filter on `bind_addr` and return the actual address.
/// The server task runs in the background.
pub async fn serve(bind_addr: SocketAddr, filter: DnsFilter) -> Result<SocketAddr, ProxyError> {
    let socket = UdpSocket::bind(bind_addr).await?;
    let addr = socket.local_addr()?;
    info!("dns filter listening on {addr}");

    tokio::spawn(async move {
        run_server(socket, filter).await;
    });

    Ok(addr)
}

/// Start serving on an already-bound `UdpSocket`.
/// Used by `commands::run` to bind before fork then serve after.
pub fn serve_on_socket(socket: UdpSocket, filter: DnsFilter) {
    let addr = socket
        .local_addr()
        .unwrap_or_else(|_| "0.0.0.0:0".parse().unwrap());
    info!("dns filter serving on {addr}");
    tokio::spawn(async move {
        run_server(socket, filter).await;
    });
}

async fn run_server(socket: UdpSocket, filter: DnsFilter) {
    let mut buf = vec![0u8; MAX_UDP_PACKET];
    loop {
        let (len, peer) = match socket.recv_from(&mut buf).await {
            Ok(pair) => pair,
            Err(e) => {
                warn!("dns recv error: {e}");
                continue;
            }
        };
        let packet = buf[..len].to_vec();
        let socket_ref = &socket;
        let allowed = handle_query(&packet, &filter, socket_ref, peer).await;
        debug!(peer = %peer, allowed, "dns query handled");
    }
}

/// Handle one DNS query. Returns true if the query was forwarded, false if refused.
async fn handle_query(
    packet: &[u8],
    filter: &DnsFilter,
    socket: &UdpSocket,
    peer: SocketAddr,
) -> bool {
    // Decode the request.
    let request = match hickory_proto::op::Message::from_bytes(packet) {
        Ok(m) => m,
        Err(e) => {
            warn!("dns decode error: {e}");
            return false;
        }
    };

    let query_name = request
        .queries()
        .first()
        .map(|q| q.name().to_string())
        .unwrap_or_default();

    if filter.should_allow(&query_name) {
        debug!(name = query_name, "dns allow → forward");
        forward_query(packet, filter.upstream, socket, peer).await;
        true
    } else {
        warn!(name = query_name, "dns deny → NXDOMAIN");
        send_nxdomain(&request, socket, peer).await;
        false
    }
}

/// Forward a raw DNS packet to the upstream resolver and relay the response.
async fn forward_query(
    packet: &[u8],
    upstream: SocketAddr,
    client_socket: &UdpSocket,
    client_addr: SocketAddr,
) {
    // Bind an ephemeral socket for the upstream conversation.
    let up_socket = match UdpSocket::bind("0.0.0.0:0").await {
        Ok(s) => s,
        Err(e) => {
            warn!("dns upstream bind failed: {e}");
            return;
        }
    };
    if let Err(e) = up_socket.send_to(packet, upstream).await {
        warn!("dns upstream send failed: {e}");
        return;
    }
    let mut buf = vec![0u8; 4096];
    match tokio::time::timeout(
        std::time::Duration::from_secs(3),
        up_socket.recv_from(&mut buf),
    )
    .await
    {
        Ok(Ok((len, _))) => {
            let _ = client_socket.send_to(&buf[..len], client_addr).await;
        }
        Ok(Err(e)) => warn!("dns upstream recv failed: {e}"),
        Err(_) => warn!("dns upstream timeout"),
    }
}

/// Send an NXDOMAIN response for the given request.
async fn send_nxdomain(request: &hickory_proto::op::Message, socket: &UdpSocket, peer: SocketAddr) {
    use hickory_proto::op::Message;

    let mut response = Message::new();
    response.set_id(request.id());
    response.set_message_type(MessageType::Response);
    response.set_op_code(OpCode::Query);
    response.set_authoritative(true);
    response.set_response_code(ResponseCode::NXDomain);

    // Echo questions back.
    for q in request.queries() {
        response.add_query(q.clone());
    }

    match response.to_bytes() {
        Ok(bytes) => {
            let _ = socket.send_to(&bytes, peer).await;
        }
        Err(e) => warn!("dns encode NXDOMAIN failed: {e}"),
    }
}

/// Parse the RCODE from a raw DNS response packet.
pub fn rcode_from_packet(packet: &[u8]) -> Option<ResponseCode> {
    hickory_proto::op::Message::from_bytes(packet)
        .ok()
        .map(|m| m.response_code())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn classifier(hosts: &[&str], zone2: bool) -> ZoneClassifier {
        ZoneClassifier::new(hosts.iter().map(|s| s.to_string()).collect(), zone2)
    }

    fn filter(hosts: &[&str], zone2: bool) -> DnsFilter {
        DnsFilter::new(Arc::new(ArcSwap::from_pointee(classifier(hosts, zone2))))
    }

    #[test]
    fn zone1_host_allowed() {
        let f = filter(&["api.anthropic.com"], false);
        assert!(f.should_allow("api.anthropic.com"));
    }

    #[test]
    fn zone2_public_allowed_when_enabled() {
        let f = filter(&[], true);
        assert!(f.should_allow("example.com"));
    }

    #[test]
    fn zone2_public_denied_when_disabled() {
        let f = filter(&[], false);
        assert!(!f.should_allow("example.com"));
    }

    #[test]
    fn internal_ip_denied() {
        let f = filter(&[], true);
        assert!(!f.should_allow("169.254.169.254"));
        assert!(!f.should_allow("10.0.0.1"));
        assert!(!f.should_allow("192.168.1.1"));
    }

    #[test]
    fn localhost_denied() {
        let f = filter(&[], true);
        assert!(!f.should_allow("localhost"));
    }

    #[test]
    fn fqdn_trailing_dot_stripped() {
        let f = filter(&["api.anthropic.com"], false);
        // DNS names arrive with trailing dot.
        assert!(f.should_allow("api.anthropic.com."));
    }

    #[tokio::test]
    async fn server_binds() {
        let f = filter(&["api.anthropic.com"], true);
        let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let bound = serve(addr, f).await.unwrap();
        assert_ne!(bound.port(), 0);
    }

    #[tokio::test]
    async fn nxdomain_response_format() {
        use hickory_proto::op::Message;

        let f = filter(&[], false); // nothing allowed
        let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let server_addr = serve(addr, f).await.unwrap();

        // Build a minimal A query for "blocked.example.com".
        let mut query = Message::new();
        query.set_id(42);
        query.set_message_type(MessageType::Query);
        query.set_op_code(OpCode::Query);
        query.set_recursion_desired(true);
        query.add_query(hickory_proto::op::Query::query(
            hickory_proto::rr::Name::from_ascii("blocked.example.com.").unwrap(),
            hickory_proto::rr::RecordType::A,
        ));

        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let pkt = query.to_bytes().unwrap();
        client.send_to(&pkt, server_addr).await.unwrap();

        let mut buf = vec![0u8; 512];
        let (len, _) = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            client.recv_from(&mut buf),
        )
        .await
        .unwrap()
        .unwrap();

        let rcode = rcode_from_packet(&buf[..len]).unwrap();
        assert_eq!(
            rcode,
            ResponseCode::NXDomain,
            "expected NXDOMAIN for denied domain"
        );
    }
}
