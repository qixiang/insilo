use std::net::IpAddr;

/// Three-zone network model.
///
/// - **Zone1** (allowlisted API hosts): any method, secret injection, all logged.
/// - **Zone2** (public web): GET/HEAD only, strip auth headers, 10 MB cap.
/// - **Zone3** (internal / metadata): always blocked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Zone {
    Zone1,
    Zone2,
    Zone3,
}

/// Classifies a request destination into a Zone.
#[derive(Debug, Clone)]
pub struct ZoneClassifier {
    /// Zone 1 hostnames (exact match or suffix, e.g. "api.anthropic.com").
    allow_hosts: Vec<String>,
    /// Allow Zone 2 (public web) traffic.
    zone2_enabled: bool,
}

impl ZoneClassifier {
    pub fn new(allow_hosts: Vec<String>, zone2_enabled: bool) -> Self {
        Self { allow_hosts, zone2_enabled }
    }

    /// Classify a request by host string (name or IP, with optional port).
    /// Accepts both IPv4 (`1.2.3.4`, `1.2.3.4:80`), IPv6 (`[::1]`, `[::1]:443`,
    /// `::1`, `fe80::1`) and hostname (`example.com`, `example.com:443`) forms.
    pub fn classify_host(&self, host: &str) -> Zone {
        // IPv6 bracket notation: [addr] or [addr]:port — extract addr.
        let host = if host.starts_with('[') {
            host.trim_start_matches('[').split(']').next().unwrap_or(host)
        } else if host.contains(':') {
            // Could be bare IPv6 (::1, fe80::1) or IPv4+port (1.2.3.4:80) or hostname+port.
            // Try parsing the whole string as an IP first.
            if host.parse::<IpAddr>().is_ok() {
                host // bare IPv6 — use as-is
            } else {
                // IPv4:port or hostname:port — strip after last ':'? No: strip at first ':'
                // for hostname:port, but for IPv4:port both work.
                // Safest: strip the last component if the prefix parses as an IP or looks like hostname.
                host.rsplit_once(':').map(|(h, _)| h).unwrap_or(host)
            }
        } else {
            host
        };

        // Try to parse as an IP address first.
        if let Ok(ip) = host.parse::<IpAddr>() {
            return self.classify_ip(ip);
        }

        // Check Zone 1 allowlist (exact or suffix match).
        if self.is_zone1_host(host) {
            return Zone::Zone1;
        }

        // Localhost names → Zone 3.
        let lower = host.to_ascii_lowercase();
        if lower == "localhost" || lower.ends_with(".local") || lower.ends_with(".internal") {
            return Zone::Zone3;
        }

        if self.zone2_enabled {
            Zone::Zone2
        } else {
            Zone::Zone3
        }
    }

    fn is_zone1_host(&self, host: &str) -> bool {
        let lower = host.to_ascii_lowercase();
        self.allow_hosts.iter().any(|h| {
            let h = h.to_ascii_lowercase();
            lower == h || lower.ends_with(&format!(".{h}"))
        })
    }

    /// Classify a resolved IP address.
    fn classify_ip(&self, ip: IpAddr) -> Zone {
        if is_internal_ip(ip) {
            Zone::Zone3
        } else if self.zone2_enabled {
            Zone::Zone2
        } else {
            Zone::Zone3
        }
    }
}

/// Returns true for RFC-1918 private, loopback, link-local, and APIPA ranges.
pub fn is_internal_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            // Loopback: 127.0.0.0/8
            if o[0] == 127 {
                return true;
            }
            // RFC-1918: 10.0.0.0/8
            if o[0] == 10 {
                return true;
            }
            // RFC-1918: 172.16.0.0/12
            if o[0] == 172 && (16..=31).contains(&o[1]) {
                return true;
            }
            // RFC-1918: 192.168.0.0/16
            if o[0] == 192 && o[1] == 168 {
                return true;
            }
            // Link-local / APIPA: 169.254.0.0/16 (includes AWS metadata 169.254.169.254)
            if o[0] == 169 && o[1] == 254 {
                return true;
            }
            false
        }
        IpAddr::V6(v6) => {
            // Loopback ::1
            if v6.is_loopback() {
                return true;
            }
            // Link-local fe80::/10
            let segs = v6.segments();
            if segs[0] & 0xffc0 == 0xfe80 {
                return true;
            }
            // Unique-local fc00::/7
            if segs[0] & 0xfe00 == 0xfc00 {
                return true;
            }
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn classifier(hosts: &[&str]) -> ZoneClassifier {
        ZoneClassifier::new(hosts.iter().map(|s| s.to_string()).collect(), true)
    }

    #[test]
    fn zone1_exact_match() {
        let c = classifier(&["api.anthropic.com"]);
        assert_eq!(c.classify_host("api.anthropic.com"), Zone::Zone1);
        assert_eq!(c.classify_host("api.anthropic.com:443"), Zone::Zone1);
    }

    #[test]
    fn zone1_subdomain() {
        let c = classifier(&["anthropic.com"]);
        assert_eq!(c.classify_host("api.anthropic.com"), Zone::Zone1);
    }

    #[test]
    fn zone2_public() {
        let c = classifier(&["api.anthropic.com"]);
        assert_eq!(c.classify_host("example.com"), Zone::Zone2);
    }

    #[test]
    fn zone3_localhost() {
        let c = classifier(&[]);
        assert_eq!(c.classify_host("localhost"), Zone::Zone3);
        assert_eq!(c.classify_host("foo.local"), Zone::Zone3);
    }

    #[test]
    fn zone3_rfc1918() {
        let c = classifier(&[]);
        assert_eq!(c.classify_host("10.0.0.1"), Zone::Zone3);
        assert_eq!(c.classify_host("172.16.0.1"), Zone::Zone3);
        assert_eq!(c.classify_host("172.31.255.255"), Zone::Zone3);
        assert_eq!(c.classify_host("192.168.1.1"), Zone::Zone3);
    }

    #[test]
    fn zone3_loopback_ip() {
        let c = classifier(&[]);
        assert_eq!(c.classify_host("127.0.0.1"), Zone::Zone3);
        assert_eq!(c.classify_host("127.0.0.2"), Zone::Zone3);
    }

    #[test]
    fn zone3_link_local_apipa() {
        let c = classifier(&[]);
        assert_eq!(c.classify_host("169.254.169.254"), Zone::Zone3); // AWS metadata
        assert_eq!(c.classify_host("169.254.0.1"), Zone::Zone3);
    }

    #[test]
    fn zone3_when_zone2_disabled() {
        let c = ZoneClassifier::new(vec![], false);
        assert_eq!(c.classify_host("example.com"), Zone::Zone3);
    }

    #[test]
    fn zone3_ipv6_loopback() {
        let c = classifier(&[]);
        assert_eq!(c.classify_host("::1"), Zone::Zone3);
    }

    #[test]
    fn zone3_ipv6_link_local() {
        let c = classifier(&[]);
        assert_eq!(c.classify_host("fe80::1"), Zone::Zone3);
    }
}
