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
    /// When non-empty, Zone 2 is restricted to these hostnames (exact or suffix match).
    /// Any public host not on this list is treated as Zone 3 (blocked).
    /// Empty means unrestricted (any public host is Zone 2).
    zone2_allow_domains: Vec<String>,
}

impl ZoneClassifier {
    pub fn new(allow_hosts: Vec<String>, zone2_enabled: bool) -> Self {
        Self { allow_hosts, zone2_enabled, zone2_allow_domains: Vec::new() }
    }

    /// Restrict Zone 2 to the specified domain allowlist.
    ///
    /// When the list is non-empty, public hosts that are not on the list (or a
    /// suffix of a listed entry) are treated as Zone 3 and blocked.  Passing an
    /// empty list (the default) leaves Zone 2 unrestricted.
    pub fn with_zone2_allow_domains(mut self, domains: Vec<String>) -> Self {
        self.zone2_allow_domains = domains;
        self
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

        if self.zone2_enabled && self.is_zone2_domain(host) {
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

    /// Returns true if the hostname is allowed as a Zone 2 destination.
    ///
    /// When `zone2_allow_domains` is empty (the default), any hostname is
    /// allowed.  When non-empty, the hostname must exactly match or be a
    /// subdomain of a listed entry.
    fn is_zone2_domain(&self, host: &str) -> bool {
        if self.zone2_allow_domains.is_empty() {
            return true;
        }
        let lower = host.to_ascii_lowercase();
        self.zone2_allow_domains.iter().any(|d| {
            let d = d.to_ascii_lowercase();
            lower == d || lower.ends_with(&format!(".{d}"))
        })
    }

    /// Classify a resolved IP address.
    ///
    /// IP-addressed requests bypass the domain allowlist — they are either
    /// internal (Zone 3) or public Zone 2.  The domain allowlist is
    /// hostname-only because IPs have no domain name to match against.
    fn classify_ip(&self, ip: IpAddr) -> Zone {
        if is_internal_ip(ip) {
            Zone::Zone3
        } else if self.zone2_enabled {
            Zone::Zone2
        } else {
            Zone::Zone3
        }
    }

    /// The Zone 2 domain allowlist (for display in banners / config show).
    pub fn zone2_allow_domains(&self) -> &[String] {
        &self.zone2_allow_domains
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

    // ── Zone 2 domain allowlist tests ─────────────────────────────────────────

    fn classifier_with_z2_domains(z2_domains: &[&str]) -> ZoneClassifier {
        ZoneClassifier::new(vec![], true)
            .with_zone2_allow_domains(z2_domains.iter().map(|s| s.to_string()).collect())
    }

    #[test]
    fn zone2_allowlist_empty_means_unrestricted() {
        // No allowlist → any public host is Zone 2 (existing behavior).
        let c = classifier_with_z2_domains(&[]);
        assert_eq!(c.classify_host("example.com"), Zone::Zone2);
        assert_eq!(c.classify_host("pypi.org"), Zone::Zone2);
    }

    #[test]
    fn zone2_allowlist_exact_match_allowed() {
        let c = classifier_with_z2_domains(&["pypi.org"]);
        assert_eq!(c.classify_host("pypi.org"), Zone::Zone2);
        assert_eq!(c.classify_host("pypi.org:443"), Zone::Zone2);
    }

    #[test]
    fn zone2_allowlist_subdomain_allowed() {
        let c = classifier_with_z2_domains(&["pypi.org"]);
        assert_eq!(c.classify_host("files.pythonhosted.org"), Zone::Zone3); // different domain
        // subdomain of listed entry IS allowed
        let c2 = classifier_with_z2_domains(&["python.org"]);
        assert_eq!(c2.classify_host("docs.python.org"), Zone::Zone2);
    }

    #[test]
    fn zone2_allowlist_unlisted_domain_blocked() {
        let c = classifier_with_z2_domains(&["pypi.org", "github.com"]);
        assert_eq!(c.classify_host("example.com"), Zone::Zone3);
        assert_eq!(c.classify_host("evil.example.com"), Zone::Zone3);
    }

    #[test]
    fn zone2_allowlist_does_not_affect_zone1() {
        // Zone 1 allow_hosts bypass the Zone 2 allowlist entirely.
        let c = ZoneClassifier::new(vec!["api.anthropic.com".to_string()], true)
            .with_zone2_allow_domains(vec!["pypi.org".to_string()]);
        assert_eq!(c.classify_host("api.anthropic.com"), Zone::Zone1);
    }

    #[test]
    fn zone2_allowlist_does_not_affect_zone3() {
        // Internal IPs are still Zone 3 even if zone2_allow_domains is set.
        let c = classifier_with_z2_domains(&["10.0.0.1"]); // even if listed, IP rules win
        assert_eq!(c.classify_host("10.0.0.1"), Zone::Zone3);
    }

    #[test]
    fn zone2_allowlist_case_insensitive() {
        let c = classifier_with_z2_domains(&["PYPI.ORG"]);
        assert_eq!(c.classify_host("pypi.org"), Zone::Zone2);
        assert_eq!(c.classify_host("PyPi.Org"), Zone::Zone2);
    }

    #[test]
    fn zone2_allowlist_zone2_disabled_still_blocks() {
        // zone2_enabled=false overrides the allowlist — nothing is Zone 2.
        let c = ZoneClassifier::new(vec![], false)
            .with_zone2_allow_domains(vec!["pypi.org".to_string()]);
        assert_eq!(c.classify_host("pypi.org"), Zone::Zone3);
    }

    #[test]
    fn zone2_allowlist_accessor() {
        let domains = vec!["pypi.org".to_string(), "github.com".to_string()];
        let c = ZoneClassifier::new(vec![], true).with_zone2_allow_domains(domains.clone());
        assert_eq!(c.zone2_allow_domains(), domains.as_slice());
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
