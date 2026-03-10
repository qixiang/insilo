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

/// Path-level rule for a Zone 1 host (mirrors `config::Zone1PathRule`).
///
/// Using a local type here avoids a dependency on the `insilo` crate from
/// `insilo-proxy`.  `run.rs` converts the config type to this type when
/// constructing the classifier.
#[derive(Debug, Clone)]
pub struct Zone1PathRule {
    pub host: String,
    pub paths: Vec<String>,
}

/// Classifies a request destination into a Zone.
#[derive(Debug, Clone)]
pub struct ZoneClassifier {
    /// Zone 1 hostnames (exact match or suffix, e.g. "api.anthropic.com").
    allow_hosts: Vec<String>,
    /// Path-level restrictions for individual Zone 1 hosts.
    zone1_path_rules: Vec<Zone1PathRule>,
    /// Allow Zone 2 (public web) traffic.
    zone2_enabled: bool,
    /// When non-empty, Zone 2 is restricted to these hostnames (exact or suffix match).
    /// Any public host not on this list is treated as Zone 3 (blocked).
    /// Empty means unrestricted (any public host is Zone 2).
    zone2_allow_domains: Vec<String>,
    /// Explicitly blocked hostnames.  Checked before Zone 1 and Zone 2 —
    /// a host on this list is always classified as Zone 3.
    blocked_hosts: Vec<String>,
}

impl ZoneClassifier {
    pub fn new(allow_hosts: Vec<String>, zone2_enabled: bool) -> Self {
        Self {
            allow_hosts,
            zone1_path_rules: Vec::new(),
            zone2_enabled,
            zone2_allow_domains: Vec::new(),
            blocked_hosts: Vec::new(),
        }
    }

    /// Set the list of explicitly blocked hostnames.
    pub fn with_blocked_hosts(mut self, hosts: Vec<String>) -> Self {
        self.blocked_hosts = hosts;
        self
    }

    /// Add Zone 1 path-level restrictions.
    ///
    /// Each rule names a Zone 1 host and a list of allowed path prefixes.
    /// When a request matches a Zone 1 host that has a rule with non-empty
    /// `paths`, only those path prefixes are permitted; all other paths on
    /// that host must be blocked by the caller (the classifier does not block
    /// directly — use `is_zone1_path_allowed` after classification).
    pub fn with_zone1_path_rules(mut self, rules: Vec<Zone1PathRule>) -> Self {
        self.zone1_path_rules = rules;
        self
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
            host.trim_start_matches('[')
                .split(']')
                .next()
                .unwrap_or(host)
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

        // Check blocked_hosts (overrides Zone 1 and Zone 2).
        if self.is_blocked_host(host) {
            return Zone::Zone3;
        }

        // Check Zone 1 allowlist (exact or suffix match).
        if self.is_zone1_host(host) {
            return Zone::Zone1;
        }

        // Localhost names → Zone 3.
        let lower = host.to_ascii_lowercase();
        if lower == "localhost"
            || lower.ends_with(".localhost")
            || lower.ends_with(".local")
            || lower.ends_with(".internal")
        {
            return Zone::Zone3;
        }

        if self.zone2_enabled && self.is_zone2_domain(host) {
            Zone::Zone2
        } else {
            Zone::Zone3
        }
    }

    fn is_blocked_host(&self, host: &str) -> bool {
        matches_any_host(host, &self.blocked_hosts)
    }

    fn is_zone1_host(&self, host: &str) -> bool {
        matches_any_host(host, &self.allow_hosts)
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
        matches_any_host(host, &self.zone2_allow_domains)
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

    /// Check whether a Zone 1 request to `host` at `path` is allowed by the
    /// configured path rules.
    ///
    /// Returns `true` when:
    /// - no rule exists for this host (all paths allowed), or
    /// - a rule exists but its `paths` list is empty (treated as all allowed), or
    /// - the request path begins with one of the rule's listed prefixes.
    ///
    /// Returns `false` when a non-empty rule exists and none of the prefixes
    /// match.  The caller is responsible for blocking the request.
    pub fn is_zone1_path_allowed(&self, host: &str, path: &str) -> bool {
        let lower_host = host.to_ascii_lowercase();
        let rule = self
            .zone1_path_rules
            .iter()
            .find(|r| r.host.to_ascii_lowercase() == lower_host);
        match rule {
            None => true,
            Some(r) if r.paths.is_empty() => true,
            Some(r) => r
                .paths
                .iter()
                .any(|prefix| path.starts_with(prefix.as_str())),
        }
    }

    /// The Zone 1 path rules (for display in banners / config show).
    pub fn zone1_path_rules(&self) -> &[Zone1PathRule] {
        &self.zone1_path_rules
    }

    /// The Zone 2 domain allowlist (for display in banners / config show).
    pub fn zone2_allow_domains(&self) -> &[String] {
        &self.zone2_allow_domains
    }
}

/// Check whether `host` matches any entry in `list` by exact match or suffix
/// (i.e. `host` is a subdomain of a listed entry).  Case-insensitive.
///
/// This is the canonical hostname matching logic used by the zone classifier.
/// Avoids per-comparison `format!` allocations by checking the byte before the
/// suffix for a `'.'` separator.
pub fn matches_any_host(host: &str, list: &[String]) -> bool {
    let lower = host.to_ascii_lowercase();
    list.iter().any(|entry| {
        let entry = entry.to_ascii_lowercase();
        if let Some(suffix) = entry.strip_prefix("*.") {
            // Wildcard: *.example.com matches foo.example.com,
            // a-b.example.com, and example.com itself.
            lower == suffix
                || (lower.len() > suffix.len()
                    && lower.ends_with(suffix)
                    && lower.as_bytes()[lower.len() - suffix.len() - 1] == b'.')
        } else {
            lower == entry
                || (lower.len() > entry.len()
                    && lower.ends_with(entry.as_str())
                    && lower.as_bytes()[lower.len() - entry.len() - 1] == b'.')
        }
    })
}

/// Returns true for RFC-1918 private, loopback, link-local, unspecified,
/// broadcast, and APIPA ranges.
pub fn is_internal_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            // Unspecified: 0.0.0.0/8 (RFC 5735 "This Network")
            if o[0] == 0 {
                return true;
            }
            // Broadcast: 255.255.255.255
            if v4.is_broadcast() {
                return true;
            }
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
            // CGNAT / Shared Address Space: 100.64.0.0/10 (RFC 6598)
            // Used internally by cloud providers (AWS VPC, Tailscale, etc.)
            if o[0] == 100 && (64..=127).contains(&o[1]) {
                return true;
            }
            false
        }
        IpAddr::V6(v6) => {
            // IPv4-mapped IPv6 addresses (::ffff:x.y.z.w) — check the inner IPv4.
            // Without this, ::ffff:127.0.0.1 would bypass all IPv4 internal checks.
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_internal_ip(IpAddr::V4(mapped));
            }
            // Unspecified ::
            if v6.is_unspecified() {
                return true;
            }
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
        assert_eq!(c.classify_host("foo.localhost"), Zone::Zone3);
        assert_eq!(c.classify_host("app.internal"), Zone::Zone3);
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
    fn zone3_unspecified_and_broadcast() {
        let c = classifier(&[]);
        assert_eq!(c.classify_host("0.0.0.0"), Zone::Zone3);
        assert_eq!(c.classify_host("0.0.0.1"), Zone::Zone3);
        assert_eq!(c.classify_host("255.255.255.255"), Zone::Zone3);
        assert_eq!(c.classify_host("::"), Zone::Zone3);
    }

    #[test]
    fn zone3_cgnat_rfc6598() {
        let c = classifier(&[]);
        assert_eq!(c.classify_host("100.64.0.1"), Zone::Zone3);
        assert_eq!(c.classify_host("100.100.100.100"), Zone::Zone3);
        assert_eq!(c.classify_host("100.127.255.255"), Zone::Zone3);
        // 100.128.x.x is outside CGNAT range — should be Zone 2
        assert_eq!(c.classify_host("100.128.0.1"), Zone::Zone2);
    }

    #[test]
    fn zone3_link_local_apipa() {
        let c = classifier(&[]);
        assert_eq!(c.classify_host("169.254.169.254"), Zone::Zone3); // AWS metadata
        assert_eq!(c.classify_host("169.254.0.1"), Zone::Zone3);
    }

    #[test]
    fn zone3_ipv4_mapped_ipv6() {
        let c = classifier(&[]);
        // IPv4-mapped IPv6 addresses must be blocked just like their IPv4 equivalents.
        assert_eq!(c.classify_host("::ffff:127.0.0.1"), Zone::Zone3);
        assert_eq!(c.classify_host("::ffff:10.0.0.1"), Zone::Zone3);
        assert_eq!(c.classify_host("::ffff:169.254.169.254"), Zone::Zone3);
        assert_eq!(c.classify_host("::ffff:192.168.1.1"), Zone::Zone3);
        assert_eq!(c.classify_host("::ffff:100.64.0.1"), Zone::Zone3);
        assert_eq!(c.classify_host("::ffff:0.0.0.0"), Zone::Zone3);
        // Public IPv4-mapped should pass through to Zone 2.
        assert_eq!(c.classify_host("::ffff:8.8.8.8"), Zone::Zone2);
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

    // ── Blocked hosts tests ───────────────────────────────────────────────────

    #[test]
    fn blocked_host_is_zone3() {
        let c = ZoneClassifier::new(vec!["api.anthropic.com".to_string()], true)
            .with_blocked_hosts(vec!["evil.com".to_string()]);
        assert_eq!(c.classify_host("evil.com"), Zone::Zone3);
        assert_eq!(c.classify_host("sub.evil.com"), Zone::Zone3);
    }

    #[test]
    fn blocked_host_overrides_zone1() {
        // If a host is in both allow_hosts and blocked_hosts, blocked wins.
        let c = ZoneClassifier::new(vec!["blocked.com".to_string()], true)
            .with_blocked_hosts(vec!["blocked.com".to_string()]);
        assert_eq!(c.classify_host("blocked.com"), Zone::Zone3);
    }

    #[test]
    fn blocked_host_overrides_zone2() {
        let c =
            ZoneClassifier::new(vec![], true).with_blocked_hosts(vec!["example.com".to_string()]);
        assert_eq!(c.classify_host("example.com"), Zone::Zone3);
        // Other hosts still reach Zone 2.
        assert_eq!(c.classify_host("other.com"), Zone::Zone2);
    }

    #[test]
    fn blocked_host_case_insensitive() {
        let c = ZoneClassifier::new(vec![], true).with_blocked_hosts(vec!["Evil.COM".to_string()]);
        assert_eq!(c.classify_host("evil.com"), Zone::Zone3);
        assert_eq!(c.classify_host("EVIL.COM"), Zone::Zone3);
    }

    #[test]
    fn empty_blocked_hosts_has_no_effect() {
        let c = ZoneClassifier::new(vec![], true).with_blocked_hosts(vec![]);
        assert_eq!(c.classify_host("example.com"), Zone::Zone2);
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

    // ── Zone 1 path rule tests ────────────────────────────────────────────────

    fn classifier_with_path_rules(hosts: &[&str], rules: &[(&str, &[&str])]) -> ZoneClassifier {
        let path_rules = rules
            .iter()
            .map(|(host, paths)| Zone1PathRule {
                host: host.to_string(),
                paths: paths.iter().map(|p| p.to_string()).collect(),
            })
            .collect();
        ZoneClassifier::new(hosts.iter().map(|s| s.to_string()).collect(), true)
            .with_zone1_path_rules(path_rules)
    }

    #[test]
    fn zone1_path_no_rule_allows_all() {
        // No path rule for this host → any path is allowed.
        let c = classifier_with_path_rules(&["api.anthropic.com"], &[]);
        assert!(c.is_zone1_path_allowed("api.anthropic.com", "/v1/messages"));
        assert!(c.is_zone1_path_allowed("api.anthropic.com", "/anything"));
    }

    #[test]
    fn zone1_path_empty_paths_allows_all() {
        // Rule exists but paths list is empty → treated as all allowed.
        let c = classifier_with_path_rules(&["api.anthropic.com"], &[("api.anthropic.com", &[])]);
        assert!(c.is_zone1_path_allowed("api.anthropic.com", "/v1/messages"));
        assert!(c.is_zone1_path_allowed("api.anthropic.com", "/admin"));
    }

    #[test]
    fn zone1_path_prefix_match_allowed() {
        let c = classifier_with_path_rules(
            &["api.anthropic.com"],
            &[("api.anthropic.com", &["/v1/messages", "/v1/models"])],
        );
        assert!(c.is_zone1_path_allowed("api.anthropic.com", "/v1/messages"));
        assert!(c.is_zone1_path_allowed("api.anthropic.com", "/v1/messages/count_tokens"));
        assert!(c.is_zone1_path_allowed("api.anthropic.com", "/v1/models"));
    }

    #[test]
    fn zone1_path_non_prefix_blocked() {
        let c = classifier_with_path_rules(
            &["api.anthropic.com"],
            &[("api.anthropic.com", &["/v1/messages"])],
        );
        assert!(!c.is_zone1_path_allowed("api.anthropic.com", "/v1/admin"));
        assert!(!c.is_zone1_path_allowed("api.anthropic.com", "/"));
        assert!(!c.is_zone1_path_allowed("api.anthropic.com", "/v2/messages"));
    }

    #[test]
    fn zone1_path_case_insensitive_host() {
        let c = classifier_with_path_rules(
            &["api.anthropic.com"],
            &[("API.ANTHROPIC.COM", &["/v1/messages"])],
        );
        assert!(c.is_zone1_path_allowed("api.anthropic.com", "/v1/messages"));
        assert!(!c.is_zone1_path_allowed("api.anthropic.com", "/admin"));
    }

    #[test]
    fn zone1_path_rule_for_other_host_does_not_apply() {
        // Rule is for hostB; hostA has no rule → all paths allowed for hostA.
        let c = classifier_with_path_rules(
            &["api.anthropic.com", "other.com"],
            &[("other.com", &["/restricted"])],
        );
        assert!(c.is_zone1_path_allowed("api.anthropic.com", "/admin"));
        assert!(c.is_zone1_path_allowed("other.com", "/restricted"));
        assert!(!c.is_zone1_path_allowed("other.com", "/admin"));
    }

    #[test]
    fn zone1_path_rules_accessor() {
        let rules = vec![Zone1PathRule {
            host: "api.anthropic.com".to_string(),
            paths: vec!["/v1/messages".to_string()],
        }];
        let c = ZoneClassifier::new(vec![], true).with_zone1_path_rules(rules.clone());
        assert_eq!(c.zone1_path_rules().len(), 1);
        assert_eq!(c.zone1_path_rules()[0].host, "api.anthropic.com");
    }

    // ── matches_any_host tests ───────────────────────────────────────────────

    fn host_list(entries: &[&str]) -> Vec<String> {
        entries.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn matches_any_host_exact() {
        assert!(matches_any_host(
            "api.anthropic.com",
            &host_list(&["api.anthropic.com"])
        ));
    }

    #[test]
    fn matches_any_host_subdomain() {
        assert!(matches_any_host(
            "api.anthropic.com",
            &host_list(&["anthropic.com"])
        ));
    }

    #[test]
    fn matches_any_host_no_partial_suffix() {
        // "notanthropic.com" should NOT match "anthropic.com" — no dot separator.
        assert!(!matches_any_host(
            "notanthropic.com",
            &host_list(&["anthropic.com"])
        ));
    }

    #[test]
    fn matches_any_host_case_insensitive() {
        assert!(matches_any_host(
            "API.ANTHROPIC.COM",
            &host_list(&["anthropic.com"])
        ));
        assert!(matches_any_host(
            "api.anthropic.com",
            &host_list(&["ANTHROPIC.COM"])
        ));
    }

    #[test]
    fn matches_any_host_empty_list() {
        assert!(!matches_any_host("example.com", &host_list(&[])));
    }

    #[test]
    fn matches_any_host_deep_subdomain() {
        assert!(matches_any_host(
            "a.b.c.example.com",
            &host_list(&["example.com"])
        ));
    }

    #[test]
    fn wildcard_matches_hyphenated_prefix() {
        // *.googleapis.com should match us-east5-aiplatform.googleapis.com
        assert!(matches_any_host(
            "us-east5-aiplatform.googleapis.com",
            &host_list(&["*.googleapis.com"])
        ));
    }

    #[test]
    fn wildcard_matches_bare_domain() {
        // *.example.com should also match example.com itself
        assert!(matches_any_host(
            "googleapis.com",
            &host_list(&["*.googleapis.com"])
        ));
    }

    #[test]
    fn wildcard_no_partial_match() {
        // *.example.com should NOT match notexample.com
        assert!(!matches_any_host(
            "notexample.com",
            &host_list(&["*.example.com"])
        ));
    }

    #[test]
    fn wildcard_deep_subdomain() {
        assert!(matches_any_host(
            "a.b.c.googleapis.com",
            &host_list(&["*.googleapis.com"])
        ));
    }
}
