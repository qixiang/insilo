/// Secret substitution: the agent sees `sk-placeholder-NAME` env vars;
/// the proxy swaps the placeholder for the real secret in Zone 1 requests.
///
/// Design rules:
/// - Placeholders are **never** passed to Zone 2 or Zone 3.
/// - Real values are **never** passed to Zone 2 or Zone 3.
/// - An empty vault is a safe no-op.
use std::collections::HashMap;

use hyper::Request;
use tracing::debug;

use crate::zone::Zone;

/// Placeholder prefix embedded in every agent env var.
const PLACEHOLDER_PREFIX: &str = "sk-placeholder-";

/// Vault that maps placeholder tokens → real secret values.
#[derive(Debug, Clone, Default)]
pub struct SecretVault {
    /// key: placeholder string, value: real secret
    entries: HashMap<String, String>,
}

impl SecretVault {
    /// Build the vault from the `[secrets]` config section.
    ///
    /// For each `NAME = "real_value"` entry:
    ///  - The agent receives `NAME=sk-placeholder-NAME` in its environment.
    ///  - The proxy stores `"sk-placeholder-NAME" → "real_value"`.
    pub fn from_config(secrets: &HashMap<String, String>) -> Self {
        let entries = secrets
            .iter()
            .map(|(name, real)| {
                let placeholder = format!("{PLACEHOLDER_PREFIX}{name}");
                (placeholder, real.clone())
            })
            .collect();
        Self { entries }
    }

    /// Build the env-var map to pass to the sandboxed child process.
    /// Values are placeholders — the real secrets stay in the proxy.
    pub fn child_env(&self) -> HashMap<String, String> {
        self.entries
            .keys()
            .map(|placeholder| {
                // placeholder = "sk-placeholder-NAME"
                // env var name = "NAME"
                let name = placeholder
                    .strip_prefix(PLACEHOLDER_PREFIX)
                    .unwrap_or(placeholder);
                (name.to_string(), placeholder.clone())
            })
            .collect()
    }

    /// Rewrite `Authorization` (and `X-Api-Key`) headers in a request.
    ///
    /// - **Zone 1**: substitute placeholder → real value.
    /// - **Zone 2 / Zone 3**: strip auth headers entirely.
    pub fn inject_into_request<B>(&self, req: &mut Request<B>, zone: Zone) {
        let headers = req.headers_mut();

        // Collect header names that need touching (avoid borrow conflict).
        let auth_headers: Vec<_> = headers
            .keys()
            .filter(|k| {
                let n = k.as_str().to_ascii_lowercase();
                n == "authorization" || n == "x-api-key"
            })
            .cloned()
            .collect();

        for name in auth_headers {
            let value = match headers.get(&name).and_then(|v| v.to_str().ok()) {
                Some(v) => v.to_string(),
                None => continue,
            };

            match zone {
                Zone::Zone1 => {
                    // Substitute placeholder with real value if present.
                    let new_value = self.substitute(&value);
                    if new_value != value {
                        debug!(name = name.as_str(), "secret substituted (Zone1)");
                        if let Ok(hv) = new_value.parse() {
                            headers.insert(name, hv);
                        }
                    }
                }
                Zone::Zone2 | Zone::Zone3 => {
                    // Strip — no secrets reach non-allowlisted hosts.
                    headers.remove(&name);
                }
            }
        }
    }

    /// Replace any known placeholder token found in `value`.
    fn substitute(&self, value: &str) -> String {
        let mut result = value.to_string();
        for (placeholder, real) in &self.entries {
            if result.contains(placeholder.as_str()) {
                result = result.replace(placeholder.as_str(), real.as_str());
            }
        }
        result
    }

    /// Scan `text` for any real secret value that has leaked into a URL, query
    /// parameter, or request body.
    ///
    /// Returns the env-var name of each matching secret (safe to log — never the
    /// value itself).  Used to detect confused-deputy exfiltration attempts such as
    /// `https://allowlisted-api.com?ref=<real-key>`.
    pub fn detect_leaks(&self, text: &str) -> Vec<String> {
        let mut found: Vec<String> = self
            .entries
            .iter()
            .filter_map(|(placeholder, real)| {
                if !real.is_empty() && text.contains(real.as_str()) {
                    let name = placeholder
                        .strip_prefix(PLACEHOLDER_PREFIX)
                        .unwrap_or(placeholder.as_str());
                    Some(name.to_string())
                } else {
                    None
                }
            })
            .collect();
        found.sort();
        found.dedup();
        found
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use http_body_util::Empty;
    use hyper::Request;

    fn make_vault(pairs: &[(&str, &str)]) -> SecretVault {
        let secrets: HashMap<String, String> = pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        SecretVault::from_config(&secrets)
    }

    fn req_with_auth(auth_value: &str) -> Request<Empty<Bytes>> {
        Request::builder()
            .uri("http://example.com/")
            .header("Authorization", auth_value)
            .body(Empty::new())
            .unwrap()
    }

    #[test]
    fn empty_vault_is_noop() {
        let vault = SecretVault::default();
        let mut req = req_with_auth("Bearer sk-placeholder-FOO");
        vault.inject_into_request(&mut req, Zone::Zone1);
        // Header unchanged because vault has no entries.
        assert_eq!(
            req.headers()
                .get("Authorization")
                .unwrap()
                .to_str()
                .unwrap(),
            "Bearer sk-placeholder-FOO"
        );
    }

    #[test]
    fn zone1_substitutes_placeholder() {
        let vault = make_vault(&[("ANTHROPIC_API_KEY", "sk-ant-realvalue")]);
        let mut req = req_with_auth("Bearer sk-placeholder-ANTHROPIC_API_KEY");
        vault.inject_into_request(&mut req, Zone::Zone1);
        assert_eq!(
            req.headers()
                .get("Authorization")
                .unwrap()
                .to_str()
                .unwrap(),
            "Bearer sk-ant-realvalue"
        );
    }

    #[test]
    fn zone2_strips_auth_header() {
        let vault = make_vault(&[("KEY", "real-secret")]);
        let mut req = req_with_auth("Bearer sk-placeholder-KEY");
        vault.inject_into_request(&mut req, Zone::Zone2);
        assert!(
            req.headers().get("Authorization").is_none(),
            "Zone2 must strip Authorization"
        );
    }

    #[test]
    fn zone3_strips_auth_header() {
        let vault = make_vault(&[("KEY", "real-secret")]);
        let mut req = req_with_auth("Bearer real-secret");
        vault.inject_into_request(&mut req, Zone::Zone3);
        assert!(req.headers().get("Authorization").is_none());
    }

    #[test]
    fn child_env_contains_placeholders_not_real_values() {
        let vault = make_vault(&[("ANTHROPIC_API_KEY", "sk-ant-real")]);
        let env = vault.child_env();
        let value = env.get("ANTHROPIC_API_KEY").unwrap();
        assert_eq!(value, "sk-placeholder-ANTHROPIC_API_KEY");
        assert!(
            !value.contains("sk-ant-real"),
            "real value must not appear in child env"
        );
    }

    #[test]
    fn zone1_no_change_when_no_placeholder_in_header() {
        let vault = make_vault(&[("KEY", "real-secret")]);
        let mut req = req_with_auth("Bearer some-other-token");
        vault.inject_into_request(&mut req, Zone::Zone1);
        // No matching placeholder — header passed through unchanged.
        assert_eq!(
            req.headers()
                .get("Authorization")
                .unwrap()
                .to_str()
                .unwrap(),
            "Bearer some-other-token"
        );
    }

    #[test]
    fn detect_leaks_finds_real_value_in_url() {
        let vault = make_vault(&[("ANTHROPIC_API_KEY", "sk-ant-real123")]);
        let leaked = vault.detect_leaks("https://api.example.com?ref=sk-ant-real123&q=hello");
        assert_eq!(leaked, vec!["ANTHROPIC_API_KEY"]);
    }

    #[test]
    fn detect_leaks_empty_when_no_match() {
        let vault = make_vault(&[("ANTHROPIC_API_KEY", "sk-ant-real123")]);
        let leaked = vault.detect_leaks("https://api.example.com?q=hello+world");
        assert!(leaked.is_empty());
    }

    #[test]
    fn detect_leaks_empty_vault_is_safe() {
        let vault = SecretVault::default();
        let leaked = vault.detect_leaks("any-text-sk-ant-whatever");
        assert!(leaked.is_empty());
    }

    #[test]
    fn detect_leaks_placeholder_not_flagged() {
        // Placeholders in URLs are the agent's normal env values, not the real secret.
        let vault = make_vault(&[("KEY", "real-secret-value")]);
        let leaked = vault.detect_leaks("https://example.com?k=sk-placeholder-KEY");
        assert!(
            leaked.is_empty(),
            "placeholder in URL is not a real secret leak"
        );
    }

    #[test]
    fn detect_leaks_multiple_secrets() {
        let vault = make_vault(&[("KEY_A", "secret-aaa"), ("KEY_B", "secret-bbb")]);
        let leaked = vault.detect_leaks("body contains secret-aaa and secret-bbb embedded");
        assert_eq!(leaked, vec!["KEY_A", "KEY_B"]);
    }
}
