/// Network namespace wiring.
///
/// Creates a veth pair so the sandboxed child has isolated connectivity
/// that is forced through the insilo proxy and DNS filter:
///
/// ```text
/// ┌────────────────────────────────┐   ┌──────────────────────────────────┐
/// │  Host (parent) namespace       │   │  Child network namespace          │
/// │                                │   │                                  │
/// │  veth-host  ────────────────── veth-sand                              │
/// │  10.9.0.1/30                   │   │  10.9.0.2/30                     │
/// │                                │   │                                  │
/// │  proxy  :PROXY_PORT  ◄─────────┼───┼── nftables DNAT (all TCP)        │
/// │  dns    :DNS_PORT    ◄─────────┼───┼── nftables DNAT (UDP/53)         │
/// └────────────────────────────────┘   └──────────────────────────────────┘
/// ```
///
/// # Privilege note
///
/// `setup_parent_side` uses `ip link add` + `ip link set ... netns <pid>`,
/// which require `CAP_NET_ADMIN` in the host network namespace.  On a typical
/// unprivileged desktop this will fail; insilo logs a warning and falls back to
/// proxy-only mode (HTTP_PROXY env var advisory enforcement).
///
/// To enable network namespace isolation without running as root you can grant the capability to
/// the insilo binary:
///
/// ```bash
/// sudo setcap cap_net_admin+ep target/release/insilo
/// ```
use std::net::Ipv4Addr;

use tracing::{debug, warn};

use crate::error::SandboxError;

/// Configuration for the veth pair and DNAT rules.
#[derive(Clone, Debug)]
pub struct NetnsSetup {
    /// Host-side veth interface name (stays in parent namespace).
    pub veth_host: String,
    /// Sand-side veth interface name (moved into child namespace).
    pub veth_sand: String,
    /// IP assigned to `veth_host` (10.9.0.1).
    pub host_ip: Ipv4Addr,
    /// IP assigned to `veth_sand` (10.9.0.2).
    pub sand_ip: Ipv4Addr,
    /// Prefix length for the /30 point-to-point link.
    pub prefix_len: u8,
    /// Port the HTTP proxy is listening on.
    pub proxy_port: u16,
    /// Port the DNS filter is listening on.
    pub dns_port: u16,
}

impl NetnsSetup {
    /// Build a config using the current process ID as a disambiguator
    /// (so concurrent insilo instances get distinct interface names).
    pub fn new(proxy_port: u16, dns_port: u16) -> Self {
        // Interface names are limited to IFNAMSIZ-1 = 15 characters.
        // "insilo-h-XXXX" = 12 chars — well within the limit.
        let id = std::process::id() & 0xffff;
        Self {
            veth_host: format!("insilo-h-{id:04x}"),
            veth_sand: format!("insilo-s-{id:04x}"),
            host_ip: Ipv4Addr::new(10, 9, 0, 1),
            sand_ip: Ipv4Addr::new(10, 9, 0, 2),
            prefix_len: 30,
            proxy_port,
            dns_port,
        }
    }

    /// Parent side: create the veth pair, move `veth_sand` into the child's
    /// network namespace, and configure the host end with its IP address.
    ///
    /// Requires `CAP_NET_ADMIN` in the host network namespace.
    pub fn setup_parent_side(&self, child_pid: u32) -> Result<(), SandboxError> {
        debug!(
            veth_host = %self.veth_host,
            veth_sand = %self.veth_sand,
            child_pid,
            "creating veth pair"
        );

        // Create the pair.
        run_tool(
            "ip",
            &[
                "link", "add", &self.veth_host, "type", "veth", "peer", "name", &self.veth_sand,
            ],
        )?;

        // Move the sand end into the child's network namespace.
        run_tool("ip", &["link", "set", &self.veth_sand, "netns", &child_pid.to_string()])?;

        // Bring up the host end.
        run_tool("ip", &["link", "set", &self.veth_host, "up"])?;

        // Assign IP to the host end.
        let cidr = format!("{}/{}", self.host_ip, self.prefix_len);
        run_tool("ip", &["addr", "add", &cidr, "dev", &self.veth_host])?;

        debug!(ip = %self.host_ip, iface = %self.veth_host, "host veth configured");
        Ok(())
    }

    /// Child side: configure the sand interface, install a default route, and
    /// set up nftables DNAT so all outbound TCP goes to the proxy and all DNS
    /// UDP goes to the DNS filter.
    ///
    /// Must be called inside the child's network namespace (after
    /// `enter_user_net_ns()` and after the parent has signalled READY).
    pub fn setup_child_side(&self) -> Result<(), SandboxError> {
        // Loopback must be brought up manually inside a new network namespace.
        run_tool("ip", &["link", "set", "lo", "up"])?;

        // Bring up the sand end (moved here by the parent).
        run_tool("ip", &["link", "set", &self.veth_sand, "up"])?;

        // Assign IP.
        let cidr = format!("{}/{}", self.sand_ip, self.prefix_len);
        run_tool("ip", &["addr", "add", &cidr, "dev", &self.veth_sand])?;

        // Default route via the host.
        run_tool("ip", &["route", "add", "default", "via", &self.host_ip.to_string()])?;

        debug!(ip = %self.sand_ip, iface = %self.veth_sand, "child veth configured");

        // Install nftables DNAT.
        self.setup_nftables()?;

        Ok(())
    }

    /// Redirect all TCP and DNS UDP to the proxy / DNS filter via nftables.
    fn setup_nftables(&self) -> Result<(), SandboxError> {
        let host = self.host_ip.to_string();
        let proxy_target = format!("{}:{}", host, self.proxy_port);
        let dns_target = format!("{}:{}", host, self.dns_port);

        // Write a complete ruleset as an nft script and apply it via `nft -f -`.
        let script = format!(
            "table ip insilo {{\n\
             \tchain output {{\n\
             \t\ttype nat hook output priority -100; policy accept;\n\
             \t\tip daddr {host} accept\n\
             \t\tip protocol tcp dnat to {proxy_target}\n\
             \t\tudp dport 53 dnat to {dns_target}\n\
             \t}}\n\
             }}\n"
        );

        debug!("installing nftables DNAT:\n{script}");
        run_nft_script(&script)?;

        Ok(())
    }

    /// Parent side cleanup: delete `veth_host` (which also removes `veth_sand`
    /// since they are peers).  Called after the child has exited.
    pub fn teardown_parent_side(&self) {
        debug!(iface = %self.veth_host, "removing veth pair");
        if let Err(e) = run_tool("ip", &["link", "del", &self.veth_host]) {
            // The interface might already be gone if the child crashed.
            warn!("veth teardown: {e}");
        }
    }
}

// ── Helpers ──────────────────────────────────────────────────────────────────

/// Run an external tool and return an error if it exits non-zero.
fn run_tool(prog: &str, args: &[&str]) -> Result<(), SandboxError> {
    let output = std::process::Command::new(prog)
        .args(args)
        .output()
        .map_err(|e| SandboxError::Namespace(format!("'{prog}' not found: {e}")))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(SandboxError::Namespace(format!(
            "'{prog} {}' failed (exit {}): {}",
            args.join(" "),
            output.status.code().unwrap_or(-1),
            stderr.trim(),
        )));
    }
    Ok(())
}

/// Apply an nft ruleset by piping it into `nft -f -`.
fn run_nft_script(script: &str) -> Result<(), SandboxError> {
    use std::io::Write as _;

    let mut child = std::process::Command::new("nft")
        .args(["-f", "-"])
        .stdin(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| SandboxError::Namespace(format!("'nft' not found: {e}")))?;

    if let Some(ref mut stdin) = child.stdin {
        stdin
            .write_all(script.as_bytes())
            .map_err(|e| SandboxError::Namespace(format!("nft stdin: {e}")))?;
    }

    let status = child
        .wait()
        .map_err(|e| SandboxError::Namespace(format!("nft wait: {e}")))?;

    if !status.success() {
        return Err(SandboxError::Namespace(format!(
            "nft failed (exit {:?})",
            status.code()
        )));
    }
    Ok(())
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn veth_names_within_ifnamsiz() {
        let ns = NetnsSetup::new(8080, 5353);
        // Linux IFNAMSIZ is 16 bytes; names must be ≤ 15 characters (+ NUL).
        assert!(
            ns.veth_host.len() <= 15,
            "veth_host too long: '{}' ({} chars)",
            ns.veth_host,
            ns.veth_host.len()
        );
        assert!(
            ns.veth_sand.len() <= 15,
            "veth_sand too long: '{}' ({} chars)",
            ns.veth_sand,
            ns.veth_sand.len()
        );
    }

    #[test]
    fn ip_addresses_are_correct() {
        let ns = NetnsSetup::new(8080, 5353);
        assert_eq!(ns.host_ip.to_string(), "10.9.0.1");
        assert_eq!(ns.sand_ip.to_string(), "10.9.0.2");
        assert_eq!(ns.prefix_len, 30);
    }

    #[test]
    fn ports_stored() {
        let ns = NetnsSetup::new(1234, 5678);
        assert_eq!(ns.proxy_port, 1234);
        assert_eq!(ns.dns_port, 5678);
    }

    #[test]
    fn names_are_unique_per_pid() {
        // Within a single test run both calls use the same PID, so names are
        // equal.  This test just ensures no panic and correct structure.
        let a = NetnsSetup::new(80, 53);
        let b = NetnsSetup::new(443, 5353);
        assert_eq!(a.veth_host, b.veth_host); // same process → same id
        assert!(a.veth_host.starts_with("insilo-h-"));
        assert!(a.veth_sand.starts_with("insilo-s-"));
    }
}
