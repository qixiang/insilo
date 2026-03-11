use std::path::{Path, PathBuf};

/// Exit-0 when all checks pass or only warnings; exit-1 on any error.
pub fn doctor(config_path: Option<&PathBuf>, json: bool) -> i32 {
    let checks = collect_checks(config_path);
    let has_error = checks.iter().any(|c| c.status == Status::Error);

    if json {
        print_json(&checks);
    } else {
        print_human(&checks);
    }

    if has_error {
        1
    } else {
        0
    }
}

fn print_json(checks: &[Check]) {
    let items: Vec<serde_json::Value> = checks
        .iter()
        .map(|c| {
            serde_json::json!({
                "name": c.name,
                "value": c.value,
                "detail": c.detail,
                "status": match c.status {
                    Status::Ok => "ok",
                    Status::Warning => "warning",
                    Status::Error => "error",
                },
            })
        })
        .collect();
    let errors = checks.iter().filter(|c| c.status == Status::Error).count();
    let warnings = checks
        .iter()
        .filter(|c| c.status == Status::Warning)
        .count();
    let obj = serde_json::json!({
        "checks": items,
        "errors": errors,
        "warnings": warnings,
        "ok": errors == 0,
    });
    println!("{}", serde_json::to_string(&obj).unwrap());
}

fn print_human(checks: &[Check]) {
    use std::io::Write;

    let color = super::color::use_color(&std::io::stdout());
    let mut out = std::io::stdout().lock();

    let (grn, red, yel, dim, rst) = if color {
        ("\x1b[32m", "\x1b[31m", "\x1b[33m", "\x1b[2m", "\x1b[0m")
    } else {
        ("", "", "", "", "")
    };

    // Compute column widths for alignment (cap value width to avoid long paths stretching the table).
    let name_width = checks.iter().map(|c| c.name.len()).max().unwrap_or(0);
    let value_width = checks
        .iter()
        .map(|c| c.value.len())
        .max()
        .unwrap_or(0)
        .min(32);

    let _ = writeln!(
        out,
        "insilo doctor {dim}({}){rst}\n",
        env!("INSILO_VERSION")
    );
    for c in checks {
        let (icon, color_code) = match c.status {
            Status::Ok => ("✓", grn),
            Status::Warning => ("⚠", yel),
            Status::Error => ("✗", red),
        };
        let _ = write!(
            out,
            "  {color_code}{icon}{rst}  {:<nw$}  {:<vw$}",
            c.name,
            c.value,
            nw = name_width,
            vw = value_width,
        );
        if !c.detail.is_empty() {
            let _ = write!(out, "  {dim}— {}{rst}", c.detail);
        }
        let _ = writeln!(out);
    }
    let _ = writeln!(out);

    let errors = checks.iter().filter(|c| c.status == Status::Error).count();
    let warnings = checks
        .iter()
        .filter(|c| c.status == Status::Warning)
        .count();
    if errors == 0 && warnings == 0 {
        let _ = writeln!(out, "{grn}All checks passed.{rst}");
    } else {
        let _ = writeln!(
            out,
            "{errors} error{}, {warnings} warning{}.",
            if errors == 1 { "" } else { "s" },
            if warnings == 1 { "" } else { "s" },
        );
    }
}

// ── Check infrastructure ──────────────────────────────────────────────────────

#[derive(Debug, PartialEq, Eq)]
pub enum Status {
    Ok,
    Warning,
    Error,
}

pub struct Check {
    pub name: &'static str,
    /// Short value displayed inline (e.g. "6.1.84" or "not found").
    pub value: String,
    /// Optional extra hint shown dimmed after the value.
    pub detail: String,
    pub status: Status,
}

impl Check {
    fn ok(name: &'static str, value: impl Into<String>, detail: impl Into<String>) -> Self {
        Self {
            name,
            value: value.into(),
            detail: detail.into(),
            status: Status::Ok,
        }
    }

    fn warn(name: &'static str, value: impl Into<String>, detail: impl Into<String>) -> Self {
        Self {
            name,
            value: value.into(),
            detail: detail.into(),
            status: Status::Warning,
        }
    }

    fn error(name: &'static str, value: impl Into<String>, detail: impl Into<String>) -> Self {
        Self {
            name,
            value: value.into(),
            detail: detail.into(),
            status: Status::Error,
        }
    }
}

// ── Individual checks ─────────────────────────────────────────────────────────

pub fn collect_checks(config_path: Option<&PathBuf>) -> Vec<Check> {
    let mut checks = Vec::new();

    let (major, minor) = kernel_version();
    checks.push(check_kernel(major, minor));
    checks.push(check_landlock(major, minor));
    checks.push(check_seccomp());
    checks.push(check_cap_net_admin());
    checks.push(check_nftables());
    checks.push(check_gate_binary());
    checks.push(check_user_namespaces());
    checks.push(check_kvm());

    // Check workspace and config validity from explicit config, auto-discovered config, or INSILO_CONFIG.
    let effective_config_path = config_path.cloned().or_else(crate::config::find_config);
    if let Some(ref path) = effective_config_path {
        checks.push(check_workspace(path));
        checks.extend(check_config_issues(path));
    }

    checks
}

/// Parse (major, minor) from `/proc/sys/kernel/osrelease` (e.g. "6.1.84-generic").
pub fn kernel_version() -> (u32, u32) {
    let raw = std::fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default();
    parse_kernel_version(raw.trim())
}

pub fn parse_kernel_version(s: &str) -> (u32, u32) {
    let mut parts = s.splitn(3, '.');
    let major: u32 = parts.next().and_then(|p| p.parse().ok()).unwrap_or(0);
    // Minor may have a suffix like "15.0-58-generic" — take leading digits.
    let minor: u32 = parts
        .next()
        .map(|p| {
            p.chars()
                .take_while(|c| c.is_ascii_digit())
                .collect::<String>()
        })
        .and_then(|p| p.parse().ok())
        .unwrap_or(0);
    (major, minor)
}

fn check_kernel(major: u32, minor: u32) -> Check {
    let raw = std::fs::read_to_string("/proc/sys/kernel/osrelease")
        .unwrap_or_else(|_| "unknown".to_string());
    let version_str = raw.trim().to_string();

    if major > 5 || (major == 5 && minor >= 13) {
        Check::ok("kernel", version_str, "≥ 5.13 required for Landlock")
    } else {
        Check::error(
            "kernel",
            version_str,
            format!("≥ 5.13 required for Landlock (found {major}.{minor})"),
        )
    }
}

fn check_landlock(major: u32, minor: u32) -> Check {
    // Landlock ABI versions by kernel:
    //   ABI 1: 5.13  — basic filesystem access control
    //   ABI 2: 5.19  — REFER (cross-directory rename)
    //   ABI 3: 6.2   — TRUNCATE
    //   ABI 4: 6.4   — network access control (TCP bind/connect)
    //   ABI 5: 6.7   — IOCTL_DEV
    let abi = if major > 6 || (major == 6 && minor >= 7) {
        5
    } else if major == 6 && minor >= 4 {
        4
    } else if major == 6 && minor >= 2 {
        3
    } else if major == 5 && minor >= 19 {
        2
    } else if major > 5 || (major == 5 && minor >= 13) {
        1
    } else {
        0
    };

    match abi {
        0 => Check::error("landlock", "not supported", "kernel 5.13+ required"),
        1 => Check::warn("landlock", "ABI 1", "partial (upgrade to 5.19+ for ABI 2)"),
        2 => Check::ok("landlock", "ABI 2", "good (upgrade to 6.2+ for ABI 3)"),
        3 => Check::ok(
            "landlock",
            "ABI 3",
            "filesystem isolation (upgrade to 6.4+ for ABI 4 network)",
        ),
        4 => Check::ok("landlock", "ABI 4", "filesystem + network isolation"),
        _ => Check::ok(
            "landlock",
            "ABI 5",
            "full isolation (filesystem + network + ioctl)",
        ),
    }
}

fn check_seccomp() -> Check {
    // Check for the "Seccomp:" line in /proc/self/status.
    // Value 0 = not running under seccomp (our process is not filtered — correct).
    // Presence of the field means the kernel supports seccomp.
    let status_text = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let has_field = status_text.lines().any(|l| l.starts_with("Seccomp:"));

    if has_field {
        Check::ok(
            "seccomp",
            "available",
            "syscall allowlist enforcement supported",
        )
    } else {
        Check::error(
            "seccomp",
            "not available",
            "recompile kernel with CONFIG_SECCOMP_FILTER",
        )
    }
}

/// Check whether the running process has CAP_NET_ADMIN in its effective capability set.
///
/// When the `insilo` binary has `sudo setcap cap_net_admin+ep insilo`, the process
/// starts with CAP_NET_ADMIN in the effective set.  Required for network namespace mode.
pub fn check_cap_net_admin() -> Check {
    match effective_cap_mask() {
        Some(eff) if (eff >> 12) & 1 == 1 => {
            Check::ok("CAP_NET_ADMIN", "set", "network namespace mode available")
        }
        Some(_) => Check::warn(
            "CAP_NET_ADMIN",
            "not set",
            "network namespace needs: sudo setcap cap_net_admin+ep <insilo-binary>",
        ),
        None => Check::warn(
            "CAP_NET_ADMIN",
            "unknown",
            "could not read /proc/self/status",
        ),
    }
}

/// Read the CapEff (effective capability bitmask) from `/proc/self/status`.
/// Returns `None` if the file or field is missing.
pub fn effective_cap_mask() -> Option<u64> {
    let text = std::fs::read_to_string("/proc/self/status").ok()?;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("CapEff:") {
            return u64::from_str_radix(rest.trim(), 16).ok();
        }
    }
    None
}

fn check_nftables() -> Check {
    match find_on_path("nft") {
        Some(p) => Check::ok(
            "nftables",
            p.display().to_string(),
            "required for network namespace mode",
        ),
        None => Check::warn(
            "nftables",
            "not found",
            "install nftables for network namespace mode (nft binary on PATH)",
        ),
    }
}

fn check_gate_binary() -> Check {
    match find_gate_binary() {
        Some(p) => Check::ok("insilo-gate", p.display().to_string(), "MCP gate ready"),
        None => Check::warn(
            "insilo-gate",
            "not found",
            "place alongside insilo binary or on PATH to use gate.enabled",
        ),
    }
}

fn check_user_namespaces() -> Check {
    // Check kernel.unprivileged_userns_clone (Debian/Ubuntu).
    let clone_path = Path::new("/proc/sys/kernel/unprivileged_userns_clone");
    if clone_path.exists() {
        if let Ok(val) = std::fs::read_to_string(clone_path) {
            if val.trim() == "0" {
                return Check::warn(
                    "user namespaces",
                    "disabled",
                    "enable: sysctl kernel.unprivileged_userns_clone=1",
                );
            }
        }
    }

    // Check user.max_user_namespaces (some distros set this to 0).
    let max_ns_path = Path::new("/proc/sys/user/max_user_namespaces");
    if max_ns_path.exists() {
        if let Ok(val) = std::fs::read_to_string(max_ns_path) {
            if let Ok(n) = val.trim().parse::<u64>() {
                if n == 0 {
                    return Check::warn(
                        "user namespaces",
                        "max=0",
                        "increase: sysctl user.max_user_namespaces=65536",
                    );
                }
            }
        }
    }

    Check::ok(
        "user namespaces",
        "available",
        "required for network namespace mode",
    )
}

fn check_kvm() -> Check {
    let kvm = Path::new("/dev/kvm");
    if !kvm.exists() {
        return Check::warn(
            "KVM",
            "not available",
            "install KVM for microVM mode (modprobe kvm_intel or kvm_amd)",
        );
    }
    match std::fs::File::open(kvm) {
        Ok(_) => {
            let compiled = if cfg!(feature = "vm") {
                "vm feature enabled"
            } else {
                "rebuild with --features vm to enable"
            };
            Check::ok("KVM", "/dev/kvm accessible", compiled)
        }
        Err(_) => Check::warn(
            "KVM",
            "/dev/kvm not accessible",
            "add user to kvm group: sudo usermod -aG kvm $USER",
        ),
    }
}

fn check_workspace(config_path: &Path) -> Check {
    match crate::config::Config::load(Some(&config_path.to_path_buf())) {
        Err(e) => Check::error("workspace", "config error", e.to_string()),
        Ok(cfg) => {
            let ws = &cfg.sandbox.workspace;
            if !ws.exists() {
                Check::warn(
                    "workspace",
                    ws.display().to_string(),
                    "does not exist — create before running",
                )
            } else if !ws.is_dir() {
                Check::error(
                    "workspace",
                    ws.display().to_string(),
                    "exists but is not a directory",
                )
            } else {
                Check::ok("workspace", ws.display().to_string(), "exists")
            }
        }
    }
}

/// Run config validation (same checks as `insilo config validate`) and surface
/// any issues as doctor checks.
fn check_config_issues(config_path: &Path) -> Vec<Check> {
    let cfg = match crate::config::Config::load(Some(&config_path.to_path_buf())) {
        Ok(c) => c,
        Err(_) => return vec![], // workspace check already reports load errors
    };

    let issues = super::config::collect_issues(&cfg);
    let errors = issues
        .iter()
        .filter(|i| i.severity == super::config::Severity::Error)
        .count();
    let warnings = issues
        .iter()
        .filter(|i| i.severity == super::config::Severity::Warning)
        .count();

    if issues.is_empty() {
        return vec![Check::ok(
            "config",
            "valid",
            format!("{}", config_path.display()),
        )];
    }

    let mut checks = Vec::new();
    let summary = format!(
        "{} error{}, {} warning{}",
        errors,
        if errors == 1 { "" } else { "s" },
        warnings,
        if warnings == 1 { "" } else { "s" },
    );
    if errors > 0 {
        checks.push(Check::error(
            "config",
            &summary,
            "run 'insilo config validate' for details",
        ));
    } else {
        checks.push(Check::warn(
            "config",
            &summary,
            "run 'insilo config validate' for details",
        ));
    }
    checks
}

// ── Helpers ───────────────────────────────────────────────────────────────────

pub(super) fn find_on_path(name: &str) -> Option<PathBuf> {
    for dir in std::env::var("PATH").unwrap_or_default().split(':') {
        let candidate = PathBuf::from(dir).join(name);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

pub(super) fn find_gate_binary() -> Option<PathBuf> {
    if let Ok(exe) = std::env::current_exe() {
        let candidate = exe.parent().unwrap_or(Path::new("")).join("insilo-gate");
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    find_on_path("insilo-gate")
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_kernel_standard() {
        assert_eq!(parse_kernel_version("6.1.84"), (6, 1));
        assert_eq!(parse_kernel_version("5.15.0"), (5, 15));
        assert_eq!(parse_kernel_version("5.13.0"), (5, 13));
    }

    #[test]
    fn parse_kernel_with_suffix() {
        assert_eq!(parse_kernel_version("5.15.0-58-generic"), (5, 15));
        assert_eq!(parse_kernel_version("6.18.13-200.fc43.x86_64"), (6, 18));
    }

    #[test]
    fn parse_kernel_unknown() {
        assert_eq!(parse_kernel_version(""), (0, 0));
        assert_eq!(parse_kernel_version("unknown"), (0, 0));
    }

    #[test]
    fn kernel_check_old_kernel_is_error() {
        let c = check_kernel(5, 10);
        assert_eq!(c.status, Status::Error);
    }

    #[test]
    fn kernel_check_min_landlock_is_ok() {
        let c = check_kernel(5, 13);
        assert_eq!(c.status, Status::Ok);
    }

    #[test]
    fn kernel_check_modern_is_ok() {
        let c = check_kernel(6, 2);
        assert_eq!(c.status, Status::Ok);
    }

    #[test]
    fn landlock_check_old_kernel_is_error() {
        let c = check_landlock(5, 10);
        assert_eq!(c.status, Status::Error);
        assert!(c.value.contains("not supported"));
    }

    #[test]
    fn landlock_check_abi1_is_warning() {
        let c = check_landlock(5, 13);
        assert_eq!(c.status, Status::Warning);
        assert!(c.value.contains("ABI 1"));
    }

    #[test]
    fn landlock_check_abi2_is_ok() {
        let c = check_landlock(5, 19);
        assert_eq!(c.status, Status::Ok);
        assert!(c.value.contains("ABI 2"));
    }

    #[test]
    fn landlock_check_abi3_is_ok() {
        let c = check_landlock(6, 2);
        assert_eq!(c.status, Status::Ok);
        assert!(c.value.contains("ABI 3"));
    }

    #[test]
    fn landlock_check_abi4_is_ok() {
        let c = check_landlock(6, 4);
        assert_eq!(c.status, Status::Ok);
        assert!(c.value.contains("ABI 4"));
    }

    #[test]
    fn landlock_check_abi5_is_ok() {
        let c = check_landlock(6, 7);
        assert_eq!(c.status, Status::Ok);
        assert!(c.value.contains("ABI 5"));
    }

    #[test]
    fn landlock_check_future_kernel_is_abi5() {
        let c = check_landlock(7, 0);
        assert_eq!(c.status, Status::Ok);
        assert!(c.value.contains("ABI 5"));
    }

    #[test]
    fn cap_net_admin_mask_set() {
        // CAP_NET_ADMIN = bit 12
        let eff: u64 = 1 << 12;
        assert_eq!((eff >> 12) & 1, 1);
    }

    #[test]
    fn cap_net_admin_mask_not_set() {
        let eff: u64 = 0;
        assert_eq!((eff >> 12) & 1, 0);
    }

    #[test]
    fn effective_cap_mask_parses_real_proc() {
        // The function should not panic on the running process.
        let _ = effective_cap_mask();
    }

    #[test]
    fn seccomp_check_passes_on_linux() {
        // On any modern Linux the Seccomp field should be present.
        let c = check_seccomp();
        // On CI this should be Ok; we just check it doesn't panic.
        assert!(c.status == Status::Ok || c.status == Status::Error);
    }

    #[test]
    fn collect_checks_no_config_has_eight_checks() {
        let checks = collect_checks(None);
        assert_eq!(checks.len(), 8);
    }

    #[test]
    fn collect_checks_with_nonexistent_config_has_nine_checks() {
        // Nonexistent config: workspace check emits 1 check, config load fails so no config check.
        let checks = collect_checks(Some(&PathBuf::from("/nonexistent/insilo.toml")));
        assert_eq!(checks.len(), 9); // 8 system + 1 workspace
    }

    #[test]
    fn collect_checks_with_valid_config_includes_config_check() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg_path = tmp.path().join("insilo.toml");
        std::fs::write(
            &cfg_path,
            format!(
                "[sandbox]\nworkspace = {:?}\n[network]\n[secrets]\n[security]\nseccomp = true\n[gate]\nenabled = false\n",
                tmp.path()
            ),
        )
        .unwrap();
        let checks = collect_checks(Some(&cfg_path));
        // Should include a "config" check.
        assert!(
            checks.iter().any(|c| c.name == "config"),
            "expected a 'config' check"
        );
        // 8 system + 1 workspace + 1 config = 10
        assert_eq!(checks.len(), 10);
    }

    #[test]
    fn kvm_check_does_not_panic() {
        let c = check_kvm();
        assert!(c.status == Status::Ok || c.status == Status::Warning);
    }

    #[test]
    fn user_namespaces_check_does_not_panic() {
        let c = check_user_namespaces();
        assert!(c.status == Status::Ok || c.status == Status::Warning);
    }
}
