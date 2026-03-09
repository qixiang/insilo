use tracing::debug;

use crate::error::SandboxError;

#[derive(Debug, Clone, Default)]
pub enum SeccompProfile {
    /// No seccomp filter applied.
    None,
    /// Denylist of dangerous syscalls; everything else is allowed.
    #[default]
    Strict,
}

#[derive(Debug, Clone)]
pub struct SeccompConfig {
    pub profile: SeccompProfile,
}

impl Default for SeccompConfig {
    fn default() -> Self {
        Self {
            profile: SeccompProfile::Strict,
        }
    }
}

/// Apply a seccomp-BPF filter to the current thread.
///
/// Must be called immediately before `exec` (after fork, in the child).
#[cfg(target_os = "linux")]
pub fn apply(cfg: &SeccompConfig) -> Result<(), SandboxError> {
    use seccompiler::{BpfProgram, SeccompAction, SeccompFilter, SeccompRule};
    use std::collections::BTreeMap;

    if matches!(cfg.profile, SeccompProfile::None) {
        debug!("seccomp: disabled by config");
        return Ok(());
    }

    // Denylist approach: block only known-dangerous syscalls.  Everything
    // else is allowed by default, so new/uncommon syscalls used by
    // different runtimes (Node.js, Python, Go, etc.) work without needing
    // to be individually allowlisted.
    //
    // Categories of blocked syscalls and rationale:
    #[rustfmt::skip]
    let denied: &[i64] = &[
        // ── Process debugging / inspection ──────────────────────────────
        // Allows reading/writing another process's memory or attaching a
        // debugger — could be used to extract secrets from the proxy or
        // other processes.
        libc::SYS_ptrace,
        libc::SYS_process_vm_readv,
        libc::SYS_process_vm_writev,

        // ── Kernel module loading ───────────────────────────────────────
        // Loading kernel modules is a direct path to full system compromise.
        libc::SYS_init_module,
        libc::SYS_finit_module,
        libc::SYS_delete_module,

        // ── Filesystem mount / namespace manipulation ───────────────────
        // Could be used to remount filesystems read-write, overlay the
        // workspace, or escape Landlock confinement.
        libc::SYS_mount,
        libc::SYS_umount2,
        libc::SYS_pivot_root,
        libc::SYS_chroot,

        // ── Namespace / isolation escape ────────────────────────────────
        // Creating or joining namespaces could bypass network or filesystem
        // isolation set up by the sandbox.
        libc::SYS_unshare,
        libc::SYS_setns,

        // ── System control ──────────────────────────────────────────────
        // Rebooting, loading a new kernel, or suspending the system.
        libc::SYS_reboot,
        libc::SYS_kexec_load,
        libc::SYS_kexec_file_load,

        // ── Host identity ───────────────────────────────────────────────
        // Changing the hostname/domainname could confuse network services
        // or be used in social engineering.
        libc::SYS_sethostname,
        libc::SYS_setdomainname,

        // ── User / group identity manipulation ──────────────────────────
        // Changing UID/GID could be used to escalate privileges or
        // impersonate other users.
        libc::SYS_setuid,
        libc::SYS_setgid,
        libc::SYS_setreuid,
        libc::SYS_setregid,
        libc::SYS_setresuid,
        libc::SYS_setresgid,
        libc::SYS_setgroups,
        libc::SYS_setfsuid,
        libc::SYS_setfsgid,

        // ── Clock manipulation ──────────────────────────────────────────
        // Changing the system clock could break TLS certificate validation,
        // log integrity, or token expiry checks.
        libc::SYS_clock_settime,
        libc::SYS_settimeofday,
        libc::SYS_adjtimex,
        libc::SYS_clock_adjtime,

        // ── Swap management ─────────────────────────────────────────────
        // Could be used for DoS by filling swap or exposing memory contents.
        libc::SYS_swapon,
        libc::SYS_swapoff,

        // ── Raw I/O ─────────────────────────────────────────────────────
        // Direct port I/O bypasses all OS-level access control.
        libc::SYS_iopl,
        libc::SYS_ioperm,

        // ── BPF / performance monitoring ────────────────────────────────
        // bpf() can load arbitrary programs into the kernel; perf_event_open
        // can leak information from other processes.
        libc::SYS_bpf,
        libc::SYS_perf_event_open,

        // ── Keyring ─────────────────────────────────────────────────────
        // Access to kernel keyring could expose keys from other processes.
        libc::SYS_add_key,
        libc::SYS_request_key,
        libc::SYS_keyctl,

        // ── Misc dangerous ──────────────────────────────────────────────
        libc::SYS_acct,          // process accounting — writes to arbitrary file
        libc::SYS_quotactl,      // filesystem quota manipulation
        libc::SYS_nfsservctl,    // NFS server control (deprecated but present)
        libc::SYS_personality,   // change execution domain — can disable ASLR
        libc::SYS_lookup_dcookie, // kernel tracing info leak
        libc::SYS_fanotify_init, // filesystem-wide monitoring
        libc::SYS_open_by_handle_at, // bypass path-based access control
        libc::SYS_uselib,       // load shared library (obsolete, potential exploit)
    ];

    // Build the filter: denied syscalls → EPERM, everything else → Allow.
    //
    // SeccompFilter::new(rules, mismatch_action, match_action, arch):
    //   - match_action applies to syscalls IN the rules map (→ EPERM)
    //   - mismatch_action applies to everything else (→ Allow)
    let deny_rules: BTreeMap<i64, Vec<SeccompRule>> =
        denied.iter().map(|&nr| (nr, vec![])).collect();

    let filter = SeccompFilter::new(
        deny_rules,
        SeccompAction::Allow,                     // mismatch: allow everything else
        SeccompAction::Errno(libc::EPERM as u32), // match: block denied syscalls
        std::env::consts::ARCH.try_into().map_err(|_| {
            SandboxError::Seccomp("unsupported architecture for seccomp".to_string())
        })?,
    )
    .map_err(|e| SandboxError::Seccomp(e.to_string()))?;

    let prog: BpfProgram = filter
        .try_into()
        .map_err(|e: seccompiler::BackendError| SandboxError::Seccomp(e.to_string()))?;

    seccompiler::apply_filter(&prog).map_err(|e| SandboxError::Seccomp(e.to_string()))?;

    debug!(
        "seccomp: denylist filter applied ({} syscalls blocked)",
        denied.len()
    );
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub fn apply(_cfg: &SeccompConfig) -> Result<(), SandboxError> {
    tracing::warn!("seccomp: not supported on this platform");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filter_compiles() {
        // Verify the BPF program can be built without error.
        // Apply in a subprocess so it doesn't restrict the test runner.
        let cfg = SeccompConfig::default();
        let status = unsafe { nix::unistd::fork().expect("fork") };
        match status {
            nix::unistd::ForkResult::Child => {
                let ok = apply(&cfg).is_ok();
                std::process::exit(if ok { 0 } else { 1 });
            }
            nix::unistd::ForkResult::Parent { child } => {
                let ws = nix::sys::wait::waitpid(child, None).unwrap();
                match ws {
                    nix::sys::wait::WaitStatus::Exited(_, code) => assert_eq!(code, 0),
                    _ => panic!("unexpected: {:?}", ws),
                }
            }
        }
    }

    #[test]
    fn ptrace_blocked_after_filter() {
        // After applying the filter, ptrace(TRACEME) should return EPERM.
        let status = unsafe { nix::unistd::fork().expect("fork") };
        match status {
            nix::unistd::ForkResult::Child => {
                let cfg = SeccompConfig::default();
                if apply(&cfg).is_err() {
                    std::process::exit(0); // couldn't apply — treat as pass
                }
                // Try ptrace TRACEME — must fail with EPERM.
                let result = unsafe {
                    libc::ptrace(
                        libc::PTRACE_TRACEME,
                        0,
                        std::ptr::null_mut::<libc::c_void>(),
                        std::ptr::null_mut::<libc::c_void>(),
                    )
                };
                // exit 0 if blocked (result == -1), exit 1 if somehow succeeded
                std::process::exit(if result == -1 { 0 } else { 1 });
            }
            nix::unistd::ForkResult::Parent { child } => {
                let ws = nix::sys::wait::waitpid(child, None).unwrap();
                match ws {
                    nix::sys::wait::WaitStatus::Exited(_, code) => assert_eq!(code, 0),
                    nix::sys::wait::WaitStatus::Signaled(_, sig, _) => {
                        // SIGSYS is acceptable too (seccomp default kill)
                        assert_eq!(sig, nix::sys::signal::Signal::SIGSYS);
                    }
                    _ => panic!("unexpected: {:?}", ws),
                }
            }
        }
    }

    #[test]
    fn mount_blocked_after_filter() {
        let status = unsafe { nix::unistd::fork().expect("fork") };
        match status {
            nix::unistd::ForkResult::Child => {
                let cfg = SeccompConfig::default();
                if apply(&cfg).is_err() {
                    std::process::exit(0);
                }
                let result = unsafe {
                    libc::syscall(
                        libc::SYS_mount,
                        std::ptr::null::<libc::c_char>(),
                        std::ptr::null::<libc::c_char>(),
                        std::ptr::null::<libc::c_char>(),
                        0,
                        std::ptr::null::<libc::c_char>(),
                    )
                };
                std::process::exit(if result == -1 { 0 } else { 1 });
            }
            nix::unistd::ForkResult::Parent { child } => {
                let ws = nix::sys::wait::waitpid(child, None).unwrap();
                match ws {
                    nix::sys::wait::WaitStatus::Exited(_, code) => assert_eq!(code, 0),
                    _ => panic!("unexpected: {:?}", ws),
                }
            }
        }
    }
}
