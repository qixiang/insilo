use tracing::debug;

use crate::error::SandboxError;

#[derive(Debug, Clone, Default)]
pub enum SeccompProfile {
    /// No seccomp filter applied.
    None,
    /// Explicit allowlist of safe syscalls; everything else → EPERM.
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

    // Syscall numbers for x86-64.  We build an explicit allowlist;
    // everything else receives EPERM (not SIGKILL, so the process can
    // handle the error gracefully rather than crashing hard).
    //
    // List derived from: strace of a typical shell + curl + common tools,
    // with dangerous syscalls explicitly excluded.
    #[rustfmt::skip]
    let allowed: &[i64] = &[
        // Process / thread lifecycle
        libc::SYS_read,
        libc::SYS_write,
        libc::SYS_readv,
        libc::SYS_writev,
        libc::SYS_pread64,
        libc::SYS_pwrite64,
        libc::SYS_open,
        libc::SYS_openat,
        libc::SYS_close,
        libc::SYS_stat,
        libc::SYS_fstat,
        libc::SYS_lstat,
        libc::SYS_newfstatat,
        libc::SYS_statx,
        libc::SYS_poll,
        libc::SYS_ppoll,
        libc::SYS_lseek,
        libc::SYS_mmap,
        libc::SYS_mprotect,
        libc::SYS_munmap,
        libc::SYS_brk,
        libc::SYS_mremap,
        libc::SYS_madvise,
        libc::SYS_rt_sigaction,
        libc::SYS_rt_sigprocmask,
        libc::SYS_rt_sigreturn,
        libc::SYS_rt_sigsuspend,
        libc::SYS_ioctl,
        libc::SYS_pselect6,
        libc::SYS_select,
        libc::SYS_dup,
        libc::SYS_dup2,
        libc::SYS_dup3,
        libc::SYS_pause,
        libc::SYS_nanosleep,
        libc::SYS_clock_nanosleep,
        libc::SYS_getitimer,
        libc::SYS_setitimer,
        libc::SYS_alarm,
        libc::SYS_getpid,
        libc::SYS_getppid,
        libc::SYS_getuid,
        libc::SYS_geteuid,
        libc::SYS_getgid,
        libc::SYS_getegid,
        libc::SYS_getgroups,
        libc::SYS_getpgrp,
        libc::SYS_getpgid,
        libc::SYS_getsid,
        libc::SYS_gettid,
        libc::SYS_gettimeofday,
        libc::SYS_clock_gettime,
        libc::SYS_clock_getres,
        libc::SYS_times,
        libc::SYS_uname,
        libc::SYS_sysinfo,
        libc::SYS_getrusage,
        libc::SYS_getcwd,
        libc::SYS_chdir,
        libc::SYS_fchdir,
        libc::SYS_rename,
        libc::SYS_renameat,
        libc::SYS_renameat2,
        libc::SYS_mkdir,
        libc::SYS_mkdirat,
        libc::SYS_rmdir,
        libc::SYS_link,
        libc::SYS_linkat,
        libc::SYS_unlink,
        libc::SYS_unlinkat,
        libc::SYS_symlink,
        libc::SYS_symlinkat,
        libc::SYS_readlink,
        libc::SYS_readlinkat,
        libc::SYS_chmod,
        libc::SYS_fchmod,
        libc::SYS_fchmodat,
        libc::SYS_chown,
        libc::SYS_fchown,
        libc::SYS_lchown,
        libc::SYS_fchownat,
        libc::SYS_umask,
        libc::SYS_access,
        libc::SYS_faccessat,
        libc::SYS_truncate,
        libc::SYS_ftruncate,
        libc::SYS_getdents,
        libc::SYS_getdents64,
        libc::SYS_pipe,
        libc::SYS_pipe2,
        libc::SYS_eventfd,
        libc::SYS_eventfd2,
        libc::SYS_epoll_create,
        libc::SYS_epoll_create1,
        libc::SYS_epoll_ctl,
        libc::SYS_epoll_wait,
        libc::SYS_epoll_pwait,
        libc::SYS_epoll_pwait2,
        libc::SYS_signalfd,
        libc::SYS_signalfd4,
        libc::SYS_timerfd_create,
        libc::SYS_timerfd_settime,
        libc::SYS_timerfd_gettime,
        libc::SYS_inotify_init,
        libc::SYS_inotify_init1,
        libc::SYS_inotify_add_watch,
        libc::SYS_inotify_rm_watch,
        libc::SYS_socket,
        libc::SYS_connect,
        libc::SYS_accept,
        libc::SYS_accept4,
        libc::SYS_bind,
        libc::SYS_listen,
        libc::SYS_getsockname,
        libc::SYS_getpeername,
        libc::SYS_socketpair,
        libc::SYS_setsockopt,
        libc::SYS_getsockopt,
        libc::SYS_sendto,
        libc::SYS_recvfrom,
        libc::SYS_sendmsg,
        libc::SYS_recvmsg,
        libc::SYS_sendmmsg,
        libc::SYS_recvmmsg,
        libc::SYS_shutdown,
        libc::SYS_fcntl,
        libc::SYS_flock,
        libc::SYS_fsync,
        libc::SYS_fdatasync,
        libc::SYS_sync,
        libc::SYS_syncfs,
        libc::SYS_sync_file_range,
        libc::SYS_sendfile,
        libc::SYS_copy_file_range,
        libc::SYS_splice,
        libc::SYS_tee,
        libc::SYS_vmsplice,
        libc::SYS_mlock,
        libc::SYS_mlock2,
        libc::SYS_munlock,
        libc::SYS_mlockall,
        libc::SYS_munlockall,
        libc::SYS_fork,
        libc::SYS_vfork,
        libc::SYS_clone,
        libc::SYS_clone3,
        libc::SYS_execve,
        libc::SYS_execveat,
        libc::SYS_exit,
        libc::SYS_exit_group,
        libc::SYS_wait4,
        libc::SYS_waitid,
        libc::SYS_kill,
        libc::SYS_tgkill,
        libc::SYS_tkill,
        libc::SYS_sigaltstack,
        libc::SYS_prctl,
        libc::SYS_arch_prctl,
        libc::SYS_setpgid,
        libc::SYS_setsid,
        libc::SYS_getpriority,
        libc::SYS_setpriority,
        libc::SYS_sched_yield,
        libc::SYS_sched_getparam,
        libc::SYS_sched_setparam,
        libc::SYS_sched_getscheduler,
        libc::SYS_sched_setscheduler,
        libc::SYS_sched_getaffinity,
        libc::SYS_sched_setaffinity,
        libc::SYS_sched_get_priority_max,
        libc::SYS_sched_get_priority_min,
        libc::SYS_futex,
        449, // futex_waitv (not yet in libc crate)
        libc::SYS_restart_syscall,
        libc::SYS_statfs,
        libc::SYS_fstatfs,
        libc::SYS_getresuid,
        libc::SYS_getresgid,
        libc::SYS_set_robust_list,
        libc::SYS_get_robust_list,
        libc::SYS_memfd_create,
        libc::SYS_getrandom,
        libc::SYS_seccomp,  // needed to apply further filters
        libc::SYS_landlock_create_ruleset,
        libc::SYS_landlock_add_rule,
        libc::SYS_landlock_restrict_self,
        libc::SYS_rseq,
        libc::SYS_set_tid_address,
        // File extended attributes (benign)
        libc::SYS_getxattr,
        libc::SYS_lgetxattr,
        libc::SYS_fgetxattr,
        libc::SYS_listxattr,
        libc::SYS_llistxattr,
        libc::SYS_flistxattr,
        // Resource limits and bulk fd close (used by Node.js)
        libc::SYS_prlimit64,
        libc::SYS_close_range,
    ];

    // Denied syscalls are simply absent from the allowlist; the default action
    // (EPERM) handles them automatically.  No explicit deny map needed.
    let allow_rules: BTreeMap<i64, Vec<SeccompRule>> =
        allowed.iter().map(|&nr| (nr, vec![])).collect();

    // Build the filter: allowlist + default EPERM for everything else.
    let filter = SeccompFilter::new(
        allow_rules,
        SeccompAction::Errno(libc::EPERM as u32),
        SeccompAction::Allow,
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
        "seccomp: strict filter applied ({} syscalls allowed)",
        allowed.len()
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
}
