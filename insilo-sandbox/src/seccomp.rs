use tracing::{debug, warn};

use crate::error::SandboxError;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum SeccompProfile {
    /// No seccomp filter applied.
    None,
    /// Denylist: block only known-dangerous syscalls, allow everything else.
    /// More compatible — new/uncommon syscalls work by default.
    #[default]
    Denylist,
    /// Allowlist: allow only explicitly listed syscalls, block everything else.
    /// More restrictive — unknown syscalls are blocked (returns EPERM).
    Allowlist,
}

#[derive(Debug, Clone)]
pub struct SeccompConfig {
    pub profile: SeccompProfile,
    /// Extra syscall names to add to the denylist (denylist mode) or
    /// remove from the allowlist (allowlist mode).
    pub extra_deny: Vec<String>,
    /// Extra syscall names to add to the allowlist (allowlist mode) or
    /// remove from the denylist (denylist mode).
    pub extra_allow: Vec<String>,
}

impl Default for SeccompConfig {
    fn default() -> Self {
        Self {
            profile: SeccompProfile::Denylist,
            extra_deny: Vec::new(),
            extra_allow: Vec::new(),
        }
    }
}

/// Resolve a syscall name to its number on x86-64.
///
/// Supports common names used by strace, seccomp profiles, and Docker.
/// Returns `None` for unrecognised names so callers can warn and skip.
fn syscall_by_name(name: &str) -> Option<i64> {
    // Normalise: lowercase, strip "sys_" prefix if present.
    let name = name.to_lowercase();
    let name = name.strip_prefix("sys_").unwrap_or(&name);

    Some(match name {
        "read" => libc::SYS_read,
        "write" => libc::SYS_write,
        "open" => libc::SYS_open,
        "close" => libc::SYS_close,
        "stat" => libc::SYS_stat,
        "fstat" => libc::SYS_fstat,
        "lstat" => libc::SYS_lstat,
        "poll" => libc::SYS_poll,
        "lseek" => libc::SYS_lseek,
        "mmap" => libc::SYS_mmap,
        "mprotect" => libc::SYS_mprotect,
        "munmap" => libc::SYS_munmap,
        "brk" => libc::SYS_brk,
        "rt_sigaction" => libc::SYS_rt_sigaction,
        "rt_sigprocmask" => libc::SYS_rt_sigprocmask,
        "rt_sigreturn" => libc::SYS_rt_sigreturn,
        "ioctl" => libc::SYS_ioctl,
        "pread64" => libc::SYS_pread64,
        "pwrite64" => libc::SYS_pwrite64,
        "readv" => libc::SYS_readv,
        "writev" => libc::SYS_writev,
        "access" => libc::SYS_access,
        "pipe" => libc::SYS_pipe,
        "select" => libc::SYS_select,
        "sched_yield" => libc::SYS_sched_yield,
        "mremap" => libc::SYS_mremap,
        "madvise" => libc::SYS_madvise,
        "dup" => libc::SYS_dup,
        "dup2" => libc::SYS_dup2,
        "pause" => libc::SYS_pause,
        "nanosleep" => libc::SYS_nanosleep,
        "getitimer" => libc::SYS_getitimer,
        "alarm" => libc::SYS_alarm,
        "setitimer" => libc::SYS_setitimer,
        "getpid" => libc::SYS_getpid,
        "socket" => libc::SYS_socket,
        "connect" => libc::SYS_connect,
        "accept" => libc::SYS_accept,
        "sendto" => libc::SYS_sendto,
        "recvfrom" => libc::SYS_recvfrom,
        "sendmsg" => libc::SYS_sendmsg,
        "recvmsg" => libc::SYS_recvmsg,
        "shutdown" => libc::SYS_shutdown,
        "bind" => libc::SYS_bind,
        "listen" => libc::SYS_listen,
        "getsockname" => libc::SYS_getsockname,
        "getpeername" => libc::SYS_getpeername,
        "socketpair" => libc::SYS_socketpair,
        "setsockopt" => libc::SYS_setsockopt,
        "getsockopt" => libc::SYS_getsockopt,
        "clone" => libc::SYS_clone,
        "fork" => libc::SYS_fork,
        "vfork" => libc::SYS_vfork,
        "execve" => libc::SYS_execve,
        "exit" => libc::SYS_exit,
        "wait4" => libc::SYS_wait4,
        "kill" => libc::SYS_kill,
        "uname" => libc::SYS_uname,
        "fcntl" => libc::SYS_fcntl,
        "flock" => libc::SYS_flock,
        "fsync" => libc::SYS_fsync,
        "fdatasync" => libc::SYS_fdatasync,
        "truncate" => libc::SYS_truncate,
        "ftruncate" => libc::SYS_ftruncate,
        "getdents" => libc::SYS_getdents,
        "getcwd" => libc::SYS_getcwd,
        "chdir" => libc::SYS_chdir,
        "fchdir" => libc::SYS_fchdir,
        "rename" => libc::SYS_rename,
        "mkdir" => libc::SYS_mkdir,
        "rmdir" => libc::SYS_rmdir,
        "link" => libc::SYS_link,
        "unlink" => libc::SYS_unlink,
        "symlink" => libc::SYS_symlink,
        "readlink" => libc::SYS_readlink,
        "chmod" => libc::SYS_chmod,
        "fchmod" => libc::SYS_fchmod,
        "chown" => libc::SYS_chown,
        "fchown" => libc::SYS_fchown,
        "lchown" => libc::SYS_lchown,
        "umask" => libc::SYS_umask,
        "gettimeofday" => libc::SYS_gettimeofday,
        "getuid" => libc::SYS_getuid,
        "getgid" => libc::SYS_getgid,
        "geteuid" => libc::SYS_geteuid,
        "getegid" => libc::SYS_getegid,
        "setpgid" => libc::SYS_setpgid,
        "getppid" => libc::SYS_getppid,
        "getpgrp" => libc::SYS_getpgrp,
        "setsid" => libc::SYS_setsid,
        "setuid" => libc::SYS_setuid,
        "setgid" => libc::SYS_setgid,
        "setreuid" => libc::SYS_setreuid,
        "setregid" => libc::SYS_setregid,
        "getgroups" => libc::SYS_getgroups,
        "setgroups" => libc::SYS_setgroups,
        "setresuid" => libc::SYS_setresuid,
        "setresgid" => libc::SYS_setresgid,
        "getresuid" => libc::SYS_getresuid,
        "getresgid" => libc::SYS_getresgid,
        "setfsuid" => libc::SYS_setfsuid,
        "setfsgid" => libc::SYS_setfsgid,
        "getpgid" => libc::SYS_getpgid,
        "getsid" => libc::SYS_getsid,
        "sigaltstack" => libc::SYS_sigaltstack,
        "statfs" => libc::SYS_statfs,
        "fstatfs" => libc::SYS_fstatfs,
        "getpriority" => libc::SYS_getpriority,
        "setpriority" => libc::SYS_setpriority,
        "sched_setparam" => libc::SYS_sched_setparam,
        "sched_getparam" => libc::SYS_sched_getparam,
        "sched_setscheduler" => libc::SYS_sched_setscheduler,
        "sched_getscheduler" => libc::SYS_sched_getscheduler,
        "sched_get_priority_max" => libc::SYS_sched_get_priority_max,
        "sched_get_priority_min" => libc::SYS_sched_get_priority_min,
        "mlock" => libc::SYS_mlock,
        "munlock" => libc::SYS_munlock,
        "mlockall" => libc::SYS_mlockall,
        "munlockall" => libc::SYS_munlockall,
        "prctl" => libc::SYS_prctl,
        "arch_prctl" => libc::SYS_arch_prctl,
        "mount" => libc::SYS_mount,
        "umount2" => libc::SYS_umount2,
        "pivot_root" => libc::SYS_pivot_root,
        "chroot" => libc::SYS_chroot,
        "ptrace" => libc::SYS_ptrace,
        "sysinfo" => libc::SYS_sysinfo,
        "times" => libc::SYS_times,
        "personality" => libc::SYS_personality,
        "reboot" => libc::SYS_reboot,
        "init_module" => libc::SYS_init_module,
        "finit_module" => libc::SYS_finit_module,
        "delete_module" => libc::SYS_delete_module,
        "quotactl" => libc::SYS_quotactl,
        "acct" => libc::SYS_acct,
        "settimeofday" => libc::SYS_settimeofday,
        "sethostname" => libc::SYS_sethostname,
        "setdomainname" => libc::SYS_setdomainname,
        "iopl" => libc::SYS_iopl,
        "ioperm" => libc::SYS_ioperm,
        "unshare" => libc::SYS_unshare,
        "setns" => libc::SYS_setns,
        "kexec_load" => libc::SYS_kexec_load,
        "kexec_file_load" => libc::SYS_kexec_file_load,
        "bpf" => libc::SYS_bpf,
        "perf_event_open" => libc::SYS_perf_event_open,
        "add_key" => libc::SYS_add_key,
        "request_key" => libc::SYS_request_key,
        "keyctl" => libc::SYS_keyctl,
        "adjtimex" => libc::SYS_adjtimex,
        "clock_adjtime" => libc::SYS_clock_adjtime,
        "clock_settime" => libc::SYS_clock_settime,
        "swapon" => libc::SYS_swapon,
        "swapoff" => libc::SYS_swapoff,
        "nfsservctl" => libc::SYS_nfsservctl,
        "lookup_dcookie" => libc::SYS_lookup_dcookie,
        "fanotify_init" => libc::SYS_fanotify_init,
        "open_by_handle_at" => libc::SYS_open_by_handle_at,
        "uselib" => libc::SYS_uselib,
        "process_vm_readv" => libc::SYS_process_vm_readv,
        "process_vm_writev" => libc::SYS_process_vm_writev,
        // Common syscalls needed by various runtimes
        "openat" => libc::SYS_openat,
        "newfstatat" => libc::SYS_newfstatat,
        "statx" => libc::SYS_statx,
        "ppoll" => libc::SYS_ppoll,
        "pselect6" => libc::SYS_pselect6,
        "dup3" => libc::SYS_dup3,
        "pipe2" => libc::SYS_pipe2,
        "epoll_create" => libc::SYS_epoll_create,
        "epoll_create1" => libc::SYS_epoll_create1,
        "epoll_ctl" => libc::SYS_epoll_ctl,
        "epoll_wait" => libc::SYS_epoll_wait,
        "epoll_pwait" => libc::SYS_epoll_pwait,
        "epoll_pwait2" => libc::SYS_epoll_pwait2,
        "eventfd" => libc::SYS_eventfd,
        "eventfd2" => libc::SYS_eventfd2,
        "signalfd" => libc::SYS_signalfd,
        "signalfd4" => libc::SYS_signalfd4,
        "timerfd_create" => libc::SYS_timerfd_create,
        "timerfd_settime" => libc::SYS_timerfd_settime,
        "timerfd_gettime" => libc::SYS_timerfd_gettime,
        "inotify_init" => libc::SYS_inotify_init,
        "inotify_init1" => libc::SYS_inotify_init1,
        "inotify_add_watch" => libc::SYS_inotify_add_watch,
        "inotify_rm_watch" => libc::SYS_inotify_rm_watch,
        "accept4" => libc::SYS_accept4,
        "sendmmsg" => libc::SYS_sendmmsg,
        "recvmmsg" => libc::SYS_recvmmsg,
        "sync" => libc::SYS_sync,
        "syncfs" => libc::SYS_syncfs,
        "sync_file_range" => libc::SYS_sync_file_range,
        "sendfile" => libc::SYS_sendfile,
        "copy_file_range" => libc::SYS_copy_file_range,
        "splice" => libc::SYS_splice,
        "tee" => libc::SYS_tee,
        "vmsplice" => libc::SYS_vmsplice,
        "mlock2" => libc::SYS_mlock2,
        "clone3" => libc::SYS_clone3,
        "execveat" => libc::SYS_execveat,
        "exit_group" => libc::SYS_exit_group,
        "waitid" => libc::SYS_waitid,
        "tgkill" => libc::SYS_tgkill,
        "tkill" => libc::SYS_tkill,
        "rt_sigsuspend" => libc::SYS_rt_sigsuspend,
        "clock_nanosleep" => libc::SYS_clock_nanosleep,
        "clock_gettime" => libc::SYS_clock_gettime,
        "clock_getres" => libc::SYS_clock_getres,
        "getrusage" => libc::SYS_getrusage,
        "gettid" => libc::SYS_gettid,
        "futex" => libc::SYS_futex,
        "futex_waitv" => 449,
        "set_robust_list" => libc::SYS_set_robust_list,
        "get_robust_list" => libc::SYS_get_robust_list,
        "sched_getaffinity" => libc::SYS_sched_getaffinity,
        "sched_setaffinity" => libc::SYS_sched_setaffinity,
        "set_tid_address" => libc::SYS_set_tid_address,
        "rseq" => libc::SYS_rseq,
        "memfd_create" => libc::SYS_memfd_create,
        "getrandom" => libc::SYS_getrandom,
        "seccomp" => libc::SYS_seccomp,
        "landlock_create_ruleset" => libc::SYS_landlock_create_ruleset,
        "landlock_add_rule" => libc::SYS_landlock_add_rule,
        "landlock_restrict_self" => libc::SYS_landlock_restrict_self,
        "getxattr" => libc::SYS_getxattr,
        "lgetxattr" => libc::SYS_lgetxattr,
        "fgetxattr" => libc::SYS_fgetxattr,
        "listxattr" => libc::SYS_listxattr,
        "llistxattr" => libc::SYS_llistxattr,
        "flistxattr" => libc::SYS_flistxattr,
        "prlimit64" => libc::SYS_prlimit64,
        "close_range" => libc::SYS_close_range,
        "restart_syscall" => libc::SYS_restart_syscall,
        "faccessat" => libc::SYS_faccessat,
        "renameat" => libc::SYS_renameat,
        "renameat2" => libc::SYS_renameat2,
        "mkdirat" => libc::SYS_mkdirat,
        "linkat" => libc::SYS_linkat,
        "unlinkat" => libc::SYS_unlinkat,
        "symlinkat" => libc::SYS_symlinkat,
        "readlinkat" => libc::SYS_readlinkat,
        "fchmodat" => libc::SYS_fchmodat,
        "fchownat" => libc::SYS_fchownat,
        "getdents64" => libc::SYS_getdents64,
        _ => return Option::None,
    })
}

/// Resolve a list of syscall names to numbers, warning about unrecognised ones.
fn resolve_syscall_names(names: &[String]) -> Vec<i64> {
    names
        .iter()
        .filter_map(|name| {
            let nr = syscall_by_name(name);
            if nr.is_none() {
                warn!(name, "seccomp: unrecognised syscall name, skipping");
            }
            nr
        })
        .collect()
}

// ── Built-in defaults ─────────────────────────────────────────────────────────

/// Built-in denylist: known-dangerous syscalls blocked in denylist mode.
#[rustfmt::skip]
const BUILTIN_DENY: &[&str] = &[
    // Process debugging / inspection
    "ptrace", "process_vm_readv", "process_vm_writev",
    // Kernel module loading
    "init_module", "finit_module", "delete_module",
    // Filesystem mount / namespace manipulation
    "mount", "umount2", "pivot_root", "chroot",
    // Namespace / isolation escape
    "unshare", "setns",
    // System control
    "reboot", "kexec_load", "kexec_file_load",
    // Host identity
    "sethostname", "setdomainname",
    // User / group identity manipulation
    "setuid", "setgid", "setreuid", "setregid",
    "setresuid", "setresgid", "setgroups", "setfsuid", "setfsgid",
    // Clock manipulation
    "clock_settime", "settimeofday", "adjtimex", "clock_adjtime",
    // Swap management
    "swapon", "swapoff",
    // Raw I/O
    "iopl", "ioperm",
    // BPF / performance monitoring
    "bpf", "perf_event_open",
    // Keyring
    "add_key", "request_key", "keyctl",
    // Misc dangerous
    "acct", "quotactl", "nfsservctl", "personality",
    "lookup_dcookie", "fanotify_init", "open_by_handle_at", "uselib",
];

/// Built-in allowlist: safe syscalls allowed in allowlist mode.
#[rustfmt::skip]
const BUILTIN_ALLOW: &[&str] = &[
    // I/O
    "read", "write", "readv", "writev", "pread64", "pwrite64",
    "open", "openat", "close", "close_range",
    // File metadata
    "stat", "fstat", "lstat", "newfstatat", "statx", "statfs", "fstatfs",
    "access", "faccessat",
    // File operations
    "lseek", "truncate", "ftruncate", "rename", "renameat", "renameat2",
    "mkdir", "mkdirat", "rmdir", "link", "linkat", "unlink", "unlinkat",
    "symlink", "symlinkat", "readlink", "readlinkat",
    "chmod", "fchmod", "fchmodat", "chown", "fchown", "lchown", "fchownat",
    "umask", "getdents", "getdents64",
    // Directory
    "getcwd", "chdir", "fchdir",
    // Memory
    "mmap", "mprotect", "munmap", "brk", "mremap", "madvise",
    "mlock", "mlock2", "munlock", "mlockall", "munlockall",
    "memfd_create",
    // Signals
    "rt_sigaction", "rt_sigprocmask", "rt_sigreturn", "rt_sigsuspend",
    "sigaltstack", "restart_syscall",
    // I/O multiplexing
    "poll", "ppoll", "select", "pselect6",
    "epoll_create", "epoll_create1", "epoll_ctl", "epoll_wait",
    "epoll_pwait", "epoll_pwait2",
    // Pipes / events / timers / inotify
    "pipe", "pipe2", "eventfd", "eventfd2",
    "signalfd", "signalfd4",
    "timerfd_create", "timerfd_settime", "timerfd_gettime",
    "inotify_init", "inotify_init1", "inotify_add_watch", "inotify_rm_watch",
    // Descriptors
    "dup", "dup2", "dup3", "fcntl", "flock", "ioctl",
    // Networking
    "socket", "connect", "accept", "accept4",
    "bind", "listen", "getsockname", "getpeername", "socketpair",
    "setsockopt", "getsockopt",
    "sendto", "recvfrom", "sendmsg", "recvmsg", "sendmmsg", "recvmmsg",
    "shutdown",
    // File transfer
    "sendfile", "copy_file_range", "splice", "tee", "vmsplice",
    // Sync
    "fsync", "fdatasync", "sync", "syncfs", "sync_file_range",
    // Process / thread lifecycle
    "fork", "vfork", "clone", "clone3",
    "execve", "execveat", "exit", "exit_group",
    "wait4", "waitid",
    "kill", "tgkill", "tkill",
    "prctl", "arch_prctl",
    "setpgid", "setsid",
    // Time
    "nanosleep", "clock_nanosleep", "pause", "alarm",
    "getitimer", "setitimer",
    "gettimeofday", "clock_gettime", "clock_getres", "times",
    // Identity (read-only)
    "getpid", "getppid", "getuid", "geteuid", "getgid", "getegid",
    "getgroups", "getpgrp", "getpgid", "getsid", "gettid",
    "getresuid", "getresgid",
    // System info
    "uname", "sysinfo", "getrusage",
    // Scheduling
    "sched_yield", "sched_getparam", "sched_setparam",
    "sched_getscheduler", "sched_setscheduler",
    "sched_getaffinity", "sched_setaffinity",
    "sched_get_priority_max", "sched_get_priority_min",
    "getpriority", "setpriority",
    // Futex / threading
    "futex", "futex_waitv",
    "set_robust_list", "get_robust_list",
    "set_tid_address", "rseq",
    // Random
    "getrandom",
    // Security filters (needed to apply Landlock/seccomp in child)
    "seccomp", "landlock_create_ruleset", "landlock_add_rule", "landlock_restrict_self",
    // Extended attributes
    "getxattr", "lgetxattr", "fgetxattr", "listxattr", "llistxattr", "flistxattr",
    // Resource limits
    "prlimit64",
];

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

    let extra_allow = resolve_syscall_names(&cfg.extra_allow);
    let extra_deny = resolve_syscall_names(&cfg.extra_deny);

    match cfg.profile {
        SeccompProfile::Denylist => {
            // Start with built-in denylist, add user extras, remove user allows.
            let mut denied: Vec<i64> = BUILTIN_DENY
                .iter()
                .filter_map(|name| syscall_by_name(name))
                .collect();
            denied.extend(&extra_deny);
            denied.retain(|nr| !extra_allow.contains(nr));
            denied.sort_unstable();
            denied.dedup();

            let deny_rules: BTreeMap<i64, Vec<SeccompRule>> =
                denied.iter().map(|&nr| (nr, vec![])).collect();

            // SeccompFilter::new(rules, mismatch_action, match_action, arch)
            let filter = SeccompFilter::new(
                deny_rules,
                SeccompAction::Allow,                     // unmatched: allow
                SeccompAction::Errno(libc::EPERM as u32), // matched: block
                std::env::consts::ARCH
                    .try_into()
                    .map_err(|_| SandboxError::Seccomp("unsupported architecture".to_string()))?,
            )
            .map_err(|e| SandboxError::Seccomp(e.to_string()))?;

            let prog: BpfProgram = filter
                .try_into()
                .map_err(|e: seccompiler::BackendError| SandboxError::Seccomp(e.to_string()))?;
            seccompiler::apply_filter(&prog).map_err(|e| SandboxError::Seccomp(e.to_string()))?;

            debug!(
                "seccomp: denylist applied ({} syscalls blocked)",
                denied.len()
            );
        }
        SeccompProfile::Allowlist => {
            // Start with built-in allowlist, add user extras, remove user denies.
            let mut allowed: Vec<i64> = BUILTIN_ALLOW
                .iter()
                .filter_map(|name| syscall_by_name(name))
                .collect();
            allowed.extend(&extra_allow);
            allowed.retain(|nr| !extra_deny.contains(nr));
            allowed.sort_unstable();
            allowed.dedup();

            let allow_rules: BTreeMap<i64, Vec<SeccompRule>> =
                allowed.iter().map(|&nr| (nr, vec![])).collect();

            // SeccompFilter::new(rules, mismatch_action, match_action, arch)
            let filter = SeccompFilter::new(
                allow_rules,
                SeccompAction::Errno(libc::EPERM as u32), // unmatched: block
                SeccompAction::Allow,                     // matched: allow
                std::env::consts::ARCH
                    .try_into()
                    .map_err(|_| SandboxError::Seccomp("unsupported architecture".to_string()))?,
            )
            .map_err(|e| SandboxError::Seccomp(e.to_string()))?;

            let prog: BpfProgram = filter
                .try_into()
                .map_err(|e: seccompiler::BackendError| SandboxError::Seccomp(e.to_string()))?;
            seccompiler::apply_filter(&prog).map_err(|e| SandboxError::Seccomp(e.to_string()))?;

            debug!(
                "seccomp: allowlist applied ({} syscalls allowed)",
                allowed.len()
            );
        }
        SeccompProfile::None => unreachable!(),
    }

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
    fn builtin_deny_names_all_resolve() {
        for name in BUILTIN_DENY {
            assert!(
                syscall_by_name(name).is_some(),
                "BUILTIN_DENY name {name:?} did not resolve"
            );
        }
    }

    #[test]
    fn builtin_allow_names_all_resolve() {
        for name in BUILTIN_ALLOW {
            assert!(
                syscall_by_name(name).is_some(),
                "BUILTIN_ALLOW name {name:?} did not resolve"
            );
        }
    }

    #[test]
    fn syscall_name_case_insensitive() {
        assert_eq!(syscall_by_name("PTRACE"), syscall_by_name("ptrace"));
        assert_eq!(syscall_by_name("SYS_mount"), syscall_by_name("mount"));
    }

    #[test]
    fn filter_compiles_denylist() {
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
    fn filter_compiles_allowlist() {
        let cfg = SeccompConfig {
            profile: SeccompProfile::Allowlist,
            ..Default::default()
        };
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
    fn ptrace_blocked_denylist() {
        let status = unsafe { nix::unistd::fork().expect("fork") };
        match status {
            nix::unistd::ForkResult::Child => {
                let cfg = SeccompConfig::default();
                if apply(&cfg).is_err() {
                    std::process::exit(0);
                }
                let result = unsafe {
                    libc::ptrace(
                        libc::PTRACE_TRACEME,
                        0,
                        std::ptr::null_mut::<libc::c_void>(),
                        std::ptr::null_mut::<libc::c_void>(),
                    )
                };
                std::process::exit(if result == -1 { 0 } else { 1 });
            }
            nix::unistd::ForkResult::Parent { child } => {
                let ws = nix::sys::wait::waitpid(child, None).unwrap();
                match ws {
                    nix::sys::wait::WaitStatus::Exited(_, code) => assert_eq!(code, 0),
                    nix::sys::wait::WaitStatus::Signaled(_, sig, _) => {
                        assert_eq!(sig, nix::sys::signal::Signal::SIGSYS);
                    }
                    _ => panic!("unexpected: {:?}", ws),
                }
            }
        }
    }

    #[test]
    fn ptrace_blocked_allowlist() {
        let status = unsafe { nix::unistd::fork().expect("fork") };
        match status {
            nix::unistd::ForkResult::Child => {
                let cfg = SeccompConfig {
                    profile: SeccompProfile::Allowlist,
                    ..Default::default()
                };
                if apply(&cfg).is_err() {
                    std::process::exit(0);
                }
                let result = unsafe {
                    libc::ptrace(
                        libc::PTRACE_TRACEME,
                        0,
                        std::ptr::null_mut::<libc::c_void>(),
                        std::ptr::null_mut::<libc::c_void>(),
                    )
                };
                std::process::exit(if result == -1 { 0 } else { 1 });
            }
            nix::unistd::ForkResult::Parent { child } => {
                let ws = nix::sys::wait::waitpid(child, None).unwrap();
                match ws {
                    nix::sys::wait::WaitStatus::Exited(_, code) => assert_eq!(code, 0),
                    nix::sys::wait::WaitStatus::Signaled(_, sig, _) => {
                        assert_eq!(sig, nix::sys::signal::Signal::SIGSYS);
                    }
                    _ => panic!("unexpected: {:?}", ws),
                }
            }
        }
    }

    #[test]
    fn extra_allow_removes_from_denylist() {
        let cfg = SeccompConfig {
            profile: SeccompProfile::Denylist,
            extra_allow: vec!["ptrace".to_string()],
            extra_deny: vec![],
        };
        let status = unsafe { nix::unistd::fork().expect("fork") };
        match status {
            nix::unistd::ForkResult::Child => {
                if apply(&cfg).is_err() {
                    std::process::exit(2);
                }
                // ptrace should now be allowed (removed from denylist)
                let result = unsafe {
                    libc::ptrace(
                        libc::PTRACE_TRACEME,
                        0,
                        std::ptr::null_mut::<libc::c_void>(),
                        std::ptr::null_mut::<libc::c_void>(),
                    )
                };
                // result == 0 means ptrace succeeded (allowed)
                std::process::exit(if result == 0 { 0 } else { 1 });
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
