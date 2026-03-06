/// Network + user namespace wiring.
///
/// The flow (see plan §Fork safety):
///
/// ```text
/// main() [single-threaded]:
///   1. prepare_sync_pipe() → 4 fds
///   2. Command::pre_exec(|| enter_user_net_ns(); sync_wait())
///   3. .spawn()   ← fork() here, pre-tokio
///   4. parent: write uid/gid maps for child
///   5. parent: configure veth (network namespace mode)
///   6. parent: sync_signal() — child unblocks
///   7. parent: start tokio, start proxy+DNS, await child
/// ```
///
/// The child unshares CLONE_NEWUSER | CLONE_NEWNET to get an isolated network
/// stack, then waits for the parent to finish map-writing before continuing.
use std::os::unix::io::{AsRawFd, OwnedFd};

use nix::{
    sched::{unshare, CloneFlags},
    unistd::{getegid, geteuid},
};
use tracing::debug;

use crate::error::SandboxError;

/// A pair of pipes used to synchronize parent and child.
///
/// Protocol (single byte):
/// - Parent writes `b'R'` once uid/gid maps are written.
/// - Child reads it, then continues execution.
pub struct SyncPipe {
    /// Used by parent to write the READY signal.
    pub parent_write: OwnedFd,
    /// Used by child to read the READY signal.
    pub child_read: OwnedFd,
}

impl SyncPipe {
    /// Create the synchronisation pipe pair.
    pub fn new() -> Result<Self, SandboxError> {
        // nix 0.27+ returns (OwnedFd, OwnedFd) directly.
        let (read, write) =
            nix::unistd::pipe().map_err(|e| SandboxError::Namespace(format!("pipe: {e}")))?;
        Ok(Self {
            parent_write: write,
            child_read: read,
        })
    }

    /// Child side: wait until parent signals READY.
    pub fn child_wait(&self) -> Result<(), SandboxError> {
        sync_wait(&self.child_read)
    }

    /// Parent side: signal the child that uid/gid maps are written.
    pub fn parent_signal_ready(&self) -> Result<(), SandboxError> {
        sync_signal(&self.parent_write)
    }
}

/// Standalone child-side wait: blocks until the parent writes b'R' on the fd.
///
/// Use this when the `OwnedFd` has been moved into a `pre_exec` closure
/// without constructing a full `SyncPipe`.
pub fn sync_wait(fd: &OwnedFd) -> Result<(), SandboxError> {
    let mut buf = [0u8; 1];
    loop {
        match nix::unistd::read(fd.as_raw_fd(), &mut buf) {
            Ok(1) if buf[0] == b'R' => return Ok(()),
            Ok(1) => {}
            Ok(0) => {
                return Err(SandboxError::Namespace(
                    "sync pipe closed before READY".into(),
                ))
            }
            Ok(_) => {}
            Err(nix::errno::Errno::EINTR) => continue,
            Err(e) => return Err(SandboxError::Namespace(format!("pipe read: {e}"))),
        }
    }
}

/// Standalone parent-side signal: writes b'R' to unblock the child.
pub fn sync_signal(fd: &OwnedFd) -> Result<(), SandboxError> {
    nix::unistd::write(fd, b"R")
        .map(|_| ())
        .map_err(|e| SandboxError::Namespace(format!("pipe write: {e}")))
}

/// Enter a new user + network namespace.
///
/// Called in the child process (inside `pre_exec`), which is single-threaded.
/// After this call the child has:
/// - A fresh network namespace (no interfaces except loopback).
/// - A user namespace where UID 0 maps to the calling user.
pub fn enter_user_net_ns() -> Result<(), SandboxError> {
    unshare(CloneFlags::CLONE_NEWUSER | CloneFlags::CLONE_NEWNET)
        .map_err(|e| SandboxError::Namespace(format!("unshare: {e}")))?;
    debug!("entered user+net namespace");
    Ok(())
}

/// Write uid_map and gid_map for the child process so it sees itself as UID 0
/// inside the user namespace (mapped to the real caller UID on the host).
///
/// Mapping:
/// ```text
/// namespace UID 0 → host UID <caller_uid>   (e.g.  0 → 1000)
/// namespace GID 0 → host GID <caller_gid>
/// ```
///
/// # Capability note
///
/// Two capability-related constraints must be satisfied for the write to work:
///
/// 1. **The sandboxed child must call [`drop_all_capabilities`] before
///    `unshare(CLONE_NEWUSER)`.**  When a process with file capabilities calls
///    `unshare(CLONE_NEWUSER)`, the kernel marks its kuid as INVALID_UID until
///    the uid_map is written; `task_dump_owner()` then falls back to
///    `GLOBAL_ROOT_UID`, making `/proc/{pid}/uid_map` owned by root.  The
///    pristine writer (still UID 1000) cannot open a root-owned 0644 file with
///    `O_WRONLY`.  Dropping caps first keeps the child's euid valid so the proc
///    file is owned by the real UID.
///
/// 2. **The pristine writer itself must also have no capabilities** so that the
///    kernel's unprivileged "map your own UID" exemption in
///    `new_idmap_permitted()` fires.  We fork a short-lived child and call
///    `drop_all_capabilities()` inside it before touching the proc files.
///
/// After `uid_map "0 {uid} 1"` is written, the sandboxed child's host UID maps
/// to NS UID 0, and exec'd programs (`ip`, `nft`) gain full capabilities inside
/// the user namespace via the root override.
pub fn write_uid_gid_maps(child_pid: u32) -> Result<(), SandboxError> {
    let uid = geteuid().as_raw();
    let gid = getegid().as_raw();

    // Fork a pristine grandchild with no capabilities so that the kernel's
    // "map your own UID" exemption applies when writing the proc files.
    use nix::unistd::{fork, ForkResult};
    match unsafe { fork() }
        .map_err(|e| SandboxError::Namespace(format!("fork (uid_map writer): {e}")))?
    {
        ForkResult::Child => {
            // Drop ALL capabilities before touching the proc files.
            drop_all_capabilities();

            let uid_map = format!("0 {uid} 1\n");
            let files: &[(&str, &str)] = &[("uid_map", &uid_map), ("setgroups", "deny")];
            for (name, data) in files {
                let path = format!("/proc/{child_pid}/{name}");
                if let Err(e) = std::fs::write(&path, data) {
                    eprintln!("insilo: write {path}: {e}");
                    std::process::exit(1);
                }
            }
            let gid_map = format!("0 {gid} 1\n");
            let path = format!("/proc/{child_pid}/gid_map");
            if let Err(e) = std::fs::write(&path, &gid_map) {
                eprintln!("insilo: write {path}: {e}");
                std::process::exit(1);
            }
            std::process::exit(0);
        }
        ForkResult::Parent { child } => {
            let status = nix::sys::wait::waitpid(child, None)
                .map_err(|e| SandboxError::Namespace(format!("waitpid (uid_map writer): {e}")))?;
            match status {
                nix::sys::wait::WaitStatus::Exited(_, 0) => {
                    debug!(
                        child = child_pid,
                        uid, gid, "uid/gid maps written (ns 0 → host uid)"
                    );
                    Ok(())
                }
                other => Err(SandboxError::Namespace(format!(
                    "uid_map writer child failed: {other:?}"
                ))),
            }
        }
    }
}

// ── Capability helpers ──────────────────────────────────────────────────────

/// Linux capability ABI types (version 3 — 64-bit capability sets).
#[repr(C)]
struct CapHeader {
    version: u32,
    pid: i32,
}
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct CapData {
    effective: u32,
    permitted: u32,
    inheritable: u32,
}

extern "C" {
    fn capset(hdrp: *mut CapHeader, datap: *const CapData) -> libc::c_int;
}

/// Clear all capability sets (effective, permitted, inheritable, ambient) and
/// reset the `dumpable` flag to 1 (`SUID_DUMP_USER`).
///
/// Must be called in the sandboxed child **before** `unshare(CLONE_NEWUSER)`.
///
/// Two effects are needed together:
///
/// 1. **Capabilities cleared** (`capset` + `PR_CAP_AMBIENT_CLEAR_ALL`):
///    The kernel's unprivileged "map your own UID" exemption in
///    `new_idmap_permitted()` only fires when the writer has no capabilities.
///    This also ensures the pristine uid_map-writer grandchild (which inherits
///    a copy of these credentials) satisfies the exemption.
///
/// 2. **`PR_SET_DUMPABLE 1`**: When a binary runs with file capabilities
///    (`setcap cap_net_admin+ep`), the kernel sets `mm->dumpable = 0`
///    (`suid_dumpable`). `task_dump_owner()` checks `get_dumpable(task->mm)`
///    and returns `uid=0` (global root) for **all** `/proc/{pid}/*` files when
///    dumpable ≠ 1 (`SUID_DUMP_USER`).  The pristine writer (euid=\<real_uid\>)
///    then cannot open a root-owned 0644 file with `O_WRONLY`.  Resetting
///    dumpable to 1 makes `/proc/{pid}/uid_map` owned by the real UID so the
///    writer can open and write it.
pub fn drop_all_capabilities() {
    const LINUX_CAPABILITY_VERSION_3: u32 = 0x2008_0522;
    const PR_CAP_AMBIENT: libc::c_int = 47;
    const PR_CAP_AMBIENT_CLEAR_ALL: libc::c_ulong = 4;

    unsafe {
        let mut hdr = CapHeader {
            version: LINUX_CAPABILITY_VERSION_3,
            pid: 0,
        };
        let data = [CapData::default(); 2];
        capset(&mut hdr, data.as_ptr());
        // Clear ambient capabilities.
        libc::prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0);
        // Reset dumpable so /proc/{pid}/uid_map is owned by the real UID, not root.
        libc::prctl(libc::PR_SET_DUMPABLE, 1, 0, 0, 0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sync_pipe_created() {
        let pipe = SyncPipe::new().unwrap();
        // Just verify fds are valid (non-negative).
        assert!(pipe.parent_write.as_raw_fd() >= 0);
        assert!(pipe.child_read.as_raw_fd() >= 0);
    }

    #[test]
    fn sync_pipe_roundtrip() {
        let pipe = SyncPipe::new().unwrap();
        // Signal ready from the same thread, then read it.
        pipe.parent_signal_ready().unwrap();
        pipe.child_wait().unwrap();
    }

    #[test]
    fn enter_user_net_ns_in_subprocess() {
        // Run in a fork so we don't affect the test process.
        let status = unsafe { nix::unistd::fork().expect("fork") };
        match status {
            nix::unistd::ForkResult::Child => {
                let ok = enter_user_net_ns().is_ok();
                std::process::exit(if ok { 0 } else { 1 });
            }
            nix::unistd::ForkResult::Parent { child } => {
                let ws = nix::sys::wait::waitpid(child, None).unwrap();
                match ws {
                    nix::sys::wait::WaitStatus::Exited(_, code) => {
                        assert_eq!(code, 0, "enter_user_net_ns should succeed");
                    }
                    _ => panic!("unexpected: {:?}", ws),
                }
            }
        }
    }
}
