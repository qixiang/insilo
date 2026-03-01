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
    sched::{CloneFlags, unshare},
    unistd::{Uid, getegid, geteuid},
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
        let (read, write) = nix::unistd::pipe()
            .map_err(|e| SandboxError::Namespace(format!("pipe: {e}")))?;
        Ok(Self { parent_write: write, child_read: read })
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
            Ok(0) => return Err(SandboxError::Namespace("sync pipe closed before READY".into())),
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
pub fn write_uid_gid_maps(child_pid: u32) -> Result<(), SandboxError> {
    let uid = geteuid();
    let gid = getegid();

    // uid_map: "0 <real_uid> 1"
    let uid_map = format!("0 {} 1\n", uid);
    std::fs::write(format!("/proc/{}/uid_map", child_pid), uid_map.as_bytes())
        .map_err(|e| SandboxError::Namespace(format!("uid_map: {e}")))?;

    // setgroups must be "deny" before writing gid_map when unprivileged.
    std::fs::write(format!("/proc/{}/setgroups", child_pid), b"deny")
        .map_err(|e| SandboxError::Namespace(format!("setgroups: {e}")))?;

    // gid_map: "0 <real_gid> 1"
    let gid_map = format!("0 {} 1\n", gid);
    std::fs::write(format!("/proc/{}/gid_map", child_pid), gid_map.as_bytes())
        .map_err(|e| SandboxError::Namespace(format!("gid_map: {e}")))?;

    debug!(child = child_pid, uid = %uid, gid = %gid, "uid/gid maps written");
    Ok(())
}

/// Format the expected content of `/proc/{pid}/uid_map` for a single 0→uid mapping.
pub fn uid_map_content(uid: Uid) -> String {
    format!("0 {} 1\n", uid)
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
    fn uid_map_format() {
        let uid = Uid::from_raw(1000);
        assert_eq!(uid_map_content(uid), "0 1000 1\n");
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

    #[test]
    fn write_uid_gid_maps_for_self() {
        // We cannot write uid_map for a process we didn't create in a new user ns.
        // Just verify the function computes the right content.
        let uid = geteuid();
        let content = uid_map_content(uid);
        assert!(content.contains(&uid.to_string()));
    }
}
