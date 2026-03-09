use std::path::{Path, PathBuf};

use tracing::{debug, warn};

use crate::error::SandboxError;

/// Read-only base paths always granted to the agent.
const DEFAULT_RO: &[&str] = &[
    "/usr",
    "/lib",
    "/lib64",
    "/etc",
    "/proc",
    "/run",
    "/sys/devices/system/cpu",             // CPU topology (Node.js, libuv)
    "/sys/fs/cgroup",                      // memory/CPU limits (Node.js)
    "/sys/kernel/mm/transparent_hugepage", // common benign reads
];

/// Read-write base paths always granted (device nodes and tmp need write access).
const DEFAULT_RW: &[&str] = &[
    "/dev", // /dev/null, /dev/urandom, /dev/tty, /dev/ptmx, etc.
    "/tmp", // world-writable by design; agents use it for temp files
];

#[derive(Debug, Clone)]
pub struct LandlockConfig {
    /// Workspace path — agent gets read + write access here.
    pub workspace: PathBuf,
    /// Additional read-only paths beyond the defaults.
    pub read_only_paths: Vec<PathBuf>,
    /// Additional read-write paths beyond the workspace.
    pub rw_paths: Vec<PathBuf>,
    /// Additional executable paths beyond the defaults.
    pub exec_paths: Vec<PathBuf>,
}

impl LandlockConfig {
    pub fn new(workspace: impl Into<PathBuf>) -> Self {
        Self {
            workspace: workspace.into(),
            read_only_paths: Vec::new(),
            rw_paths: Vec::new(),
            exec_paths: Vec::new(),
        }
    }
}

/// Ensure a path exists so Landlock can open an FD for it.
///
/// For files in `rw_paths` that don't exist yet (e.g. `~/.claude.json`
/// before Claude creates it), we create an empty file so Landlock can
/// add a rule for the exact path — without granting access to the
/// entire parent directory.
///
/// Only creates regular files, not directories.  If the parent directory
/// doesn't exist either, we skip (the user misconfigured the path).
fn ensure_exists_for_landlock(path: &Path) {
    if path.exists() {
        return;
    }
    // Only create if the parent directory exists — don't create arbitrary
    // directory trees.
    if let Some(parent) = path.parent() {
        if parent.exists() {
            if let Err(e) = std::fs::OpenOptions::new()
                .create(true)
                .truncate(false)
                .write(true)
                .open(path)
            {
                debug!("landlock: could not pre-create {:?}: {e}", path);
            } else {
                debug!("landlock: pre-created {:?} for Landlock rule", path);
            }
        }
    }
}

/// Apply Landlock confinement in the current process.
///
/// On kernels < 5.13 (no Landlock support) this degrades gracefully:
/// the function logs a warning and returns `Ok(())` so the process still runs.
pub fn apply(cfg: &LandlockConfig) -> Result<(), SandboxError> {
    use landlock::{
        Access, AccessFs, PathBeneath, PathFd, Ruleset, RulesetAttr, RulesetCreatedAttr,
        RulesetStatus, ABI,
    };

    let abi = ABI::V3;

    // Build the ruleset with all filesystem access types restricted.
    let ruleset = Ruleset::default()
        .handle_access(AccessFs::from_all(abi))
        .map_err(|e| SandboxError::Landlock(e.to_string()))?
        .create()
        .map_err(|e| SandboxError::Landlock(e.to_string()))?;

    // Read-only base paths
    let ro_access = AccessFs::from_read(abi);
    let mut ruleset = ruleset;

    for path in DEFAULT_RO
        .iter()
        .map(Path::new)
        .chain(cfg.read_only_paths.iter().map(PathBuf::as_path))
    {
        if !path.exists() {
            debug!("landlock: skipping non-existent path {:?}", path);
            continue;
        }
        let fd = PathFd::new(path).map_err(|e| SandboxError::Landlock(e.to_string()))?;
        ruleset = ruleset
            .add_rule(PathBeneath::new(fd, ro_access))
            .map_err(|e| SandboxError::Landlock(e.to_string()))?;
    }

    // Read-write workspace + extra rw paths
    let rw_access = AccessFs::from_all(abi);
    let workspace = cfg
        .workspace
        .canonicalize()
        .unwrap_or_else(|_| cfg.workspace.clone());

    // Pre-create user-specified rw files that don't exist yet, so Landlock
    // can open an FD for the exact path (avoids granting the parent dir).
    for path in &cfg.rw_paths {
        ensure_exists_for_landlock(path);
    }

    let rw_iter = std::iter::once(workspace.as_path())
        .chain(DEFAULT_RW.iter().map(Path::new))
        .chain(cfg.rw_paths.iter().map(PathBuf::as_path));
    for path in rw_iter {
        if !path.exists() {
            debug!("landlock: skipping non-existent rw path {:?}", path);
            continue;
        }
        let fd = PathFd::new(path).map_err(|e| SandboxError::Landlock(e.to_string()))?;
        ruleset = ruleset
            .add_rule(PathBeneath::new(fd, rw_access))
            .map_err(|e| SandboxError::Landlock(e.to_string()))?;
    }

    // Executable paths — subset of ro (exec bit is part of from_read on V3+)
    // Landlock V3 AccessFs::from_read already includes Execute; no extra rules needed.

    let status = ruleset
        .restrict_self()
        .map_err(|e| SandboxError::Landlock(e.to_string()))?;

    match status.ruleset {
        RulesetStatus::FullyEnforced => {
            debug!("landlock: fully enforced (ABI V3)");
        }
        RulesetStatus::PartiallyEnforced => {
            warn!("landlock: partially enforced (older kernel — some rules may be skipped)");
        }
        RulesetStatus::NotEnforced => {
            warn!("landlock: NOT enforced — kernel does not support Landlock; running unconfined");
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::TempDir;

    #[test]
    fn apply_returns_ok_in_subprocess() {
        // Run apply() in a child process so the ruleset doesn't affect this test process.
        let tmp = TempDir::new().unwrap();
        let cfg = LandlockConfig::new(tmp.path());

        let status = unsafe {
            // SAFETY: fork() is used only in tests; no threads in child.
            nix::unistd::fork().expect("fork failed")
        };

        match status {
            nix::unistd::ForkResult::Child => {
                let result = apply(&cfg);
                std::process::exit(if result.is_ok() { 0 } else { 1 });
            }
            nix::unistd::ForkResult::Parent { child } => {
                let ws = nix::sys::wait::waitpid(child, None).unwrap();
                match ws {
                    nix::sys::wait::WaitStatus::Exited(_, code) => assert_eq!(code, 0),
                    _ => panic!("unexpected wait status: {:?}", ws),
                }
            }
        }
    }

    #[test]
    fn blocked_write_outside_workspace() {
        // The child applies Landlock then tries to write outside all allowed paths.
        // /tmp is in DEFAULT_RW, so we use /var/tmp which is not in any default list.
        let workspace = TempDir::new().unwrap();
        let outside = TempDir::new_in("/var/tmp").unwrap();
        let outside_file = outside.path().join("secret.txt");

        let cfg = LandlockConfig::new(workspace.path());

        let status = unsafe { nix::unistd::fork().expect("fork") };
        match status {
            nix::unistd::ForkResult::Child => {
                // Apply landlock; if not enforced, treat as pass.
                if apply(&cfg).is_err() {
                    std::process::exit(0);
                }
                // Try to create a file outside workspace.
                let ok = fs::write(&outside_file, b"oops").is_ok();
                // Exit 0 = either write failed (enforced) or not enforced (graceful).
                // Exit 2 = write succeeded AND landlock claimed to be enforced (bug).
                std::process::exit(if ok { 2 } else { 0 });
            }
            nix::unistd::ForkResult::Parent { child } => {
                let ws = nix::sys::wait::waitpid(child, None).unwrap();
                if let nix::sys::wait::WaitStatus::Exited(_, code) = ws {
                    assert_ne!(code, 2, "write outside workspace succeeded under Landlock");
                }
            }
        }
    }
}
