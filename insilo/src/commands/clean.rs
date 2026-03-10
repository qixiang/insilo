//! `insilo clean` — remove runtime files from a workspace.

use crate::cli::CleanArgs;

const RUNTIME_FILES: &[&str] = &[
    "insilo-proxy.jsonl",
    "insilo-gate.jsonl",
    ".mcp.json",
    ".insilo-gate.sock",
];

/// Glob patterns for runtime files that include dynamic components (e.g. PID).
/// (Legacy per-instance ref files — kept for backward compatibility cleanup.)
const RUNTIME_GLOBS: &[&str] = &[".insilo-gate.*.sock"];

pub fn clean(args: CleanArgs) -> i32 {
    let resolved = crate::config::resolve_workspace(&args.workspace);
    let ws = resolved.canonicalize().unwrap_or_else(|_| resolved.clone());

    let mut removed = 0usize;
    // Fixed-name runtime files.
    for name in RUNTIME_FILES {
        let path = ws.join(name);
        if path.exists() {
            if args.dry_run {
                eprintln!("would remove: {}", path.display());
            } else {
                match std::fs::remove_file(&path) {
                    Ok(()) => {
                        eprintln!("removed: {}", path.display());
                    }
                    Err(e) => {
                        eprintln!("insilo: failed to remove {}: {e}", path.display());
                        return 1;
                    }
                }
            }
            removed += 1;
        }
    }

    // Glob-based runtime files (e.g. .insilo-gate.<pid>.sock).
    for pattern in RUNTIME_GLOBS {
        let full_pattern = ws.join(pattern).display().to_string();
        for entry in glob::glob(&full_pattern).into_iter().flatten().flatten() {
            if args.dry_run {
                eprintln!("would remove: {}", entry.display());
            } else {
                match std::fs::remove_file(&entry) {
                    Ok(()) => {
                        eprintln!("removed: {}", entry.display());
                    }
                    Err(e) => {
                        eprintln!("insilo: failed to remove {}: {e}", entry.display());
                        return 1;
                    }
                }
            }
            removed += 1;
        }
    }

    if removed == 0 {
        eprintln!("insilo: no runtime files found in {}", ws.display());
    } else if args.dry_run {
        eprintln!("{removed} file(s) would be removed");
    } else {
        eprintln!("{removed} file(s) removed");
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clean_empty_workspace() {
        let dir = tempfile::tempdir().unwrap();
        let code = clean(CleanArgs {
            workspace: dir.path().to_path_buf(),
            dry_run: false,
        });
        assert_eq!(code, 0);
    }

    #[test]
    fn clean_removes_runtime_files() {
        let dir = tempfile::tempdir().unwrap();
        for name in RUNTIME_FILES {
            std::fs::write(dir.path().join(name), "test").unwrap();
        }
        let code = clean(CleanArgs {
            workspace: dir.path().to_path_buf(),
            dry_run: false,
        });
        assert_eq!(code, 0);
        for name in RUNTIME_FILES {
            assert!(!dir.path().join(name).exists(), "{name} should be removed");
        }
    }

    #[test]
    fn clean_dry_run_preserves_files() {
        let dir = tempfile::tempdir().unwrap();
        for name in RUNTIME_FILES {
            std::fs::write(dir.path().join(name), "test").unwrap();
        }
        let code = clean(CleanArgs {
            workspace: dir.path().to_path_buf(),
            dry_run: true,
        });
        assert_eq!(code, 0);
        for name in RUNTIME_FILES {
            assert!(dir.path().join(name).exists(), "{name} should still exist");
        }
    }

    #[test]
    fn clean_partial_files() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("insilo-proxy.jsonl"), "test").unwrap();
        let code = clean(CleanArgs {
            workspace: dir.path().to_path_buf(),
            dry_run: false,
        });
        assert_eq!(code, 0);
        assert!(!dir.path().join("insilo-proxy.jsonl").exists());
    }

    #[test]
    fn clean_preserves_non_runtime_files() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("insilo.toml"), "config").unwrap();
        std::fs::write(dir.path().join("insilo-proxy.jsonl"), "log").unwrap();
        let code = clean(CleanArgs {
            workspace: dir.path().to_path_buf(),
            dry_run: false,
        });
        assert_eq!(code, 0);
        assert!(
            dir.path().join("insilo.toml").exists(),
            "config should be preserved"
        );
    }
}
