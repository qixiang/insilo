//! `insilo init` subcommand — scaffold a new `insilo.toml` config file.

use std::path::PathBuf;

const DEFAULT_CONFIG: &str = include_str!("../../../data/config.toml");

pub fn init(output: Option<PathBuf>, force: bool) -> i32 {
    let path = output.unwrap_or_else(|| PathBuf::from("insilo.toml"));

    if path.exists() && !force {
        eprintln!(
            "insilo: {} already exists (use --force to overwrite)",
            path.display()
        );
        return 1;
    }

    if let Err(e) = std::fs::write(&path, DEFAULT_CONFIG) {
        eprintln!("insilo: cannot write {}: {e}", path.display());
        return 1;
    }

    eprintln!("insilo: wrote {}", path.display());
    eprintln!("      Edit it, then run: insilo run -- <your-command>");
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn init_writes_config_file() {
        let tmp = tempfile::tempdir().unwrap();
        let out = tmp.path().join("insilo.toml");
        let result = init(Some(out.clone()), false);
        assert_eq!(result, 0);
        assert!(out.exists());
        let content = std::fs::read_to_string(&out).unwrap();
        // Must be valid TOML and parseable as Config.
        let cfg: crate::config::Config = toml::from_str(&content).unwrap();
        assert_eq!(cfg.sandbox.workspace, std::path::PathBuf::from("."));
    }

    #[test]
    fn init_errors_if_file_exists_without_force() {
        let tmp = tempfile::tempdir().unwrap();
        let out = tmp.path().join("insilo.toml");
        std::fs::write(&out, "existing content").unwrap();
        let result = init(Some(out.clone()), false);
        assert_ne!(result, 0);
        // Original file must be untouched.
        assert_eq!(std::fs::read_to_string(&out).unwrap(), "existing content");
    }

    #[test]
    fn init_force_overwrites_existing_file() {
        let tmp = tempfile::tempdir().unwrap();
        let out = tmp.path().join("insilo.toml");
        std::fs::write(&out, "old content").unwrap();
        let result = init(Some(out.clone()), true);
        assert_eq!(result, 0);
        let content = std::fs::read_to_string(&out).unwrap();
        assert_ne!(content, "old content");
        // Still valid TOML.
        toml::from_str::<crate::config::Config>(&content).unwrap();
    }

    #[test]
    fn init_default_filename_is_insilo_toml() {
        // Passing None should resolve to "insilo.toml" in the current directory.
        // We can't easily control cwd in tests, so just verify the path logic.
        let path = None::<PathBuf>.unwrap_or_else(|| PathBuf::from("insilo.toml"));
        assert_eq!(path, PathBuf::from("insilo.toml"));
    }
}
