//! Integration tests for the `insilo` binary.
//!
//! These tests run the compiled binary as a subprocess and verify its output
//! and exit codes.  They exercise the CLI surface without touching Landlock
//! or seccomp (those require `pre_exec` which only works in the real sandbox).

use std::path::PathBuf;
use std::process::Command;

/// Return the path to the compiled `insilo` binary.
fn insilo_bin() -> PathBuf {
    // cargo test puts the binary in target/debug/
    let mut path = std::env::current_exe()
        .expect("current_exe")
        .parent()
        .expect("parent")
        .parent()
        .expect("parent")
        .to_path_buf();
    path.push("insilo");
    path
}

// ── insilo --version ──────────────────────────────────────────────────────────

#[test]
fn version_flag() {
    let output = Command::new(insilo_bin())
        .arg("--version")
        .output()
        .expect("failed to run insilo");
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.starts_with("insilo "),
        "expected version string, got: {stdout}"
    );
}

// ── insilo --help ─────────────────────────────────────────────────────────────

#[test]
fn help_flag() {
    let output = Command::new(insilo_bin())
        .arg("--help")
        .output()
        .expect("failed to run insilo");
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("AI Agent Sandbox"));
    assert!(stdout.contains("run"));
    assert!(stdout.contains("init"));
    assert!(stdout.contains("config"));
    assert!(stdout.contains("doctor"));
}

// ── insilo config show ────────────────────────────────────────────────────────

#[test]
fn config_show_defaults() {
    let output = Command::new(insilo_bin())
        .args(["config", "show"])
        .output()
        .expect("failed to run insilo");
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("[sandbox]"));
    assert!(stdout.contains("[network]"));
    assert!(stdout.contains("[security]"));
}

#[test]
fn config_show_with_file() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = tmp.path().join("insilo.toml");
    std::fs::write(&cfg, "[sandbox]\nworkspace = \"/tmp/test\"\n").unwrap();
    let output = Command::new(insilo_bin())
        .args(["config", "show", "--config"])
        .arg(&cfg)
        .output()
        .expect("failed to run insilo");
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("/tmp/test"));
}

#[test]
fn config_show_missing_file() {
    let output = Command::new(insilo_bin())
        .args(["config", "show", "--config", "/nonexistent/insilo.toml"])
        .output()
        .expect("failed to run insilo");
    assert!(!output.status.success());
}

// ── insilo config validate ────────────────────────────────────────────────────

#[test]
fn config_validate_defaults() {
    let output = Command::new(insilo_bin())
        .args(["config", "validate"])
        .output()
        .expect("failed to run insilo");
    assert!(output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("OK"));
}

// ── insilo config diff ────────────────────────────────────────────────────────

#[test]
fn config_diff_no_changes() {
    let output = Command::new(insilo_bin())
        .args(["config", "diff"])
        .output()
        .expect("failed to run insilo");
    assert!(output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("no differences"));
}

// ── insilo config explain ─────────────────────────────────────────────────────

#[test]
fn config_explain_default() {
    let output = Command::new(insilo_bin())
        .args(["config", "explain"])
        .output()
        .expect("failed to run insilo");
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("Security Posture Summary"));
    assert!(stdout.contains("Filesystem"));
    assert!(stdout.contains("Network"));
}

// ── insilo init ───────────────────────────────────────────────────────────────

#[test]
fn init_creates_config() {
    let tmp = tempfile::tempdir().unwrap();
    let out = tmp.path().join("insilo.toml");
    let output = Command::new(insilo_bin())
        .args(["init", "--output"])
        .arg(&out)
        .output()
        .expect("failed to run insilo");
    assert!(output.status.success());
    assert!(out.exists());
    let content = std::fs::read_to_string(&out).unwrap();
    assert!(content.contains("[sandbox]"));
}

#[test]
fn init_preset_claude() {
    let tmp = tempfile::tempdir().unwrap();
    let out = tmp.path().join("insilo.toml");
    let output = Command::new(insilo_bin())
        .args(["init", "--preset", "claude", "--output"])
        .arg(&out)
        .output()
        .expect("failed to run insilo");
    assert!(output.status.success());
    let content = std::fs::read_to_string(&out).unwrap();
    assert!(content.contains("api.anthropic.com"));
}

#[test]
fn init_preset_unknown() {
    let tmp = tempfile::tempdir().unwrap();
    let out = tmp.path().join("insilo.toml");
    let output = Command::new(insilo_bin())
        .args(["init", "--preset", "nonexistent", "--output"])
        .arg(&out)
        .output()
        .expect("failed to run insilo");
    assert!(!output.status.success());
    assert!(!out.exists());
}

#[test]
fn init_list_presets() {
    let output = Command::new(insilo_bin())
        .args(["init", "--list"])
        .output()
        .expect("failed to run insilo");
    assert!(output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("claude"));
    assert!(stderr.contains("opencode"));
    assert!(stderr.contains("aider"));
}

#[test]
fn init_refuses_overwrite_without_force() {
    let tmp = tempfile::tempdir().unwrap();
    let out = tmp.path().join("insilo.toml");
    std::fs::write(&out, "existing").unwrap();
    let output = Command::new(insilo_bin())
        .args(["init", "--output"])
        .arg(&out)
        .output()
        .expect("failed to run insilo");
    assert!(!output.status.success());
    assert_eq!(std::fs::read_to_string(&out).unwrap(), "existing");
}

// ── insilo run --dry-run ──────────────────────────────────────────────────────

#[test]
fn run_dry_run() {
    let output = Command::new(insilo_bin())
        .args(["run", "--dry-run", "--", "echo", "hello"])
        .output()
        .expect("failed to run insilo");
    assert!(output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("--dry-run"));
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("[sandbox]"));
}

#[test]
fn run_dry_run_with_overrides() {
    let output = Command::new(insilo_bin())
        .args([
            "run",
            "--dry-run",
            "--allow",
            "api.example.com",
            "--no-zone2",
            "--secret",
            "MY_KEY=test123",
            "--",
            "echo",
        ])
        .output()
        .expect("failed to run insilo");
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("api.example.com"));
    assert!(stdout.contains("zone2_enabled = false"));
    // Secret value should be masked in dry-run output.
    assert!(!stdout.contains("test123"));
}

// ── insilo doctor ─────────────────────────────────────────────────────────────

#[test]
fn doctor_runs() {
    let output = Command::new(insilo_bin())
        .args(["doctor"])
        .output()
        .expect("failed to run insilo");
    // Doctor may return 0 or 1 depending on system capabilities,
    // but it should not crash.
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("kernel") || stdout.contains("Kernel"));
}

// ── insilo clean --dry-run ────────────────────────────────────────────────────

#[test]
fn clean_dry_run_empty_dir() {
    let tmp = tempfile::tempdir().unwrap();
    let output = Command::new(insilo_bin())
        .args(["clean", "--dry-run", "--workspace"])
        .arg(tmp.path())
        .output()
        .expect("failed to run insilo");
    assert!(output.status.success());
}

// ── insilo completions ────────────────────────────────────────────────────────

#[test]
fn completions_bash() {
    let output = Command::new(insilo_bin())
        .args(["completions", "bash"])
        .output()
        .expect("failed to run insilo");
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("insilo"));
}

#[test]
fn completions_zsh() {
    let output = Command::new(insilo_bin())
        .args(["completions", "zsh"])
        .output()
        .expect("failed to run insilo");
    assert!(output.status.success());
}

// ── NO_COLOR support ────────────────────────────────────────────────────────

#[test]
fn no_color_env_disables_ansi() {
    let output = Command::new(insilo_bin())
        .args(["config", "explain"])
        .env("NO_COLOR", "1")
        .output()
        .expect("failed to run insilo");
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    // Should not contain ANSI escape codes.
    assert!(
        !stdout.contains("\x1b["),
        "output contains ANSI codes despite NO_COLOR"
    );
}

// ── insilo run without command ────────────────────────────────────────────────

#[test]
fn run_without_command_fails() {
    let output = Command::new(insilo_bin())
        .args(["run"])
        .output()
        .expect("failed to run insilo");
    assert!(!output.status.success());
}

// ── insilo proxy/gate log on missing workspace ────────────────────────────────

#[test]
fn proxy_log_missing_workspace() {
    let tmp = tempfile::tempdir().unwrap();
    let output = Command::new(insilo_bin())
        .args(["proxy", "log", "--workspace"])
        .arg(tmp.path())
        .output()
        .expect("failed to run insilo");
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("not found"));
}

#[test]
fn gate_log_missing_workspace() {
    let tmp = tempfile::tempdir().unwrap();
    let output = Command::new(insilo_bin())
        .args(["gate", "log", "--workspace"])
        .arg(tmp.path())
        .output()
        .expect("failed to run insilo");
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("not found"));
}
