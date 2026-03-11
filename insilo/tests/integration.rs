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

// ── insilo config validate --json ─────────────────────────────────────────────

#[test]
fn config_validate_json_defaults() {
    let output = Command::new(insilo_bin())
        .args(["config", "validate", "--json"])
        .output()
        .expect("failed to run insilo");
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    let parsed: serde_json::Value =
        serde_json::from_str(&stdout).expect("validate --json should produce valid JSON");
    assert!(parsed["ok"].is_boolean());
    assert!(parsed["errors"].is_number());
    assert!(parsed["warnings"].is_number());
    assert!(parsed["issues"].is_array());
}

#[test]
fn config_validate_json_with_errors() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = tmp.path().join("insilo.toml");
    std::fs::write(
        &cfg,
        "[sandbox]\nworkspace = \".\"\n[sandbox]\ntimeout = \"notaduration\"\n",
    )
    .unwrap();
    let output = Command::new(insilo_bin())
        .args(["config", "validate", "--json", "--config"])
        .arg(&cfg)
        .output()
        .expect("failed to run insilo");
    // Should fail (parse error: duplicate section) or report error issues.
    let stdout = String::from_utf8_lossy(&output.stdout);
    if !stdout.is_empty() {
        let parsed: serde_json::Value =
            serde_json::from_str(&stdout).expect("validate --json should produce valid JSON");
        assert!(!parsed["ok"].as_bool().unwrap_or(true));
    }
}

// ── insilo config diff ────────────────────────────────────────────────────────

#[test]
fn config_diff_no_changes() {
    let tmp = tempfile::tempdir().unwrap();
    // Use an empty file as global config to isolate from the user's real one.
    let empty_global = tmp.path().join("global.toml");
    std::fs::write(&empty_global, "").unwrap();
    let output = Command::new(insilo_bin())
        .args(["config", "diff"])
        .current_dir(tmp.path())
        .env("INSILO_GLOBAL_CONFIG", &empty_global)
        .output()
        .expect("failed to run insilo");
    assert!(output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("no differences"),
        "expected 'no differences', got: {stderr}"
    );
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

#[test]
fn config_explain_with_session_name() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg_path = tmp.path().join("insilo.toml");
    std::fs::write(
        &cfg_path,
        format!(
            "[sandbox]\nworkspace = {:?}\nname = \"test-session\"\n",
            tmp.path()
        ),
    )
    .unwrap();
    let output = Command::new(insilo_bin())
        .args(["config", "explain", "--config"])
        .arg(&cfg_path)
        .output()
        .expect("failed to run insilo");
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("test-session"),
        "explain should show session name"
    );
}

// ── insilo config check-host ──────────────────────────────────────────────────

#[test]
fn config_check_host_default() {
    let output = Command::new(insilo_bin())
        .args([
            "config",
            "check-host",
            "google.com",
            "169.254.169.254",
            "localhost",
        ])
        .output()
        .expect("failed to run insilo");
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("google.com") && stdout.contains("Zone 2"));
    assert!(stdout.contains("169.254.169.254") && stdout.contains("Zone 3"));
    assert!(stdout.contains("localhost") && stdout.contains("Zone 3"));
}

#[test]
fn config_check_host_with_allow() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg_path = tmp.path().join("insilo.toml");
    std::fs::write(
        &cfg_path,
        "[sandbox]\nworkspace = \".\"\n[network]\nallow_hosts = [\"api.anthropic.com\"]\n",
    )
    .unwrap();
    let output = Command::new(insilo_bin())
        .args([
            "config",
            "check-host",
            "-c",
            cfg_path.to_str().unwrap(),
            "api.anthropic.com",
        ])
        .output()
        .expect("failed to run insilo");
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("Zone 1"),
        "api.anthropic.com should be Zone 1: {stdout}"
    );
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

#[test]
fn doctor_json_output() {
    let output = Command::new(insilo_bin())
        .args(["doctor", "--json"])
        .output()
        .expect("failed to run insilo");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let parsed: serde_json::Value =
        serde_json::from_str(&stdout).expect("doctor --json should produce valid JSON");
    assert!(parsed["checks"].is_array());
    assert!(parsed["errors"].is_number());
    assert!(parsed["warnings"].is_number());
    assert!(parsed["ok"].is_boolean());
}

#[test]
fn doctor_with_config_shows_config_check() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = tmp.path().join("insilo.toml");
    std::fs::write(
        &cfg,
        format!(
            "[sandbox]\nworkspace = {:?}\n[network]\n[secrets]\n[security]\nseccomp = true\n[gate]\nenabled = false\n",
            tmp.path()
        ),
    )
    .unwrap();
    let output = Command::new(insilo_bin())
        .args(["doctor", "--json", "--config"])
        .arg(&cfg)
        .output()
        .expect("failed to run insilo");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let parsed: serde_json::Value =
        serde_json::from_str(&stdout).expect("doctor --json should produce valid JSON");
    let checks = parsed["checks"].as_array().unwrap();
    assert!(
        checks.iter().any(|c| c["name"] == "config"),
        "expected a 'config' check in doctor output"
    );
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

#[test]
fn clean_removes_runtime_files() {
    let tmp = tempfile::tempdir().unwrap();
    // Create runtime files that clean should remove.
    std::fs::write(tmp.path().join("insilo-proxy.jsonl"), "log line\n").unwrap();
    std::fs::write(tmp.path().join("insilo-gate.jsonl"), "gate line\n").unwrap();
    std::fs::write(tmp.path().join(".mcp.json"), "{}").unwrap();
    // Also create a file that should NOT be removed.
    std::fs::write(
        tmp.path().join("insilo.toml"),
        "[sandbox]\nworkspace = \".\"",
    )
    .unwrap();

    let output = Command::new(insilo_bin())
        .args(["clean", "--workspace"])
        .arg(tmp.path())
        .output()
        .expect("failed to run insilo");
    assert!(output.status.success());

    // Runtime files should be gone.
    assert!(!tmp.path().join("insilo-proxy.jsonl").exists());
    assert!(!tmp.path().join("insilo-gate.jsonl").exists());
    assert!(!tmp.path().join(".mcp.json").exists());
    // Config should be preserved.
    assert!(tmp.path().join("insilo.toml").exists());
}

#[test]
fn clean_dry_run_preserves_files() {
    let tmp = tempfile::tempdir().unwrap();
    std::fs::write(tmp.path().join("insilo-proxy.jsonl"), "log\n").unwrap();

    let output = Command::new(insilo_bin())
        .args(["clean", "--dry-run", "--workspace"])
        .arg(tmp.path())
        .output()
        .expect("failed to run insilo");
    assert!(output.status.success());

    // File should still exist after dry-run.
    assert!(tmp.path().join("insilo-proxy.jsonl").exists());
    // Stderr should mention "would remove".
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("would remove"),
        "dry-run should say 'would remove'"
    );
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

// ── INSILO_CONFIG env var ──────────────────────────────────────────────────────

#[test]
fn insilo_config_env_var() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = tmp.path().join("custom.toml");
    std::fs::write(
        &cfg,
        "[sandbox]\nworkspace = \"/tmp/env-test\"\n\
         [network]\nallow_hosts = [\"env.example.com\"]\n",
    )
    .unwrap();
    let output = Command::new(insilo_bin())
        .args(["config", "show"])
        .env("INSILO_CONFIG", &cfg)
        .output()
        .expect("failed to run insilo");
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("env.example.com"),
        "config show should use INSILO_CONFIG, got: {stdout}"
    );
}

// ── config show source ──────────────────────────────────────────────────────

#[test]
fn config_show_displays_source() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = tmp.path().join("insilo.toml");
    std::fs::write(&cfg, "[sandbox]\nworkspace = \".\"\n").unwrap();
    let output = Command::new(insilo_bin())
        .args(["config", "show", "--config"])
        .arg(&cfg)
        .output()
        .expect("failed to run insilo");
    assert!(output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("source:"),
        "config show should print source on stderr, got: {stderr}"
    );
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

// ── insilo config validate with invalid file ────────────────────────────────

#[test]
fn config_validate_invalid_toml() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = tmp.path().join("insilo.toml");
    std::fs::write(&cfg, "this is not valid toml {{{{").unwrap();
    let output = Command::new(insilo_bin())
        .args(["config", "validate", "--config"])
        .arg(&cfg)
        .output()
        .expect("failed to run insilo");
    assert!(!output.status.success());
}

// ── insilo init --force ─────────────────────────────────────────────────────

#[test]
fn init_force_overwrites() {
    let tmp = tempfile::tempdir().unwrap();
    let out = tmp.path().join("insilo.toml");
    std::fs::write(&out, "old content").unwrap();
    let output = Command::new(insilo_bin())
        .args(["init", "--force", "--output"])
        .arg(&out)
        .output()
        .expect("failed to run insilo");
    assert!(output.status.success());
    let content = std::fs::read_to_string(&out).unwrap();
    assert_ne!(content, "old content");
    assert!(content.contains("[sandbox]"));
}

// ── insilo run --dry-run with config file ───────────────────────────────────

#[test]
fn run_dry_run_with_config() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = tmp.path().join("insilo.toml");
    std::fs::write(
        &cfg,
        "[sandbox]\nworkspace = \"/tmp/test\"\n\
         [network]\nallow_hosts = [\"api.example.com\"]\n",
    )
    .unwrap();
    let output = Command::new(insilo_bin())
        .args(["run", "--dry-run", "--config"])
        .arg(&cfg)
        .args(["--", "echo"])
        .output()
        .expect("failed to run insilo");
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("api.example.com"));
}

// ── insilo completions fish ─────────────────────────────────────────────────

#[test]
fn completions_fish() {
    let output = Command::new(insilo_bin())
        .args(["completions", "fish"])
        .output()
        .expect("failed to run insilo");
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("insilo"));
}

// ── insilo unknown subcommand ───────────────────────────────────────────────

#[test]
fn unknown_subcommand_fails() {
    let output = Command::new(insilo_bin())
        .args(["nonexistent-command"])
        .output()
        .expect("failed to run insilo");
    assert!(!output.status.success());
}

// ── insilo config show with secrets ─────────────────────────────────────────

#[test]
fn config_show_includes_secrets_section() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = tmp.path().join("insilo.toml");
    std::fs::write(
        &cfg,
        "[sandbox]\nworkspace = \".\"\n\
         [secrets]\nMY_KEY = \"super-secret-value\"\n",
    )
    .unwrap();
    let output = Command::new(insilo_bin())
        .args(["config", "show", "--config"])
        .arg(&cfg)
        .output()
        .expect("failed to run insilo");
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("MY_KEY"));
}

// ── insilo log on empty workspace ───────────────────────────────────────────

#[test]
fn log_missing_workspace() {
    let tmp = tempfile::tempdir().unwrap();
    let output = Command::new(insilo_bin())
        .args(["log", "--workspace"])
        .arg(tmp.path())
        .output()
        .expect("failed to run insilo");
    // Should fail gracefully — no log files to read.
    assert!(!output.status.success());
}

// ── insilo proxy stats on empty workspace ───────────────────────────────────

#[test]
fn proxy_stats_missing_workspace() {
    let tmp = tempfile::tempdir().unwrap();
    let output = Command::new(insilo_bin())
        .args(["proxy", "stats", "--workspace"])
        .arg(tmp.path())
        .output()
        .expect("failed to run insilo");
    assert!(!output.status.success());
}

// ── insilo gate stats on empty workspace ────────────────────────────────────

#[test]
fn gate_stats_missing_workspace() {
    let tmp = tempfile::tempdir().unwrap();
    let output = Command::new(insilo_bin())
        .args(["gate", "stats", "--workspace"])
        .arg(tmp.path())
        .output()
        .expect("failed to run insilo");
    assert!(!output.status.success());
}

// ── insilo init --preset opencode ───────────────────────────────────────────

#[test]
fn init_preset_opencode() {
    let tmp = tempfile::tempdir().unwrap();
    let out = tmp.path().join("insilo.toml");
    let output = Command::new(insilo_bin())
        .args(["init", "--preset", "opencode", "--output"])
        .arg(&out)
        .output()
        .expect("failed to run insilo");
    assert!(output.status.success());
    let content = std::fs::read_to_string(&out).unwrap();
    assert!(content.contains("api.openai.com"));
}

// ── insilo init --preset aider ──────────────────────────────────────────────

#[test]
fn init_preset_aider() {
    let tmp = tempfile::tempdir().unwrap();
    let out = tmp.path().join("insilo.toml");
    let output = Command::new(insilo_bin())
        .args(["init", "--preset", "aider", "--output"])
        .arg(&out)
        .output()
        .expect("failed to run insilo");
    assert!(output.status.success());
    let content = std::fs::read_to_string(&out).unwrap();
    assert!(content.contains("api.deepseek.com"));
}

// ── insilo init --preset codex ──────────────────────────────────────────

#[test]
fn init_preset_codex() {
    let tmp = tempfile::tempdir().unwrap();
    let out = tmp.path().join("insilo.toml");
    let output = Command::new(insilo_bin())
        .args(["init", "--preset", "codex", "--output"])
        .arg(&out)
        .output()
        .expect("failed to run insilo");
    assert!(output.status.success());
    let content = std::fs::read_to_string(&out).unwrap();
    assert!(content.contains("api.openai.com"));
}

// ── example configs ───────────────────────────────────────────────────────

#[test]
fn example_configs_are_valid() {
    // All example TOML files must parse and pass validation.
    let examples_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .join("examples");
    for entry in std::fs::read_dir(&examples_dir).expect("read examples/") {
        let path = entry.unwrap().path();
        if path.extension().is_some_and(|e| e == "toml") {
            let output = Command::new(insilo_bin())
                .args(["config", "show", "--config"])
                .arg(&path)
                .output()
                .expect("failed to run insilo");
            assert!(
                output.status.success(),
                "example {} failed: {}",
                path.display(),
                String::from_utf8_lossy(&output.stderr)
            );
        }
    }
}

// ── insilo run --dry-run secret masking ─────────────────────────────────────

#[test]
fn run_dry_run_masks_multiple_secrets() {
    let output = Command::new(insilo_bin())
        .args([
            "run",
            "--dry-run",
            "--secret",
            "KEY1=secret1",
            "--secret",
            "KEY2=secret2",
            "--",
            "echo",
        ])
        .output()
        .expect("failed to run insilo");
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    // Real values must not appear in dry-run output.
    assert!(!stdout.contains("secret1"));
    assert!(!stdout.contains("secret2"));
    // But keys should be visible.
    assert!(stdout.contains("KEY1"));
    assert!(stdout.contains("KEY2"));
}

// ── --dry-run config source ──────────────────────────────────────────────

#[test]
fn run_dry_run_shows_config_source_explicit() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = tmp.path().join("insilo.toml");
    std::fs::write(&cfg, "[sandbox]\nworkspace = \".\"\n").unwrap();
    let output = Command::new(insilo_bin())
        .args(["run", "--dry-run", "--config"])
        .arg(&cfg)
        .args(["--", "echo"])
        .output()
        .expect("failed to run insilo");
    assert!(output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("# Config:") && stderr.contains("insilo.toml"),
        "dry-run should show config source: {stderr}"
    );
    // Explicit config should NOT say "auto-discovered"
    assert!(
        !stderr.contains("auto-discovered"),
        "explicit config should not say auto-discovered: {stderr}"
    );
}

#[test]
fn run_dry_run_shows_config_source_defaults() {
    let tmp = tempfile::tempdir().unwrap();
    // Run from a directory with no insilo.toml
    let output = Command::new(insilo_bin())
        .args(["run", "--dry-run", "--", "echo"])
        .current_dir(tmp.path())
        .output()
        .expect("failed to run insilo");
    assert!(output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("defaults"),
        "dry-run with no config should mention defaults: {stderr}"
    );
}

// ── --dry-run with --no-landlock / --no-seccomp ──────────────────────────

#[test]
fn run_dry_run_shows_no_landlock() {
    let output = Command::new(insilo_bin())
        .args(["run", "--dry-run", "--no-landlock", "--", "echo"])
        .output()
        .expect("failed to run insilo");
    assert!(output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("Landlock: disabled"),
        "dry-run should show Landlock disabled: {stderr}"
    );
}

#[test]
fn run_dry_run_shows_no_seccomp() {
    let output = Command::new(insilo_bin())
        .args(["run", "--dry-run", "--no-seccomp", "--", "echo"])
        .output()
        .expect("failed to run insilo");
    assert!(output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("Seccomp: disabled"),
        "dry-run should show Seccomp disabled: {stderr}"
    );
}

// ── --network-namespace flag ──────────────────────────────────────────────

#[test]
fn run_dry_run_with_network_namespace_flag() {
    let output = Command::new(insilo_bin())
        .args(["run", "--dry-run", "--network-namespace", "--", "echo"])
        .output()
        .expect("failed to run insilo");
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("network_namespace = true"),
        "dry-run should show network_namespace = true, got: {stdout}"
    );
}

// ── --no-gate flag ────────────────────────────────────────────────────────

#[test]
fn run_dry_run_no_gate_overrides_config() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = tmp.path().join("insilo.toml");
    std::fs::write(
        &cfg,
        "[sandbox]\nworkspace = \".\"\n[gate]\nenabled = true\n",
    )
    .unwrap();
    let output = Command::new(insilo_bin())
        .args(["run", "--dry-run", "--no-gate", "--config"])
        .arg(&cfg)
        .args(["--", "echo"])
        .output()
        .expect("failed to run insilo");
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("enabled = false"),
        "dry-run should show gate enabled = false, got: {stdout}"
    );
}

// ── --no-network-namespace flag ──────────────────────────────────────────

#[test]
fn run_dry_run_no_network_namespace_overrides_config() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = tmp.path().join("insilo.toml");
    std::fs::write(
        &cfg,
        "[sandbox]\nworkspace = \".\"\n[security]\nnetwork_namespace = true\n",
    )
    .unwrap();
    let output = Command::new(insilo_bin())
        .args(["run", "--dry-run", "--no-network-namespace", "--config"])
        .arg(&cfg)
        .args(["--", "echo"])
        .output()
        .expect("failed to run insilo");
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("network_namespace = false"),
        "dry-run should show network_namespace = false, got: {stdout}"
    );
}

// ── --gate/--no-gate conflict ────────────────────────────────────────────

#[test]
fn run_gate_and_no_gate_conflict() {
    let output = Command::new(insilo_bin())
        .args(["run", "--gate", "--no-gate", "--", "echo"])
        .output()
        .expect("failed to run insilo");
    assert!(!output.status.success());
}

// ── --vm flag ──────────────────────────────────────────────────────────────

#[test]
fn run_dry_run_with_vm_flag() {
    let output = Command::new(insilo_bin())
        .args([
            "run",
            "--dry-run",
            "--vm",
            "--vm-cpus",
            "4",
            "--vm-ram",
            "1024",
            "--",
            "echo",
        ])
        .output()
        .expect("failed to run insilo");
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("vm = true"),
        "dry-run should show vm = true"
    );
    assert!(
        stdout.contains("vm_vcpus = 4"),
        "dry-run should show vm_vcpus = 4"
    );
    assert!(
        stdout.contains("vm_ram_mib = 1024"),
        "dry-run should show vm_ram_mib = 1024"
    );
}

#[test]
fn run_vm_without_feature_shows_error() {
    // When compiled without --features vm, `insilo run --vm` should fail early
    // with a clear error message (unless we're on a build with vm enabled).
    if cfg!(feature = "vm") {
        return; // skip — feature is enabled, can't test the error path
    }
    let output = Command::new(insilo_bin())
        .args(["run", "--vm", "--", "echo"])
        .output()
        .expect("failed to run insilo");
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("--features vm"),
        "should mention --features vm in error: {stderr}"
    );
}

// ── --dry-run environment variables ───────────────────────────────────────

#[test]
fn run_dry_run_shows_env_vars() {
    let output = Command::new(insilo_bin())
        .args([
            "run",
            "--dry-run",
            "--secret",
            "MY_API_KEY=hidden",
            "--env",
            "FOO=bar",
            "--inherit-env",
            "PATH",
            "--",
            "echo",
        ])
        .output()
        .expect("failed to run insilo");
    assert!(output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    // Proxy env vars
    assert!(
        stderr.contains("HTTP_PROXY"),
        "dry-run should show HTTP_PROXY: {stderr}"
    );
    assert!(
        stderr.contains("HTTPS_PROXY"),
        "dry-run should show HTTPS_PROXY: {stderr}"
    );
    assert!(
        stderr.contains("SSL_CERT_FILE"),
        "dry-run should show SSL_CERT_FILE: {stderr}"
    );
    // Secret placeholder
    assert!(
        stderr.contains("MY_API_KEY=sk-placeholder-MY_API_KEY"),
        "dry-run should show secret placeholder: {stderr}"
    );
    // Real secret value must NOT appear
    assert!(
        !stderr.contains("hidden"),
        "dry-run must not leak secret value: {stderr}"
    );
    // --env pass-through
    assert!(
        stderr.contains("FOO=bar"),
        "dry-run should show --env values: {stderr}"
    );
    // --inherit-env
    assert!(
        stderr.contains("PATH=") && stderr.contains("(inherited)"),
        "dry-run should show inherited env vars: {stderr}"
    );
}

// ── Pre-flight config warnings ───────────────────────────────────────────

#[test]
fn run_dry_run_shows_config_warnings() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = tmp.path().join("insilo.toml");
    // Secrets but no allow_hosts triggers a warning.
    std::fs::write(
        &cfg,
        "[sandbox]\nworkspace = \".\"\n[secrets]\nMY_KEY = \"test\"\n",
    )
    .unwrap();
    let output = Command::new(insilo_bin())
        .args([
            "run",
            "--dry-run",
            "--config",
            cfg.to_str().unwrap(),
            "--",
            "echo",
        ])
        .env("INSILO_LOG", "warn")
        .env("INSILO_GLOBAL_CONFIG", {
            let g = tmp.path().join("global.toml");
            std::fs::write(&g, "").unwrap();
            g
        })
        .output()
        .expect("failed to run insilo");
    assert!(output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("secrets are defined") && stderr.contains("allow_hosts is empty"),
        "dry-run should show config warnings: {stderr}"
    );
}

#[test]
fn run_dry_run_quiet_suppresses_warnings() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = tmp.path().join("insilo.toml");
    std::fs::write(
        &cfg,
        "[sandbox]\nworkspace = \".\"\n[secrets]\nMY_KEY = \"test\"\n",
    )
    .unwrap();
    let output = Command::new(insilo_bin())
        .args([
            "run",
            "--dry-run",
            "--quiet",
            "--config",
            cfg.to_str().unwrap(),
            "--",
            "echo",
        ])
        .env("INSILO_LOG", "warn")
        .output()
        .expect("failed to run insilo");
    assert!(output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    // --quiet should suppress the pre-flight warnings.
    assert!(
        !stderr.contains("secrets are defined"),
        "--quiet should suppress config warnings: {stderr}"
    );
}

// ── Signal handling ───────────────────────────────────────────────────────

/// Verify that when the child exits due to a signal, the parent reports
/// 128 + signal_number (Unix convention).
#[test]
fn run_child_killed_by_signal_returns_128_plus_signum() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg_path = tmp.path().join("insilo.toml");
    std::fs::write(
        &cfg_path,
        "[sandbox]\nworkspace = \".\"\n[security]\nseccomp = false\n",
    )
    .unwrap();

    // Run a child that sends itself SIGTERM (signal 15).
    // Expected exit code: 128 + 15 = 143.
    let output = Command::new(insilo_bin())
        .args([
            "run",
            "--config",
            cfg_path.to_str().unwrap(),
            "--no-landlock",
            "--quiet",
            "--",
            "sh",
            "-c",
            "kill -TERM $$",
        ])
        .output()
        .expect("failed to run insilo");

    // On some systems the shell may handle SIGTERM differently, so also accept
    // exit code 143 directly from the shell.
    let code = output.status.code().unwrap_or(-1);
    assert_eq!(
        code, 143,
        "expected exit code 143 (128 + SIGTERM), got {code}"
    );
}

/// Verify that a normal exit code passes through correctly.
#[test]
fn config_validate_json_with_warnings() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg_path = tmp.path().join("insilo.toml");
    std::fs::write(
        &cfg_path,
        format!(
            "[sandbox]\nworkspace = {:?}\ninherit_env = [\"ANTHROPIC_API_KEY\"]\n[network]\nzone2_enabled = true\n[secrets]\n[security]\nseccomp = true\n[gate]\nenabled = false\n",
            tmp.path()
        ),
    )
    .unwrap();

    let output = Command::new(insilo_bin())
        .args(["config", "validate", "--json", "--config"])
        .arg(&cfg_path)
        .output()
        .expect("failed to run insilo");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let parsed: serde_json::Value =
        serde_json::from_str(&stdout).expect("validate --json should produce valid JSON");
    // ok should be true (warnings don't cause failure).
    assert_eq!(parsed["ok"], true, "warnings should not cause ok=false");
    assert!(
        parsed["warnings"].as_u64().unwrap() > 0,
        "expected at least one warning"
    );
    // Should include a warning about inherit_env looking like a secret.
    let issues = parsed["issues"].as_array().unwrap();
    assert!(
        issues.iter().any(|i| {
            i["severity"] == "warning"
                && i["message"].as_str().unwrap_or("").contains("inherit_env")
        }),
        "expected inherit_env warning in issues"
    );
}

#[test]
fn config_validate_duplicate_hosts() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg_path = tmp.path().join("insilo.toml");
    std::fs::write(
        &cfg_path,
        format!(
            "[sandbox]\nworkspace = {:?}\n[network]\nallow_hosts = [\"api.example.com\", \"api.example.com\"]\nblocked_hosts = [\"evil.com\", \"evil.com\"]\n[secrets]\n[security]\nseccomp = true\n[gate]\nenabled = false\n",
            tmp.path()
        ),
    )
    .unwrap();

    let output = Command::new(insilo_bin())
        .args(["config", "validate", "--json", "--config"])
        .arg(&cfg_path)
        .output()
        .expect("failed to run insilo");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let parsed: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    let issues = parsed["issues"].as_array().unwrap();
    assert!(
        issues
            .iter()
            .any(|i| i["message"].as_str().unwrap_or("").contains("allow_hosts")),
        "expected duplicate allow_hosts warning"
    );
    assert!(
        issues.iter().any(|i| i["message"]
            .as_str()
            .unwrap_or("")
            .contains("blocked_hosts")),
        "expected duplicate blocked_hosts warning"
    );
}

#[test]
fn config_validate_hostname_with_scheme() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg_path = tmp.path().join("insilo.toml");
    std::fs::write(
        &cfg_path,
        format!(
            "[sandbox]\nworkspace = {:?}\n[network]\nallow_hosts = [\"https://api.anthropic.com\"]\n",
            tmp.path()
        ),
    )
    .unwrap();

    let output = Command::new(insilo_bin())
        .args(["config", "validate", "--json", "--config"])
        .arg(&cfg_path)
        .output()
        .expect("failed to run insilo");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let parsed: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    let issues = parsed["issues"].as_array().unwrap();
    assert!(
        issues
            .iter()
            .any(|i| i["message"].as_str().unwrap_or("").contains("URL scheme")),
        "expected URL scheme warning, got: {issues:?}"
    );
}

#[test]
fn config_validate_hostname_with_port() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg_path = tmp.path().join("insilo.toml");
    std::fs::write(
        &cfg_path,
        format!(
            "[sandbox]\nworkspace = {:?}\n[network]\nblocked_hosts = [\"evil.com:443\"]\n",
            tmp.path()
        ),
    )
    .unwrap();

    let output = Command::new(insilo_bin())
        .args(["config", "validate", "--json", "--config"])
        .arg(&cfg_path)
        .output()
        .expect("failed to run insilo");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let parsed: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    let issues = parsed["issues"].as_array().unwrap();
    assert!(
        issues.iter().any(|i| i["message"]
            .as_str()
            .unwrap_or("")
            .contains("contains a port")),
        "expected port warning, got: {issues:?}"
    );
}

#[test]
fn config_validate_hostname_with_path() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg_path = tmp.path().join("insilo.toml");
    std::fs::write(
        &cfg_path,
        format!(
            "[sandbox]\nworkspace = {:?}\n[network]\nallow_hosts = [\"api.anthropic.com/v1/messages\"]\n",
            tmp.path()
        ),
    )
    .unwrap();

    let output = Command::new(insilo_bin())
        .args(["config", "validate", "--json", "--config"])
        .arg(&cfg_path)
        .output()
        .expect("failed to run insilo");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let parsed: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    let issues = parsed["issues"].as_array().unwrap();
    assert!(
        issues.iter().any(|i| i["message"]
            .as_str()
            .unwrap_or("")
            .contains("contains a path")),
        "expected path warning, got: {issues:?}"
    );
}

#[test]
fn config_check_host_classifies_zone1() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg_path = tmp.path().join("insilo.toml");
    std::fs::write(
        &cfg_path,
        format!(
            "[sandbox]\nworkspace = {:?}\n[network]\nallow_hosts = [\"api.anthropic.com\"]\n",
            tmp.path()
        ),
    )
    .unwrap();

    let output = Command::new(insilo_bin())
        .args([
            "config",
            "check-host",
            "--config",
            cfg_path.to_str().unwrap(),
            "api.anthropic.com",
        ])
        .env("NO_COLOR", "1")
        .output()
        .expect("failed to run insilo");

    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("Zone 1"),
        "expected Zone 1 classification, got: {stdout}"
    );
}

#[test]
fn config_check_host_classifies_zone3_blocked() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg_path = tmp.path().join("insilo.toml");
    std::fs::write(
        &cfg_path,
        format!(
            "[sandbox]\nworkspace = {:?}\n[network]\nblocked_hosts = [\"evil.com\"]\n",
            tmp.path()
        ),
    )
    .unwrap();

    let output = Command::new(insilo_bin())
        .args([
            "config",
            "check-host",
            "--config",
            cfg_path.to_str().unwrap(),
            "evil.com",
        ])
        .env("NO_COLOR", "1")
        .output()
        .expect("failed to run insilo");

    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("Zone 3"),
        "expected Zone 3 classification, got: {stdout}"
    );
}

#[test]
fn config_check_host_multiple_hosts() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg_path = tmp.path().join("insilo.toml");
    std::fs::write(
        &cfg_path,
        format!(
            "[sandbox]\nworkspace = {:?}\n[network]\nallow_hosts = [\"api.anthropic.com\"]\nzone2_enabled = true\n",
            tmp.path()
        ),
    )
    .unwrap();

    let output = Command::new(insilo_bin())
        .args([
            "config",
            "check-host",
            "--config",
            cfg_path.to_str().unwrap(),
            "api.anthropic.com",
            "example.com",
        ])
        .env("NO_COLOR", "1")
        .output()
        .expect("failed to run insilo");

    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("Zone 1"),
        "expected Zone 1 for api.anthropic.com"
    );
    assert!(stdout.contains("Zone 2"), "expected Zone 2 for example.com");
}

#[test]
fn doctor_with_invalid_config() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg_path = tmp.path().join("insilo.toml");
    std::fs::write(&cfg_path, "this is not valid toml {{{{").unwrap();

    let output = Command::new(insilo_bin())
        .args(["doctor", "--config"])
        .arg(&cfg_path)
        .env("NO_COLOR", "1")
        .output()
        .expect("failed to run insilo");
    // Should exit 1 because config load fails.
    assert_eq!(
        output.status.code().unwrap_or(0),
        1,
        "doctor should fail with invalid config"
    );
}

// ── insilo config explain ────────────────────────────────────────────────────

#[test]
fn config_explain_shows_config_source() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg_path = tmp.path().join("insilo.toml");
    std::fs::write(
        &cfg_path,
        format!(
            "[sandbox]\nworkspace = {:?}\n[network]\nallow_hosts = [\"api.anthropic.com\"]\n",
            tmp.path()
        ),
    )
    .unwrap();

    let output = Command::new(insilo_bin())
        .args(["config", "explain", "--config"])
        .arg(&cfg_path)
        .env("NO_COLOR", "1")
        .output()
        .expect("failed to run insilo");
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("config:"),
        "explain should show config source"
    );
    assert!(
        stdout.contains("Security Posture"),
        "explain should show security summary"
    );
    assert!(stdout.contains("Zone 1"), "explain should describe zones");
}

#[test]
fn run_command_not_found_shows_helpful_error() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg_path = tmp.path().join("insilo.toml");
    std::fs::write(
        &cfg_path,
        "[sandbox]\nworkspace = \".\"\n[security]\nseccomp = false\n",
    )
    .unwrap();

    let output = Command::new(insilo_bin())
        .args([
            "run",
            "--config",
            cfg_path.to_str().unwrap(),
            "--no-landlock",
            "--quiet",
            "--",
            "insilo-definitely-not-a-real-command-xyz",
        ])
        .output()
        .expect("failed to run insilo");

    assert_ne!(output.status.code().unwrap_or(0), 0);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("not found"),
        "expected 'not found' in error, got: {stderr}"
    );
    assert!(
        stderr.contains("insilo-definitely-not-a-real-command-xyz"),
        "error should mention the command name"
    );
}

#[test]
fn run_child_exit_code_passthrough() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg_path = tmp.path().join("insilo.toml");
    std::fs::write(
        &cfg_path,
        "[sandbox]\nworkspace = \".\"\n[security]\nseccomp = false\n",
    )
    .unwrap();

    let output = Command::new(insilo_bin())
        .args([
            "run",
            "--config",
            cfg_path.to_str().unwrap(),
            "--no-landlock",
            "--quiet",
            "--",
            "sh",
            "-c",
            "exit 42",
        ])
        .output()
        .expect("failed to run insilo");

    let code = output.status.code().unwrap_or(-1);
    assert_eq!(code, 42, "expected exit code 42, got {code}");
}

#[test]
fn config_validate_zone1_path_rule_missing_leading_slash() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg_path = tmp.path().join("insilo.toml");
    std::fs::write(
        &cfg_path,
        format!(
            concat!(
                "[sandbox]\nworkspace = {:?}\n",
                "[network]\nallow_hosts = [\"api.anthropic.com\"]\n",
                "[[network.zone1_path_rules]]\nhost = \"api.anthropic.com\"\npaths = [\"v1/messages\"]\n",
                "[secrets]\n[security]\nseccomp = true\n[gate]\nenabled = false\n",
            ),
            tmp.path()
        ),
    )
    .unwrap();

    let output = Command::new(insilo_bin())
        .args(["config", "validate", "--json", "--config"])
        .arg(&cfg_path)
        .output()
        .expect("failed to run insilo");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let parsed: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    let issues = parsed["issues"].as_array().unwrap();
    assert!(
        issues.iter().any(|i| {
            i["severity"] == "warning"
                && i["message"]
                    .as_str()
                    .unwrap_or("")
                    .contains("does not start with")
        }),
        "expected warning about path not starting with /"
    );
}

#[test]
fn config_validate_unknown_capability() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg_path = tmp.path().join("insilo.toml");
    std::fs::write(
        &cfg_path,
        format!(
            concat!(
                "[sandbox]\nworkspace = {:?}\n",
                "[network]\n[secrets]\n",
                "[security]\nseccomp = true\ndrop_capabilities = [\"CAP_NONEXISTENT\"]\n",
                "[gate]\nenabled = false\n",
            ),
            tmp.path()
        ),
    )
    .unwrap();

    let output = Command::new(insilo_bin())
        .args(["config", "validate", "--json", "--config"])
        .arg(&cfg_path)
        .output()
        .expect("failed to run insilo");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let parsed: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    let issues = parsed["issues"].as_array().unwrap();
    assert!(
        issues.iter().any(|i| {
            i["severity"] == "warning"
                && i["message"]
                    .as_str()
                    .unwrap_or("")
                    .contains("not a recognized")
        }),
        "expected warning about unrecognized capability: {stdout}"
    );
}

#[test]
fn config_validate_empty_secret_value() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg_path = tmp.path().join("insilo.toml");
    std::fs::write(
        &cfg_path,
        format!(
            concat!(
                "[sandbox]\nworkspace = {:?}\n",
                "[network]\nallow_hosts = [\"api.example.com\"]\n",
                "[secrets]\nAPI_KEY = \"\"\n",
                "[security]\nseccomp = true\n",
                "[gate]\nenabled = false\n",
            ),
            tmp.path()
        ),
    )
    .unwrap();

    let output = Command::new(insilo_bin())
        .args(["config", "validate", "--json", "--config"])
        .arg(&cfg_path)
        .output()
        .expect("failed to run insilo");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let parsed: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    let issues = parsed["issues"].as_array().unwrap();
    assert!(
        issues.iter().any(|i| {
            i["severity"] == "warning"
                && i["message"].as_str().unwrap_or("").contains("empty value")
        }),
        "expected warning about empty secret value: {stdout}"
    );
}

#[test]
fn config_validate_allow_host_covered_by_blocked() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg_path = tmp.path().join("insilo.toml");
    std::fs::write(
        &cfg_path,
        format!(
            concat!(
                "[sandbox]\nworkspace = {:?}\n",
                "[network]\nallow_hosts = [\"api.example.com\"]\nblocked_hosts = [\"example.com\"]\n",
                "[secrets]\n[security]\nseccomp = true\n",
                "[gate]\nenabled = false\n",
            ),
            tmp.path()
        ),
    )
    .unwrap();

    let output = Command::new(insilo_bin())
        .args(["config", "validate", "--json", "--config"])
        .arg(&cfg_path)
        .output()
        .expect("failed to run insilo");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let parsed: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    let issues = parsed["issues"].as_array().unwrap();
    assert!(
        issues.iter().any(|i| {
            i["severity"] == "warning"
                && i["message"].as_str().unwrap_or("").contains("covered by")
                && i["message"]
                    .as_str()
                    .unwrap_or("")
                    .contains("blocked_hosts")
        }),
        "expected warning about allow_hosts covered by blocked_hosts: {stdout}"
    );
}

#[test]
fn config_validate_inherit_env_overlaps_secrets() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg_path = tmp.path().join("insilo.toml");
    std::fs::write(
        &cfg_path,
        format!(
            "[sandbox]\nworkspace = {:?}\ninherit_env = [\"API_KEY\"]\n[network]\nallow_hosts = [\"api.example.com\"]\n[secrets]\nAPI_KEY = \"sk-real\"\n[security]\nseccomp = true\n[gate]\nenabled = false\n",
            tmp.path()
        ),
    )
    .unwrap();

    let output = Command::new(insilo_bin())
        .args(["config", "validate", "--json", "--config"])
        .arg(&cfg_path)
        .output()
        .expect("failed to run insilo");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let parsed: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    let issues = parsed["issues"].as_array().unwrap();
    assert!(
        issues.iter().any(|i| {
            i["severity"] == "warning"
                && i["message"].as_str().unwrap_or("").contains("overwrite")
                && i["message"].as_str().unwrap_or("").contains("API_KEY")
        }),
        "expected warning about inherit_env overlapping secrets: {stdout}"
    );
}

#[test]
fn config_validate_json_includes_config_source() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg_path = tmp.path().join("insilo.toml");
    std::fs::write(
        &cfg_path,
        format!(
            "[sandbox]\nworkspace = {:?}\n[secrets]\n[security]\nseccomp = true\n[gate]\nenabled = false\n",
            tmp.path()
        ),
    )
    .unwrap();

    let output = Command::new(insilo_bin())
        .args(["config", "validate", "--json", "--config"])
        .arg(&cfg_path)
        .output()
        .expect("failed to run insilo");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let parsed: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    // Must include config_source and config_source_type fields.
    assert!(
        parsed["config_source"].is_string(),
        "expected config_source in JSON output"
    );
    assert_eq!(
        parsed["config_source_type"], "explicit",
        "expected config_source_type to be 'explicit'"
    );
    assert!(
        parsed["config_source"]
            .as_str()
            .unwrap()
            .contains("insilo.toml"),
        "expected config_source to contain the config file path"
    );
}
