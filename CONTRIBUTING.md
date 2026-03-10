# Contributing to insilo

Thank you for your interest in contributing to insilo! This guide covers everything
you need to clone, build, test, and submit changes.

---

## Prerequisites

| Requirement | Minimum | Notes |
|---|---|---|
| OS | Linux | Landlock requires kernel >= 5.13; seccomp requires kernel >= 3.5 |
| Rust toolchain | 1.80 | Install via [rustup](https://rustup.rs/) |
| libkrun + libkrunfw | 1.0+ | Optional -- only needed for `--features vm` |
| /dev/kvm | -- | Optional -- only for microVM mode |

No root required. All isolation features use unprivileged APIs (`CLONE_NEWUSER`,
Landlock, seccomp-BPF).

---

## Getting Started

```bash
# Clone the repository
git clone https://github.com/qixiang/insilo.git
cd insilo

# Build (debug mode)
cargo build

# Run the test suite
cargo test

# Check your system compatibility
cargo run -- doctor
```

---

## Project Structure

insilo is a Cargo workspace with four crates:

```
insilo/
├── Cargo.toml               workspace root
├── data/
│   ├── config.toml           default config (embedded at compile time)
│   └── presets/              preset data files (embedded at compile time)
│       ├── base.toml         shared defaults (sandbox, network, gate, security)
│       ├── claude.toml       claude-only overrides (gate.enabled = true)
│       └── hosts/            Zone 1 host lists, one hostname per line
│           ├── global.txt    hosts shared across ALL presets
│           ├── claude.txt    claude-specific hosts
│           ├── opencode.txt  opencode-specific hosts
│           ├── aider.txt     aider-specific hosts
│           └── codex.txt     codex-specific hosts
│
├── insilo/                     binary crate -- CLI entry point
│   └── src/
│       ├── main.rs           init_tracing(), dispatch
│       ├── cli.rs            Cli struct, Command enum, RunArgs
│       ├── config.rs         Config structs + serde + auto-discovery
│       └── commands/
│           ├── run.rs        `insilo run` (sandbox orchestration)
│           ├── config.rs     `insilo config {show,validate,diff,explain,check-host}`
│           ├── init.rs       `insilo init` (preset scaffolding)
│           ├── log.rs        `insilo log` (unified log viewer)
│           ├── proxy.rs      `insilo proxy {log,stats}`
│           ├── gate.rs       `insilo gate {log,stats}`
│           ├── doctor.rs     `insilo doctor` (system checks)
│           ├── clean.rs      `insilo clean`
│           ├── color.rs      NO_COLOR + TTY detection
│           └── time_fmt.rs   shared formatting (timestamps, durations, bytes)
│
├── insilo-sandbox/             library -- compute isolation
│   └── src/
│       ├── landlock.rs       Landlock filesystem rules
│       ├── seccomp.rs        seccomp-BPF syscall allowlist
│       ├── caps.rs           Linux capability types (shared)
│       ├── namespace.rs      CLONE_NEWUSER|NEWNET + uid/gid mapping
│       ├── netns.rs          veth pairs + nftables DNAT
│       └── vm.rs             libkrun microVM (feature-gated)
│
├── insilo-proxy/               library -- network control
│   └── src/
│       ├── zone.rs           Zone classification + subdomain matching
│       ├── proxy.rs          HTTP proxy (three-zone enforcement)
│       ├── ca.rs             Ephemeral CA + per-domain cert cache
│       ├── mitm.rs           TLS MITM (CONNECT interception)
│       ├── secret.rs         Secret vault + placeholder substitution
│       ├── dns.rs            DNS filter (NXDOMAIN for unlisted)
│       └── access_log.rs     JSONL request logging
│
├── insilo-gate/                binary -- MCP gate server
│   └── src/
│       ├── main.rs           MCP JSON-RPC server + approval logic
│       └── tui.rs            Terminal approval UI (ratatui)
│
└── insilo-mangen/              binary -- man page generator
```

### Crate responsibilities

| Crate | Type | Purpose |
|---|---|---|
| `insilo` | binary | CLI, config loading, run orchestration |
| `insilo-sandbox` | library | Landlock, seccomp, namespaces, VM -- no async |
| `insilo-proxy` | library | HTTP proxy, DNS filter, TLS, secrets -- async (tokio) |
| `insilo-gate` | binary | MCP gate server with TUI |
| `insilo-mangen` | binary | Generates man pages from clap definitions |

**Key design rule:** `insilo-sandbox` is synchronous and runs in `pre_exec` (after
`fork()`, before `exec()`). `insilo-proxy` is async and only starts in the parent
after `fork()`. This avoids the fork-after-multi-threaded-tokio problem.

---

## Building

```bash
# Debug build
cargo build

# Release build (recommended for testing performance)
cargo build --release

# With libkrun microVM support (requires libkrun library)
cargo build --release --features vm
```

### Makefile targets

```bash
make build         # cargo build
make release       # cargo build --release
make release-vm    # cargo build --release --features vm
make install       # cargo install insilo + insilo-gate
make install-vm    # cargo install with --features vm
make test          # cargo test
make lint          # cargo clippy --all-targets -- -D warnings
make fmt           # cargo fmt --all
make fmt-check     # cargo fmt --all -- --check
make man           # generate man pages in man/
make completions   # generate shell completions in completions/
make ci            # fmt-check + lint + test (same as CI pipeline)
```

---

## Testing

```bash
# Full test suite (~1155 tests, runs in ~1s)
cargo test

# Individual crates
cargo test -p insilo          # CLI + integration tests
cargo test -p insilo-proxy    # proxy, DNS, zone classification
cargo test -p insilo-sandbox  # Landlock, seccomp
cargo test -p insilo-gate     # gate approval logic

# Run a specific test
cargo test -p insilo test_dry_run_shows_config_source

# Run with output visible (for debugging)
cargo test -p insilo -- --nocapture
```

### Test organization

Tests live in `#[cfg(test)]` modules at the bottom of each source file (not in a
separate `tests/` directory). Integration tests that spawn `insilo` as a subprocess
are in `insilo/tests/`.

### What tests cover

- **Zone classification**: all RFC 1918, CGNAT, link-local, loopback ranges; subdomain matching; IP literals
- **Config validation**: ~80 validation rules with dedicated tests for each
- **Secret substitution**: placeholder injection, leak detection, header stripping
- **DNS filter**: allow/deny logic, NXDOMAIN response format
- **Landlock**: fork-based tests that apply rules then verify blocked writes
- **Seccomp**: BPF compilation, blocked syscall verification
- **CLI parsing**: all flags, overrides, preset generation
- **Integration tests**: subprocess-based tests covering `run --dry-run`, `config validate`, `doctor`, `init`, `clean`, `log`, etc.

---

## Code Style

### Formatting and linting

```bash
# Format code (required before committing)
cargo fmt --all

# Lint (must pass with zero warnings)
cargo clippy --all-targets -- -D warnings
```

CI enforces both checks. A PR that fails either will not merge.

### Conventions

- **Error handling**: `thiserror` for typed errors in library crates; `anyhow` at
  the CLI dispatch level only
- **Logging**: `tracing::debug!` / `info!` / `warn!` throughout; level controlled
  by `INSILO_LOG` env var
- **No unwrap in non-test code**: use `?`, `.unwrap_or()`, or `if let`
- **Builder pattern**: for complex config construction
- **`#[serde(default)]`**: all config fields have defaults so partial configs work
- **UTF-8 safety**: string truncation uses `char_indices()`, never byte slicing
- **No unnecessary abstractions**: three similar lines are better than a premature
  helper. Extract only when there are 3+ identical blocks.

### Commit messages

- One logical change per commit
- First line: imperative mood, ~50 chars (e.g., "Add zone2 domain allowlist validation")
- Body (if needed): explain *why*, not *what*

---

## Adding a New Feature

### Adding a config validation rule

1. Add the check in `insilo/src/commands/config.rs` inside `collect_issues()`
2. Add a test in the same file's `#[cfg(test)]` module

### Maintaining presets

Preset configs are assembled at compile time from data files under `data/presets/`.
No Rust code changes are needed for common updates.

**Adding a host to all presets** — edit `data/presets/hosts/global.txt`:

```
sentry.io
```

**Adding a host to one preset** — edit the preset's host file (e.g. `data/presets/hosts/claude.txt`):

```
api.anthropic.com
statsig.anthropic.com
```

**Changing shared defaults** (sandbox, security, gate) — edit `data/presets/base.toml`.

**Overriding a base setting for one preset** — create or edit `data/presets/<name>.toml`
with only the fields that differ. Currently only `claude.toml` exists (to set
`gate.enabled = true`). The overlay is deep-merged on top of `base.toml`.

**Adding a new preset** — no Rust code changes required:

1. Create `data/presets/hosts/<name>.txt` with the preset's allowed hosts
   and a `# description: ...` line
2. Optionally create `data/presets/<name>.toml` if it overrides base settings
3. Rebuild — `build.rs` auto-discovers the new preset

The build script scans `data/presets/hosts/*.txt` (excluding `global.txt`),
extracts the `# description:` line, checks for a matching `<name>.toml`
overlay, and generates the preset registry at compile time.

### Adding a CLI flag

1. Add the field to `RunArgs` in `insilo/src/cli.rs`
2. Apply it in `insilo/src/commands/run.rs` (merge into config)
3. Add it to `--dry-run` output if relevant
4. Add integration tests in `insilo/tests/`
5. Update README.md flag table

### Adding a new subcommand

1. Add a variant to `Command` in `insilo/src/cli.rs`
2. Create `insilo/src/commands/<name>.rs`
3. Wire it in `insilo/src/commands/mod.rs` and `main.rs`
4. Man pages auto-generate from clap definitions

---

## CI Pipeline

### GitHub Actions

**CI** (`.github/workflows/ci.yml`): runs on every push and PR.

| Job | Command |
|---|---|
| test | `cargo test` |
| clippy | `cargo clippy --all-targets -- -D warnings` |
| fmt | `cargo fmt --all -- --check` |

**Release** (`.github/workflows/release.yml`): runs on tag push (`v*`).

1. Builds release binary (stripped)
2. Generates man pages and shell completions
3. Packages into `insilo-<version>-linux-x86_64.tar.gz`
4. Creates GitHub release with the archive

### Running CI locally

```bash
make ci    # equivalent to: fmt-check + lint + test
```

---

## Debugging

### Tracing

Set `INSILO_LOG` to control log verbosity:

```bash
INSILO_LOG=debug insilo run -- bash
INSILO_LOG=insilo=trace,insilo_proxy=debug insilo run -- bash
```

### Dry-run

`--dry-run` shows the effective config without launching the sandbox:

```bash
insilo run --dry-run -- claude
```

### Doctor

`insilo doctor` checks system requirements (kernel version, Landlock ABI, seccomp,
capabilities, namespace support):

```bash
insilo doctor
insilo doctor --json    # machine-readable for CI
```

---

## License

insilo is licensed under the Apache License, Version 2.0. By contributing, you agree that your
contributions will be licensed under the same terms.
