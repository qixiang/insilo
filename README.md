# insilo — AI Agent Sandbox

A Linux sandbox for AI agent processes (Claude Code, OpenCode, Aider, etc.)
with four independent defence layers:

| Layer | Mechanism | What it stops |
|---|---|---|
| **Compute** | Landlock + seccomp-BPF | Filesystem escapes, dangerous syscalls |
| **Network** | HTTP MITM proxy (three-zone) + DNS filter | Egress to private IPs, data exfiltration via auth headers |
| **Secrets** | Placeholder substitution | Real API keys never entering the sandbox |
| **Gate** | MCP human-in-the-loop approval | Unauthorized tool usage |

---

## Quick Start

```bash
# Build
cargo build --release

# Scaffold a config for Claude Code
insilo init --preset claude

# Edit insilo.toml (add your secrets, adjust hosts)
$EDITOR insilo.toml

# Run
insilo run -- claude
```

---

## Requirements

| Requirement | Minimum | Notes |
|---|---|---|
| OS | Linux | Landlock requires kernel ≥ 5.13; degrades gracefully on older kernels |
| Rust toolchain | 1.80 | `rustup` recommended |
| libkrun + libkrunfw | 1.0+ | Optional — only for `--features vm` microVM mode |
| /dev/kvm | — | Optional — only for microVM mode |

No root required. `CLONE_NEWUSER` is unprivileged on all modern distros.

Run `insilo doctor` to check your system's compatibility.

---

## Building

```bash
cargo build              # debug build
cargo build --release    # release build (recommended)
cargo build --release --features vm  # with libkrun microVM support
```

### Install

```bash
cargo install --path insilo       # installs insilo to ~/.cargo/bin
cargo install --path insilo-gate  # installs insilo-gate (required for MCP gate)
```

Or use the Makefile:

```bash
make install             # both binaries
make man                 # generate man pages in man/
make completions         # generate shell completions in completions/
make ci                  # fmt-check + clippy + test
```

---

## Testing

```bash
cargo test               # full suite (~1200 tests, ~1s)
cargo test -p insilo-proxy # proxy/DNS tests only
cargo test -p insilo-sandbox # Landlock/seccomp/namespace tests only
```

---

## Commands

### `insilo run` — run a command inside the sandbox

```bash
insilo run -- <command> [args...]
insilo run -- bash                    # interactive shell
insilo run -- claude                  # Claude Code
insilo run --config insilo.toml -- opencode  # with a config file
```

**Key flags:**

| Flag | Description |
|---|---|
| `--config FILE` | Config file path (default: `./insilo.toml`) |
| `--workspace DIR` | Override workspace directory |
| `--allow HOST` | Add Zone 1 host (repeatable) |
| `--deny HOST` | Block a host explicitly (repeatable) |
| `--zone1-path-rule HOST:/p1,/p2` | Restrict Zone 1 host to specific paths |
| `--zone2-allow DOMAIN` | Restrict Zone 2 to specific domains (repeatable) |
| `--zone2-max-requests N` | Per-session Zone 2 request limit |
| `--zone2-max-bytes N` | Per-session Zone 2 byte limit |
| `--no-zone2` | Disable Zone 2 entirely |
| `--gate` / `--no-gate` | Enable/disable MCP gate for this session |
| `--secret KEY=VALUE` | Inject a secret (repeatable) |
| `--env KEY=VALUE` | Set environment variable (repeatable) |
| `--env-file FILE` | Load secrets from a `.env` file |
| `--inherit-env VAR` | Pass host env var to child (repeatable) |
| `--read-only PATH` | Additional read-only Landlock path (repeatable) |
| `--write PATH` | Additional read-write Landlock path (repeatable) |
| `--name NAME` | Name this session |
| `--timeout DURATION` | Auto-terminate (e.g. `30m`, `2h`) |
| `--pid-file PATH` | Write child PID to file |
| `--quiet` | Suppress startup banner |
| `--dry-run` | Show effective config and exit |
| `--no-seccomp` | Disable seccomp (debugging) |
| `--no-landlock` | Disable Landlock (debugging) |
| `--network-namespace` / `--no-network-namespace` | Enable/disable network namespace isolation |
| `--vm` | Run inside a libkrun microVM (requires `--features vm`) |
| `--vm-cpus N` | vCPU count for microVM (1–16, default 2) |
| `--vm-ram MIB` | RAM for microVM in MiB (default 512) |

### `insilo init` — create a config file

```bash
insilo init                    # write default insilo.toml
insilo init --preset claude    # tailored for Claude Code
insilo init --preset opencode  # tailored for OpenCode
insilo init --preset aider     # tailored for Aider
insilo init --preset codex     # tailored for OpenAI Codex CLI
insilo init --list             # show available presets
insilo init --force            # overwrite existing file
```

### `insilo config` — manage configuration

```bash
insilo config show             # print effective config
insilo config validate         # check for errors/warnings
insilo config validate --json  # machine-readable validation for CI
insilo config diff             # compare against defaults
insilo config explain          # human-readable security summary
insilo config check-host HOST  # show which zone a host maps to
```

### `insilo log` — unified log viewer

Merges proxy and gate logs chronologically with colored output.

```bash
insilo log                     # show all entries
insilo log --follow            # tail mode
insilo log --blocked           # blocked requests only
insilo log --host api.example  # filter by host substring
insilo log --action bash       # filter by gate action
insilo log --stats             # session statistics
insilo log --timeline          # visual activity histogram
insilo log --source proxy      # proxy entries only
insilo log --source gate       # gate entries only
insilo log --json              # JSON output (for piping)
insilo log --since 5m          # last 5 minutes
insilo log --last 20           # last 20 entries
insilo log --count             # count matching entries
```

### `insilo proxy` — proxy log management

```bash
insilo proxy log               # proxy access log
insilo proxy log --zone 1      # Zone 1 entries only
insilo proxy log --blocked     # blocked requests only
insilo proxy log --host HOST   # filter by host
insilo proxy log --status 5xx  # filter by status class
insilo proxy log --reason zone3 # filter by block reason
insilo proxy log --follow      # tail mode
insilo proxy stats             # request counts, bytes, percentiles
insilo proxy stats --json      # machine-readable stats
```

### `insilo gate` — gate log management

```bash
insilo gate log                       # gate audit log
insilo gate log --decision approved   # approved only
insilo gate log --decision auto       # auto-approved only
insilo gate log --action bash         # filter by tool name
insilo gate log --follow              # tail mode
insilo gate stats                     # approval rates, top tools
insilo gate stats --json              # machine-readable stats
```

### Other commands

```bash
insilo doctor                  # check system requirements
insilo doctor --json           # machine-readable output for CI
insilo clean                   # remove runtime files (logs, .mcp.json)
insilo clean --dry-run         # show what would be removed
insilo completions bash        # generate shell completions
insilo completions zsh
insilo completions fish
```

---

## Configuration

Config is auto-discovered by walking up from the current directory (like `.git`).
The first `insilo.toml` found is used. If none is found, built-in defaults apply.
Use `--config` to specify an explicit path. See [`examples/`](examples/) for
ready-to-use configs:

- [`claude-strict.toml`](examples/claude-strict.toml) — Claude Code with gate, path rules, Zone 2 limits
- [`claude-vm.toml`](examples/claude-vm.toml) — Claude Code with microVM + namespace + gate (maximum isolation)
- [`minimal.toml`](examples/minimal.toml) — sandbox with no network access
- [`multi-provider.toml`](examples/multi-provider.toml) — Anthropic + OpenAI + search APIs

```toml
[sandbox]
workspace = "."
# name = "my-project"
# timeout = "2h"
# read_only_paths = ["/opt/docs"]
# rw_paths = ["/tmp/output"]
# inherit_env = ["LANG", "TERM"]

[network]
zone2_enabled = true
allow_hosts = [
    "api.anthropic.com",
    "api.openai.com",
]
# blocked_hosts = ["evil.example.com"]
# zone2_allow_domains = ["pypi.org", "docs.python.org"]
# zone2_max_requests = 200
# zone2_max_bytes = 52428800

# [[network.zone1_path_rules]]
# host = "api.anthropic.com"
# paths = ["/v1/messages", "/v1/models"]

[secrets]
# Values support $VAR and ${VAR} expansion from the host environment.
# ANTHROPIC_API_KEY = "$ANTHROPIC_API_KEY"

[gate]
enabled = false
# timeout_secs = 30
# max_calls_per_minute = 60
# allowed_tools = ["Read", "Bash", "Grep"]
# [[gate.auto_approve]]
# action = "Read"
# [[gate.auto_deny]]
# action = "bash"
# pattern = "rm -rf"

[security]
seccomp = true
network_namespace = false
# vm = true           # run inside libkrun microVM (requires --features vm)
# vm_vcpus = 2        # vCPU count (1-16)
# vm_ram_mib = 512    # RAM in MiB
drop_capabilities = ["CAP_NET_RAW", "CAP_SYS_PTRACE", "CAP_SYS_ADMIN", "CAP_MKNOD"]
```

---

## Network Zones

Every outbound request is classified into one of three zones:

```
Zone 1  allow_hosts list         → any method, secrets injected, fully logged
Zone 2  public internet          → GET/HEAD only, auth stripped, size capped
Zone 3  private / internal IPs   → always blocked (403)
```

**Zone 3 ranges** (always blocked):
- Unspecified/broadcast: `0.0.0.0/8`, `255.255.255.255`, `::`
- Loopback: `127.0.0.0/8`, `::1`
- RFC-1918: `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`
- CGNAT: `100.64.0.0/10` (RFC 6598 shared address space)
- Link-local: `169.254.0.0/16` (includes AWS metadata endpoint)
- IPv6 link-local: `fe80::/10`, unique-local: `fc00::/7`
- IPv4-mapped IPv6: `::ffff:x.y.z.w` (checked against all IPv4 rules above)
- Names: `localhost`, `*.localhost`, `*.local`, `*.internal`

---

## Secret Substitution

```
Agent env:   ANTHROPIC_API_KEY=sk-placeholder-ANTHROPIC_API_KEY
Agent sends: Authorization: Bearer sk-placeholder-ANTHROPIC_API_KEY
Proxy sends: Authorization: Bearer sk-ant-<real value>   (Zone 1 only)
```

Zone 2 requests always have `Authorization`, `Cookie`, `X-Api-Key`, and
`X-Auth-Token` headers stripped — even if the agent tries to send a real secret.

---

## MCP Gate (Human-in-the-Loop)

When `gate.enabled = true`, insilo writes a `.mcp.json` to the workspace so
Claude Code automatically loads the gate as an MCP server. Every tool call
goes through the gate for approval:

- **TUI approval** — interactive approve/deny in your terminal
- **Auto-approve rules** — skip approval for safe operations (glob patterns supported)
- **Auto-deny rules** — block dangerous operations automatically
- **Rate limiting** — cap tool calls per minute
- **Allowed tools list** — restrict which tools the agent can use
- **Timeout** — auto-deny unanswered requests

---

## Environment Variables

**Host-side (read by insilo itself):**

| Variable | Purpose |
|---|---|
| `INSILO_CONFIG` | Config file path (used when no `--config` flag and no `insilo.toml` found by walking up) |
| `INSILO_LOG` | Tracing log level (e.g. `debug`, `info`, `insilo=trace`) |
| `NO_COLOR` | Disable colored output across all commands |

**Sandbox-side (set for the child process):**

| Variable | Value | Purpose |
|---|---|---|
| `HTTP_PROXY` / `http_proxy` | `http://127.0.0.1:<port>` | Route HTTP through proxy |
| `HTTPS_PROXY` / `https_proxy` | `http://127.0.0.1:<port>` | Route HTTPS through proxy |
| `SSL_CERT_FILE` | `/tmp/insilo-ca-*.pem` | Ephemeral CA cert |
| `NODE_EXTRA_CA_CERTS` | same | Node.js CA trust |
| `REQUESTS_CA_BUNDLE` | same | Python requests CA trust |
| `<NAME>` | `sk-placeholder-<NAME>` | One per `[secrets]` entry |

---

## Architecture

```
┌─────────────────────────────────────────────────┐
│  insilo (parent process)                        │
│                                                 │
│  1. Generate ephemeral CA                       │
│  2. Build SecretVault                           │
│  3. Bind proxy :TCP + DNS :UDP                  │
│  4. fork() ──────────────────────────────────►  │
│                                          child  │
│  5. Start tokio runtime              pre_exec:  │
│  6. Serve HTTP proxy (three-zone)     Landlock  │
│  7. Serve DNS filter                   seccomp  │
│  8. Wait for child exit                 exec()  │
│                                                 │
└─────────────────────────────────────────────────┘
```

**Fork safety:** The tokio runtime starts *after* `fork()`. Landlock and seccomp
are applied in the single-threaded `pre_exec` window.

With `--vm`, the child calls `krun_start_enter()` instead of `exec()`, replacing
itself with a KVM microVM that runs the sandboxed command.

---

## Network Namespace Isolation

Enable with `security.network_namespace = true`.

Forces **all** traffic through the proxy via nftables DNAT — even processes that
ignore `HTTP_PROXY`. Requires `CAP_NET_ADMIN`:

```bash
sudo setcap cap_net_admin+ep target/release/insilo
```

---

## MicroVM Isolation

Enable with `security.vm = true` (requires `cargo build --features vm`).

Runs the sandboxed command inside a KVM-backed microVM via libkrun. This
provides hardware-level isolation — a separate kernel and address space — far
stronger than namespace-based containers.

```bash
# Install libkrun + libkrunfw (Fedora example)
sudo dnf install libkrun libkrunfw libkrun-devel

# Build with VM support
cargo build --release --features vm

# Run with VM isolation
insilo run --vm -- claude
insilo run --vm --vm-cpus 4 --vm-ram 1024 -- claude
```

**How it works:**
- The workspace is mounted inside the VM via virtiofs
- Network uses TSI (Transparent Socket Impersonation) — socket syscalls are
  intercepted and proxied through the VMM to the host
- The proxy/gate runs on the host (unchanged)
- When combined with `network_namespace = true`, the VMM process itself is
  placed in a network namespace for defence-in-depth

---

## Project Structure

```
insilo/
├── Cargo.toml               workspace root
├── data/config.toml          default config (embedded)
├── insilo/                     binary crate (CLI)
│   └── src/
│       ├── main.rs           init_tracing(), dispatch
│       ├── cli.rs            Cli, Command, RunArgs
│       ├── config.rs         Config structs + serde
│       └── commands/
│           ├── run.rs        insilo run
│           ├── config.rs     insilo config {show,validate,diff,explain}
│           ├── init.rs       insilo init (with presets)
│           ├── log.rs        insilo log (unified view)
│           ├── proxy.rs      insilo proxy {log,stats}
│           ├── gate.rs       insilo gate {log,stats}
│           ├── doctor.rs     insilo doctor
│           ├── clean.rs      insilo clean
│           ├── color.rs      NO_COLOR support
│           └── time_fmt.rs   shared timestamp/duration/byte formatting
├── insilo-sandbox/             compute isolation library
│   └── src/
│       ├── landlock.rs       Landlock filesystem rules
│       ├── seccomp.rs        seccomp-BPF allowlist
│       ├── namespace.rs      CLONE_NEWUSER|NEWNET + uid/gid mapping
│       ├── netns.rs          veth pairs + nftables DNAT
│       └── vm.rs             libkrun microVM (feature-gated)
├── insilo-proxy/               network control library
│   └── src/
│       ├── zone.rs           Zone classification + subdomain matching
│       ├── proxy.rs          HTTP proxy (three-zone enforcement)
│       ├── ca.rs             Ephemeral CA + per-domain cert cache
│       ├── mitm.rs           TLS MITM (CONNECT interception)
│       ├── secret.rs         Secret vault + substitution + leak detection
│       ├── dns.rs            DNS filter (NXDOMAIN for unlisted)
│       └── access_log.rs     JSONL request logging
└── insilo-gate/                MCP gate server
    └── src/
        ├── main.rs           MCP JSON-RPC server + auto-approve/deny/rate-limit
        └── tui.rs            Terminal approval UI
```

---

## Documentation

| Document | Description |
|---|---|
| [User Guide](docs/USER_GUIDE.md) | Installation, configuration, CLI reference, troubleshooting |
| [Architecture](docs/ARCHITECTURE.md) | Execution flow, crate structure, design decisions |
| [Contributing](CONTRIBUTING.md) | Build, test, code style, CI, how to add features |

---

## Security

**Key limitations:**

- **Proxy bypass:** Without `network_namespace = true`, processes can
  open raw TCP sockets bypassing `HTTP_PROXY`. Enable network namespace isolation to close this.
- **Shared kernel:** Landlock and seccomp share the host kernel. A
  kernel exploit bypasses both. Enable `security.vm = true` for full VM isolation.
- **Confused deputy:** An agent could use legitimate tools to exfiltrate data
  (e.g. encoding secrets in git commit messages to an allowlisted host).
- **DNS tunneling:** Partially mitigated by the DNS filter; fully mitigated with
  network namespace isolation.

---

## Roadmap

| Milestone | Status | Description |
|---|---|---|
| Sandbox | **Done** | Landlock + seccomp + HTTP proxy (three-zone) + DNS filter + secret substitution |
| Network namespace | **Done** | `CLONE_NEWUSER\|CLONE_NEWNET` + veth + nftables DNAT |
| MCP gate | **Done** | MCP gate TUI, TLS MITM on CONNECT, comprehensive CLI |
| MicroVM | **Done** | libkrun microVM for full kernel isolation (`--features vm`) |
