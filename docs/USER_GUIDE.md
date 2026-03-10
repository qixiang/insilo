# insilo User Guide

This guide covers installing and using insilo to sandbox AI coding agents.

---

## What is insilo?

insilo is a Linux sandbox for AI agent processes (Claude Code, OpenCode, Aider,
Codex CLI, etc.). It wraps any command with three independent defence layers:

| Layer | What it does |
|---|---|
| **Compute** | Restricts filesystem access (Landlock) and blocks dangerous syscalls (seccomp) |
| **Network** | Routes all HTTP/HTTPS through a three-zone proxy with DNS filtering |
| **Secrets** | Injects API keys via proxy substitution -- real keys never enter the sandbox |
| **Gate** | Human-in-the-loop approval for MCP tool calls (optional) |

---

## Installation

### From source (recommended)

```bash
# Install Rust if you don't have it
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh

# Clone and install
git clone https://github.com/qixiang/insilo.git
cd insilo
cargo install --path insilo
cargo install --path insilo-gate    # required if using the MCP gate
```

Both binaries are installed to `~/.cargo/bin/`. Make sure this is in your `PATH`.

### With microVM support

```bash
# Install libkrun (Fedora example)
sudo dnf install libkrun libkrunfw libkrun-devel

# Build and install with VM feature
cargo install --path insilo --features vm
cargo install --path insilo-gate
```

### Verify installation

```bash
insilo --version
insilo doctor          # check system compatibility
```

---

## Quick Start

### 1. Create a config file

```bash
# For Claude Code
insilo init --preset claude

# For other agents
insilo init --preset opencode
insilo init --preset aider
insilo init --preset codex

# See all available presets
insilo init --list
```

This creates an `insilo.toml` in the current directory.

### 2. Edit the config

Open `insilo.toml` and add your API keys in the `[secrets]` section:

```toml
[secrets]
ANTHROPIC_API_KEY = "$ANTHROPIC_API_KEY"
```

The `$ANTHROPIC_API_KEY` syntax reads the value from your host environment. The
agent will receive a placeholder (`sk-placeholder-ANTHROPIC_API_KEY`), and the
proxy substitutes the real key only for allowlisted API hosts.

### 3. Run your agent

```bash
insilo run -- claude
insilo run -- opencode
insilo run -- aider
```

The startup banner shows what's active:

```
insilo: config  insilo.toml
insilo: sandbox claude (workspace: /home/user/project)
insilo: proxy   127.0.0.1:38291 (2 Zone 1 hosts, Zone 2 enabled)
insilo: secrets 1 key (ANTHROPIC_API_KEY)
```

---

## Configuration

### Config file location

insilo supports two levels of configuration:

1. **Global config** (`~/.config/insilo/config.toml`): shared defaults for all projects
2. **Project config** (`insilo.toml`): per-project settings, auto-discovered by walking up
   from the current directory (like `.git`)

When both exist, they are merged: project keys override global keys, nested sections
are deep-merged. Fields only set in the global config are preserved.

```bash
# Create a global config
mkdir -p ~/.config/insilo
cat > ~/.config/insilo/config.toml << 'EOF'
[sandbox]
read_only_paths = ["/local/.cargo"]

[security]
seccomp_profile = "denylist"
EOF
```

You can also:

- Specify a project config path: `insilo run --config /path/to/insilo.toml -- claude`
- Use env vars: `INSILO_CONFIG` (project), `INSILO_GLOBAL_CONFIG` (global)
- Respect XDG: `$XDG_CONFIG_HOME/insilo/config.toml` if set
- Use built-in defaults: if no config is found, safe defaults apply

### Config sections

#### `[sandbox]` -- workspace and environment

```toml
[sandbox]
workspace = "."                      # agent gets read-write access here
name = "my-project"                  # optional session name
timeout = "2h"                       # auto-terminate after 2 hours
read_only_paths = ["/extra/rodir"]      # extra read-only directories
rw_paths = ["/extra/rwdir"]           # extra read-write directories
inherit_env = ["LANG", "TERM"]       # pass host env vars to child

[sandbox.env]
CLAUDE_CONFIG_DIR = "~/.claude"      # set env vars in the sandbox
MY_CUSTOM_VAR = "value"              # CLI --env overrides these
```

#### `[network]` -- zone configuration

```toml
[network]
zone2_enabled = true                 # allow GET-only public web access
allow_hosts = [                      # Zone 1: full access + secret injection
    "api.anthropic.com",
    "*.googleapis.com",              # wildcard: matches all subdomains
]
blocked_hosts = ["evil.example.com"] # explicitly blocked
zone2_allow_domains = [              # restrict Zone 2 to these domains only
    "pypi.org",
    "docs.python.org",
]
zone2_max_requests = 200             # per-session request limit for Zone 2
zone2_max_bytes = 52428800           # 50 MB per-session byte limit for Zone 2
```

**Wildcard and subdomain matching:** Host lists (`allow_hosts`, `blocked_hosts`,
`zone2_allow_domains`) support three matching modes:

| Entry | Matches |
|---|---|
| `api.anthropic.com` | Exact match only |
| `anthropic.com` | `anthropic.com` and any subdomain (`api.anthropic.com`, `cdn.anthropic.com`) |
| `*.googleapis.com` | `googleapis.com` and any host ending in `.googleapis.com`, including hyphenated prefixes like `us-east5-aiplatform.googleapis.com` |

#### `[[network.zone1_path_rules]]` -- restrict Zone 1 to specific paths

```toml
[[network.zone1_path_rules]]
host = "api.anthropic.com"
paths = ["/v1/messages", "/v1/models"]

[[network.zone1_path_rules]]
host = "api.openai.com"
paths = ["/v1/chat/completions"]
```

Requests to these hosts on paths not in the list are blocked.

#### `[secrets]` -- API key injection

```toml
[secrets]
ANTHROPIC_API_KEY = "$ANTHROPIC_API_KEY"     # reads from host env
OPENAI_API_KEY = "${OPENAI_API_KEY}"         # ${VAR} syntax also works
CUSTOM_KEY = "literal-value-here"            # or use a literal
```

How it works:
1. Agent receives: `ANTHROPIC_API_KEY=sk-placeholder-ANTHROPIC_API_KEY`
2. Agent sends: `Authorization: Bearer sk-placeholder-ANTHROPIC_API_KEY`
3. Proxy substitutes: `Authorization: Bearer sk-ant-<real-value>` (Zone 1 only)
4. Zone 2 requests: `Authorization`, `Cookie`, `X-Api-Key`, `X-Auth-Token` headers are stripped

#### `[gate]` -- MCP tool approval

```toml
[gate]
enabled = true
timeout_secs = 30                    # auto-deny after 30s
max_calls_per_minute = 60            # rate limit
allowed_tools = ["Read", "Bash", "Grep", "Write"]  # tool allowlist

[[gate.auto_approve]]
action = "Read"                      # auto-approve all Read calls

[[gate.auto_approve]]
action = "Bash"
pattern = "cargo *"                  # auto-approve cargo commands

[[gate.auto_deny]]
action = "Bash"
pattern = "rm -rf *"                 # block dangerous commands
```

#### `[security]` -- isolation level

```toml
[security]
seccomp = true                       # enable seccomp filtering (default: true)
seccomp_profile = "denylist"         # "denylist" (default) or "allowlist"
seccomp_allow = ["ptrace"]           # extra syscalls to allow
seccomp_deny = ["socket"]            # extra syscalls to deny
network_namespace = false            # force all traffic through proxy
vm = false                           # run inside libkrun microVM
vm_vcpus = 2                         # vCPU count (1-16, only with vm=true)
vm_ram_mib = 512                     # RAM in MiB (only with vm=true)
drop_capabilities = [
    "CAP_NET_RAW",
    "CAP_SYS_PTRACE",
    "CAP_SYS_ADMIN",
    "CAP_MKNOD",
]
```

**Seccomp profiles:**

- **denylist** (default): Blocks ~40 known-dangerous syscalls (ptrace, mount, reboot,
  kernel module loading, etc.). Everything else is allowed. More compatible — new or
  uncommon syscalls work by default.
- **allowlist**: Allows only ~150 explicitly listed safe syscalls. Everything else returns
  EPERM. More restrictive — unknown syscalls are blocked.

Use `seccomp_allow` and `seccomp_deny` to customise without rebuilding:
- In **denylist** mode: `seccomp_allow` removes syscalls from the deny list;
  `seccomp_deny` adds syscalls to the deny list.
- In **allowlist** mode: `seccomp_allow` adds syscalls to the allow list;
  `seccomp_deny` removes syscalls from the allow list.

### Gate TUI and multiple sessions

When the gate is enabled, `insilo run` starts a **shared broker** on a Unix
socket (`.insilo-gate.sock`) in the workspace directory. The first instance
opens a TUI window automatically; subsequent `insilo run` sessions in the same
workspace reuse the existing broker.

All gate instances from all sessions send their tool call requests through the
broker, and all connected TUI clients see every pending request. This means:

- **One TUI window covers all sessions** — you don't need a separate TUI per
  `insilo run` instance.
- **Reconnection works** — if the TUI window is closed, open a new one with
  `insilo gate connect`. The new TUI immediately receives all pending requests.
- **Multiple TUIs are supported** — run `insilo gate connect` multiple times to
  open additional TUI windows. Approving a request in any TUI resolves it in all
  of them.

```bash
# Open a TUI for the current workspace
insilo gate connect

# Open a TUI for a specific workspace
insilo gate connect -w /path/to/project

# Suppress the automatic TUI window
insilo run --gate --no-gate-tui -- claude
```

Each gate process logs with its own PID. Use `--session <PID>` to filter logs
and stats for a specific gate invocation:

```bash
insilo gate log --session 12345
insilo gate stats --session 12345
insilo proxy log --session 12345
```

### Hot config reload (SIGUSR1)

You can update the proxy's network zones, path rules, blocked hosts, and
secrets **without restarting** the sandboxed agent. Edit your config file, then
send `SIGUSR1` to the insilo process:

```bash
# Edit the config while the agent is running
vim insilo.toml                          # or ~/.config/insilo/config.toml

# Reload — the agent keeps running
kill -USR1 $(cat /path/to/pidfile)
# or find the PID manually
kill -USR1 $(pgrep -f 'insilo run')
```

> **Why SIGUSR1 instead of SIGHUP?** SIGHUP means "terminal hangup" and
> propagates to child processes, which corrupts TUI applications like Claude
> Code. SIGUSR1 is a user-defined signal that only affects the insilo parent.

Reload confirmation is logged via tracing (no output goes to stderr, so it
won't corrupt the agent's TUI). To see it, enable logging:

```bash
INSILO_LOG=info insilo run --pid-file /tmp/insilo.pid -- claude

# In another terminal
kill -USR1 $(cat /tmp/insilo.pid)
# Log shows: INFO config reloaded (SIGUSR1) zone1_hosts=5 secrets=2
```

If the config file has errors, the reload is skipped and the previous config
stays active (visible at `INSILO_LOG=warn` or higher).

**What reloads:**

| Setting | Hot-reloadable? |
|---|---|
| `allow_hosts`, `blocked_hosts` | Yes |
| `zone2_enabled`, `zone2_allow_domains` | Yes |
| `zone1_path_rules` | Yes |
| `zone2_max_requests`, `zone2_max_bytes` | Yes |
| `[secrets]` | Yes |
| `read_only_paths`, `rw_paths` | No (Landlock is one-shot) |
| `seccomp_profile`, `seccomp_allow/deny` | No (seccomp is one-shot) |
| `[gate]` rules | No (restart required) |
| `workspace`, `timeout` | No (set at startup) |

**Using a PID file** makes reload easier — insilo writes its PID automatically:

```bash
insilo run --pid-file /tmp/insilo.pid -- claude

# In another terminal
kill -USR1 $(cat /tmp/insilo.pid)
```

**Typical workflow:** You're running an agent and an API call fails because a
host isn't in `allow_hosts`. Instead of killing the agent and restarting:

1. Check the proxy log: `insilo proxy log --blocked`
2. Add the missing host to `insilo.toml`
3. `kill -USR1 $(pgrep -f 'insilo run')`
4. Retry the operation in the agent — it works immediately

### Validating your config

```bash
insilo config validate              # check for errors and warnings
insilo config validate --json       # machine-readable (for CI)
insilo config explain               # human-readable security summary
insilo config show                  # print effective config (TOML)
insilo config diff                  # compare against defaults
insilo config check-host github.com # which zone does this host land in?
```

---

## Network Zones

Every outbound HTTP/HTTPS request is classified into one of three zones:

### Zone 1 -- Allowlisted APIs

- Hosts listed in `allow_hosts`
- Any HTTP method allowed
- Secrets injected into request headers
- Fully logged
- Can be restricted to specific paths with `zone1_path_rules`

### Zone 2 -- Public internet

- Any host not in Zone 1 or Zone 3
- **GET and HEAD only** (POST, PUT, DELETE are blocked)
- Auth headers stripped (`Authorization`, `Cookie`, `X-Api-Key`, `X-Auth-Token`)
- Response size capped (default 10 MB)
- Can be restricted to specific domains with `zone2_allow_domains`
- Can be rate-limited with `zone2_max_requests` and `zone2_max_bytes`
- Can be disabled entirely with `zone2_enabled = false`

### Zone 3 -- Blocked (internal/private)

Always blocked (HTTP 403). Includes:

- Loopback: `127.0.0.0/8`, `::1`
- RFC 1918 private: `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`
- CGNAT: `100.64.0.0/10`
- Link-local: `169.254.0.0/16` (includes cloud metadata endpoints like `169.254.169.254`)
- IPv6 link-local: `fe80::/10`, unique-local: `fc00::/7`
- Names: `localhost`, `*.localhost`, `*.local`, `*.internal`
- Any host in `blocked_hosts`

---

## CLI Reference

### `insilo run`

Run a command inside the sandbox.

```bash
insilo run -- claude                          # basic usage
insilo run --config insilo.toml -- claude       # explicit config
insilo run --workspace /path/to/project -- claude
insilo run --timeout 2h -- claude             # auto-terminate
insilo run --quiet -- claude                  # suppress banner
insilo run --dry-run -- claude                # show config, don't run
```

**Network overrides:**

```bash
insilo run --allow api.example.com -- claude          # add Zone 1 host
insilo run --deny evil.com -- claude                  # block a host
insilo run --zone1-path-rule api.example.com:/v1 -- claude
insilo run --zone2-allow docs.python.org -- claude    # restrict Zone 2
insilo run --zone2-max-requests 100 -- claude
insilo run --no-zone2 -- claude                       # disable Zone 2
```

**Secret and env overrides:**

```bash
insilo run --secret API_KEY=sk-abc123 -- claude       # inject secret
insilo run --env-file .env -- claude                  # load from .env file
insilo run --env MY_VAR=value -- claude               # set env var
insilo run --inherit-env LANG -- claude               # pass host env var
```

**Filesystem overrides:**

```bash
insilo run --read-only /extra/rodir -- claude            # extra read-only path
insilo run --write /extra/rwdir -- claude              # extra read-write path
```

**Security overrides:**

```bash
insilo run --gate -- claude                           # enable MCP gate
insilo run --no-gate -- claude                        # disable gate
insilo run --gate --no-gate-tui -- claude             # gate without auto TUI window
insilo run --network-namespace -- claude              # network namespace isolation
insilo run --vm -- claude                             # microVM isolation
insilo run --vm --vm-cpus 4 --vm-ram 1024 -- claude
insilo run --no-seccomp -- claude                     # disable (debugging only)
insilo run --no-landlock -- claude                    # disable (debugging only)
```

### `insilo log`

Unified log viewer that merges proxy and gate logs chronologically.

```bash
insilo log                     # all entries
insilo log --follow            # tail mode (like tail -f)
insilo log --blocked           # blocked requests only
insilo log --host api.example  # filter by host substring
insilo log --action bash       # filter by gate tool name
insilo log --stats             # session statistics
insilo log --timeline          # visual activity histogram
insilo log --source proxy      # proxy entries only
insilo log --source gate       # gate entries only
insilo log --json              # JSON output (for piping)
insilo log --since 5m          # last 5 minutes
insilo log --last 20           # last 20 entries
insilo log --count             # count matching entries
insilo log --session 12345     # filter by session PID
```

### `insilo proxy`

Proxy-specific log viewer and stats.

```bash
insilo proxy log               # proxy access log
insilo proxy log --zone 1      # Zone 1 entries
insilo proxy log --blocked     # blocked requests
insilo proxy log --status 5xx  # filter by HTTP status class
insilo proxy log --reason zone3  # filter by block reason
insilo proxy stats             # request counts, bytes, percentiles
insilo proxy stats --json      # machine-readable stats
insilo proxy stats --session 12345  # stats for a specific session
```

### `insilo gate`

Gate TUI management, log viewer, and stats.

```bash
insilo gate connect                   # open a TUI for the current workspace
insilo gate connect -w /path/to/proj  # open a TUI for a specific workspace
insilo gate log                       # gate audit log
insilo gate log --decision approved   # approved only
insilo gate log --decision auto       # auto-approved only
insilo gate log --action bash         # filter by tool name
insilo gate log --session 12345       # filter by gate process PID
insilo gate stats                     # approval rates, top tools
insilo gate stats --session 12345     # stats for a specific session
```

### Other commands

```bash
insilo init --preset claude    # create config from preset
insilo init --list             # list available presets
insilo config validate         # check config for issues
insilo config explain          # human-readable security summary
insilo config check-host HOST  # classify a host by zone
insilo doctor                  # check system requirements
insilo doctor --json           # machine-readable (for CI)
insilo clean                   # remove runtime files
insilo clean --dry-run         # show what would be removed
insilo completions bash        # shell completions
```

---

## Isolation Levels

insilo supports three levels of isolation, each adding stronger guarantees:

### Default -- Landlock + seccomp + proxy

- Filesystem restricted to workspace (Landlock)
- Dangerous syscalls blocked (seccomp-BPF)
- Network routed through proxy via `HTTP_PROXY` env var
- **Limitation**: processes can bypass `HTTP_PROXY` by opening raw TCP sockets

### Network Namespace

Enable: `security.network_namespace = true` or `--network-namespace`

- Child runs in a separate network namespace
- A veth pair connects it to the proxy
- nftables DNAT forces **all** traffic through the proxy
- Even processes that ignore `HTTP_PROXY` are captured
- **Requires**: `CAP_NET_ADMIN` on the `insilo` binary:
  ```bash
  sudo setcap cap_net_admin+ep $(which insilo)
  ```

### MicroVM

Enable: `security.vm = true` or `--vm` (requires `cargo install --features vm`)

- Runs inside a KVM-backed microVM via libkrun
- Separate kernel -- kernel exploits cannot compromise the host
- Hardware-level CPU, memory, and I/O isolation
- Workspace mounted via virtiofs
- Network via TSI (Transparent Socket Impersonation)
- Can be combined with network namespace isolation for defence-in-depth

---

## Environment Variables

### Host-side (read by insilo itself)

| Variable | Purpose |
|---|---|
| `INSILO_CONFIG` | Project config file path (fallback when no `--config` and no `insilo.toml` found) |
| `INSILO_GLOBAL_CONFIG` | Global config file path (overrides `~/.config/insilo/config.toml`) |
| `INSILO_LOG` | Tracing log level (e.g., `debug`, `info`, `insilo=trace`) |
| `NO_COLOR` | Disable colored output ([no-color.org](https://no-color.org)) |

### Sandbox-side (set for the child process)

| Variable | Value |
|---|---|
| `HTTP_PROXY` / `http_proxy` | `http://127.0.0.1:<port>` |
| `HTTPS_PROXY` / `https_proxy` | `http://127.0.0.1:<port>` |
| `SSL_CERT_FILE` | Path to ephemeral CA cert |
| `NODE_EXTRA_CA_CERTS` | Same (for Node.js) |
| `REQUESTS_CA_BUNDLE` | Same (for Python requests) |
| `<NAME>` | `sk-placeholder-<NAME>` (one per `[secrets]` entry) |

---

## Example Configs

### Minimal (no network)

```toml
[sandbox]
workspace = "."

[network]
zone2_enabled = false
```

### Claude Code with full protection

```toml
[sandbox]
workspace = "."
timeout = "4h"
inherit_env = ["LANG", "TERM"]

[network]
zone2_enabled = true
allow_hosts = ["api.anthropic.com"]
zone2_allow_domains = ["pypi.org", "docs.python.org", "crates.io"]
zone2_max_requests = 200

[[network.zone1_path_rules]]
host = "api.anthropic.com"
paths = ["/v1/messages", "/v1/models"]

[secrets]
ANTHROPIC_API_KEY = "$ANTHROPIC_API_KEY"

[gate]
enabled = true
timeout_secs = 30

[[gate.auto_approve]]
action = "Read"

[[gate.auto_deny]]
action = "Bash"
pattern = "rm -rf *"

[security]
seccomp = true
network_namespace = true
```

### Multi-provider

```toml
[sandbox]
workspace = "."

[network]
zone2_enabled = true
allow_hosts = [
    "api.anthropic.com",
    "api.openai.com",
    "api.tavily.com",
]
zone2_allow_domains = [
    "registry.npmjs.org",
    "pypi.org",
    "crates.io",
]

[secrets]
ANTHROPIC_API_KEY = "$ANTHROPIC_API_KEY"
OPENAI_API_KEY = "$OPENAI_API_KEY"
TAVILY_API_KEY = "$TAVILY_API_KEY"
```

See [`examples/`](../examples/) for more ready-to-use configs.

---

## Troubleshooting

### When the agent won't start

If your agent fails to start (or crashes immediately) inside the sandbox, the
problem is almost always one of the isolation layers blocking something the
agent needs. The fastest way to find the culprit is to **disable layers one at
a time** using `--no-*` flags until the agent starts, then fix the specific
layer that was blocking it.

#### Step 1: Disable everything to confirm it's sandbox-related

```bash
insilo run --no-seccomp --no-landlock --no-gate -- your-command
```

If this works, the agent itself is fine — one of the sandbox layers is the
problem. If this still fails, the issue is outside insilo (missing binary,
bad config, environment problem).

#### Step 2: Re-enable layers one at a time

Try each flag individually. The one that breaks things tells you which section
to focus on:

| Flag | What it disables | If removing this flag breaks things |
|---|---|---|
| `--no-landlock` | Filesystem isolation | A path the agent needs is not in the allowlist → see [Debugging Landlock](#debugging-landlock) |
| `--no-seccomp` | Syscall filtering | A syscall the agent needs is blocked → see [Debugging seccomp](#debugging-seccomp) |
| `--no-gate` | MCP tool approval | The gate server is misconfigured or `insilo-gate` is not installed → see [Debugging the gate](#debugging-the-gate) |
| `--no-zone2` | Public web access | Zone 2 traffic is causing hangs or errors → see [Debugging network/proxy](#debugging-networkproxy) |
| `--no-network-namespace` | Network namespace | Namespace setup is failing (missing `CAP_NET_ADMIN`) → see [Debugging network namespace](#debugging-network-namespace) |

```bash
# Try each one — whichever breaks it is your culprit
insilo run --no-landlock -- your-command
insilo run --no-seccomp -- your-command
insilo run --no-gate -- your-command
insilo run --no-zone2 -- your-command
insilo run --no-network-namespace -- your-command
```

If the agent only works when **two or more** flags are disabled, you have
issues in multiple layers — debug each one separately using the guides below.

#### Step 3: Use dry-run and verbose logging

These are useful regardless of which layer is the problem:

```bash
# Show the effective config without running anything
insilo run --dry-run -- your-command

# Enable verbose logging to see what insilo is doing
INSILO_LOG=debug insilo run -- your-command
```

---

### Debugging Landlock

**Symptoms:** "Permission denied", EACCES errors, agent can't read/write files
it needs, "command not found" for binaries in non-standard locations.

**Step 1: Confirm Landlock is the cause**

```bash
insilo run --no-landlock -- your-command
```

If this fixes it, Landlock is blocking a path the agent needs.

**Step 2: Find which paths are blocked**

Use `strace` to trace file access and look for permission errors:

```bash
strace -f -e trace=open,openat,access,stat,execve -o /tmp/strace.log \
  insilo run -- your-command

# Find blocked paths
grep "EACCES\|EPERM" /tmp/strace.log
```

**Step 3: Add the missing paths**

Use `--read-only` for read access or `--write` for read-write access:

```bash
insilo run --read-only /path/that/was/blocked -- your-command
```

Or add them permanently in `insilo.toml` (tilde expansion is supported):

```toml
[sandbox]
read_only_paths = ["~/.config/gcloud", "/opt/docs"]
rw_paths = ["/tmp/output"]
```

**Common paths agents need:**

| Path | Why |
|---|---|
| `~/.config/gcloud` | Google Cloud credentials (Vertex AI) |
| `~/.local/share` | Various app data, Claude Code state |
| `~/.npm`, `~/.cache` | Package manager caches |
| `~/.rustup`, `~/.cargo` | Rust toolchain |
| `~/.local/bin` | User-installed binaries (e.g. `claude`) |

**"command not found":** If the binary is in a non-standard location (e.g.
`~/.local/bin/claude`), insilo tries to detect this automatically. If it
doesn't, add the parent directory: `--read-only ~/.local/bin`.

**Landlock not supported:** Run `insilo doctor`. If Landlock shows "not
supported", your kernel is older than 5.13. insilo degrades gracefully but
filesystem isolation will not be active.

**Known limitation — file-level `rw_paths` and atomic writes:**

Landlock tracks **inodes**, not filenames. When you add a file (not a
directory) to `rw_paths`, Landlock grants access to the inode that exists at
startup. If the program does an atomic write (write to temp file → rename over
the original), the file gets a **new inode** that Landlock has no rule for —
subsequent opens fail with EACCES.

This commonly affects `~/.claude.json` (Claude Code uses atomic writes to this
file in `$HOME`). The fix is to set `CLAUDE_CONFIG_DIR` so Claude Code writes
its config into `~/.claude/` (a directory already in `rw_paths`) instead of
`$HOME`:

```toml
[sandbox]
rw_paths = ["~/.claude"]

[sandbox.env]
CLAUDE_CONFIG_DIR = "~/.claude"
```

Or via CLI: `insilo run --env CLAUDE_CONFIG_DIR=$HOME/.claude -- claude`

For other programs with the same issue, check if they support a similar env
var or config option to relocate their state files into a directory you
control. If not, the EACCES is usually non-fatal — most programs handle the
write failure gracefully.

---

### Debugging seccomp

**Symptoms:** Exit code 134 (SIGABRT), exit code 159 (SIGSYS), agent crashes
immediately after starting. Node.js-based tools (Claude Code, Codex CLI) are
most commonly affected because Node.js aborts on EPERM.

**Step 1: Confirm seccomp is the cause**

```bash
insilo run --no-seccomp -- your-command
```

If this fixes it, seccomp is blocking a syscall the agent needs.

**Step 2: Find which syscalls are blocked**

Use `strace` to trace the sandboxed process and look for EPERM errors:

```bash
strace -f -o /tmp/strace.log insilo run -- your-command

# Find all blocked syscalls
grep "EPERM" /tmp/strace.log | sed 's/.*<\.\.\. //' | sed 's/ .*//' | sort -u
```

**Step 3: Allow the missing syscalls**

Add them to your config without rebuilding:

```toml
[security]
seccomp_allow = ["ptrace", "personality"]  # add the syscall names here
```

Or via the CLI:

```bash
insilo run --no-seccomp -- your-command  # workaround until you update the config
```

**Step 4: Consider switching profiles**

If many syscalls are blocked, try the denylist profile (default) instead of
allowlist:

```toml
[security]
seccomp_profile = "denylist"   # blocks only known-dangerous syscalls
```

**Reporting:** If a commonly-needed syscall is missing from the default
allowlist, file an issue with the syscall name.

---

### Debugging the gate

**Symptoms:** Agent hangs waiting for approval, "insilo-gate not found",
`.mcp.json` errors, agent can't use any tools.

**Step 1: Confirm the gate is the cause**

```bash
insilo run --no-gate -- your-command
```

If this fixes it, the gate is the problem.

**Step 2: Check that `insilo-gate` is installed**

```bash
which insilo-gate
```

If not found, install it:

```bash
cargo install --path insilo-gate
```

**Step 3: Check gate configuration**

Common misconfigurations:

- `timeout_secs` too low — requests are auto-denied before you can respond
- `allowed_tools` too restrictive — the agent can't use tools it needs
- `auto_deny` rules too broad — blocking legitimate operations

```bash
# Review effective config
insilo config show

# Check for config warnings
insilo config validate
```

**Step 4: Review the gate audit log**

```bash
# See what was denied
insilo gate log --decision denied

# See stats
insilo gate stats
```

**Step 5: Check the TUI connection**

The gate TUI connects to a shared broker socket (`.insilo-gate.sock` in the
workspace). If the TUI window isn't showing requests:

```bash
# Check if the broker socket exists
ls -la .insilo-gate.sock

# Open a new TUI window
insilo gate connect

# Clean up stale runtime files if needed
insilo clean
```

---

### Debugging network/proxy

**Symptoms:** Agent starts but can't reach APIs, TLS certificate errors,
HTTP 403/429 responses, "connection refused".

**Step 1: Check which zone a host lands in**

```bash
insilo config check-host api.anthropic.com
insilo config check-host us-east5-aiplatform.googleapis.com
```

**Step 2: Review the proxy log**

```bash
# See all blocked requests
insilo proxy log --blocked

# Filter by host
insilo proxy log --host anthropic

# See stats
insilo proxy stats
```

**Step 3: Common fixes**

| Problem | Fix |
|---|---|
| API host not in Zone 1 | Add to `allow_hosts` in config or use `--allow host` |
| Zone 2 blocking GET requests | Check `zone2_allow_domains` or use `--zone2-allow domain` |
| POST/PUT/DELETE blocked on Zone 2 | Zone 2 only allows GET/HEAD — add the host to `allow_hosts` for full access |
| Rate limit hit | Check `zone2_max_requests` / `zone2_max_bytes`, or increase them |
| Zone 2 entirely disabled | Set `zone2_enabled = true` or remove `--no-zone2` |

**TLS certificate errors:** The sandboxed process needs to trust the ephemeral
CA. insilo sets `SSL_CERT_FILE`, `NODE_EXTRA_CA_CERTS`, and `REQUESTS_CA_BUNDLE`
automatically. If your tool uses a different env var, set it manually:

```bash
insilo run --env MY_CA_VAR=/tmp/insilo-ca-*.pem -- my-tool
```

---

### Debugging network namespace

**Symptoms:** "Operation not permitted" during sandbox setup, errors about
veth or nftables, agent fails before the command even runs.

**Step 1: Confirm the namespace is the cause**

```bash
insilo run --no-network-namespace -- your-command
```

**Step 2: Check capabilities**

Network namespace requires `CAP_NET_ADMIN`:

```bash
insilo doctor   # shows capability status

# Grant the capability
sudo setcap cap_net_admin+ep $(which insilo)
```

**Step 3: Verify with doctor**

```bash
insilo doctor
```

If network namespace shows "not supported" or "missing capability", the
capability was not set correctly or your kernel does not support unprivileged
user namespaces.

---

### Understanding exit codes

| Exit code | Signal | Common cause |
|---|---|---|
| 134 | SIGABRT | Seccomp blocking a syscall (Node.js aborts on EPERM) |
| 137 | SIGKILL | OOM killer, timeout, or `kill -9` |
| 139 | SIGSEGV | Segfault — unlikely to be sandbox-related |
| 143 | SIGTERM | Timeout expired or manual termination |
| 159 | SIGSYS | Seccomp with SIGSYS action (not default in insilo) |

Exit codes 128+N mean the process was killed by signal N. Use the table above
to identify the signal and its likely cause.

---

### Config validation

Run `insilo config validate` to catch common configuration mistakes:

```bash
insilo config validate              # human-readable
insilo config validate --json       # machine-readable (for CI)
insilo config explain               # plain-English security summary
insilo config diff                  # compare against defaults
```

Common warnings:
- Secret-like variable in `inherit_env` (use `[secrets]` instead)
- Host entries with URL schemes or ports (use plain hostnames)
- Duplicate entries in host lists
- Zone 2 settings present with `zone2_enabled = false`
