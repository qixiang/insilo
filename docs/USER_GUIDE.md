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
```

#### `[network]` -- zone configuration

```toml
[network]
zone2_enabled = true                 # allow GET-only public web access
allow_hosts = [                      # Zone 1: full access + secret injection
    "api.anthropic.com",
    "api.openai.com",
]
blocked_hosts = ["evil.example.com"] # explicitly blocked
zone2_allow_domains = [              # restrict Zone 2 to these domains only
    "pypi.org",
    "docs.python.org",
]
zone2_max_requests = 200             # per-session request limit for Zone 2
zone2_max_bytes = 52428800           # 50 MB per-session byte limit for Zone 2
```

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
```

### `insilo gate`

Gate-specific log viewer and stats.

```bash
insilo gate log                       # gate audit log
insilo gate log --decision approved   # approved only
insilo gate log --decision auto       # auto-approved only
insilo gate log --action bash         # filter by tool name
insilo gate stats                     # approval rates, top tools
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

### General debugging strategy

When the sandboxed command fails, isolate which layer is causing the problem by
disabling them one at a time:

```bash
# 1. Disable seccomp — if this fixes it, a syscall is missing from the allowlist
insilo run --no-seccomp -- your-command

# 2. Disable Landlock — if this fixes it, a filesystem path is not allowed
insilo run --no-landlock -- your-command

# 3. Disable both — if this fixes it but neither alone does, it's a combination
insilo run --no-seccomp --no-landlock -- your-command
```

### Debugging seccomp (exit code 134 / SIGABRT)

Exit code 134 (SIGABRT) or 159 (SIGSYS) often means seccomp is blocking a
syscall the program needs. The seccomp filter returns EPERM for blocked calls,
which some runtimes (e.g. Node.js) respond to by aborting.

**Step 1: Confirm seccomp is the cause**

```bash
insilo run --no-seccomp -- your-command
```

If this works, seccomp is the problem.

**Step 2: Find which syscalls are blocked**

Use `strace` to trace the sandboxed process and look for EPERM errors:

```bash
strace -f -o /tmp/strace.log insilo run -- your-command

# Find all blocked syscalls
grep "EPERM" /tmp/strace.log | sed 's/.*<\.\.\. //' | sed 's/ .*//' | sort -u
```

This shows the exact syscall names that need to be added to the allowlist in
`insilo-sandbox/src/seccomp.rs`.

**Step 3: Report or fix**

File an issue with the list of missing syscalls, or add them to the `allowed`
array in `seccomp.rs` and rebuild.

### Debugging Landlock (Permission denied / EACCES)

If the sandboxed command fails with "Permission denied" when accessing files,
Landlock is blocking access to a path outside the allowed set.

**Step 1: Confirm Landlock is the cause**

```bash
insilo run --no-landlock -- your-command
```

**Step 2: Find which paths are blocked**

```bash
strace -f -e trace=open,openat,access,stat,execve -o /tmp/strace.log \
  insilo run -- your-command

# Find blocked paths
grep "EACCES\|EPERM" /tmp/strace.log
```

**Step 3: Add the paths**

Use `--read-only` for read access or `--write` for read-write access:

```bash
insilo run --read-only /path/that/was/blocked -- your-command
```

Or add them permanently in `insilo.toml`:

```toml
[sandbox]
read_only_paths = ["/path/that/was/blocked"]
rw_paths = ["/another/path"]
```

### "command not found" when running `insilo run -- claude`

The sandboxed process cannot find the command. Check:
- Is `claude` installed? (`which claude` on the host)
- The sandbox restricts `PATH` to standard locations. If the binary is in an
  unusual location, add its parent directory with `--read-only /path/to/dir`.

### Landlock not supported

```
insilo doctor
```

If Landlock shows "not supported", your kernel is older than 5.13. insilo degrades
gracefully but filesystem isolation will not be active. Consider upgrading your
kernel or using `--vm` for VM-level isolation.

### Network namespace requires CAP_NET_ADMIN

```bash
sudo setcap cap_net_admin+ep $(which insilo)
```

Run `insilo doctor` to verify the capability is set.

### TLS certificate errors

The sandboxed process needs to trust the ephemeral CA. insilo sets `SSL_CERT_FILE`,
`NODE_EXTRA_CA_CERTS`, and `REQUESTS_CA_BUNDLE` automatically. If your tool uses
a different env var, set it manually:

```bash
insilo run --env MY_CA_VAR=/tmp/insilo-ca-*.pem -- my-tool
```

### Zone 2 requests being blocked

If public web requests fail, check:
1. Is `zone2_enabled = true`?
2. If `zone2_allow_domains` is set, is the domain listed?
3. Is it a POST/PUT/DELETE? Zone 2 only allows GET and HEAD.
4. Has the rate limit been hit? Check `insilo proxy stats`.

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

### Debugging proxy/network issues

If the command starts but can't reach APIs:

```bash
# Check which zone a host lands in
insilo config check-host api.example.com

# Review the proxy log after a session
insilo proxy log --blocked

# Enable verbose logging
INSILO_LOG=debug insilo run -- your-command
```

### Config validation warnings

Run `insilo config validate` to see all warnings. Common ones:
- Secret-like variable in `inherit_env` (use `[secrets]` instead)
- Host entries with URL schemes or ports (use plain hostnames)
- Duplicate entries in host lists
- Zone 2 settings with `zone2_enabled = false`
