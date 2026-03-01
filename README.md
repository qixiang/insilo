# insilo — AI Agent Sandbox

A Linux sandbox for AI agent processes (Claude Code, OpenCode, etc.) built in
three independent defence layers:

| Layer | Mechanism | What it stops |
|---|---|---|
| **Compute** | Landlock + seccomp-BPF | Filesystem escapes, dangerous syscalls |
| **Network** | HTTP MITM proxy (three-zone) + DNS filter | Egress to private IPs, data exfiltration via auth headers |
| **Secrets** | Placeholder substitution | Real API keys never entering the sandbox |

The architecture is incremental. The current release uses Landlock +
seccomp for compute isolation and an in-process HTTP proxy for network control.
A future release will replace the process boundary with a libkrun microVM.

---

## Requirements

| Requirement | Minimum | Notes |
|---|---|---|
| OS | Linux | Landlock requires kernel ≥ 5.13; degrades gracefully on older kernels |
| Rust toolchain | 1.80 | `rustup` recommended |
| `/dev/kvm` | — | Not needed until microVM isolation |

No root required. `CLONE_NEWUSER` is unprivileged on all modern distros.

---

## Building

```bash
git clone <repo>
cd insilo

# debug build
cargo build

# release build (recommended for actual use)
cargo build --release

# the binary ends up at:
# target/debug/insilo    (debug)
# target/release/insilo  (release)
```

You can also install it to `~/.cargo/bin`:

```bash
cargo install --path insilo
```

---

## Testing

```bash
# run the full test suite (51 tests, ~1 s)
cargo test

# run only the proxy/DNS tests
cargo test -p insilo-proxy

# run only the sandbox (Landlock/seccomp/namespace) tests
cargo test -p insilo-sandbox

# run with verbose output
cargo test -- --nocapture
```

### What the tests cover

| Crate | Tests |
|---|---|
| `insilo` | CLI argument parsing, config round-trip, unknown-field rejection, secret key round-trip |
| `insilo-sandbox` | Landlock apply (subprocess), write-blocked outside workspace, seccomp BPF compiles, ptrace blocked, namespace sync pipe, uid-map format, user+net namespace enter |
| `insilo-proxy` | Zone classification (all RFC-1918 ranges, link-local, loopback, IPv6, FQDN suffix), CA generation, per-domain cert cache, TLS server/client config, secret substitution (Zone 1 inject, Zone 2/3 strip), DNS allow/deny/NXDOMAIN, proxy Zone 3 block (403), Zone 2 non-GET block (405), `serve_on_listener` integration |

---

## Running

### Basic usage

```bash
insilo run -- <command> [args...]
```

The `--` separates insilo flags from the sandboxed command.

### Examples

**Run a shell inside the sandbox:**

```bash
insilo run -- bash
```

Inside that shell, `HTTP_PROXY` is set to the insilo proxy. Any HTTP(S) request
goes through zone enforcement. `SSL_CERT_FILE` is set to the ephemeral CA so
`curl` and other tools verify TLS correctly.

**Run Claude Code inside the sandbox:**

```bash
insilo run -- claude
```

**Run with a custom config file:**

```bash
insilo run --config /path/to/insilo.toml -- claude
```

**Print the effective configuration:**

```bash
insilo config show
insilo config show --config /path/to/insilo.toml
```

**Enable debug logging:**

```bash
INSILO_LOG=debug insilo run -- bash
INSILO_LOG=info  insilo run -- curl https://api.anthropic.com/v1/models
```

`INSILO_LOG` accepts standard `tracing` filter syntax:
`error`, `warn`, `info`, `debug`, `trace`, or per-module filters like
`insilo_proxy=debug,insilo_sandbox=info`.

---

## Configuration

By default insilo looks for `insilo.toml` in the current directory. If not found,
built-in defaults are used. Pass `--config <path>` to override.

**Full annotated config:**

```toml
[sandbox]
# The directory the agent gets read-write access to.
# Everything else is read-only (/usr, /lib, /etc, /proc, /dev, /tmp, /run)
# or completely inaccessible.
workspace = "."

[network]
# Allow Zone 2 (public web, GET/HEAD only) traffic.
# Set to false to restrict to Zone 1 (allowlisted hosts) only.
zone2_enabled = true

# Zone 1 hosts: full access, all HTTP methods, secret injection.
# Everything not listed here and not private/loopback goes to Zone 2.
allow_hosts = [
    "api.anthropic.com",
    "api.openai.com",
    "api.tavily.com",
    "api.search.brave.com",
    "registry.npmjs.org",
    "pypi.org",
    "files.pythonhosted.org",
    "crates.io",
    "static.crates.io",
    "api.github.com",
    "raw.githubusercontent.com",
]

[secrets]
# Real values stay here; the agent receives placeholders.
# Example: the agent's environment will contain
#   ANTHROPIC_API_KEY=sk-placeholder-ANTHROPIC_API_KEY
# The proxy substitutes the real value only in Zone 1 Authorization headers.
ANTHROPIC_API_KEY = "sk-ant-..."
OPENAI_API_KEY    = "sk-..."
TAVILY_API_KEY    = "tvly-..."

[security]
# Apply a seccomp-BPF allowlist (~130 safe syscalls).
# ptrace, process_vm_readv, kexec_load, init_module, mount, etc. are blocked.
seccomp = true

# Enable network namespace isolation.
# When true, the child runs in CLONE_NEWUSER | CLONE_NEWNET.  A veth pair
# bridges it to the proxy, and nftables DNAT forces ALL outbound traffic
# through the proxy — even processes that ignore HTTP_PROXY.
#
# Requires CAP_NET_ADMIN in the host network namespace.
# Grant it without running as root:
#   sudo setcap cap_net_admin+ep target/release/insilo
network_namespace = false

# Capabilities to drop (informational — capability dropping is done via
# the user namespace with network namespace isolation; listed here for documentation).
drop_capabilities = [
    "CAP_NET_RAW",
    "CAP_SYS_PTRACE",
    "CAP_SYS_ADMIN",
    "CAP_MKNOD",
]
```

---

## Network zones explained

Every outbound request is classified into one of three zones:

```
Zone 1  allow_hosts list         → any method, real secrets injected, all logged
Zone 2  public internet          → GET / HEAD only, Authorization/Cookie stripped, 10 MB cap
Zone 3  private / internal IPs   → always blocked (403)
```

**Zone 3 ranges** (always blocked regardless of config):
- Loopback: `127.0.0.0/8`, `::1`
- RFC-1918: `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`
- Link-local / APIPA: `169.254.0.0/16` (includes AWS metadata endpoint)
- IPv6 link-local: `fe80::/10`
- IPv6 unique-local: `fc00::/7`
- Names: `localhost`, `*.local`, `*.internal`

**Verifying zone enforcement manually:**

```bash
# Zone 3 — should get 403
INSILO_LOG=warn insilo run -- curl -v http://10.0.0.1/

# Zone 2 — POST should get 405; GET should be attempted
INSILO_LOG=warn insilo run -- curl -v -X POST http://example.com/
INSILO_LOG=warn insilo run -- curl -v http://example.com/

# Zone 1 — full access (requires allow_hosts in config)
INSILO_LOG=info insilo run --config insilo.toml -- curl -v https://api.anthropic.com/v1/models
```

---

## Secret substitution

Add secrets to `[secrets]` in your config. The agent's environment will contain
`NAME=sk-placeholder-NAME` instead of the real value. The proxy replaces the
placeholder with the real secret only in `Authorization` and `X-Api-Key` headers
sent to Zone 1 hosts.

```
Agent env:   ANTHROPIC_API_KEY=sk-placeholder-ANTHROPIC_API_KEY
Agent sends: Authorization: Bearer sk-placeholder-ANTHROPIC_API_KEY
Proxy sends: Authorization: Bearer sk-ant-<real value>   (to api.anthropic.com only)
```

Zone 2 requests always have `Authorization`, `Cookie`, and `X-Api-Key` headers
stripped before forwarding — even if the agent tries to send a real secret.

---

## Filesystem isolation

Landlock restricts the agent to:

| Path | Access |
|---|---|
| `workspace` (configured) | Read + write |
| `/usr`, `/lib`, `/lib64` | Read-only (+ execute) |
| `/etc`, `/proc`, `/dev`, `/tmp`, `/run` | Read-only |
| Everything else | Blocked (EACCES) |

On kernels without Landlock support (< 5.13), insilo logs a warning and continues
without filesystem restriction.

---

## Syscall allowlist (seccomp)

When `security.seccomp = true`, a BPF filter is installed before exec. The
allowlist covers ~130 syscalls needed by typical development tools. Blocked
syscalls return `EPERM` (so the process sees an error rather than crashing with
`SIGSYS`).

Explicitly blocked regardless of allowlist:
`ptrace`, `process_vm_readv`, `process_vm_writev`, `kexec_load`,
`kexec_file_load`, `init_module`, `finit_module`, `delete_module`,
`mount`, `umount2`, `pivot_root`, `chroot`

---

## Environment variables set on the sandboxed process

| Variable | Value | Purpose |
|---|---|---|
| `HTTP_PROXY` | `http://127.0.0.1:<port>` | Proxy for plain HTTP |
| `HTTPS_PROXY` | `http://127.0.0.1:<port>` | Proxy for HTTPS (CONNECT tunnel) |
| `http_proxy` | same | Lowercase alias (many tools prefer this) |
| `https_proxy` | same | Lowercase alias |
| `SSL_CERT_FILE` | `/tmp/insilo-ca-*.pem` | Ephemeral CA cert for curl, OpenSSL |
| `NODE_EXTRA_CA_CERTS` | same path | Node.js CA trust |
| `REQUESTS_CA_BUNDLE` | same path | Python `requests` CA trust |
| `<NAME>` | `sk-placeholder-<NAME>` | One per `[secrets]` entry |

The CA cert file is deleted automatically when the sandboxed process exits.

---

## Architecture overview

```
┌─────────────────────────────────────────────────┐
│  insilo (parent process)                        │
│                                                 │
│  1. Generate ephemeral CA                       │
│  2. Build SecretVault                           │
│  3. Bind proxy :TCP + DNS :UDP  ◄── ports known │
│  4. fork() ──────────────────────────────────►  │
│                                          child  │
│  5. Start tokio runtime              pre_exec:  │
│  6. Serve HTTP proxy (three-zone)     Landlock  │
│  7. Serve DNS filter                   seccomp  │
│  8. Wait for child exit                 exec()  │
│                                                 │
└─────────────────────────────────────────────────┘

HTTP proxy zones:
  Zone 1  ──► allow_hosts ──► any method + secret injection + logging
  Zone 2  ──► public web  ──► GET/HEAD only + strip auth + 10 MB cap
  Zone 3  ──► private IPs ──► 403 Forbidden
```

**Fork safety:** The tokio runtime is started in the parent *after* `fork()`.
The child is single-threaded at the point Landlock and seccomp are applied
(inside `pre_exec`), which is the safe window for both.

---

## Project structure

```
insilo/
├── Cargo.toml               workspace root
├── data/
│   └── config.toml          default config (embedded at compile time)
│
├── insilo/                    binary crate
│   └── src/
│       ├── main.rs          init_tracing(), parse CLI, dispatch
│       ├── cli.rs           Cli, Command, RunArgs
│       ├── config.rs        Config, SandboxSection, NetworkSection, SecuritySection
│       └── commands/
│           ├── run.rs       `insilo run` — wires everything together
│           └── config.rs    `insilo config show`
│
├── insilo-sandbox/            compute isolation library
│   └── src/
│       ├── landlock.rs      LandlockConfig, apply()
│       ├── seccomp.rs       SeccompConfig, apply()
│       └── namespace.rs     SyncPipe, enter_user_net_ns(), write_uid_gid_maps()
│
└── insilo-proxy/              network control library
    └── src/
        ├── zone.rs          Zone, ZoneClassifier
        ├── proxy.rs         HTTP proxy (three-zone enforcement)
        ├── ca.rs            CaConfig, ephemeral CA + per-domain cert cache
        ├── mitm.rs          TLS MITM helpers (server/client TLS configs)
        ├── secret.rs        SecretVault, placeholder substitution
        └── dns.rs           DnsFilter, NXDOMAIN for blocked domains
```

---

## Network Namespace Isolation

Enable with `security.network_namespace = true` in your config (or pass `--config`).

When enabled, the flow becomes:

```
Child pre_exec:
  1. CLONE_NEWUSER | CLONE_NEWNET   → isolated network stack, child is root in ns
  2. sync_wait()                    → block until parent finishes veth setup

Parent (post-fork, pre-tokio):
  3. write_uid_gid_maps(child_pid)  → child becomes UID 0 inside its namespace
  4. ip link add insilo-h-XXXX type veth peer name insilo-s-XXXX
  5. ip link set insilo-s-XXXX netns <child_pid>
  6. ip link set insilo-h-XXXX up; ip addr add 10.9.0.1/30 dev insilo-h-XXXX
  7. sync_signal()                  → unblock child

Child (after sync_wait returns):
  8. ip link set lo up; ip link set insilo-s-XXXX up
  9. ip addr add 10.9.0.2/30 dev insilo-s-XXXX
 10. ip route add default via 10.9.0.1
 11. nft: DNAT all TCP → 10.9.0.1:PROXY_PORT
         DNAT UDP/53  → 10.9.0.1:DNS_PORT
 12. Landlock → seccomp → exec()
```

All outbound traffic is now forced through the proxy regardless of whether the
agent respects `HTTP_PROXY`.

**Privilege requirement:** `ip link set ... netns <pid>` requires `CAP_NET_ADMIN`
in the host network namespace.  Grant it without running as root:

```bash
sudo setcap cap_net_admin+ep target/release/insilo
```

If the veth setup fails (e.g. missing capability or `iproute2`/`nftables` not
installed), insilo logs a warning and the child fails to configure its network,
exiting with a non-zero code.  Set `network_namespace = false` to fall back to
proxy-only behaviour.

---

## Limitations

### Default (network_namespace = false)

- **Proxy bypass possible:** An agent that ignores `HTTP_PROXY` (e.g. opens raw
  TCP sockets directly) can bypass zone enforcement.  Enable network namespace isolation to close
  this gap.

- **DNS filtering is advisory:** Without `CLONE_NEWNET` + nftables, a process can
  query any DNS server directly.  Enable network namespace isolation to enforce it.

### Default + network namespace

- **CONNECT tunnels are opaque:** HTTPS traffic via CONNECT is tunnelled without
  TLS interception. Secret injection does not work for HTTPS Zone 1 requests yet.
  The TLS MITM infrastructure (`ca.rs`, `mitm.rs`) is implemented and ready to
  be wired in (microVM isolation).

- **No VM boundary:** Landlock and seccomp share the host kernel. A kernel
  exploit bypasses both. microVM isolation adds a libkrun microVM for full kernel
  isolation.

---

## Roadmap

| Milestone | Status | Description |
|---|---|---|
| Sandbox | **Done** | Landlock + seccomp + HTTP proxy (three-zone) + DNS filter + secret substitution |
| Network namespace | **Done** | `CLONE_NEWUSER\|CLONE_NEWNET` + veth + nftables DNAT (force all traffic through proxy) |
| MCP gate | Planned | libkrun microVM; TLS MITM on CONNECT; MCP gate TUI; warm VM pool snapshots |
