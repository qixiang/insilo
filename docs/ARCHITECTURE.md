# insilo Architecture

This document explains the internal architecture, data flow, and key design
decisions in insilo.

---

## Overview

insilo is a process wrapper. It starts an HTTP proxy and DNS filter, then `fork()`s
and `exec()`s the user's command with filesystem and syscall restrictions applied.
All network traffic from the sandboxed process is routed through the proxy, which
enforces a three-zone security model.

```
┌─────────────────────────────────────────────────────┐
│  insilo (parent process)                            │
│                                                     │
│  1. Generate ephemeral CA                           │
│  2. Build SecretVault                               │
│  3. Bind proxy :TCP + DNS :UDP                      │
│  4. fork() ──────────────────────────────────────►  │
│                                              child  │
│  5. Start tokio runtime                  pre_exec:  │
│  6. Serve HTTP proxy (three-zone)         Landlock  │
│  7. Serve DNS filter                       seccomp  │
│  8. Wait for child exit                     exec()  │
│                                                     │
└─────────────────────────────────────────────────────┘
```

---

## Execution Flow

### Default (Landlock + seccomp + proxy)

```
main()                          [single-threaded]
├── Config::load()              parse insilo.toml (or defaults)
├── CaConfig::generate()        ephemeral self-signed CA (rcgen)
├── SecretVault::from_config()  placeholder → real-value map
├── TcpListener::bind(:0)      proxy socket (OS-assigned port)
├── UdpSocket::bind(:0)        DNS socket (OS-assigned port)
├── Command::new(cmd)
│   └── .pre_exec(|| {         [after fork, before exec, single-threaded]
│       apply_landlock()        filesystem restrictions
│       apply_seccomp()         syscall allowlist
│   })
│   └── .spawn()               fork() happens here
│
├── [parent] tokio::Runtime::new()
│   ├── proxy::serve()         HTTP/HTTPS proxy (three-zone)
│   ├── dns::serve()           DNS filter (NXDOMAIN for unlisted)
│   ├── SIGTERM forwarding     parent → child
│   └── timeout watchdog       if configured
│
└── wait for child exit        exit with child's code
```

**Why fork before tokio?** The `pre_exec` hook runs after `fork()` but before
`exec()`, in a single-threaded context. If tokio were already running, `fork()`
would create a child with stale thread state and locked mutexes. By starting tokio
only in the parent after `spawn()`, this is avoided entirely.

### Network Namespace

Same as the default, with additions:

```
pre_exec:
  unshare(CLONE_NEWUSER | CLONE_NEWNET)   unprivileged namespace creation
  configure loopback (ip link set lo up)
  wait for parent READY signal via pipe

parent (after fork):
  write /proc/{child}/uid_map             map UID 0 → host UID
  write /proc/{child}/gid_map             map GID 0 → host GID
  create veth pair (insilo-h-*, insilo-c-*)
  move child veth into child namespace
  configure IP addresses (10.9.0.1/30, 10.9.0.2/30)
  add nftables DNAT rules                force all traffic → proxy
  add ip rule for sandbox subnet          VPN-safe routing
  send READY signal via pipe
  start proxy + DNS (same as default mode)
```

All traffic from the child namespace is DNAT'd to the proxy, regardless of
whether the child process honors `HTTP_PROXY`.

### MicroVM

Same parent-side setup as above, but instead of `exec()`:

```
pre_exec:
  krun_start_enter()    replaces process with KVM microVM
                        guest runs the sandboxed command
                        workspace mounted via virtiofs
                        network via TSI (socket interception → host proxy)
```

When combined with network namespace isolation, the VMM process itself runs in a network namespace.

---

## Crate Architecture

```
┌────────────┐     ┌────────────────┐     ┌──────────────┐
│   insilo   │────►│ insilo-sandbox │     │ insilo-gate  │
│   (CLI)    │────►│   (compute)    │     │  (MCP TUI)   │
│            │────►│                │     │              │
│            │     └────────────────┘     └──────────────┘
│            │
│            │     ┌────────────────┐
│            │────►│  insilo-proxy  │
│            │     │   (network)    │
│            │     └────────────────┘
└────────────┘
```

### `insilo` (binary)

The CLI entry point. Responsibilities:
- Parse CLI args (clap derive)
- Load and merge config (TOML + CLI overrides)
- Orchestrate the run sequence (fork, proxy, wait)
- Provide management commands (log, stats, config, doctor, clean)

### `insilo-sandbox` (library, synchronous)

Compute isolation primitives. All functions are synchronous and safe to call
in `pre_exec` (single-threaded, after fork).

| Module | Purpose |
|---|---|
| `landlock.rs` | Filesystem access control (workspace rw, system paths ro) |
| `seccomp.rs` | Syscall filtering (BPF denylist/allowlist, deny with EPERM) |
| `caps.rs` | Linux capability types (`CapHeader`, `CapData`, `capget`, `capset`) |
| `namespace.rs` | User + network namespace creation, uid/gid mapping, sync pipe |
| `netns.rs` | veth pair setup, nftables DNAT, IP routing rules |
| `vm.rs` | libkrun microVM setup (feature-gated behind `--features vm`) |

### `insilo-proxy` (library, async)

Network control. Uses tokio for async I/O.

| Module | Purpose |
|---|---|
| `zone.rs` | `ZoneClassifier`: maps (host, IP) → Zone 1/2/3 |
| `proxy.rs` | HTTP proxy server, zone enforcement, request/response handling |
| `mitm.rs` | TLS MITM for CONNECT requests (intercept HTTPS) |
| `ca.rs` | Ephemeral CA generation, per-domain cert cache (DashMap) |
| `secret.rs` | `SecretVault`: placeholder substitution, leak detection |
| `dns.rs` | DNS filter: allow/forward or NXDOMAIN |
| `access_log.rs` | JSONL access log (thread-safe append) |

### `insilo-gate` (binary)

MCP JSON-RPC server for human-in-the-loop tool approval. When the gate is
enabled, `insilo run` writes a `.mcp.json` to the workspace so Claude Code
auto-loads it. The gate binary:
- Receives tool call requests via stdin/stdout (MCP protocol)
- Checks auto-approve/auto-deny rules
- Checks rate limits and tool allowlist
- Falls through to TUI for human approval (via broker or direct)

### `broker.rs` (in the `insilo` crate)

Shared multiplexer for gate and TUI connections within a workspace. All gate
instances and TUI clients connect to a single Unix socket
(`<workspace>/.insilo-gate.sock`). The broker:

```
              .insilo-gate.sock
                    │
         ┌──────── ▼ ────────┐
         │      Broker       │
         │                   │
    gate ──► request    ────►── TUI₁
    gate ──► request    ────►── TUI₂
         │                   │
    gate ◄── decision  ◄────── TUI (any)
         │                   │
         └───────────────────┘
```

- Connections self-identify via hello: `{"hello":"gate"}` or `{"hello":"tui"}`
- Gate → broker: `{"op":"request","id":<local>,...}` — broker assigns a global
  ID and broadcasts `{"op":"pending",...}` to all TUIs
- TUI → broker: `{"op":"decision","id":<global>,"approved":bool}` — broker maps
  back to the originating gate's local ID and forwards the decision
- New TUI connections immediately receive all currently pending requests
- When a gate disconnects, its pending requests are resolved (removed from TUIs)
- When a TUI disconnects, requests stay queued for the next TUI
- First `insilo run` starts the broker; subsequent instances detect it and reuse

---

## Three-Zone Network Model

```
                ┌──────────────────────────┐
                │    ZoneClassifier        │
Request ───────►│                          │
                │  1. Is host blocked?     │──► Zone 3 (403)
                │  2. Is IP private/local? │──► Zone 3 (403)
                │  3. Is host allowlisted? │──► Zone 1 (full access)
                │  4. Is Zone 2 enabled?   │──► Zone 2 (GET only)
                │  5. Otherwise            │──► Zone 3 (403)
                └──────────────────────────┘
```

### Zone 1 processing

1. Check `zone1_path_rules` (if configured, reject non-matching paths)
2. Substitute secret placeholders in headers (`SecretVault::inject_into_request`)
3. Forward request to upstream
4. Audit response for secret leaks (Zone 1 leak detection)
5. Log request details

### Zone 2 processing

1. Reject non-GET/HEAD methods (403)
2. Check domain allowlist (if `zone2_allow_domains` is set)
3. Check rate limits (`zone2_max_requests`, `zone2_max_bytes`)
4. Strip auth headers (`Authorization`, `Cookie`, `X-Api-Key`, `X-Auth-Token`)
5. Strip hop-by-hop headers
6. Forward request, cap response body
7. Log request details

### Zone 3 processing

1. Return 403 immediately
2. Log the blocked attempt with reason

---

## Secret Substitution

```
Host env:  ANTHROPIC_API_KEY=sk-ant-real-key-here
           ↓
Config:    [secrets]
           ANTHROPIC_API_KEY = "$ANTHROPIC_API_KEY"
           ↓
Sandbox:   ANTHROPIC_API_KEY=sk-placeholder-ANTHROPIC_API_KEY
           ↓
Agent sends: Authorization: Bearer sk-placeholder-ANTHROPIC_API_KEY
           ↓
Proxy (Zone 1): Authorization: Bearer sk-ant-real-key-here    ← substituted
Proxy (Zone 2): Authorization header stripped entirely
```

The `SecretVault` scans all header values for placeholder strings and replaces
them. It also performs leak detection: scanning Zone 1 responses for real secret
values that might be echoed back.

---

## TLS MITM

For HTTPS requests (HTTP CONNECT method):

1. Client sends `CONNECT api.anthropic.com:443`
2. Proxy responds `200 Connection Established`
3. Proxy generates a leaf certificate for `api.anthropic.com`, signed by the
   ephemeral CA (cached in `DashMap<String, CertifiedKey>`)
4. Proxy accepts TLS from client using the leaf cert
5. Proxy opens TLS to upstream using the real certificate
6. Plaintext is now visible to the proxy for zone enforcement and secret
   substitution
7. The sandboxed process trusts the ephemeral CA via `SSL_CERT_FILE`

---

## DNS Filter

```
Sandbox process
  ↓ DNS query (UDP)
DNS filter (insilo-proxy/dns.rs)
  ├── Domain in allow_hosts? ──► Forward to upstream resolver (1.1.1.1)
  ├── zone2_enabled + public? ──► Forward to upstream resolver
  └── Otherwise ──────────────► NXDOMAIN
```

With network namespace isolation, nftables redirects all UDP port 53 traffic to the DNS filter,
preventing the sandboxed process from using external DNS servers.

---

## Config System

### Loading order

1. Embedded defaults (`data/config.toml` via `include_str!`)
2. Config file (auto-discovered or `--config`)
3. CLI overrides (`--allow`, `--deny`, `--secret`, etc.)

Each layer overrides the previous. CLI flags are merged (e.g., `--allow` appends
to `allow_hosts`, doesn't replace).

### Auto-discovery

`find_config()` walks up from the current directory looking for `insilo.toml`:

```
/home/user/project/subdir/    ← start here
/home/user/project/insilo.toml  ← found! use this
```

Falls back to `$INSILO_CONFIG` env var, then built-in defaults.

### Validation

`collect_issues()` in `insilo/src/commands/config.rs` runs ~80 validation checks:
- Host format validation (no URLs, no ports, no paths)
- Duplicate detection (case-insensitive)
- Subdomain redundancy (e.g., `api.anthropic.com` covered by `anthropic.com`)
- Cross-section consistency (e.g., `inherit_env` vs `[secrets]` conflicts)
- Prerequisite checks (e.g., `network_namespace` needs `CAP_NET_ADMIN`)
- Security warnings (e.g., broad workspace, disabled seccomp)

---

## Signal Handling

```
Terminal
  ↓ Ctrl+C (SIGINT)
Parent process
  ├── Ignores SIGINT (keeps proxy running for clean shutdown)
  ├── Child process receives SIGINT from terminal
  ├── Child exits (or is killed)
  └── Parent collects exit status, runs cleanup, exits

External signal
  ↓ SIGTERM
Parent process
  ├── Forwards SIGTERM to child
  ├── Child exits
  └── Parent collects exit status (128 + 15 = 143), runs cleanup
```

Exit codes follow the Unix 128+signal convention: SIGTERM = 143, SIGINT = 130.

---

## Access Logging

Both the proxy and gate write JSONL access logs:

### Proxy log format

```json
{"ts":1709913600.123,"pid":12345,"method":"POST","host":"api.anthropic.com","path":"/v1/messages","status":200,"zone":1,"bytes":4096,"duration_ms":234}
```

### Gate log format

```json
{"ts":1709913600.456,"pid":67890,"action":"Bash","details":"cargo test","decision":"approved","wait_ms":0}
```

Both formats include a `pid` field: the proxy logs the `insilo run` process PID,
and the gate logs its own process PID. Use `--session <PID>` to filter entries
by session.

The unified `insilo log` command merges both logs chronologically, with colored
output and filtering by zone, host, action, decision, time range, etc.

---

## Design Decisions

### Why not containers (Docker, Podman)?

Containers share the host kernel. A kernel exploit bypasses all namespace
isolation. insilo's microVM mode provides a separate kernel via KVM for
stronger isolation. The default and network namespace modes use the same kernel-level primitives as
containers (namespaces, seccomp, Landlock) but are lighter weight.

### Why an HTTP proxy instead of eBPF/netfilter?

The proxy can inspect and modify request/response content (secret substitution,
auth header stripping, path-level rules, response body capping). Packet-level
filtering can only see headers and would require kernel-level TLS termination
for HTTPS inspection.

### Why placeholder secrets?

If real API keys were passed as env vars, a prompt-injected agent could read
them and exfiltrate via any network channel. With placeholders, the agent can
only use keys through the proxy, which enforces Zone 1 restrictions.

### Why fork() + pre_exec instead of a launcher binary?

`pre_exec` runs after `fork()` but before `exec()`, in the same address space
as the parent. This allows applying Landlock and seccomp without race conditions
-- the restrictions are active before the first instruction of the sandboxed
program executes. A separate launcher would need IPC to coordinate, adding
complexity and potential race windows.

### Why no chrono dependency?

The `time_fmt` module implements date/time formatting using Howard Hinnant's
civil date algorithm. This avoids pulling in the `chrono` crate (and its
transitive dependencies) for what amounts to ~20 lines of arithmetic.
