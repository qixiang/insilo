//! insilo-gate — MCP stdio server with a ratatui TUI for human-in-the-loop approval.
//!
//! Wire protocol: newline-delimited JSON-RPC 2.0 over stdin/stdout (MCP
//! `stdio` transport, protocol version 2024-11-05).
//!
//! Exposed tool: `gate(action: string, details: string) -> approved | denied`
//!
//! Production: a ratatui TUI runs on a background thread, displays pending
//! requests on `/dev/tty`, and lets the operator approve or deny with y/n.
//! stdin/stdout remain clean JSON-RPC pipes.
//!
//! Tests: inject a mock `approver` closure — no tty or TUI needed.

use std::{
    collections::VecDeque,
    fs,
    io::{self, BufRead, Write},
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use anyhow::Result;
use serde::Deserialize;
use serde_json::{json, Value};

mod tui;
mod tui_remote;

// ── Shared types ──────────────────────────────────────────────────────────────

/// A gate request waiting for operator approval.
pub struct PendingRequest {
    /// Unique request id (for queue cleanup on TUI exit).
    pub id: u64,
    pub action: String,
    pub details: String,
    /// When the request arrived — displayed as elapsed time in the TUI.
    pub arrived_at: Instant,
    /// Send `true` (approved) or `false` (denied) to unblock the MCP handler.
    pub respond: std::sync::mpsc::SyncSender<bool>,
}

pub type SharedQueue = Arc<Mutex<VecDeque<PendingRequest>>>;

// ── JSON-RPC types ────────────────────────────────────────────────────────────

#[derive(Debug, Deserialize)]
struct RpcRequest {
    #[allow(dead_code)]
    jsonrpc: String,
    /// `None` for notifications (no response expected).
    #[serde(default)]
    id: Option<Value>,
    method: String,
    #[serde(default)]
    params: Value,
}

fn send(out: &mut impl Write, msg: Value) -> Result<()> {
    let line = serde_json::to_string(&msg)?;
    writeln!(out, "{line}")?;
    out.flush()?;
    Ok(())
}

fn send_result(out: &mut impl Write, id: &Value, result: Value) -> Result<()> {
    send(out, json!({"jsonrpc":"2.0","id":id,"result":result}))
}

fn send_error(out: &mut impl Write, id: &Value, code: i32, message: &str) -> Result<()> {
    send(
        out,
        json!({"jsonrpc":"2.0","id":id,"error":{"code":code,"message":message}}),
    )
}

// ── Tool schema ───────────────────────────────────────────────────────────────

fn tool_schema() -> Value {
    json!({
        "name": "gate",
        "description": concat!(
            "Request human approval before performing any significant, irreversible, ",
            "or potentially harmful action (e.g. running shell commands, deleting files, ",
            "making network requests, writing secrets). ",
            "You MUST call this tool and receive an approved response before proceeding. ",
            "If the response is denied, do not perform the action."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "description": "Short label for the action type, e.g. 'bash', 'file_delete', 'http_request'"
                },
                "details": {
                    "type": "string",
                    "description": "Full human-readable description of what you intend to do and why"
                }
            },
            "required": ["action", "details"]
        }
    })
}

// ── Auto-approve rules ────────────────────────────────────────────────────────

/// A single auto-approve or auto-deny rule read from an env var.
#[derive(Debug, Clone, Deserialize)]
struct AutoApproveRule {
    action: String,
    #[serde(default)]
    pattern: Option<String>,
}

impl AutoApproveRule {
    fn matches(&self, action: &str, details: &str) -> bool {
        self.action == action
            && self
                .pattern
                .as_deref()
                .is_none_or(|p| pattern_matches(p, details))
    }
}

/// Match `pattern` against `text`.
///
/// Patterns are treated as Unix shell globs (`*` matches any sequence of
/// characters except `/`; `**` matches across path separators; `?` matches
/// one character; `[abc]` matches a character class).  If the pattern
/// contains no glob metacharacters (`*`, `?`, `[`) the original
/// substring-contains semantics are preserved for backward compatibility.
fn pattern_matches(pattern: &str, text: &str) -> bool {
    let has_glob = pattern.contains(['*', '?', '[']);
    if has_glob {
        let opts = glob::MatchOptions {
            // '*' and '?' do not cross '/' boundaries; '**' still does.
            require_literal_separator: true,
            require_literal_leading_dot: false,
            case_sensitive: true,
        };
        glob::Pattern::new(pattern)
            .map(|p| p.matches_with(text, opts))
            .unwrap_or(false)
    } else {
        text.contains(pattern)
    }
}

/// Parse auto-approve rules from the `INSILO_GATE_AUTO_RULES` env var (JSON array).
fn read_auto_rules() -> Vec<AutoApproveRule> {
    std::env::var("INSILO_GATE_AUTO_RULES")
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

/// Parse auto-deny rules from the `INSILO_GATE_AUTO_DENY_RULES` env var (JSON array).
fn read_auto_deny_rules() -> Vec<AutoApproveRule> {
    std::env::var("INSILO_GATE_AUTO_DENY_RULES")
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

// ── Gate decision type ────────────────────────────────────────────────────────

/// How a gate request was resolved.  Used by `append_log_entry` to produce
/// the correct JSONL fields without a proliferation of boolean parameters.
#[derive(Debug, Clone, Copy)]
enum GateDecision {
    /// Approved or denied by a human operator via the TUI.
    Human(bool),
    /// Matched an auto-approve rule — always approved.
    Auto,
    /// Matched an auto-deny rule — always denied.
    AutoDeny,
    /// Exceeded the per-minute rate limit — always denied.
    RateLimited,
    /// TUI exited while the request was pending (or before it was queued).
    /// The request is denied so the agent receives a clean response.
    TuiExited,
    /// Tool is not in the `allowed_tools` list — hard denied before queuing.
    NotAllowed,
}

impl GateDecision {
    fn is_approved(self) -> bool {
        matches!(self, GateDecision::Human(true) | GateDecision::Auto)
    }
}

/// Read the tool allowlist from `INSILO_GATE_ALLOWED_TOOLS` env var (JSON array of strings).
/// An empty vec means "all tools allowed".
fn read_allowed_tools() -> Vec<String> {
    std::env::var("INSILO_GATE_ALLOWED_TOOLS")
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

// ── Queue-based approver (production) ────────────────────────────────────────

/// Build an approver closure that (in order):
/// 1. Checks `auto_rules` — if matched, approves immediately without queuing.
/// 2. Checks `auto_deny_rules` — if matched, denies immediately without queuing.
/// 3. Checks the sliding-window rate limit — if exceeded, denies immediately.
/// 4. Pushes the request onto the shared TUI queue and blocks until the
///    operator responds (or the TUI exits, or the per-request timeout fires).
#[allow(clippy::too_many_arguments)]
fn make_queue_approver(
    queue: SharedQueue,
    running: Arc<AtomicBool>,
    log: Option<Arc<Mutex<fs::File>>>,
    timeout: Option<Duration>,
    auto_rules: Vec<AutoApproveRule>,
    rate_limit: Option<u32>,
    auto_deny_rules: Vec<AutoApproveRule>,
    allowed_tools: Vec<String>,
) -> impl Fn(&str, &str) -> Result<bool> {
    let counter = Arc::new(AtomicU64::new(0));
    // Sliding window of call timestamps for rate limiting.
    let call_times: Arc<Mutex<std::collections::VecDeque<Instant>>> =
        Arc::new(Mutex::new(std::collections::VecDeque::new()));

    move |action: &str, details: &str| -> Result<bool> {
        // ── Tool allowlist check (highest priority — before auto rules) ────
        if !allowed_tools.is_empty() && !allowed_tools.iter().any(|t| t == action) {
            append_log_entry(
                &log,
                action,
                details,
                GateDecision::NotAllowed,
                Instant::now(),
            );
            return Ok(false);
        }

        // ── Auto-approve fast path (does not count against rate limit) ─────
        for rule in &auto_rules {
            if rule.matches(action, details) {
                append_log_entry(&log, action, details, GateDecision::Auto, Instant::now());
                return Ok(true);
            }
        }

        // ── Auto-deny fast path (checked after auto-approve) ──────────────
        for rule in &auto_deny_rules {
            if rule.matches(action, details) {
                append_log_entry(
                    &log,
                    action,
                    details,
                    GateDecision::AutoDeny,
                    Instant::now(),
                );
                return Ok(false);
            }
        }

        // ── Rate-limit check ──────────────────────────────────────────────
        if let Some(limit) = rate_limit {
            let mut times = call_times.lock().unwrap();
            let cutoff = Instant::now() - Duration::from_secs(60);
            times.retain(|&t| t > cutoff);
            if times.len() >= limit as usize {
                append_log_entry(
                    &log,
                    action,
                    details,
                    GateDecision::RateLimited,
                    Instant::now(),
                );
                return Ok(false);
            }
            times.push_back(Instant::now());
        }

        if !running.load(Ordering::Relaxed) {
            let arrived_at = Instant::now();
            append_log_entry(&log, action, details, GateDecision::TuiExited, arrived_at);
            return Ok(false);
        }
        let id = counter.fetch_add(1, Ordering::Relaxed);
        let arrived_at = Instant::now();
        let (tx, rx) = std::sync::mpsc::sync_channel(0);
        queue.lock().unwrap().push_back(PendingRequest {
            id,
            action: action.to_owned(),
            details: details.to_owned(),
            arrived_at,
            respond: tx,
        });
        // Poll for the TUI's decision every 50 ms, also checking the running
        // flag and the per-request timeout on each iteration.
        loop {
            match rx.recv_timeout(Duration::from_millis(50)) {
                Ok(approved) => {
                    append_log_entry(
                        &log,
                        action,
                        details,
                        GateDecision::Human(approved),
                        arrived_at,
                    );
                    return Ok(approved);
                }
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                    if !running.load(Ordering::Relaxed) {
                        queue.lock().unwrap().retain(|r| r.id != id);
                        append_log_entry(
                            &log,
                            action,
                            details,
                            GateDecision::TuiExited,
                            arrived_at,
                        );
                        return Ok(false);
                    }
                    // Auto-deny when the per-request timeout has elapsed.
                    if let Some(t) = timeout {
                        if arrived_at.elapsed() >= t {
                            queue.lock().unwrap().retain(|r| r.id != id);
                            append_log_entry(
                                &log,
                                action,
                                details,
                                GateDecision::Human(false),
                                arrived_at,
                            );
                            return Ok(false);
                        }
                    }
                }
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                    queue.lock().unwrap().retain(|r| r.id != id);
                    append_log_entry(&log, action, details, GateDecision::TuiExited, arrived_at);
                    return Ok(false);
                }
            }
        }
    }
}

/// Parse the `INSILO_GATE_TIMEOUT_SECS` env var into an optional `Duration`.
fn read_timeout() -> Option<Duration> {
    let secs: u64 = std::env::var("INSILO_GATE_TIMEOUT_SECS").ok()?.parse().ok()?;
    if secs == 0 {
        None
    } else {
        Some(Duration::from_secs(secs))
    }
}

/// Parse the `INSILO_GATE_RATE_LIMIT` env var (calls per minute).
fn read_rate_limit() -> Option<u32> {
    let n: u32 = std::env::var("INSILO_GATE_RATE_LIMIT").ok()?.parse().ok()?;
    if n == 0 {
        None
    } else {
        Some(n)
    }
}

fn append_log_entry(
    log: &Option<Arc<Mutex<fs::File>>>,
    action: &str,
    details: &str,
    decision: GateDecision,
    arrived_at: Instant,
) {
    let Some(log) = log else { return };
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let wait_ms = arrived_at.elapsed().as_millis();
    let decision_str = if decision.is_approved() {
        "approved"
    } else {
        "denied"
    };
    // INSILO_GATE_PID is the PID of the parent `insilo run` process,
    // read once (cached in a thread-local would be overkill for a log write).
    let pid = std::env::var("INSILO_GATE_PID").ok().and_then(|s| s.parse::<u32>().ok());
    let mut entry = json!({
        "ts": ts,
        "action": action,
        "details": details,
        "decision": decision_str,
        "wait_ms": wait_ms,
    });
    if let Some(pid) = pid {
        entry["pid"] = serde_json::Value::Number(pid.into());
    }
    match decision {
        GateDecision::Auto => {
            entry["auto"] = serde_json::Value::Bool(true);
        }
        GateDecision::AutoDeny => {
            entry["auto_deny"] = serde_json::Value::Bool(true);
        }
        GateDecision::RateLimited => {
            entry["rate_limited"] = serde_json::Value::Bool(true);
        }
        GateDecision::TuiExited => {
            entry["tui_exited"] = serde_json::Value::Bool(true);
        }
        GateDecision::NotAllowed => {
            entry["not_allowed"] = serde_json::Value::Bool(true);
        }
        GateDecision::Human(_) => {}
    }
    let line = serde_json::to_string(&entry).unwrap_or_default();
    if let Ok(mut f) = log.lock() {
        let _ = writeln!(f, "{line}");
    }
}

// ── MCP event loop ────────────────────────────────────────────────────────────

/// Run the MCP gate server.
///
/// `approver(action, details) -> bool` is called for every `gate` tool call.
/// In production pass a closure from [`make_queue_approver`]; in tests pass
/// any mock closure — no tty or TUI is needed.
pub fn run(
    input: impl BufRead,
    output: &mut impl Write,
    approver: impl Fn(&str, &str) -> Result<bool>,
) -> Result<()> {
    for line in input.lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }

        let req: RpcRequest = match serde_json::from_str(&line) {
            Ok(r) => r,
            Err(e) => {
                send_error(output, &Value::Null, -32700, &format!("parse error: {e}"))?;
                continue;
            }
        };

        let id = req.id.as_ref().unwrap_or(&Value::Null).clone();

        match req.method.as_str() {
            // ── MCP handshake ─────────────────────────────────────────────
            "initialize" => {
                send_result(
                    output,
                    &id,
                    json!({
                        "protocolVersion": "2024-11-05",
                        "capabilities": { "tools": {} },
                        "serverInfo": { "name": "insilo-gate", "version": env!("CARGO_PKG_VERSION") }
                    }),
                )?;
            }

            "notifications/initialized" | "notifications/cancelled" => {}

            "ping" => {
                send_result(output, &id, json!({}))?;
            }

            // ── Tool listing ──────────────────────────────────────────────
            "tools/list" => {
                send_result(output, &id, json!({ "tools": [tool_schema()] }))?;
            }

            // ── Tool call ─────────────────────────────────────────────────
            "tools/call" => {
                let name = req.params["name"].as_str().unwrap_or("");
                if name != "gate" {
                    send_error(output, &id, -32602, &format!("unknown tool: {name}"))?;
                    continue;
                }

                let args = &req.params["arguments"];
                let action = args["action"].as_str().unwrap_or("(unknown)");
                let details = args["details"].as_str().unwrap_or("(no details)");

                match approver(action, details) {
                    Ok(true) => {
                        send_result(
                            output,
                            &id,
                            json!({
                                "content": [{"type": "text", "text": "approved"}],
                                "isError": false
                            }),
                        )?;
                    }
                    Ok(false) => {
                        send_result(
                            output,
                            &id,
                            json!({
                                "content": [{
                                    "type": "text",
                                    "text": "denied — do not proceed with this action"
                                }],
                                "isError": true
                            }),
                        )?;
                    }
                    Err(e) => {
                        send_error(output, &id, -32603, &format!("approver error: {e}"))?;
                    }
                }
            }

            // ── Unknown method ────────────────────────────────────────────
            other => {
                if req.id.is_some() {
                    send_error(output, &id, -32601, &format!("method not found: {other}"))?;
                }
            }
        }
    }

    Ok(())
}

/// Open the audit log file specified by `INSILO_GATE_LOG` (append mode).
/// Returns `None` if the env var is unset or the file cannot be opened.
fn open_log_file() -> Option<Arc<Mutex<fs::File>>> {
    let path = std::env::var("INSILO_GATE_LOG").ok()?;
    let file = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
        .map_err(|e| eprintln!("insilo-gate: cannot open log file {path:?}: {e}"))
        .ok()?;
    Some(Arc::new(Mutex::new(file)))
}

fn main() -> Result<()> {
    // If invoked with --tui-connect, run as the TUI client in a separate window.
    if let Some((sock_path, timeout)) = tui_remote::parse_tui_connect_args() {
        return tui_remote::run_tui_client(&sock_path, timeout);
    }

    let queue: SharedQueue = Arc::new(Mutex::new(VecDeque::new()));
    let running = Arc::new(AtomicBool::new(true));
    let log = open_log_file();
    let timeout = read_timeout();
    let auto_rules = read_auto_rules();
    let rate_limit = read_rate_limit();
    let auto_deny_rules = read_auto_deny_rules();
    let allowed_tools = read_allowed_tools();

    // TUI strategy (in priority order):
    // 1. INSILO_GATE_TUI_SOCKET — terminal already spawned by `insilo run` (outside sandbox);
    //    bind the socket and wait for the TUI client to connect.
    // 2. spawn_remote_tui — detect a terminal emulator and spawn it ourselves (works
    //    when not sandboxed, but may fail inside Landlock).
    // 3. Local /dev/tty TUI — fallback when no separate terminal is available.
    let tui_handle = if let Ok(sock_path) = std::env::var("INSILO_GATE_TUI_SOCKET") {
        if let Some(handle) = tui_remote::serve_on_socket(
            std::path::Path::new(&sock_path),
            Arc::clone(&queue),
            Arc::clone(&running),
        ) {
            handle
        } else {
            // Socket bind failed — fall back to local TUI.
            let queue = Arc::clone(&queue);
            let running = Arc::clone(&running);
            std::thread::spawn(move || {
                let result = tui::run_tui(queue, Arc::clone(&running), timeout);
                running.store(false, Ordering::Relaxed);
                result
            })
        }
    } else if let Some(handle) =
        tui_remote::spawn_remote_tui(Arc::clone(&queue), Arc::clone(&running), timeout)
    {
        handle
    } else {
        let queue = Arc::clone(&queue);
        let running = Arc::clone(&running);
        std::thread::spawn(move || {
            let result = tui::run_tui(queue, Arc::clone(&running), timeout);
            running.store(false, Ordering::Relaxed);
            result
        })
    };

    // Run the MCP JSON-RPC loop on the main thread.
    let approver = make_queue_approver(
        Arc::clone(&queue),
        Arc::clone(&running),
        log,
        timeout,
        auto_rules,
        rate_limit,
        auto_deny_rules,
        allowed_tools,
    );
    let mcp_result = run(io::stdin().lock(), &mut io::stdout().lock(), approver);

    // Signal TUI to exit (handles the case where stdin closed first).
    running.store(false, Ordering::Relaxed);

    // Wait for the TUI thread to clean up and restore the terminal.
    match tui_handle.join() {
        Ok(Ok(())) => {}
        Ok(Err(e)) => eprintln!("insilo-gate: TUI error: {e}"),
        Err(_) => eprintln!("insilo-gate: TUI thread panicked"),
    }

    mcp_result
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    /// Drive the event loop with a synthetic input string and collect output.
    fn roundtrip(input: &str, approver: impl Fn(&str, &str) -> Result<bool>) -> Vec<Value> {
        let mut out: Vec<u8> = Vec::new();
        run(input.as_bytes(), &mut out, approver).unwrap();
        String::from_utf8(out)
            .unwrap()
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| serde_json::from_str(l).unwrap())
            .collect()
    }

    #[test]
    fn initialize_returns_capabilities() {
        let msgs = roundtrip(
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"test","version":"0"}}}"#,
            |_, _| Ok(true),
        );
        assert_eq!(msgs.len(), 1);
        assert_eq!(msgs[0]["id"], 1);
        assert_eq!(msgs[0]["result"]["protocolVersion"], "2024-11-05");
        assert_eq!(msgs[0]["result"]["serverInfo"]["name"], "insilo-gate");
    }

    #[test]
    fn tools_list_returns_gate_tool() {
        let msgs = roundtrip(
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}"#,
            |_, _| Ok(true),
        );
        assert_eq!(msgs.len(), 1);
        let tools = &msgs[0]["result"]["tools"];
        assert!(tools.is_array());
        assert_eq!(tools[0]["name"], "gate");
        assert!(tools[0]["inputSchema"]["properties"]["action"].is_object());
        assert!(tools[0]["inputSchema"]["properties"]["details"].is_object());
    }

    #[test]
    fn gate_approved() {
        let msgs = roundtrip(
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"gate","arguments":{"action":"bash","details":"ls /tmp"}}}"#,
            |_, _| Ok(true),
        );
        assert_eq!(msgs.len(), 1);
        assert_eq!(msgs[0]["result"]["isError"], false);
        assert_eq!(msgs[0]["result"]["content"][0]["text"], "approved");
    }

    #[test]
    fn gate_denied() {
        let msgs = roundtrip(
            r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"gate","arguments":{"action":"bash","details":"rm -rf /"}}}"#,
            |_, _| Ok(false),
        );
        assert_eq!(msgs.len(), 1);
        assert_eq!(msgs[0]["result"]["isError"], true);
        let text = msgs[0]["result"]["content"][0]["text"].as_str().unwrap();
        assert!(text.contains("denied"));
    }

    #[test]
    fn gate_passes_action_and_details_to_approver() {
        use std::sync::{Arc, Mutex};
        let captured = Arc::new(Mutex::new((String::new(), String::new())));
        let cap2 = Arc::clone(&captured);
        roundtrip(
            r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"gate","arguments":{"action":"file_delete","details":"delete /etc/passwd"}}}"#,
            move |a, d| {
                *cap2.lock().unwrap() = (a.to_owned(), d.to_owned());
                Ok(true)
            },
        );
        let (action, details) = captured.lock().unwrap().clone();
        assert_eq!(action, "file_delete");
        assert_eq!(details, "delete /etc/passwd");
    }

    #[test]
    fn unknown_tool_returns_error() {
        let msgs = roundtrip(
            r#"{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"explode","arguments":{}}}"#,
            |_, _| Ok(true),
        );
        assert_eq!(msgs.len(), 1);
        assert!(msgs[0]["error"]["message"]
            .as_str()
            .unwrap()
            .contains("unknown tool"));
    }

    #[test]
    fn notification_produces_no_response() {
        let msgs = roundtrip(
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
            |_, _| Ok(true),
        );
        assert!(msgs.is_empty());
    }

    #[test]
    fn unknown_method_returns_error() {
        let msgs = roundtrip(
            r#"{"jsonrpc":"2.0","id":7,"method":"bogus/method","params":{}}"#,
            |_, _| Ok(true),
        );
        assert_eq!(msgs.len(), 1);
        assert!(msgs[0]["error"]["message"]
            .as_str()
            .unwrap()
            .contains("method not found"));
    }

    #[test]
    fn ping_responds() {
        let msgs = roundtrip(
            r#"{"jsonrpc":"2.0","id":8,"method":"ping","params":{}}"#,
            |_, _| Ok(true),
        );
        assert_eq!(msgs.len(), 1);
        assert_eq!(msgs[0]["id"], 8);
        assert!(msgs[0]["result"].is_object());
    }

    #[test]
    fn full_handshake_sequence() {
        let input = concat!(
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"test","version":"0"}}}"#,
            "\n",
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
            "\n",
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}"#,
            "\n",
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"gate","arguments":{"action":"bash","details":"echo hello"}}}"#,
        );
        let msgs = roundtrip(input, |_, _| Ok(true));
        assert_eq!(msgs.len(), 3);
        assert_eq!(msgs[0]["result"]["protocolVersion"], "2024-11-05");
        assert_eq!(msgs[1]["result"]["tools"][0]["name"], "gate");
        assert_eq!(msgs[2]["result"]["isError"], false);
    }

    #[test]
    fn audit_log_written_on_approve_and_deny() {
        let log_file = tempfile::NamedTempFile::new().unwrap();
        let log_path = log_file.path().to_path_buf();
        let log = Some(Arc::new(Mutex::new(log_file.reopen().unwrap())));

        let input = concat!(
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"gate","arguments":{"action":"bash","details":"ls /tmp"}}}"#,
            "\n",
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"gate","arguments":{"action":"file_delete","details":"/etc/passwd"}}}"#,
        );

        // `run` requires `Fn`, so use an atomic counter for the call sequence.
        let calls = Arc::new(std::sync::atomic::AtomicU32::new(0));
        let mut out: Vec<u8> = Vec::new();
        run(input.as_bytes(), &mut out, move |action, details| {
            let n = calls.fetch_add(1, Ordering::Relaxed);
            let approved = n == 0; // approve first, deny second
            append_log_entry(
                &log,
                action,
                details,
                GateDecision::Human(approved),
                Instant::now(),
            );
            Ok(approved)
        })
        .unwrap();

        let log_content = std::fs::read_to_string(&log_path).unwrap();
        let entries: Vec<Value> = log_content
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();

        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0]["action"], "bash");
        assert_eq!(entries[0]["decision"], "approved");
        assert!(entries[0]["ts"].as_u64().unwrap() > 0);
        assert!(entries[0]["wait_ms"].as_u64().is_some());
        assert_eq!(entries[1]["action"], "file_delete");
        assert_eq!(entries[1]["decision"], "denied");
    }

    /// A very short timeout (1 ms) causes the approver to auto-deny without any
    /// operator input.  No TUI or tty is needed for this test.
    ///
    /// The first `recv_timeout(50 ms)` poll will fire after ~50 ms; by then
    /// `arrived_at.elapsed()` ≫ 1 ms, so the auto-deny branch is taken.
    #[test]
    fn timeout_causes_auto_deny() {
        let queue: SharedQueue = Arc::new(Mutex::new(VecDeque::new()));
        let running = Arc::new(AtomicBool::new(true));
        let approver = make_queue_approver(
            Arc::clone(&queue),
            Arc::clone(&running),
            None,
            Some(Duration::from_millis(1)),
            vec![],
            None,
            vec![],
            vec![],
        );
        let result = approver("bash", "rm -rf /").unwrap();
        assert!(!result, "should be denied by timeout");
        // The timed-out item must have been removed from the queue.
        assert!(queue.lock().unwrap().is_empty());
    }

    // ── Auto-approve rule tests ────────────────────────────────────────────────

    fn make_approver_with_rules(
        rules: Vec<AutoApproveRule>,
    ) -> impl Fn(&str, &str) -> Result<bool> {
        let queue: SharedQueue = Arc::new(Mutex::new(VecDeque::new()));
        let running = Arc::new(AtomicBool::new(true));
        make_queue_approver(
            Arc::clone(&queue),
            running,
            None,
            None,
            rules,
            None,
            vec![],
            vec![],
        )
    }

    #[test]
    fn auto_approve_action_only_matches_any_details() {
        let approver = make_approver_with_rules(vec![AutoApproveRule {
            action: "read_file".into(),
            pattern: None,
        }]);
        assert!(approver("read_file", "/any/path").unwrap());
        assert!(approver("read_file", "").unwrap());
    }

    #[test]
    fn auto_approve_rule_matches_method() {
        // Verify the AutoApproveRule::matches logic directly.
        let rule_any = AutoApproveRule {
            action: "read_file".into(),
            pattern: None,
        };
        assert!(rule_any.matches("read_file", "/any/path"));
        assert!(rule_any.matches("read_file", ""));
        assert!(!rule_any.matches("bash", "/any/path"), "action mismatch");

        let rule_pat = AutoApproveRule {
            action: "bash".into(),
            pattern: Some("ls ".into()),
        };
        assert!(rule_pat.matches("bash", "ls /tmp"));
        assert!(rule_pat.matches("bash", "ls -la /workspace"));
        assert!(!rule_pat.matches("bash", "rm -rf /"), "pattern absent");
        assert!(!rule_pat.matches("read_file", "ls /tmp"), "action mismatch");
    }

    // ── pattern_matches tests ─────────────────────────────────────────────────

    #[test]
    fn pattern_no_glob_chars_is_substring() {
        assert!(pattern_matches("ls", "ls /tmp"));
        assert!(pattern_matches("rm", "rm -rf /"));
        assert!(!pattern_matches("mv", "ls /tmp"));
    }

    #[test]
    fn pattern_star_matches_within_segment() {
        // '*' does not cross '/' in glob matching.
        assert!(pattern_matches("*.rs", "main.rs"));
        assert!(!pattern_matches("*.rs", "src/main.rs"));
    }

    #[test]
    fn pattern_double_star_crosses_separators() {
        assert!(pattern_matches(
            "/home/**/*.rs",
            "/home/user/project/main.rs"
        ));
        assert!(!pattern_matches("/home/**/*.rs", "/etc/passwd"));
    }

    #[test]
    fn pattern_question_mark_matches_one_char() {
        assert!(pattern_matches("file?.txt", "file1.txt"));
        assert!(pattern_matches("file?.txt", "fileA.txt"));
        assert!(!pattern_matches("file?.txt", "file10.txt"));
    }

    #[test]
    fn pattern_character_class() {
        assert!(pattern_matches("/tmp/[abc]*", "/tmp/alpha"));
        assert!(!pattern_matches("/tmp/[abc]*", "/tmp/delta"));
    }

    #[test]
    fn pattern_invalid_glob_falls_back_to_false() {
        // Unclosed bracket is an invalid glob; should return false, not panic.
        assert!(!pattern_matches("[invalid", "anything"));
    }

    // ── auto-approve bypass tests (continued) ─────────────────────────────────

    #[test]
    fn auto_approve_bypasses_queue_when_running_false() {
        // Even with running=false (TUI exited), auto-approved actions still
        // succeed because they never touch the queue.
        let queue: SharedQueue = Arc::new(Mutex::new(VecDeque::new()));
        let running = Arc::new(AtomicBool::new(false));
        let approver = make_queue_approver(
            Arc::clone(&queue),
            running,
            None,
            None,
            vec![AutoApproveRule {
                action: "read_file".into(),
                pattern: None,
            }],
            None,
            vec![],
            vec![],
        );
        // Auto-approve bypasses the running check entirely.
        assert!(approver("read_file", "/workspace/file.rs").unwrap());
        // Non-matching action falls through to queue path; running=false → Ok(false) (TUI exited).
        assert!(!approver("bash", "ls /tmp").unwrap());
        // Queue must remain empty (auto-approved item never entered it).
        assert!(queue.lock().unwrap().is_empty());
    }

    #[test]
    fn auto_approve_writes_auto_true_to_log() {
        let log_file = tempfile::NamedTempFile::new().unwrap();
        let log_path = log_file.path().to_path_buf();
        let log = Some(Arc::new(Mutex::new(log_file.reopen().unwrap())));

        let queue: SharedQueue = Arc::new(Mutex::new(VecDeque::new()));
        let running = Arc::new(AtomicBool::new(true));
        let approver = make_queue_approver(
            queue,
            running,
            log,
            None,
            vec![AutoApproveRule {
                action: "read_file".into(),
                pattern: None,
            }],
            None,
            vec![],
            vec![],
        );

        let result = approver("read_file", "/workspace/main.rs").unwrap();
        assert!(result);

        let content = std::fs::read_to_string(&log_path).unwrap();
        let entry: Value = serde_json::from_str(content.trim()).unwrap();
        assert_eq!(entry["action"], "read_file");
        assert_eq!(entry["decision"], "approved");
        assert_eq!(entry["auto"], true);
        assert_eq!(entry["wait_ms"], 0_u64); // effectively instant
    }

    #[test]
    fn non_auto_approve_does_not_set_auto_field() {
        let log_file = tempfile::NamedTempFile::new().unwrap();
        let log_path = log_file.path().to_path_buf();
        let log = Some(Arc::new(Mutex::new(log_file.reopen().unwrap())));

        // Directly call append_log_entry with Human decision and verify auto field absent.
        append_log_entry(
            &log,
            "bash",
            "ls /tmp",
            GateDecision::Human(true),
            Instant::now(),
        );

        let content = std::fs::read_to_string(&log_path).unwrap();
        let entry: Value = serde_json::from_str(content.trim()).unwrap();
        assert_eq!(entry["decision"], "approved");
        assert!(
            entry["auto"].is_null(),
            "auto field should be absent for human decisions"
        );
    }

    // ── Rate-limit tests ──────────────────────────────────────────────────────

    #[test]
    fn rate_limit_auto_denies_when_exceeded() {
        // running=false so the queue path returns Ok(false) (TUI-exited denial) immediately.
        // This lets us test the rate limit without a real TUI.
        let queue: SharedQueue = Arc::new(Mutex::new(VecDeque::new()));
        let running = Arc::new(AtomicBool::new(false));
        let approver = make_queue_approver(
            Arc::clone(&queue),
            running,
            None,
            None,
            vec![],
            Some(1), // 1 call per minute
            vec![],
            vec![],
        );
        // First call: under rate limit → reaches queue path → running=false → Ok(false).
        let r1 = approver("bash", "ls /tmp").unwrap();
        assert!(!r1, "first call denied because TUI is not running");
        // Second call: rate limit reached (1 call already in window) → immediate Ok(false).
        let r2 = approver("bash", "rm -rf /").unwrap();
        assert!(!r2, "should be rate-limited denied");
        // Rate-limited call never entered the queue.
        assert!(queue.lock().unwrap().is_empty());
    }

    #[test]
    fn rate_limit_does_not_count_auto_approved() {
        // Auto-approved calls bypass the rate-limit counter entirely.
        let queue: SharedQueue = Arc::new(Mutex::new(VecDeque::new()));
        let running = Arc::new(AtomicBool::new(false));
        let approver = make_queue_approver(
            Arc::clone(&queue),
            running,
            None,
            None,
            vec![AutoApproveRule {
                action: "read_file".into(),
                pattern: None,
            }],
            Some(1), // tight limit
            vec![],
            vec![],
        );
        // 3 auto-approved calls; none count against the rate limit.
        for _ in 0..3 {
            assert!(approver("read_file", "/f").unwrap());
        }
        // Queue still empty; no rate-limit denial triggered.
        assert!(queue.lock().unwrap().is_empty());
    }

    #[test]
    fn rate_limit_writes_rate_limited_to_log() {
        let log_file = tempfile::NamedTempFile::new().unwrap();
        let log_path = log_file.path().to_path_buf();
        let log = Some(Arc::new(Mutex::new(log_file.reopen().unwrap())));

        append_log_entry(
            &log,
            "bash",
            "rm -rf /",
            GateDecision::RateLimited,
            Instant::now(),
        );

        let content = std::fs::read_to_string(&log_path).unwrap();
        let entry: Value = serde_json::from_str(content.trim()).unwrap();
        assert_eq!(entry["decision"], "denied");
        assert_eq!(entry["rate_limited"], true);
        assert!(
            entry["auto"].is_null(),
            "auto field absent for rate-limited entries"
        );
    }

    // ── Auto-deny rule tests ──────────────────────────────────────────────────

    fn make_approver_with_deny_rules(
        deny_rules: Vec<AutoApproveRule>,
    ) -> impl Fn(&str, &str) -> Result<bool> {
        let queue: SharedQueue = Arc::new(Mutex::new(VecDeque::new()));
        // running=false: non-matching falls to TUI-exited denial (Ok(false))
        let running = Arc::new(AtomicBool::new(false));
        make_queue_approver(
            Arc::clone(&queue),
            running,
            None,
            None,
            vec![],
            None,
            deny_rules,
            vec![],
        )
    }

    #[test]
    fn auto_deny_action_only_denies_any_details() {
        let approver = make_approver_with_deny_rules(vec![AutoApproveRule {
            action: "file_delete".into(),
            pattern: None,
        }]);
        // Matched rule → denied immediately (Ok(false)), not an error.
        assert!(!approver("file_delete", "/etc/passwd").unwrap());
        assert!(!approver("file_delete", "").unwrap());
        // Non-matching action → reaches queue path → running=false → Ok(false) (TUI exited).
        assert!(!approver("bash", "ls").unwrap());
    }

    #[test]
    fn auto_deny_with_pattern_must_match_details() {
        // Verify AutoApproveRule::matches for deny logic (same struct reused).
        let rule = AutoApproveRule {
            action: "bash".into(),
            pattern: Some("rm -rf".into()),
        };
        assert!(rule.matches("bash", "rm -rf /"));
        assert!(!rule.matches("bash", "ls /tmp"), "pattern absent");
        assert!(!rule.matches("file_delete", "rm -rf /"), "action mismatch");
    }

    #[test]
    fn auto_approve_takes_priority_over_auto_deny() {
        // A request matching both approve and deny rules must be approved.
        let queue: SharedQueue = Arc::new(Mutex::new(VecDeque::new()));
        let running = Arc::new(AtomicBool::new(false));
        let approver = make_queue_approver(
            Arc::clone(&queue),
            running,
            None,
            None,
            vec![AutoApproveRule {
                action: "read_file".into(),
                pattern: None,
            }],
            None,
            vec![AutoApproveRule {
                action: "read_file".into(),
                pattern: None,
            }],
            vec![],
        );
        // Auto-approve is checked first, so this must be approved not denied.
        assert!(approver("read_file", "/workspace/main.rs").unwrap());
    }

    #[test]
    fn auto_deny_writes_auto_deny_true_to_log() {
        let log_file = tempfile::NamedTempFile::new().unwrap();
        let log_path = log_file.path().to_path_buf();
        let log = Some(Arc::new(Mutex::new(log_file.reopen().unwrap())));

        append_log_entry(
            &log,
            "file_delete",
            "/etc/passwd",
            GateDecision::AutoDeny,
            Instant::now(),
        );

        let content = std::fs::read_to_string(&log_path).unwrap();
        let entry: Value = serde_json::from_str(content.trim()).unwrap();
        assert_eq!(entry["action"], "file_delete");
        assert_eq!(entry["decision"], "denied");
        assert_eq!(entry["auto_deny"], true);
        assert!(
            entry["auto"].is_null(),
            "auto field absent for auto-deny entries"
        );
        assert!(
            entry["rate_limited"].is_null(),
            "rate_limited absent for auto-deny entries"
        );
    }

    #[test]
    fn tui_exited_writes_tui_exited_true_to_log() {
        let log_file = tempfile::NamedTempFile::new().unwrap();
        let log_path = log_file.path().to_path_buf();
        let log = Some(Arc::new(Mutex::new(log_file.reopen().unwrap())));

        append_log_entry(
            &log,
            "bash",
            "ls /tmp",
            GateDecision::TuiExited,
            Instant::now(),
        );

        let content = std::fs::read_to_string(&log_path).unwrap();
        let entry: Value = serde_json::from_str(content.trim()).unwrap();
        assert_eq!(entry["decision"], "denied");
        assert_eq!(entry["tui_exited"], true);
        assert!(entry["auto"].is_null());
        assert!(entry["rate_limited"].is_null());
    }

    #[test]
    fn tui_exited_before_queue_returns_ok_false() {
        // When the TUI is not running, requests should be denied immediately
        // (Ok(false)) rather than returning an error, so the agent receives
        // a clean "denied" tool response.
        let queue: SharedQueue = Arc::new(Mutex::new(VecDeque::new()));
        let running = Arc::new(AtomicBool::new(false));
        let approver = make_queue_approver(
            Arc::clone(&queue),
            running,
            None,
            None,
            vec![],
            None,
            vec![],
            vec![],
        );
        let result = approver("bash", "ls /tmp");
        assert!(result.is_ok(), "should return Ok, not Err");
        assert!(!result.unwrap(), "should be denied");
        assert!(queue.lock().unwrap().is_empty(), "nothing should be queued");
    }

    #[test]
    fn auto_deny_bypasses_queue() {
        // Auto-deny should not push to the queue even when running=true.
        let queue: SharedQueue = Arc::new(Mutex::new(VecDeque::new()));
        let running = Arc::new(AtomicBool::new(true));
        let approver = make_queue_approver(
            Arc::clone(&queue),
            running,
            None,
            None,
            vec![],
            None,
            vec![AutoApproveRule {
                action: "file_delete".into(),
                pattern: None,
            }],
            vec![],
        );
        let result = approver("file_delete", "/etc/shadow").unwrap();
        assert!(!result, "auto-deny must return false");
        assert!(queue.lock().unwrap().is_empty(), "queue must remain empty");
    }

    // ── allowed_tools tests ───────────────────────────────────────────────────

    #[test]
    fn allowed_tools_empty_list_permits_all() {
        // Empty allowed_tools → all tools pass through.
        let queue: SharedQueue = Arc::new(Mutex::new(VecDeque::new()));
        let running = Arc::new(AtomicBool::new(false)); // TUI not running → Ok(false) via queue path
        let approver = make_queue_approver(
            Arc::clone(&queue),
            running,
            None,
            None,
            vec![],
            None,
            vec![],
            vec![], // empty: no restriction
        );
        // Reaches queue path (not blocked by allowlist) → TUI exited → Ok(false).
        let result = approver("any_tool", "details").unwrap();
        assert!(
            !result,
            "should reach queue path, not be blocked by allowlist"
        );
    }

    #[test]
    fn allowed_tools_blocks_unlisted_tool() {
        let queue: SharedQueue = Arc::new(Mutex::new(VecDeque::new()));
        let running = Arc::new(AtomicBool::new(true));
        let approver = make_queue_approver(
            Arc::clone(&queue),
            running,
            None,
            None,
            vec![],
            None,
            vec![],
            vec!["read_file".into(), "bash".into()],
        );
        // "write_file" is not in the allowlist → immediately denied, queue untouched.
        let result = approver("write_file", "/etc/passwd").unwrap();
        assert!(!result, "unlisted tool must be denied");
        assert!(
            queue.lock().unwrap().is_empty(),
            "queue must not be touched for not-allowed"
        );
    }

    #[test]
    fn allowed_tools_permits_listed_tool() {
        // Listed tool passes the allowlist check; running=false → TUI-exited denial.
        let queue: SharedQueue = Arc::new(Mutex::new(VecDeque::new()));
        let running = Arc::new(AtomicBool::new(false));
        let approver = make_queue_approver(
            Arc::clone(&queue),
            running,
            None,
            None,
            vec![],
            None,
            vec![],
            vec!["read_file".into()],
        );
        // Passes allowlist, reaches queue path → TUI exited → Ok(false).
        let result = approver("read_file", "/workspace/main.rs").unwrap();
        assert!(
            !result,
            "listed tool reaches queue path; TUI exited → false"
        );
    }

    #[test]
    fn allowed_tools_not_allowed_writes_log_entry() {
        let log_file = tempfile::NamedTempFile::new().unwrap();
        let log_path = log_file.path().to_path_buf();
        let log = Some(Arc::new(Mutex::new(log_file.reopen().unwrap())));

        append_log_entry(
            &log,
            "write_file",
            "/etc/passwd",
            GateDecision::NotAllowed,
            Instant::now(),
        );

        let content = std::fs::read_to_string(&log_path).unwrap();
        let entry: Value = serde_json::from_str(content.trim()).unwrap();
        assert_eq!(entry["action"], "write_file");
        assert_eq!(entry["decision"], "denied");
        assert_eq!(entry["not_allowed"], true);
        assert!(entry["auto"].is_null());
        assert!(entry["rate_limited"].is_null());
        assert!(entry["auto_deny"].is_null());
    }
}
