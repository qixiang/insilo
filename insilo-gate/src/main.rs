//! insilo-gate — MCP stdio server that gates tool calls behind human approval.
//!
//! Wire protocol: newline-delimited JSON-RPC 2.0 over stdin/stdout (MCP
//! `stdio` transport, protocol version 2024-11-05).
//!
//! Exposed tool: `gate(action: string, details: string) -> {approved: bool}`
//!
//! When the agent calls `gate`, the server writes a prompt to `/dev/tty` and
//! reads a Y/n answer from `/dev/tty`.  stdin/stdout remain clean JSON-RPC.
//!
//! For testing the `approver` callback is injected so no real tty is needed.

use std::io::{self, BufRead, BufWriter, Write};
use anyhow::Result;
use serde::Deserialize;
use serde_json::{json, Value};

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

// ── TTY approval ──────────────────────────────────────────────────────────────

/// Ask the operator for approval by writing a prompt to `/dev/tty` and reading
/// the answer from `/dev/tty`.  This works even when stdin/stdout are the
/// MCP JSON-RPC pipes, because `/dev/tty` directly addresses the terminal.
pub fn tty_approve(action: &str, details: &str) -> Result<bool> {
    let tty_out = std::fs::OpenOptions::new().write(true).open("/dev/tty")?;
    let mut tty_out = BufWriter::new(tty_out);
    let tty_in = std::fs::OpenOptions::new().read(true).open("/dev/tty")?;

    writeln!(
        tty_out,
        "\n\x1b[1;33m╔══ insilo-gate: approval required ══╗\x1b[0m"
    )?;
    writeln!(tty_out, "\x1b[1mAction :\x1b[0m  {action}")?;
    writeln!(tty_out, "\x1b[1mDetails:\x1b[0m  {details}")?;
    write!(tty_out, "\x1b[1mApprove? [y/N] → \x1b[0m")?;
    tty_out.flush()?;

    let mut answer = String::new();
    io::BufReader::new(tty_in).read_line(&mut answer)?;
    writeln!(tty_out)?;
    tty_out.flush()?;

    Ok(matches!(answer.trim().to_lowercase().as_str(), "y" | "yes"))
}

// ── Event loop ────────────────────────────────────────────────────────────────

/// Run the MCP gate server.
///
/// `approver(action, details) -> bool` is called for every `gate` tool call.
/// In production pass [`tty_approve`]; in tests pass a closure.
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
                // Parse error: use null id as per JSON-RPC spec.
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

            // Notifications: no response.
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
                // Only send a response for requests (not notifications).
                if req.id.is_some() {
                    send_error(
                        output,
                        &id,
                        -32601,
                        &format!("method not found: {other}"),
                    )?;
                }
            }
        }
    }

    Ok(())
}

fn main() -> Result<()> {
    let stdin = io::stdin().lock();
    let mut stdout = io::stdout().lock();
    run(stdin, &mut stdout, tty_approve)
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
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"test","version":"0"}}}"#, "\n",
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#, "\n",
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}"#, "\n",
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"gate","arguments":{"action":"bash","details":"echo hello"}}}"#,
        );
        let msgs = roundtrip(input, |_, _| Ok(true));
        // initialize response + tools/list response + gate response = 3
        // (notification produces no response)
        assert_eq!(msgs.len(), 3);
        assert_eq!(msgs[0]["result"]["protocolVersion"], "2024-11-05");
        assert_eq!(msgs[1]["result"]["tools"][0]["name"], "gate");
        assert_eq!(msgs[2]["result"]["isError"], false);
    }
}
