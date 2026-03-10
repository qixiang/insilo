//! Shared gate TUI broker — multiplexes gate and TUI connections over a
//! single Unix domain socket.
//!
//! Architecture:
//!   - One shared socket per workspace: `<workspace>/.insilo-gate.sock`
//!   - Gate instances connect and send `{"hello":"gate"}`
//!   - TUI instances connect and send `{"hello":"tui"}`
//!   - Broker assigns global IDs to requests and relays between gates and TUIs
//!
//! Wire protocol (gate → broker):
//!   `{"op":"request","id":<gate-local>,"action":"...","details":"..."}`
//!
//! Wire protocol (broker → TUI):
//!   `{"op":"pending","id":<broker-id>,"action":"...","details":"..."}`
//!   `{"op":"resolved","id":<broker-id>}`
//!
//! Wire protocol (TUI → broker):
//!   `{"op":"decision","id":<broker-id>,"approved":true|false}`
//!
//! Wire protocol (broker → gate):
//!   `{"op":"decision","id":<gate-local>,"approved":true|false}`

use std::{
    collections::HashMap,
    io::{BufRead, BufReader, Write},
    os::unix::net::{UnixListener, UnixStream},
    path::Path,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};

use serde_json::{json, Value};
use tracing::{debug, info, warn};

/// A pending request tracked by the broker.
struct PendingEntry {
    /// Global broker ID.
    broker_id: u64,
    /// Gate-local ID (used when forwarding decisions back to the gate).
    gate_local_id: u64,
    /// Index of the originating gate connection.
    gate_idx: usize,
    /// Cached action string (for replaying to new TUIs).
    action: String,
    /// Cached details string.
    details: String,
}

type Writer = Arc<Mutex<std::io::BufWriter<UnixStream>>>;

struct BrokerState {
    next_broker_id: AtomicU64,
    next_conn_idx: AtomicU64,
    /// Pending requests keyed by broker_id.
    pending: Mutex<HashMap<u64, PendingEntry>>,
    /// Gate writers keyed by connection index.
    gate_writers: Mutex<HashMap<usize, Writer>>,
    /// TUI writers keyed by connection index.
    tui_writers: Mutex<HashMap<usize, Writer>>,
}

impl BrokerState {
    fn new() -> Self {
        Self {
            next_broker_id: AtomicU64::new(1),
            next_conn_idx: AtomicU64::new(1),
            pending: Mutex::new(HashMap::new()),
            gate_writers: Mutex::new(HashMap::new()),
            tui_writers: Mutex::new(HashMap::new()),
        }
    }

    fn alloc_broker_id(&self) -> u64 {
        self.next_broker_id.fetch_add(1, Ordering::Relaxed)
    }

    fn alloc_conn_idx(&self) -> usize {
        self.next_conn_idx.fetch_add(1, Ordering::Relaxed) as usize
    }
}

/// Try to start the broker on the given socket path.
///
/// If the socket file already exists, tries to connect to check for a live
/// broker.  If the connection succeeds, returns `Ok(false)` — another broker
/// is already running.  If the connection fails, the file is stale and is
/// removed before binding.
///
/// Returns `Ok(true)` when a new broker thread has been started.
pub fn try_start_broker(
    sock_path: &Path,
    running: Arc<AtomicBool>,
) -> anyhow::Result<bool> {
    // Check for existing socket.
    if sock_path.exists() {
        match UnixStream::connect(sock_path) {
            Ok(_) => {
                // Another broker is alive.
                info!(path = %sock_path.display(), "broker: existing broker is running");
                return Ok(false);
            }
            Err(_) => {
                // Stale socket — remove it.
                debug!(path = %sock_path.display(), "broker: removing stale socket");
                let _ = std::fs::remove_file(sock_path);
            }
        }
    }

    let listener = UnixListener::bind(sock_path)?;
    info!(path = %sock_path.display(), "broker: listening");

    let path_owned = sock_path.to_path_buf();
    std::thread::Builder::new()
        .name("broker-accept".into())
        .spawn(move || {
            run_broker(listener, running);
            // Clean up socket file when broker stops.
            let _ = std::fs::remove_file(&path_owned);
        })?;

    Ok(true)
}

fn run_broker(listener: UnixListener, running: Arc<AtomicBool>) {
    listener.set_nonblocking(true).ok();
    let state = Arc::new(BrokerState::new());

    while running.load(Ordering::Relaxed) {
        match listener.accept() {
            Ok((stream, _)) => {
                let state = Arc::clone(&state);
                let running = Arc::clone(&running);
                std::thread::Builder::new()
                    .name("broker-conn".into())
                    .spawn(move || handle_connection(stream, state, running))
                    .ok();
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(100));
            }
            Err(e) => {
                warn!("broker: accept error: {e}");
                break;
            }
        }
    }
}

/// Read the hello message to identify whether this is a gate or TUI connection,
/// then dispatch to the appropriate handler.
fn handle_connection(
    stream: UnixStream,
    state: Arc<BrokerState>,
    running: Arc<AtomicBool>,
) {
    stream.set_nonblocking(false).ok();
    // Set a read timeout for the hello message.
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .ok();

    let reader_stream = match stream.try_clone() {
        Ok(s) => s,
        Err(_) => return,
    };
    let mut reader = BufReader::new(reader_stream);
    let mut hello_line = String::new();
    if reader.read_line(&mut hello_line).is_err() {
        return;
    }

    // Clear the read timeout for subsequent reads.
    stream.set_read_timeout(None).ok();

    let hello: Value = match serde_json::from_str(hello_line.trim()) {
        Ok(v) => v,
        Err(_) => return,
    };

    let idx = state.alloc_conn_idx();
    let writer: Writer = Arc::new(Mutex::new(std::io::BufWriter::new(stream)));

    match hello["hello"].as_str() {
        Some("gate") => {
            debug!(idx, "broker: gate connected");
            state
                .gate_writers
                .lock()
                .unwrap()
                .insert(idx, Arc::clone(&writer));
            handle_gate_reader(reader, idx, state, running);
        }
        Some("tui") => {
            debug!(idx, "broker: TUI connected");
            // Send all currently pending requests to the new TUI.
            {
                let pending = state.pending.lock().unwrap();
                let mut w = writer.lock().unwrap();
                for entry in pending.values() {
                    let msg = json!({
                        "op": "pending",
                        "id": entry.broker_id,
                        "action": entry.action,
                        "details": entry.details,
                    });
                    let _ = writeln!(w, "{}", serde_json::to_string(&msg).unwrap());
                }
                let _ = w.flush();
            }
            state
                .tui_writers
                .lock()
                .unwrap()
                .insert(idx, Arc::clone(&writer));
            handle_tui_reader(reader, idx, state, running);
        }
        _ => {
            warn!("broker: unknown hello: {hello_line}");
        }
    }
}

/// Handle messages from a gate connection.
fn handle_gate_reader(
    reader: BufReader<UnixStream>,
    gate_idx: usize,
    state: Arc<BrokerState>,
    _running: Arc<AtomicBool>,
) {
    for line in reader.lines() {
        let Ok(line) = line else { break };
        let Ok(msg) = serde_json::from_str::<Value>(&line) else {
            continue;
        };

        match msg["op"].as_str() {
            Some("request") => {
                let gate_local_id = msg["id"].as_u64().unwrap_or(0);
                let action = msg["action"].as_str().unwrap_or("").to_string();
                let details = msg["details"].as_str().unwrap_or("").to_string();
                let broker_id = state.alloc_broker_id();

                // Store in pending map.
                state.pending.lock().unwrap().insert(
                    broker_id,
                    PendingEntry {
                        broker_id,
                        gate_local_id,
                        gate_idx,
                        action: action.clone(),
                        details: details.clone(),
                    },
                );

                // Forward to all TUIs as "pending".
                let pending_msg = json!({
                    "op": "pending",
                    "id": broker_id,
                    "action": action,
                    "details": details,
                });
                let msg_str = serde_json::to_string(&pending_msg).unwrap();
                broadcast_to_tuis(&state, &msg_str);
            }
            Some("resolved") => {
                // Gate resolved a request on its own (e.g. auto-approve).
                if let Some(gate_local_id) = msg["id"].as_u64() {
                    // Find and remove the pending entry by gate index + local id.
                    let mut pending = state.pending.lock().unwrap();
                    let broker_id = pending
                        .iter()
                        .find(|(_, e)| e.gate_idx == gate_idx && e.gate_local_id == gate_local_id)
                        .map(|(&bid, _)| bid);
                    if let Some(bid) = broker_id {
                        pending.remove(&bid);
                        drop(pending);
                        let resolved_msg = json!({"op": "resolved", "id": bid});
                        broadcast_to_tuis(
                            &state,
                            &serde_json::to_string(&resolved_msg).unwrap(),
                        );
                    }
                }
            }
            _ => {}
        }
    }

    // Gate disconnected — resolve all its pending requests.
    debug!(gate_idx, "broker: gate disconnected");
    let mut pending = state.pending.lock().unwrap();
    let to_remove: Vec<u64> = pending
        .iter()
        .filter(|(_, e)| e.gate_idx == gate_idx)
        .map(|(&bid, _)| bid)
        .collect();
    for bid in &to_remove {
        pending.remove(bid);
    }
    drop(pending);

    // Notify TUIs about resolved items.
    for bid in to_remove {
        let resolved_msg = json!({"op": "resolved", "id": bid});
        broadcast_to_tuis(&state, &serde_json::to_string(&resolved_msg).unwrap());
    }

    // Remove gate writer.
    state.gate_writers.lock().unwrap().remove(&gate_idx);
}

/// Handle messages from a TUI connection.
fn handle_tui_reader(
    reader: BufReader<UnixStream>,
    tui_idx: usize,
    state: Arc<BrokerState>,
    _running: Arc<AtomicBool>,
) {
    for line in reader.lines() {
        let Ok(line) = line else { break };
        let Ok(msg) = serde_json::from_str::<Value>(&line) else {
            continue;
        };

        if msg["op"].as_str() == Some("decision") {
            let broker_id = msg["id"].as_u64().unwrap_or(0);
            let approved = msg["approved"].as_bool().unwrap_or(false);

            // Look up the pending entry.
            let entry_info = {
                let pending = state.pending.lock().unwrap();
                pending
                    .get(&broker_id)
                    .map(|e| (e.gate_idx, e.gate_local_id))
            };

            if let Some((gate_idx, gate_local_id)) = entry_info {
                // Forward decision to the originating gate (with gate-local ID).
                let decision_msg = json!({
                    "op": "decision",
                    "id": gate_local_id,
                    "approved": approved,
                });
                let msg_str = serde_json::to_string(&decision_msg).unwrap();
                let gate_writers = state.gate_writers.lock().unwrap();
                if let Some(writer) = gate_writers.get(&gate_idx) {
                    let mut w = writer.lock().unwrap();
                    let _ = writeln!(w, "{msg_str}");
                    let _ = w.flush();
                }
                drop(gate_writers);

                // Remove from pending and notify all TUIs of resolution.
                state.pending.lock().unwrap().remove(&broker_id);
                let resolved_msg = json!({"op": "resolved", "id": broker_id});
                broadcast_to_tuis(
                    &state,
                    &serde_json::to_string(&resolved_msg).unwrap(),
                );
            }
        }
    }

    // TUI disconnected — just remove writer (requests stay pending).
    debug!(tui_idx, "broker: TUI disconnected");
    state.tui_writers.lock().unwrap().remove(&tui_idx);
}

/// Send a message to all connected TUIs. Removes writers that fail.
fn broadcast_to_tuis(state: &BrokerState, msg: &str) {
    let mut tui_writers = state.tui_writers.lock().unwrap();
    let mut dead = Vec::new();
    for (&idx, writer) in tui_writers.iter() {
        let mut w = writer.lock().unwrap();
        if writeln!(w, "{msg}").is_err() || w.flush().is_err() {
            dead.push(idx);
        }
    }
    for idx in dead {
        tui_writers.remove(&idx);
    }
}
