//! Remote TUI support: run the gate TUI in a separate terminal window.
//!
//! The main `insilo-gate` process (MCP server) creates a Unix socket and
//! spawns a terminal emulator running `insilo-gate --tui-connect <socket>`.
//! The two processes communicate with newline-delimited JSON:
//!
//! Main → TUI:  `{"op":"pending","id":N,"action":"...","details":"..."}`
//! Main → TUI:  `{"op":"resolved","id":N}`
//! TUI → Main:  `{"op":"decision","id":N,"approved":true}`

use std::{
    collections::VecDeque,
    io::{BufRead, BufReader, Write},
    os::unix::net::{UnixListener, UnixStream},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};

use anyhow::Result;
use serde_json::{json, Value};

use crate::{PendingRequest, SharedQueue};

// ── Terminal detection ───────────────────────────────────────────────────────

/// (binary_name, args_before_command)
const TERMINAL_CANDIDATES: &[(&str, &[&str])] = &[
    ("kitty", &["--title", "insilo-gate", "--"]),
    ("alacritty", &["--title", "insilo-gate", "-e"]),
    ("wezterm", &["start", "--"]),
    ("foot", &["--title", "insilo-gate", "--"]),
    ("gnome-terminal", &["--title", "insilo-gate", "--"]),
    ("konsole", &["-e"]),
    ("xfce4-terminal", &["--title", "insilo-gate", "-e"]),
    ("xterm", &["-title", "insilo-gate", "-e"]),
];

fn find_terminal() -> Option<(String, Vec<String>)> {
    for var in ["INSILO_TERMINAL", "TERMINAL"] {
        if let Ok(term) = std::env::var(var) {
            if command_exists(&term) {
                return Some((term, vec!["-e".to_string()]));
            }
        }
    }
    for (name, args) in TERMINAL_CANDIDATES {
        if command_exists(name) {
            return Some((
                name.to_string(),
                args.iter().map(|s| s.to_string()).collect(),
            ));
        }
    }
    None
}

fn command_exists(name: &str) -> bool {
    std::process::Command::new("which")
        .arg(name)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

// ── Server side (main process) ───────────────────────────────────────────────

/// Try to spawn the TUI in a separate terminal window. Returns a thread handle
/// that bridges the shared queue to the remote TUI over a Unix socket.
///
/// Returns `None` if no terminal emulator is found (caller should fall back
/// to the local `/dev/tty` TUI).
pub fn spawn_remote_tui(
    queue: SharedQueue,
    running: Arc<AtomicBool>,
    timeout: Option<Duration>,
) -> Option<std::thread::JoinHandle<Result<()>>> {
    let (term_bin, term_args) = find_terminal()?;

    let sock_dir = tempfile::tempdir().ok()?;
    let sock_path = sock_dir.path().join("gate.sock");
    let listener = UnixListener::bind(&sock_path).ok()?;

    let self_bin = std::env::current_exe().ok()?;

    let mut cmd = std::process::Command::new(&term_bin);
    for arg in &term_args {
        cmd.arg(arg);
    }
    cmd.arg(&self_bin)
        .arg("--tui-connect")
        .arg(&sock_path);
    if let Some(t) = timeout {
        cmd.arg("--timeout").arg(t.as_secs().to_string());
    }

    let child = cmd
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .ok()?;

    eprintln!(
        "insilo-gate: TUI opened in {term_bin} (pid {})",
        child.id()
    );

    Some(std::thread::spawn(move || {
        let _sock_dir = sock_dir;
        let _child = child;
        run_server(listener, queue, running)
    }))
}

/// Accept one TUI client connection and bridge queue ↔ socket until shutdown.
fn run_server(
    listener: UnixListener,
    queue: SharedQueue,
    running: Arc<AtomicBool>,
) -> Result<()> {
    listener.set_nonblocking(true)?;

    // Wait for the TUI client to connect.
    let stream = loop {
        if !running.load(Ordering::Relaxed) {
            return Ok(());
        }
        match listener.accept() {
            Ok((stream, _)) => break stream,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(100));
            }
            Err(e) => return Err(e.into()),
        }
    };
    stream.set_nonblocking(false)?;

    let reader_stream = stream.try_clone()?;
    let writer = Arc::new(Mutex::new(std::io::BufWriter::new(stream)));

    // Reader thread: receive decisions from TUI client and respond in queue.
    let queue_for_reader = Arc::clone(&queue);
    let reader_running = Arc::clone(&running);
    let reader_handle = std::thread::spawn(move || {
        let reader = BufReader::new(reader_stream);
        for line in reader.lines() {
            let Ok(line) = line else { break };
            if let Ok(msg) = serde_json::from_str::<Value>(&line) {
                if msg["op"].as_str() == Some("decision") {
                    if let (Some(id), Some(approved)) =
                        (msg["id"].as_u64(), msg["approved"].as_bool())
                    {
                        // Remove from queue and respond — same as TUI's decide().
                        let mut q = queue_for_reader.lock().unwrap();
                        if let Some(pos) = q.iter().position(|r| r.id == id) {
                            if let Some(item) = q.remove(pos) {
                                drop(q);
                                let _ = item.respond.send(approved);
                            }
                        }
                    }
                }
            }
        }
        // Socket closed — TUI exited.
        reader_running.store(false, Ordering::Relaxed);
    });

    // Writer loop: watch queue for new items and forward to TUI.
    let mut known_ids: Vec<u64> = Vec::new();
    while running.load(Ordering::Relaxed) {
        // Collect new requests under the lock, then send outside it.
        let new_requests: Vec<(u64, String, String)> = {
            let q = queue.lock().unwrap();
            q.iter()
                .filter(|req| !known_ids.contains(&req.id))
                .map(|req| (req.id, req.action.clone(), req.details.clone()))
                .collect()
        };

        for (id, action, details) in new_requests {
            known_ids.push(id);
            let msg = json!({
                "op": "pending",
                "id": id,
                "action": action,
                "details": details,
            });
            let mut w = writer.lock().unwrap();
            if writeln!(w, "{}", serde_json::to_string(&msg).unwrap()).is_err() {
                running.store(false, Ordering::Relaxed);
                break;
            }
            let _ = w.flush();
        }

        std::thread::sleep(Duration::from_millis(50));
    }

    let _ = reader_handle.join();
    Ok(())
}

/// Connect to the broker socket as a gate client.
///
/// Used when `insilo run` (outside the sandbox) started a broker on a shared
/// socket and passed the path via `INSILO_GATE_TUI_SOCKET`.  The gate MCP
/// server connects as a client and relays queue requests/decisions through the
/// broker.
pub fn connect_to_broker(
    sock_path: &Path,
    queue: SharedQueue,
    running: Arc<AtomicBool>,
) -> Option<std::thread::JoinHandle<Result<()>>> {
    // Connect to broker with retry (broker may not be ready yet).
    let stream = {
        let deadline = std::time::Instant::now() + Duration::from_secs(30);
        loop {
            match UnixStream::connect(sock_path) {
                Ok(s) => break s,
                Err(_) if std::time::Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(100));
                }
                Err(e) => {
                    eprintln!(
                        "insilo-gate: cannot connect to broker {}: {e}",
                        sock_path.display()
                    );
                    return None;
                }
            }
        }
    };
    stream.set_nonblocking(false).ok();
    eprintln!(
        "insilo-gate: connected to broker on {}",
        sock_path.display()
    );

    // Send hello to identify as a gate.
    {
        let mut w = std::io::BufWriter::new(&stream);
        if writeln!(w, r#"{{"hello":"gate"}}"#).is_err() {
            eprintln!("insilo-gate: failed to send hello to broker");
            return None;
        }
        let _ = w.flush();
    }

    let reader_stream = match stream.try_clone() {
        Ok(s) => s,
        Err(e) => {
            eprintln!("insilo-gate: clone stream: {e}");
            return None;
        }
    };
    let writer = Arc::new(Mutex::new(std::io::BufWriter::new(stream)));

    Some(std::thread::spawn(move || {
        run_broker_client(reader_stream, writer, queue, running)
    }))
}

/// Bridge queue ↔ broker socket (gate as CLIENT of the broker).
fn run_broker_client(
    reader_stream: UnixStream,
    writer: Arc<Mutex<std::io::BufWriter<UnixStream>>>,
    queue: SharedQueue,
    running: Arc<AtomicBool>,
) -> Result<()> {
    // Reader thread: receive decisions from broker.
    let queue_for_reader = Arc::clone(&queue);
    let reader_running = Arc::clone(&running);
    let reader_handle = std::thread::spawn(move || {
        let reader = BufReader::new(reader_stream);
        for line in reader.lines() {
            let Ok(line) = line else { break };
            if let Ok(msg) = serde_json::from_str::<Value>(&line) {
                if msg["op"].as_str() == Some("decision") {
                    if let (Some(id), Some(approved)) =
                        (msg["id"].as_u64(), msg["approved"].as_bool())
                    {
                        let mut q = queue_for_reader.lock().unwrap();
                        if let Some(pos) = q.iter().position(|r| r.id == id) {
                            if let Some(item) = q.remove(pos) {
                                drop(q);
                                let _ = item.respond.send(approved);
                            }
                        }
                    }
                }
            }
        }
        reader_running.store(false, Ordering::Relaxed);
    });

    // Writer loop: watch queue for new/resolved items and forward to broker.
    let mut known_ids: Vec<u64> = Vec::new();
    while running.load(Ordering::Relaxed) {
        let (new_requests, resolved_ids) = {
            let q = queue.lock().unwrap();
            let current_ids: Vec<u64> = q.iter().map(|r| r.id).collect();
            let new: Vec<(u64, String, String)> = q
                .iter()
                .filter(|req| !known_ids.contains(&req.id))
                .map(|req| (req.id, req.action.clone(), req.details.clone()))
                .collect();
            // Find IDs that were in known_ids but are no longer in queue
            // (resolved by auto-approve/deny).
            let resolved: Vec<u64> = known_ids
                .iter()
                .filter(|id| !current_ids.contains(id))
                .copied()
                .collect();
            (new, resolved)
        };

        // Send resolved notifications.
        for id in &resolved_ids {
            known_ids.retain(|k| k != id);
            let msg = json!({"op": "resolved", "id": id});
            let mut w = writer.lock().unwrap();
            if writeln!(w, "{}", serde_json::to_string(&msg).unwrap()).is_err() {
                running.store(false, Ordering::Relaxed);
                break;
            }
            let _ = w.flush();
        }

        // Send new requests.
        for (id, action, details) in new_requests {
            known_ids.push(id);
            let msg = json!({
                "op": "request",
                "id": id,
                "action": action,
                "details": details,
            });
            let mut w = writer.lock().unwrap();
            if writeln!(w, "{}", serde_json::to_string(&msg).unwrap()).is_err() {
                running.store(false, Ordering::Relaxed);
                break;
            }
            let _ = w.flush();
        }

        std::thread::sleep(Duration::from_millis(50));
    }

    let _ = reader_handle.join();
    Ok(())
}

// ── Client side (TUI process) ────────────────────────────────────────────────

/// Run the TUI client: connect to the Unix socket, receive pending requests,
/// show TUI, send decisions back.
///
/// The socket server (MCP gate process) may not be running yet — e.g. when
/// `insilo run` spawns this terminal before Claude Code loads `.mcp.json`.
/// We retry the connection for up to 120 seconds before giving up.
pub fn run_tui_client(sock_path: &Path, timeout: Option<Duration>) -> Result<()> {
    let stream = {
        let deadline = std::time::Instant::now() + Duration::from_secs(120);
        eprintln!(
            "insilo-gate: waiting for gate server on {} …",
            sock_path.display()
        );
        loop {
            match UnixStream::connect(sock_path) {
                Ok(s) => break s,
                Err(_) if std::time::Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(250));
                }
                Err(e) => {
                    return Err(anyhow::anyhow!(
                        "timed out waiting for gate server on {}: {e}",
                        sock_path.display()
                    ));
                }
            }
        }
    };
    eprintln!("insilo-gate: connected to broker");

    // Identify as a TUI client.
    {
        let mut w = std::io::BufWriter::new(&stream);
        writeln!(w, r#"{{"hello":"tui"}}"#)?;
        w.flush()?;
    }

    let reader_stream = stream.try_clone()?;
    let writer = Arc::new(Mutex::new(std::io::BufWriter::new(stream)));

    let queue: SharedQueue = Arc::new(Mutex::new(VecDeque::new()));
    let running = Arc::new(AtomicBool::new(true));

    // Reader thread: receive requests from main process, push to TUI queue.
    let queue_clone = Arc::clone(&queue);
    let running_clone = Arc::clone(&running);
    let writer_clone = Arc::clone(&writer);
    let reader_handle = std::thread::spawn(move || {
        let reader = BufReader::new(reader_stream);
        for line in reader.lines() {
            let Ok(line) = line else { break };
            if let Ok(msg) = serde_json::from_str::<Value>(&line) {
                match msg["op"].as_str() {
                    Some("pending") => {
                        let id = msg["id"].as_u64().unwrap_or(0);
                        let action = msg["action"].as_str().unwrap_or("").to_string();
                        let details = msg["details"].as_str().unwrap_or("").to_string();

                        // When the TUI calls decide(), it sends through this
                        // channel. A forwarder thread picks it up and writes
                        // the decision to the socket.
                        let (tx, rx) = std::sync::mpsc::sync_channel::<bool>(1);
                        let w = Arc::clone(&writer_clone);
                        let req_id = id;
                        std::thread::spawn(move || {
                            if let Ok(approved) = rx.recv() {
                                let msg = json!({
                                    "op": "decision",
                                    "id": req_id,
                                    "approved": approved,
                                });
                                if let Ok(mut w) = w.lock() {
                                    let _ =
                                        writeln!(w, "{}", serde_json::to_string(&msg).unwrap());
                                    let _ = w.flush();
                                }
                            }
                        });

                        queue_clone.lock().unwrap().push_back(PendingRequest {
                            id,
                            action,
                            details,
                            arrived_at: std::time::Instant::now(),
                            respond: tx,
                        });
                    }
                    Some("resolved") => {
                        if let Some(id) = msg["id"].as_u64() {
                            queue_clone.lock().unwrap().retain(|r| r.id != id);
                        }
                    }
                    _ => {}
                }
            }
        }
        // Socket closed — signal TUI to exit.
        running_clone.store(false, Ordering::Relaxed);
    });

    // Run the TUI (blocks until exit).
    let tui_result = crate::tui::run_tui(queue, Arc::clone(&running), timeout);

    running.store(false, Ordering::Relaxed);
    let _ = reader_handle.join();
    tui_result
}

/// Parse `--tui-connect <path>` and `--timeout <secs>` from argv.
pub fn parse_tui_connect_args() -> Option<(PathBuf, Option<Duration>)> {
    let args: Vec<String> = std::env::args().collect();
    let pos = args.iter().position(|a| a == "--tui-connect")?;
    let path = PathBuf::from(args.get(pos + 1)?);
    let timeout = args
        .iter()
        .position(|a| a == "--timeout")
        .and_then(|i| args.get(i + 1))
        .and_then(|s| s.parse::<u64>().ok())
        .filter(|&s| s > 0)
        .map(Duration::from_secs);
    Some((path, timeout))
}
