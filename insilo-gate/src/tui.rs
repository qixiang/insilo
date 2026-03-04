//! Ratatui TUI for insilo-gate.
//!
//! Runs on a background thread and draws on `/dev/tty` (the operator's
//! terminal).  stdin/stdout are used exclusively for MCP JSON-RPC.
//!
//! When stdin is not a tty (i.e. it's a pipe), crossterm automatically opens
//! `/dev/tty` for its own event reading, so `event::poll()` / `event::read()`
//! receive keyboard events from the terminal, not from the MCP pipe.
//!
//! Key bindings
//! ────────────
//!   y / Enter  Approve focused request
//!   n          Deny focused request
//!   ↑ / k      Move selection up
//!   ↓ / j      Move selection down
//!   q / Esc    Deny all pending requests and exit

use std::{
    collections::VecDeque,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use anyhow::Result;
use crossterm::{
    event::{self, Event, KeyCode, KeyEventKind},
    execute,
    terminal::{EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode},
};
use ratatui::{
    Frame, Terminal,
    backend::CrosstermBackend,
    layout::{Alignment, Constraint, Direction, Layout, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, BorderType, Borders, List, ListItem, Paragraph},
};

use crate::{PendingRequest, SharedQueue};

// ── App state ─────────────────────────────────────────────────────────────────

struct App {
    queue: SharedQueue,
    selected: usize,
}

impl App {
    fn new(queue: SharedQueue) -> Self {
        Self { queue, selected: 0 }
    }

    fn queue_len(&self) -> usize {
        self.queue.lock().unwrap().len()
    }

    fn move_up(&mut self) {
        if self.selected > 0 {
            self.selected -= 1;
        }
    }

    fn move_down(&mut self) {
        let n = self.queue_len();
        if n > 0 && self.selected < n - 1 {
            self.selected += 1;
        }
    }

    /// Remove the focused request from the queue and send the decision.
    fn decide(&mut self, approved: bool) {
        let mut q = self.queue.lock().unwrap();
        if q.is_empty() {
            return;
        }
        let idx = self.selected.min(q.len().saturating_sub(1));
        if let Some(item) = q.remove(idx) {
            let new_len = q.len();
            drop(q); // Release lock before send() to avoid holding it longer than needed.
            let _ = item.respond.send(approved);
            if self.selected >= new_len && self.selected > 0 {
                self.selected -= 1;
            }
        }
    }

    /// Deny every request in the queue (called on operator quit).
    fn deny_all(&mut self) {
        let drained: Vec<PendingRequest> = {
            let mut q = self.queue.lock().unwrap();
            q.drain(..).collect()
        };
        for item in drained {
            let _ = item.respond.send(false);
        }
        self.selected = 0;
    }
}

// ── TUI entry point ───────────────────────────────────────────────────────────

/// Run the ratatui TUI.  Returns when the operator presses q/Esc or when
/// `running` is set to false by the MCP thread (stdin closed).
pub fn run_tui(queue: SharedQueue, running: Arc<AtomicBool>) -> Result<()> {
    // Open /dev/tty for writing (the terminal display).
    // crossterm's event reader opens its own /dev/tty fd for reading when
    // stdin is not a tty, so we don't need a separate read handle here.
    let tty = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")?;

    enable_raw_mode()?;
    let mut out = std::io::BufWriter::new(tty);
    execute!(out, EnterAlternateScreen)?;

    let backend = CrosstermBackend::new(out);
    let mut terminal = Terminal::new(backend)?;

    let mut app = App::new(queue);
    let result = event_loop(&mut terminal, &mut app, &running);

    // Always restore the terminal, even if an error occurred.
    let _ = execute!(terminal.backend_mut(), LeaveAlternateScreen);
    let _ = disable_raw_mode();

    result
}

fn event_loop<W: std::io::Write>(
    terminal: &mut Terminal<CrosstermBackend<W>>,
    app: &mut App,
    running: &AtomicBool,
) -> Result<()> {
    loop {
        // Exit if the MCP thread signalled shutdown (e.g. stdin closed).
        if !running.load(Ordering::Relaxed) {
            app.deny_all();
            return Ok(());
        }

        terminal.draw(|f| render(f, app))?;

        // 100 ms timeout so we notice queue changes and the running flag quickly.
        if event::poll(Duration::from_millis(100))? {
            if let Event::Key(key) = event::read()? {
                if key.kind != KeyEventKind::Press {
                    continue;
                }
                match key.code {
                    KeyCode::Char('y') | KeyCode::Enter => app.decide(true),
                    KeyCode::Char('n') => app.decide(false),
                    KeyCode::Up | KeyCode::Char('k') => app.move_up(),
                    KeyCode::Down | KeyCode::Char('j') => app.move_down(),
                    KeyCode::Char('q') | KeyCode::Esc => {
                        app.deny_all();
                        return Ok(());
                    }
                    _ => {}
                }
            }
        }
    }
}

// ── Rendering ─────────────────────────────────────────────────────────────────

fn render(f: &mut Frame, app: &App) {
    let area = f.area();
    // Hold the lock only for the duration of the render — a few µs at most.
    let q = app.queue.lock().unwrap();
    if q.is_empty() {
        render_idle(f, area);
    } else {
        render_queue(f, area, &q, app.selected);
    }
}

fn render_idle(f: &mut Frame, area: Rect) {
    let block = Block::default()
        .title(" insilo-gate ")
        .title_alignment(Alignment::Center)
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(Color::DarkGray));
    let inner = block.inner(area);
    f.render_widget(block, area);

    // Vertically centre the two message lines.
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Percentage(45),
            Constraint::Length(1),
            Constraint::Length(1),
            Constraint::Percentage(54),
        ])
        .split(inner);

    f.render_widget(
        Paragraph::new("Waiting for agent requests…")
            .style(Style::default().fg(Color::DarkGray))
            .alignment(Alignment::Center),
        rows[1],
    );
    f.render_widget(
        Paragraph::new(
            "The agent must call gate(action, details) before each significant action.",
        )
        .style(
            Style::default()
                .fg(Color::DarkGray)
                .add_modifier(Modifier::DIM),
        )
        .alignment(Alignment::Center),
        rows[2],
    );
}

fn render_queue(f: &mut Frame, area: Rect, q: &VecDeque<PendingRequest>, selected: usize) {
    // Layout: list (expandable) + help bar (3 lines).
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Min(3), Constraint::Length(3)])
        .split(area);

    // ── Request list ──────────────────────────────────────────────────────────
    let n = q.len();
    let title = format!(" insilo-gate  ·  {} pending ", n);
    let list_block = Block::default()
        .title(title)
        .title_alignment(Alignment::Center)
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(Color::Yellow));

    let items: Vec<ListItem> = q
        .iter()
        .enumerate()
        .map(|(i, req)| {
            let focused = i == selected;
            let marker = if focused { "▸ " } else { "  " };
            let action_style = if focused {
                Style::default()
                    .fg(Color::Yellow)
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(Color::White)
            };
            let details_style = if focused {
                Style::default().fg(Color::Gray)
            } else {
                Style::default().fg(Color::DarkGray)
            };

            // Show only the first line of details to keep the layout predictable.
            let details_line = req.details.lines().next().unwrap_or("").to_owned();

            ListItem::new(vec![
                Line::from(vec![
                    Span::raw(marker),
                    Span::styled(req.action.clone(), action_style),
                ]),
                Line::from(vec![
                    Span::raw("  "),
                    Span::styled(details_line, details_style),
                ]),
                Line::from(""), // blank separator between items
            ])
        })
        .collect();

    f.render_widget(List::new(items).block(list_block), chunks[0]);

    // ── Help bar ──────────────────────────────────────────────────────────────
    let help_block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(Color::DarkGray));
    let help_inner = help_block.inner(chunks[1]);
    f.render_widget(help_block, chunks[1]);

    let help = Paragraph::new(Line::from(vec![
        Span::styled(
            " y/⏎ ",
            Style::default()
                .fg(Color::Green)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw("Approve   "),
        Span::styled(
            " n ",
            Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
        ),
        Span::raw("Deny   "),
        Span::styled(" ↑↓ jk ", Style::default().fg(Color::Cyan)),
        Span::raw("Navigate   "),
        Span::styled(" q ", Style::default().fg(Color::Yellow)),
        Span::raw("Quit (deny all)"),
    ]))
    .alignment(Alignment::Center);
    f.render_widget(help, help_inner);
}
