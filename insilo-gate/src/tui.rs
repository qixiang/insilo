//! Ratatui TUI for insilo-gate.
//!
//! Runs on a background thread and draws on `/dev/tty`.  When stdin is a pipe,
//! crossterm automatically uses `/dev/tty` for keyboard events too, so there is
//! no interference with the MCP JSON-RPC loop on the main thread.
//!
//! Layout (when requests are pending)
//! ────────────────────────────────────
//!  ╭── insilo-gate · N pending ─────────╮
//!  │  ▸ bash                just now  │   ← compact list (40% height)
//!  │    rm -rf /tmp/build             │
//!  │    file_delete            5s ago │
//!  │    /home/user/x                  │
//!  ╰──────────────────────────────────╯
//!  ╭── bash · just now ───────────────╮
//!  │  rm -rf /tmp/build               │   ← full-text detail panel
//!  │                                  │     (word-wrapped, expandable)
//!  │  Removes build artefacts before  │
//!  │  a fresh compile.                │
//!  ╰──────────────────────────────────╯
//!  ╭── y/⏎ Approve  n Deny  ↑↓ jk ───╮   ← help bar (3 lines)
//!
//! Key bindings: y/Enter approve, n deny, ↑↓/jk navigate, PgUp/PgDn scroll detail, q/Esc deny-all+quit.

use std::{
    collections::VecDeque,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};

use anyhow::Result;
use crossterm::{
    event::{self, Event, KeyCode, KeyEventKind},
    execute,
    terminal::{disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen},
};
use ratatui::{
    backend::CrosstermBackend,
    layout::{Alignment, Constraint, Direction, Layout, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, BorderType, Borders, List, ListItem, Paragraph, Wrap},
    Frame, Terminal,
};

use crate::{PendingRequest, SharedQueue};

// ── Time formatting ───────────────────────────────────────────────────────────

pub fn format_elapsed(d: Duration) -> String {
    let secs = d.as_secs();
    if secs < 10 {
        "just now".to_owned()
    } else if secs < 60 {
        format!("{secs}s ago")
    } else {
        format!("{}m {}s ago", secs / 60, secs % 60)
    }
}

/// Format time remaining before auto-deny.  Returns `(label, urgent)` where
/// `urgent` is true when ≤ 10 s remain (render in red instead of yellow).
pub fn format_remaining(timeout: Duration, arrived_at: Instant) -> (String, bool) {
    let elapsed = arrived_at.elapsed();
    if elapsed >= timeout {
        ("T-0s".to_owned(), true)
    } else {
        let remaining = (timeout - elapsed).as_secs();
        (format!("T-{remaining}s"), remaining <= 10)
    }
}

// ── App state ─────────────────────────────────────────────────────────────────

struct App {
    queue: SharedQueue,
    selected: usize,
    /// Vertical scroll offset for the detail panel (reset on selection change).
    detail_scroll: u16,
    /// Per-request auto-deny timeout (None = wait indefinitely).
    timeout: Option<Duration>,
}

impl App {
    fn new(queue: SharedQueue, timeout: Option<Duration>) -> Self {
        Self {
            queue,
            selected: 0,
            detail_scroll: 0,
            timeout,
        }
    }

    fn queue_len(&self) -> usize {
        self.queue.lock().unwrap().len()
    }

    fn move_up(&mut self) {
        if self.selected > 0 {
            self.selected -= 1;
            self.detail_scroll = 0;
        }
    }

    fn move_down(&mut self) {
        let n = self.queue_len();
        if n > 0 && self.selected < n - 1 {
            self.selected += 1;
            self.detail_scroll = 0;
        }
    }

    fn scroll_detail_up(&mut self) {
        self.detail_scroll = self.detail_scroll.saturating_sub(1);
    }

    fn scroll_detail_down(&mut self) {
        self.detail_scroll = self.detail_scroll.saturating_add(1);
    }

    /// Remove the focused item and send the decision.
    fn decide(&mut self, approved: bool) {
        let mut q = self.queue.lock().unwrap();
        if q.is_empty() {
            return;
        }
        let idx = self.selected.min(q.len().saturating_sub(1));
        if let Some(item) = q.remove(idx) {
            let new_len = q.len();
            drop(q); // Release lock before send().
            let _ = item.respond.send(approved);
            if self.selected >= new_len && self.selected > 0 {
                self.selected -= 1;
            }
            self.detail_scroll = 0;
        }
    }

    /// Deny every queued request (called on q/Esc or shutdown signal).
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

pub fn run_tui(
    queue: SharedQueue,
    running: Arc<AtomicBool>,
    timeout: Option<Duration>,
) -> Result<()> {
    let mut app = App::new(queue.clone(), timeout);

    // Wait for the first pending request before entering the TUI.
    // This avoids flashing the idle screen when no gate calls arrive
    // (e.g. `claude -p "..."` finishes quickly).
    loop {
        if !running.load(Ordering::Relaxed) {
            app.deny_all();
            return Ok(());
        }
        if queue.lock().unwrap().len() > 0 {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }

    let tty = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")?;

    enable_raw_mode()?;
    let mut out = std::io::BufWriter::new(tty);
    execute!(out, EnterAlternateScreen)?;

    let backend = CrosstermBackend::new(out);
    let mut terminal = Terminal::new(backend)?;

    let result = event_loop(&mut terminal, &mut app, &running);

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
        if !running.load(Ordering::Relaxed) {
            app.deny_all();
            return Ok(());
        }

        terminal.draw(|f| render(f, app))?;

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
                    KeyCode::PageUp => app.scroll_detail_up(),
                    KeyCode::PageDown => app.scroll_detail_down(),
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
    let q = app.queue.lock().unwrap();
    if q.is_empty() {
        render_idle(f, area);
    } else if q.len() == 1 {
        render_single(f, area, &q[0], app.detail_scroll, app.timeout);
    } else {
        render_queue(f, area, &q, app.selected, app.detail_scroll, app.timeout);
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
        Paragraph::new("The agent must call gate(action, details) before each significant action.")
            .style(
                Style::default()
                    .fg(Color::DarkGray)
                    .add_modifier(Modifier::DIM),
            )
            .alignment(Alignment::Center),
        rows[2],
    );
}

fn render_single(
    f: &mut Frame,
    area: Rect,
    req: &PendingRequest,
    detail_scroll: u16,
    timeout: Option<Duration>,
) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Min(5), Constraint::Length(3)])
        .split(area);

    let (time_str, urgent) = if let Some(t) = timeout {
        format_remaining(t, req.arrived_at)
    } else {
        (format_elapsed(req.arrived_at.elapsed()), false)
    };
    let border_color = if urgent { Color::Red } else { Color::Yellow };
    let block = Block::default()
        .title(format!(" insilo-gate  ·  {} · {} ", req.action, time_str))
        .title_alignment(Alignment::Center)
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(border_color));

    let detail = Paragraph::new(req.details.as_str())
        .block(block)
        .style(Style::default().fg(Color::Gray))
        .wrap(Wrap { trim: false })
        .scroll((detail_scroll, 0));

    f.render_widget(detail, chunks[0]);
    render_help_bar(f, chunks[1]);
}

fn render_queue(
    f: &mut Frame,
    area: Rect,
    q: &VecDeque<PendingRequest>,
    selected: usize,
    detail_scroll: u16,
    timeout: Option<Duration>,
) {
    // ── Layout: list (40%) | detail panel (rest) | help bar (3 lines) ─────────
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Percentage(40),
            Constraint::Min(5),
            Constraint::Length(3),
        ])
        .split(area);

    // ── Compact list panel ────────────────────────────────────────────────────
    let n = q.len();
    let list_block = Block::default()
        .title(format!(" insilo-gate  ·  {} pending ", n))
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
            let summary_style = if focused {
                Style::default().fg(Color::Gray)
            } else {
                Style::default().fg(Color::DarkGray)
            };
            // When a timeout is set: show "T-Xs" countdown; turn red when ≤ 10 s remain.
            let (time_str, urgent) = if let Some(t) = timeout {
                format_remaining(t, req.arrived_at)
            } else {
                (format_elapsed(req.arrived_at.elapsed()), false)
            };
            let ts_style = if urgent {
                Style::default().fg(Color::Red).add_modifier(Modifier::BOLD)
            } else {
                Style::default()
                    .fg(if focused {
                        Color::Yellow
                    } else {
                        Color::DarkGray
                    })
                    .add_modifier(Modifier::DIM)
            };

            // Show only the first line as the summary — full text is in the detail panel.
            let summary = req.details.lines().next().unwrap_or("").to_owned();

            ListItem::new(vec![
                Line::from(vec![
                    Span::raw(marker),
                    Span::styled(req.action.clone(), action_style),
                    Span::raw("  "),
                    Span::styled(time_str, ts_style),
                ]),
                Line::from(vec![Span::raw("  "), Span::styled(summary, summary_style)]),
                Line::from(""), // blank separator between items
            ])
        })
        .collect();

    f.render_widget(List::new(items).block(list_block), chunks[0]);

    // ── Full-text detail panel ────────────────────────────────────────────────
    let focused_idx = selected.min(q.len().saturating_sub(1));
    if let Some(req) = q.get(focused_idx) {
        let (time_str, urgent) = if let Some(t) = timeout {
            format_remaining(t, req.arrived_at)
        } else {
            (format_elapsed(req.arrived_at.elapsed()), false)
        };
        let detail_border_color = if urgent { Color::Red } else { Color::Yellow };
        let detail_block = Block::default()
            .title(format!(" {} · {} ", req.action, time_str))
            .title_alignment(Alignment::Left)
            .borders(Borders::ALL)
            .border_type(BorderType::Rounded)
            .border_style(Style::default().fg(detail_border_color));

        let detail = Paragraph::new(req.details.as_str())
            .block(detail_block)
            .style(Style::default().fg(Color::Gray))
            .wrap(Wrap { trim: false })
            .scroll((detail_scroll, 0));

        f.render_widget(detail, chunks[1]);
    }

    render_help_bar(f, chunks[2]);
}

fn render_help_bar(f: &mut Frame, area: Rect) {
    let help_block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(Color::DarkGray));
    let help_inner = help_block.inner(area);
    f.render_widget(help_block, area);

    f.render_widget(
        Paragraph::new(Line::from(vec![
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
            Span::styled(" PgUp/Dn ", Style::default().fg(Color::Cyan)),
            Span::raw("Scroll   "),
            Span::styled(" q ", Style::default().fg(Color::Yellow)),
            Span::raw("Quit (deny all)"),
        ]))
        .alignment(Alignment::Center),
        help_inner,
    );
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn elapsed_just_now() {
        assert_eq!(format_elapsed(Duration::from_secs(0)), "just now");
        assert_eq!(format_elapsed(Duration::from_secs(9)), "just now");
    }

    #[test]
    fn elapsed_seconds() {
        assert_eq!(format_elapsed(Duration::from_secs(10)), "10s ago");
        assert_eq!(format_elapsed(Duration::from_secs(59)), "59s ago");
    }

    #[test]
    fn elapsed_minutes() {
        assert_eq!(format_elapsed(Duration::from_secs(60)), "1m 0s ago");
        assert_eq!(format_elapsed(Duration::from_secs(90)), "1m 30s ago");
        assert_eq!(format_elapsed(Duration::from_secs(125)), "2m 5s ago");
    }

    fn parse_remaining_secs(label: &str) -> u64 {
        label
            .strip_prefix("T-")
            .and_then(|s| s.strip_suffix('s'))
            .and_then(|n| n.parse().ok())
            .expect("label should be T-Xs")
    }

    #[test]
    fn remaining_not_urgent() {
        // 30 s timeout, arrived ~5 s ago → ~25 s remaining, not urgent.
        // Allow ±1 s to absorb sub-millisecond elapsed-time drift in tests.
        let arrived = Instant::now() - Duration::from_secs(5);
        let (label, urgent) = format_remaining(Duration::from_secs(30), arrived);
        let secs = parse_remaining_secs(&label);
        assert!(
            (24..=25).contains(&secs),
            "expected ~25s remaining, got {label}"
        );
        assert!(!urgent);
    }

    #[test]
    fn remaining_urgent() {
        // 30 s timeout, arrived ~25 s ago → ~5 s remaining, urgent.
        let arrived = Instant::now() - Duration::from_secs(25);
        let (label, urgent) = format_remaining(Duration::from_secs(30), arrived);
        let secs = parse_remaining_secs(&label);
        assert!(
            (4..=5).contains(&secs),
            "expected ~5s remaining, got {label}"
        );
        assert!(urgent);
    }

    #[test]
    fn remaining_expired() {
        // Timeout already exceeded
        let arrived = Instant::now() - Duration::from_secs(60);
        let (label, urgent) = format_remaining(Duration::from_secs(30), arrived);
        assert_eq!(label, "T-0s");
        assert!(urgent);
    }
}
