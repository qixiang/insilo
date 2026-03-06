/// Returns true if color output should be used.
///
/// Color is enabled when:
/// - The given stream is a terminal (TTY)
/// - The `NO_COLOR` environment variable is **not** set (per <https://no-color.org>)
///
/// This should be called with `std::io::stdout()` or `std::io::stderr()`
/// depending on which stream the caller writes to.
pub fn use_color(stream: &impl std::io::IsTerminal) -> bool {
    stream.is_terminal() && std::env::var_os("NO_COLOR").is_none()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn use_color_returns_false_for_non_terminal() {
        // In tests, stdout/stderr are typically not terminals.
        assert!(!use_color(&std::io::stdout()));
    }

    #[test]
    fn use_color_returns_false_for_stderr_non_terminal() {
        assert!(!use_color(&std::io::stderr()));
    }
}
