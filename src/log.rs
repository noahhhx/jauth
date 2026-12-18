//! Console logger.
//!
//! The Java logger never expands `{}` placeholders, so every message is written as its raw
//! template and the call sites pass the template only. That is deliberate and preserved.

use std::io::{IsTerminal, Write};
use std::sync::atomic::{AtomicU8, Ordering};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    Debug,
    Info,
    Warn,
    Error,
}

impl Level {
    pub const ALL: [(&'static str, Level); 4] = [
        ("DEBUG", Level::Debug),
        ("INFO", Level::Info),
        ("WARN", Level::Warn),
        ("ERROR", Level::Error),
    ];

    /// `Level.fromString`: unknown names warn (always, the threshold is still INFO while the
    /// command line is parsed) and fall back to INFO.
    pub fn parse(s: &str) -> Level {
        let upper = s.to_uppercase();
        match Self::ALL.iter().find(|(name, _)| *name == upper) {
            Some(&(_, level)) => level,
            None => {
                warn(
                    "Wrong argument `{}` set for `--log-level`. Valid options are [ {}, {}, {}, {} ]",
                );
                Level::Info
            }
        }
    }

    fn from_u8(n: u8) -> Level {
        Self::ALL[usize::from(n)].1
    }

    fn colour(self) -> &'static str {
        match self {
            Level::Debug => "\x1b[36m",
            Level::Info => "\x1b[35m",
            Level::Warn => "\x1b[33m",
            Level::Error => "\x1b[31m",
        }
    }

    fn label(self) -> &'static str {
        match self {
            Level::Debug => "DEBUG: ",
            Level::Info => "INFO: ",
            Level::Warn => "WARN: ",
            Level::Error => "ERROR: ",
        }
    }
}

static THRESHOLD: AtomicU8 = AtomicU8::new(Level::Info as u8);

pub fn set_level(level: Level) {
    THRESHOLD.store(level as u8, Ordering::Relaxed);
}

/// Like `System.console() != null` on JDK 17: stdin and stdout both attached to a terminal.
fn coloured() -> bool {
    std::io::stdin().is_terminal() && std::io::stdout().is_terminal()
}

/// One logical line, prefix included, newline excluded.
fn format_line(level: Level, colour: bool, msg: &str) -> String {
    if colour {
        format!("{}{}\x1b[0m{msg}", level.colour(), level.label())
    } else {
        format!("{}{msg}", level.label())
    }
}

fn log(level: Level, msg: &str) {
    if level < Level::from_u8(THRESHOLD.load(Ordering::Relaxed)) {
        return;
    }
    let line = format_line(level, coloured(), msg);
    match level {
        Level::Debug | Level::Info => println_stdout(&line),
        Level::Warn | Level::Error => {
            let _ = writeln!(std::io::stderr().lock(), "{line}");
        }
    }
}

/// `System.out.println` that, like `PrintStream`, ignores write errors (e.g. a closed pipe).
pub fn println_stdout(line: &str) {
    let mut out = std::io::stdout().lock();
    let _ = writeln!(out, "{line}");
    let _ = out.flush();
}

pub fn debug(msg: &str) {
    log(Level::Debug, msg);
}

pub fn info(msg: &str) {
    log(Level::Info, msg);
}

pub fn warn(msg: &str) {
    log(Level::Warn, msg);
}

pub fn error(msg: &str) {
    log(Level::Error, msg);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_prefixes() {
        assert_eq!(format_line(Level::Debug, false, "m"), "DEBUG: m");
        assert_eq!(format_line(Level::Info, false, "m"), "INFO: m");
        assert_eq!(format_line(Level::Warn, false, "m"), "WARN: m");
        assert_eq!(format_line(Level::Error, false, "m"), "ERROR: m");
    }

    #[test]
    fn coloured_prefixes() {
        assert_eq!(
            format_line(Level::Debug, true, "m"),
            "\x1b[36mDEBUG: \x1b[0mm"
        );
        assert_eq!(
            format_line(Level::Info, true, "m"),
            "\x1b[35mINFO: \x1b[0mm"
        );
        assert_eq!(
            format_line(Level::Warn, true, "m"),
            "\x1b[33mWARN: \x1b[0mm"
        );
        assert_eq!(
            format_line(Level::Error, true, "m"),
            "\x1b[31mERROR: \x1b[0mm"
        );
    }

    #[test]
    fn levels_are_ordered() {
        assert!(
            Level::Debug < Level::Info && Level::Info < Level::Warn && Level::Warn < Level::Error
        );
    }

    #[test]
    fn level_names_parse_case_insensitively() {
        assert_eq!(Level::parse("debug"), Level::Debug);
        assert_eq!(Level::parse("Warn"), Level::Warn);
        assert_eq!(Level::parse("ERROR"), Level::Error);
        assert_eq!(Level::parse("ınfo"), Level::Info);
    }
}
