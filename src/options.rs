//! Command line options as data, plus the two (quirky) parsers that fill them in.

use crate::java;
use crate::log::{self, Level};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// `Integer.parseInt`.
    Int,
    Text,
    /// `Boolean.parseBoolean`.
    Flag,
    Level,
}

pub struct Spec {
    pub name: &'static str,
    pub description: &'static str,
    /// Raw default, also what `help` prints after `(default: ...)`.
    pub default: Option<&'static str>,
    pub kind: Kind,
    pub required: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Value {
    Int(i32),
    Text(String),
    Flag(bool),
    Level(Level),
}

impl Kind {
    /// `Option.setValue(raw)`. A parse failure is an uncaught exception in Java.
    fn parse(self, raw: Option<&str>) -> Value {
        match self {
            Kind::Int => match java::parse_int(raw.unwrap_or("null")) {
                Ok(n) => Value::Int(n),
                Err(msg) => java::uncaught(&format!("java.lang.NumberFormatException: {msg}")),
            },
            Kind::Text => Value::Text(raw.unwrap_or_default().to_owned()),
            Kind::Flag => Value::Flag(raw.is_some_and(|s| s.eq_ignore_ascii_case("true"))),
            Kind::Level => Value::Level(Level::parse(raw.unwrap_or_default())),
        }
    }
}

pub const LOG_LEVEL: &str = "--log-level";

pub const GLOBAL: &[Spec] = &[Spec {
    name: LOG_LEVEL,
    description: "Set the logging level for the program run.",
    default: Some("INFO"),
    kind: Kind::Level,
    required: false,
}];

pub struct Options {
    specs: &'static [Spec],
    values: Vec<Option<Value>>,
}

impl Options {
    pub fn new(specs: &'static [Spec]) -> Self {
        let values = specs
            .iter()
            .map(|s| s.default.map(|d| s.kind.parse(Some(d))))
            .collect();
        Options { specs, values }
    }

    fn index(&self, name: &str) -> Option<usize> {
        self.specs.iter().position(|s| s.name == name)
    }

    pub fn get(&self, name: &str) -> Option<&Value> {
        self.values[self.index(name)?].as_ref()
    }

    pub fn text(&self, name: &str) -> Option<&str> {
        match self.get(name) {
            Some(Value::Text(s)) => Some(s),
            _ => None,
        }
    }

    pub fn int(&self, name: &str) -> Option<i32> {
        match self.get(name) {
            Some(Value::Int(n)) => Some(*n),
            _ => None,
        }
    }

    pub fn flag(&self, name: &str) -> bool {
        matches!(self.get(name), Some(Value::Flag(true)))
    }

    fn set(&mut self, idx: usize, raw: Option<&str>) {
        self.values[idx] = Some(self.specs[idx].kind.parse(raw));
    }
}

/// `GlobalOptions.parse`: returns the argument list to hand to the command and the log level.
///
/// Ported literally, including that every removal is computed from the original argument
/// list so only the last `--log-level=` survives as a removal.
pub fn parse_global(args: &[String]) -> (Vec<String>, Level) {
    let mut opts = Options::new(GLOBAL);
    let mut rest = args.to_vec();
    for (i, arg) in args.iter().enumerate().skip(1) {
        if arg.starts_with("--") {
            if let Some((key, value)) = arg.split_once('=') {
                let Some(idx) = opts.index(key) else { continue };
                opts.set(idx, Some(value));
                rest = args.to_vec();
                rest.remove(i);
            }
        } else if arg.contains('-') {
            log::error("Yeah you need to do your todos bro");
        }
    }
    let level = match opts.get(LOG_LEVEL) {
        Some(Value::Level(l)) => *l,
        _ => Level::Info,
    };
    (rest, level)
}

/// `InputParser.parse`: fills `opts` from `args` (skipping the command name) and exits 1 when
/// a required option is still unset.
pub fn parse_command(args: &[String], opts: &mut Options) {
    let mut i = 1;
    while i < args.len() {
        let arg = &args[i];
        if arg.starts_with("--") {
            match arg.split_once('=') {
                Some((key, value)) => {
                    if let Some(idx) = opts.index(key) {
                        opts.set(idx, Some(value));
                    }
                }
                None => i = apply_flag(opts, args, i, arg),
            }
        } else if arg.starts_with('-') && java::utf16_len(arg) == 2 {
            i = apply_flag(opts, args, i, arg);
        }
        i += 1;
    }
    for spec in opts.specs.iter().filter(|s| s.required) {
        if opts.get(spec.name).is_none() {
            log::error(&format!("[{}] is a required option.", spec.name));
            std::process::exit(1);
        }
    }
}

fn apply_flag(opts: &mut Options, args: &[String], i: usize, name: &str) -> usize {
    let Some(idx) = opts.index(name) else {
        return i;
    };
    if opts.specs[idx].kind == Kind::Flag {
        opts.set(idx, None);
    } else if let Some(next) = args.get(i + 1).filter(|a| !a.starts_with('-')) {
        opts.set(idx, Some(next));
        return i + 1;
    }
    i
}

#[cfg(test)]
mod tests {
    use super::*;

    const SPECS: &[Spec] = &[
        Spec {
            name: "--host",
            description: "",
            default: None,
            kind: Kind::Text,
            required: true,
        },
        Spec {
            name: "--timeout",
            description: "",
            default: Some("30"),
            kind: Kind::Int,
            required: false,
        },
        Spec {
            name: "--no-cert-check",
            description: "",
            default: Some("false"),
            kind: Kind::Flag,
            required: false,
        },
        Spec {
            name: "--browser",
            description: "",
            default: None,
            kind: Kind::Text,
            required: false,
        },
    ];

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    fn parsed(list: &[&str]) -> Options {
        let mut opts = Options::new(SPECS);
        parse_command(&args(list), &mut opts);
        opts
    }

    #[test]
    fn defaults_apply() {
        let opts = parsed(&["connect", "--host=h"]);
        assert_eq!(opts.int("--timeout"), Some(30));
        assert!(!opts.flag("--no-cert-check"));
        assert_eq!(opts.text("--browser"), None);
    }

    #[test]
    fn equals_and_space_forms() {
        let opts = parsed(&[
            "connect",
            "--host",
            "a.b",
            "--timeout=5",
            "--browser",
            "/bin/x",
        ]);
        assert_eq!(opts.text("--host"), Some("a.b"));
        assert_eq!(opts.int("--timeout"), Some(5));
        assert_eq!(opts.text("--browser"), Some("/bin/x"));
    }

    #[test]
    fn space_form_does_not_take_dash_values() {
        let opts = parsed(&["connect", "--host=h", "--timeout", "-5"]);
        assert_eq!(opts.int("--timeout"), Some(30));
    }

    #[test]
    fn bare_flag_stays_false_and_resets_a_true() {
        assert!(!parsed(&["connect", "--host=h", "--no-cert-check"]).flag("--no-cert-check"));
        assert!(parsed(&["connect", "--host=h", "--no-cert-check=true"]).flag("--no-cert-check"));
        assert!(parsed(&["connect", "--host=h", "--no-cert-check=TrUe"]).flag("--no-cert-check"));
        assert!(!parsed(&["connect", "--host=h", "--no-cert-check=yes"]).flag("--no-cert-check"));
        assert!(
            !parsed(&[
                "connect",
                "--host=h",
                "--no-cert-check=true",
                "--no-cert-check"
            ])
            .flag("--no-cert-check")
        );
    }

    #[test]
    fn flag_does_not_consume_following_argument() {
        let opts = parsed(&["connect", "--no-cert-check", "true", "--host=h"]);
        assert!(!opts.flag("--no-cert-check"));
    }

    #[test]
    fn unknown_and_short_options_are_ignored() {
        let opts = parsed(&["connect", "--bogus=1", "--bogus", "-x", "-xy", "--host=h"]);
        assert_eq!(opts.text("--host"), Some("h"));
    }

    #[test]
    fn short_option_swallows_nothing() {
        let opts = parsed(&["connect", "-h", "stray", "--host=h"]);
        assert_eq!(opts.text("--host"), Some("h"));
    }

    #[test]
    fn value_may_contain_equals() {
        let opts = parsed(&["connect", "--host=a=b"]);
        assert_eq!(opts.text("--host"), Some("a=b"));
    }

    #[test]
    fn empty_value_is_a_value() {
        let opts = parsed(&["connect", "--host="]);
        assert_eq!(opts.text("--host"), Some(""));
    }

    #[test]
    fn later_option_wins() {
        let opts = parsed(&["connect", "--host=a", "--host=b"]);
        assert_eq!(opts.text("--host"), Some("b"));
    }

    #[test]
    fn global_level_is_extracted_and_removed() {
        let (rest, level) = parse_global(&args(&["connect", "--host=h", "--log-level=debug"]));
        assert_eq!(rest, args(&["connect", "--host=h"]));
        assert_eq!(level, Level::Debug);
    }

    #[test]
    fn global_only_the_last_removal_survives() {
        let (rest, level) = parse_global(&args(&[
            "connect",
            "--log-level=warn",
            "--log-level=error",
            "--host=h",
        ]));
        // Each removal is taken from the original list, so the first one is back.
        assert_eq!(rest, args(&["connect", "--log-level=warn", "--host=h"]));
        assert_eq!(level, Level::Error);
    }

    #[test]
    fn global_ignores_command_position_and_space_form() {
        let (rest, level) = parse_global(&args(&["--log-level=debug", "connect"]));
        assert_eq!(rest, args(&["--log-level=debug", "connect"]));
        assert_eq!(level, Level::Info);
        let (rest, level) = parse_global(&args(&["connect", "--log-level", "debug"]));
        assert_eq!(rest, args(&["connect", "--log-level", "debug"]));
        assert_eq!(level, Level::Info);
    }

    #[test]
    fn global_leaves_other_equals_options_alone() {
        let (rest, _) = parse_global(&args(&["connect", "--host=h", "--timeout=5"]));
        assert_eq!(rest, args(&["connect", "--host=h", "--timeout=5"]));
    }
}
