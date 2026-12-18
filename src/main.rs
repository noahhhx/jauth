//! jauth: connect to an openconnect VPN via AnyConnect SAML.

mod connect;
mod http;
mod java;
mod launch;
mod log;
mod options;
mod tls;
mod uri;
mod xml;

use options::{Options, Spec};

fn main() {
    let args: Vec<String> = std::env::args_os()
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    let code = run(&args[1..]);
    std::process::exit(code);
}

fn run(args: &[String]) -> i32 {
    if args.is_empty() {
        return help();
    }
    let (args, level) = options::parse_global(args);
    log::set_level(level);

    match args[0].as_str() {
        "help" => help(),
        connect::NAME => {
            let mut opts = Options::new(connect::SPECS);
            options::parse_command(&args, &mut opts);
            connect::execute(&connect::Config::from_options(&opts))
        }
        unknown => {
            log::println_stdout(&format!(
                "Unknown command: {unknown}\n  Type 'help' to see available commands."
            ));
            0
        }
    }
}

fn help() -> i32 {
    log::println_stdout(&usage(connect::NAME, connect::HELP, connect::SPECS));
    0
}

/// `Help.execute` for one command: the `Usage:` header, its description and an option table.
fn usage(name: &str, description: &str, specs: &[Spec]) -> String {
    let mut out = format!("Usage: jauth {name} [OPTIONS]\n  {description}\n");
    if !specs.is_empty() {
        out.push_str("Options:\n");
    }
    for spec in specs {
        let required = if spec.required { " [REQUIRED]" } else { "" };
        let default = spec
            .default
            .map(|d| format!(" (default: {d})"))
            .unwrap_or_default();
        out.push_str(&format!(
            "    {:<30} {}{required}{default}\n",
            spec.name, spec.description
        ));
    }
    out.pop();
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn help_text_is_exact() {
        assert_eq!(
            usage(connect::NAME, connect::HELP, connect::SPECS),
            "Usage: jauth connect [OPTIONS]\n\
             \x20 Connect to openconnect VPN via AnyConnect SAML\n\
             Options:\n\
             \x20   --host                         VPN gateway hostname [REQUIRED]\n\
             \x20   --timeout                      Per-request timeout in seconds (default: 30)\n\
             \x20   --browser                      Path to browser to use\n\
             \x20   --ac-version                   AnyConnect version string (default: 5.1.4.74)\n\
             \x20   --no-cert-check                Skip TLS verification of the gateway (default: false)\n\
             \x20   --openconnect                  Path to openconnect binary (default: openconnect)\n\
             \x20   --no-sudo                      Don't prepend sudo when launching openconnect (default: false)"
        );
    }
}
