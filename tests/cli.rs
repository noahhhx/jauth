//! Command line behaviour that needs no gateway: help, errors and option parsing quirks.

mod support;

use support::jauth;

const HELP: &str = "Usage: jauth connect [OPTIONS]
  Connect to openconnect VPN via AnyConnect SAML
Options:
    --host                         VPN gateway hostname [REQUIRED]
    --timeout                      Per-request timeout in seconds (default: 30)
    --browser                      Path to browser to use
    --ac-version                   AnyConnect version string (default: 5.1.4.74)
    --no-cert-check                Skip TLS verification of the gateway (default: false)
    --openconnect                  Path to openconnect binary (default: openconnect)
    --no-sudo                      Don't prepend sudo when launching openconnect (default: false)
";

#[test]
fn no_arguments_prints_help() {
    let out = jauth(&[], "");
    assert_eq!(
        (out.stdout.as_str(), out.stderr.as_str(), out.code),
        (HELP, "", 0)
    );
}

#[test]
fn help_ignores_further_arguments() {
    for args in [
        &["help"][..],
        &["help", "--anything"],
        &["help", "--host=x"],
    ] {
        let out = jauth(args, "");
        assert_eq!(
            (out.stdout.as_str(), out.stderr.as_str(), out.code),
            (HELP, "", 0),
            "{args:?}"
        );
    }
}

#[test]
fn unknown_command_is_reported_on_stdout_with_exit_zero() {
    let out = jauth(&["frobnicate"], "");
    assert_eq!(
        out.stdout,
        "Unknown command: frobnicate\n  Type 'help' to see available commands.\n"
    );
    assert_eq!((out.stderr.as_str(), out.code), ("", 0));
}

#[test]
fn log_level_in_command_position_is_an_unknown_command() {
    let out = jauth(&["--log-level=debug", "connect"], "");
    assert_eq!(
        out.stdout,
        "Unknown command: --log-level=debug\n  Type 'help' to see available commands.\n"
    );
    assert_eq!(out.code, 0);
}

#[test]
fn missing_host_is_a_usage_error() {
    let out = jauth(&["connect"], "");
    assert_eq!(out.stdout, "");
    assert_eq!(out.stderr, "ERROR: [--host] is a required option.\n");
    assert_eq!(out.code, 1);
}

#[test]
fn host_flag_without_a_value_is_still_missing() {
    for args in [
        &["connect", "--host"][..],
        &["connect", "--host", "--timeout=5"],
    ] {
        let out = jauth(args, "");
        assert_eq!(
            out.stderr, "ERROR: [--host] is a required option.\n",
            "{args:?}"
        );
        assert_eq!(out.code, 1);
    }
}

#[test]
fn unparsable_timeout_crashes_like_the_jvm() {
    for (value, shown) in [
        ("abc", "abc"),
        ("", ""),
        ("1.5", "1.5"),
        ("99999999999", "99999999999"),
    ] {
        let out = jauth(
            &[
                "connect",
                "--host=localhost:1",
                &format!("--timeout={value}"),
            ],
            "",
        );
        assert_eq!(
            out.stderr,
            format!(
                "Exception in thread \"main\" java.lang.NumberFormatException: For input string: \"{shown}\"\n"
            )
        );
        assert_eq!((out.stdout.as_str(), out.code), ("", 1), "{value:?}");
    }
}

#[test]
fn timeout_given_with_a_space_is_parsed_too() {
    let out = jauth(&["connect", "--host=localhost:1", "--timeout", "x"], "");
    assert!(out.stderr.contains("For input string: \"x\""));
    assert_eq!(out.code, 1);
}

#[test]
fn non_positive_timeouts_crash_in_the_client_builder() {
    for (value, duration) in [("0", "PT0S"), ("-1", "PT-1S"), ("-90", "PT-1M-30S")] {
        let out = jauth(
            &[
                "connect",
                "--host=localhost:1",
                &format!("--timeout={value}"),
            ],
            "",
        );
        assert_eq!(
            out.stderr,
            format!(
                "Exception in thread \"main\" java.lang.IllegalArgumentException: Invalid duration: {duration}\n"
            )
        );
        assert_eq!((out.stdout.as_str(), out.code), ("", 1));
    }
}

#[test]
fn explicit_plus_and_unicode_digits_are_valid_timeouts() {
    for value in ["+5", "٣"] {
        let out = jauth(
            &[
                "connect",
                "--host=localhost:1",
                &format!("--timeout={value}"),
            ],
            "",
        );
        assert_eq!(out.stdout, "INFO: Probing {}\n", "{value}");
        assert_eq!(out.stderr, "ERROR: Network error probing gateway: {}\n");
        assert_eq!(out.code, 4);
    }
}

#[test]
fn a_host_java_cannot_parse_as_a_uri_crashes() {
    let out = jauth(&["connect", "--host=a b"], "");
    assert_eq!(
        out.stderr,
        "Exception in thread \"main\" java.lang.IllegalArgumentException: \
         Illegal character in authority at index 8: https://a b/\n"
    );
    assert_eq!((out.stdout.as_str(), out.code), ("", 1));
}

#[test]
fn an_unreachable_gateway_is_a_network_error() {
    let out = jauth(&["connect", "--host=localhost:1", "--timeout=5"], "");
    assert_eq!(out.stdout, "INFO: Probing {}\n");
    assert_eq!(out.stderr, "ERROR: Network error probing gateway: {}\n");
    assert_eq!(out.code, 4);
}

#[test]
fn bogus_log_level_warns_with_the_raw_template_and_falls_back_to_info() {
    let out = jauth(&["connect", "--host=localhost:1", "--log-level=bogus"], "");
    assert_eq!(out.stdout, "INFO: Probing {}\n");
    assert_eq!(
        out.stderr,
        "WARN: Wrong argument `{}` set for `--log-level`. Valid options are [ {}, {}, {}, {} ]\n\
         ERROR: Network error probing gateway: {}\n"
    );
}

#[test]
fn log_level_filters_and_is_case_insensitive() {
    let out = jauth(&["connect", "--host=localhost:1", "--log-level=ERROR"], "");
    assert_eq!((out.stdout.as_str(), out.code), ("", 4));
    assert_eq!(out.stderr, "ERROR: Network error probing gateway: {}\n");

    let out = jauth(&["connect", "--host=localhost:1", "--log-level=Debug"], "");
    assert_eq!(out.stdout, "INFO: Probing {}\n");
    let out = jauth(&["connect", "--host=localhost:1", "--log-level=warn"], "");
    assert_eq!((out.stdout.as_str(), out.code), ("", 4));
}

#[test]
fn space_separated_log_level_is_not_recognised() {
    let out = jauth(
        &["connect", "--host=localhost:1", "--log-level", "error"],
        "",
    );
    assert_eq!(out.stdout, "INFO: Probing {}\n");
}

#[test]
fn dashes_in_positional_values_trigger_the_todo_error() {
    // `my-vpn.example` is not an option, so the global parser complains about its dash.
    let out = jauth(&["connect", "--host", "my-vpn.example", "--timeout=0"], "");
    assert_eq!(
        out.stderr.lines().next(),
        Some("ERROR: Yeah you need to do your todos bro")
    );
    assert_eq!(out.code, 1);
}

#[test]
fn only_the_last_log_level_option_is_removed_from_the_arguments() {
    // The first stays behind, is an unknown option for `connect` and is ignored.
    let out = jauth(
        &[
            "connect",
            "--log-level=warn",
            "--log-level=error",
            "--host=localhost:1",
        ],
        "",
    );
    assert_eq!(out.stdout, "");
    assert_eq!(out.stderr, "ERROR: Network error probing gateway: {}\n");
    assert_eq!(out.code, 4);
}

#[test]
fn bare_no_cert_check_leaves_verification_on() {
    let gw = support::happy_gateway();
    let out = jauth(
        &[
            "connect",
            &format!("--host={}", gw.host()),
            "--no-cert-check",
        ],
        "",
    );
    assert_eq!(out.stdout, "INFO: Probing {}\n");
    assert!(
        out.stderr
            .starts_with("ERROR: TLS verification failed against the gateway."),
        "{}",
        out.stderr
    );
    assert_eq!(out.code, 4);
    assert!(gw.requests().is_empty());
}
