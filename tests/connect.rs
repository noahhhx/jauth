//! End-to-end runs of `jauth connect` against an in-process HTTPS gateway, with fake browser
//! and openconnect executables.

mod support;

use std::time::Duration;

use support::{
    AUTH_COMPLETE, AUTH_REQUEST, Fakes, Framing, Gateway, Output, Response, happy_gateway, jauth,
    jauth_with,
};

const PROBING: &str = "INFO: Probing {}\n";

fn banner(host: &str, cookie: &str) -> String {
    format!(
        "\n--------------------------------------------------------------\n  \
         Sign in in the browser window that just opened.\n  \
         Once you land on the post-login page, copy the cookie value:\n\n    \
         1. Open devtools (F12) on the {host} page.\n    \
         2. Go to the Cookies section:\n        \
         - Chromium: Application tab → Cookies → https://{host}\n        \
         - Firefox: Storage tab → Cookies → https://{host}\n    \
         3. Find the row named '{cookie}'.\n    \
         4. Copy its Value, paste it below, press Enter.\n\
         --------------------------------------------------------------\n{cookie}="
    )
}

fn connect(gw: &Gateway, fakes: &Fakes, extra: &[&str], stdin: &str) -> Output {
    let host = format!("--host={}", gw.host());
    let browser = format!("--browser={}", fakes.browser().display());
    let openconnect = format!("--openconnect={}", fakes.openconnect().display());
    let mut args = vec![
        "connect",
        &host,
        "--no-cert-check=true",
        &browser,
        &openconnect,
        "--no-sudo=true",
    ];
    args.extend_from_slice(extra);
    jauth(&args, stdin)
}

#[test]
fn full_flow_talks_to_the_gateway_and_hands_the_token_to_openconnect() {
    let gw = happy_gateway();
    let fakes = Fakes::new(7);
    let host = gw.host();

    let out = connect(&gw, &fakes, &[], "  cookie-value \n");

    assert_eq!(
        out.stdout,
        format!("{PROBING}INFO: Login URL: {{}}\nINFO: Launching: {{}}\n")
    );
    assert_eq!(out.stderr, banner(&host, "acSamlv2Token"));
    assert_eq!(out.code, 7, "openconnect's exit status is passed through");

    let requests = gw.requests();
    assert_eq!(requests.len(), 3);

    let probe = &requests[0];
    assert_eq!((probe.method.as_str(), probe.target.as_str()), ("GET", "/"));
    assert_eq!(probe.header("Host"), Some(host.as_str()));

    let init = &requests[1];
    assert_eq!((init.method.as_str(), init.target.as_str()), ("POST", "/"));
    assert_eq!(
        init.headers,
        [
            ("Content-Length", init.body.len().to_string().as_str()),
            ("Host", host.as_str()),
            ("Accept", "*/*"),
            ("Accept-Encoding", "identity"),
            ("Content-Type", "application/x-www-form-urlencoded"),
            ("User-Agent", "AnyConnect Linux_64 5.1.4.74"),
            ("X-Aggregate-Auth", "1"),
            ("X-Support-HTTP-Auth", "true"),
            ("X-Transcend-Version", "1"),
        ]
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
    );
    assert_eq!(
        init.body,
        format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?><config-auth client=\"vpn\" type=\"init\" \
             aggregate-auth-version=\"2\"><version who=\"vpn\">5.1.4.74</version>\
             <device-id>linux-64</device-id><group-select>{host}</group-select>\
             <group-access>https://{host}/</group-access><capabilities>\
             <auth-method>single-sign-on-v2</auth-method></capabilities></config-auth>"
        )
    );

    let reply = &requests[2];
    assert_eq!(
        reply.header("User-Agent"),
        Some("AnyConnect Linux_64 5.1.4.74")
    );
    let computer = reply
        .body
        .split("computer-name=\"")
        .nth(1)
        .and_then(|s| s.split('"').next())
        .expect("computer-name attribute");
    assert!(!computer.is_empty());
    assert_eq!(
        reply.body,
        format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
             <config-auth client=\"vpn\" type=\"auth-reply\" aggregate-auth-version=\"2\">\n  \
             <version who=\"vpn\">5.1.4.74</version>\n  \
             <device-id computer-name=\"{computer}\">linux-64</device-id>\n  \
             <session-token/>\n  \
             <session-id/>\n  \
             <opaque is-for=\"sg\"><tunnel-group>tg</tunnel-group><config-hash>1</config-hash></opaque>\n  \
             <auth><sso-token>cookie-value</sso-token></auth>\n\
             </config-auth>\n"
        )
    );

    assert_eq!(
        fakes.browser_args(),
        Some(vec!["https://idp.example/login?a=1&b=2".to_owned()]),
        "the browser gets the login URL as its only argument"
    );
    assert_eq!(
        fakes.openconnect_args(),
        Some(
            [
                "--useragent",
                "AnyConnect Linux_64 5.1.4.74",
                "--version-string",
                "5.1.4.74",
                "--cookie-on-stdin",
                "--servercert",
                "pin-sha256:SERVERHASH=",
                host.as_str(),
            ]
            .map(str::to_owned)
            .to_vec()
        )
    );
    assert_eq!(
        fakes.openconnect_stdin().as_deref(),
        Some("SESSION-TOKEN-123"),
        "no newline"
    );
}

#[test]
fn custom_ac_version_flows_into_headers_bodies_and_openconnect() {
    let gw = happy_gateway();
    let fakes = Fakes::new(0);
    let out = connect(&gw, &fakes, &["--ac-version=9.9<&>"], "tok\n");
    assert_eq!(out.code, 0);
    let requests = gw.requests();
    assert_eq!(
        requests[1].header("User-Agent"),
        Some("AnyConnect Linux_64 9.9<&>")
    );
    assert!(
        requests[1]
            .body
            .contains("<version who=\"vpn\">9.9&lt;&amp;&gt;</version>")
    );
    assert!(
        requests[2]
            .body
            .contains("<version who=\"vpn\">9.9&lt;&amp;&gt;</version>")
    );
    let args = fakes.openconnect_args().unwrap();
    assert_eq!(args[1], "AnyConnect Linux_64 9.9<&>");
    assert_eq!(args[3], "9.9<&>");
}

#[test]
fn cookie_is_trimmed_escaped_and_cut_at_the_first_line() {
    let gw = happy_gateway();
    let fakes = Fakes::new(0);
    connect(&gw, &fakes, &[], "\t a&b<c>\"d'e \r\nsecond line\n");
    assert!(
        gw.requests()[2]
            .body
            .contains("<sso-token>a&amp;b&lt;c&gt;&quot;d&apos;e</sso-token>")
    );
}

#[test]
fn debug_level_adds_the_raw_template_lines() {
    let gw = happy_gateway();
    let fakes = Fakes::new(0);
    let out = connect(&gw, &fakes, &["--log-level=debug"], "tok\n");
    assert_eq!(
        out.stdout,
        format!(
            "{PROBING}DEBUG: Auth endpoint resolved to {{}}\n\
             DEBUG: auth-init request XML:\n{{}}\n\
             DEBUG: auth-init response XML:\n{{}}\n\
             INFO: Login URL: {{}}\n\
             DEBUG: Opaque echo block:\n{{}}\n\
             DEBUG: Captured cookie value ({{}} chars)\n\
             DEBUG: auth-reply request XML:\n{{}}\n\
             DEBUG: auth-reply response XML:\n{{}}\n\
             INFO: Launching: {{}}\n"
        )
    );
}

#[test]
fn probe_follows_redirects_and_the_final_url_goes_into_group_access() {
    let gw = Gateway::start(|req| match (req.method.as_str(), req.target.as_str()) {
        ("GET", "/") => Response::redirect(302, "/portal/"),
        ("GET", "/portal/") => Response::redirect(307, "../sso/./start?x=1"),
        ("GET", _) => Response::ok(""),
        _ if req.body.contains("type=\"init\"") => Response::ok(AUTH_REQUEST),
        _ => Response::ok(AUTH_COMPLETE),
    });
    let fakes = Fakes::new(0);
    let out = connect(&gw, &fakes, &[], "tok\n");
    assert_eq!(out.code, 0);
    let requests = gw.requests();
    let targets: Vec<_> = requests
        .iter()
        .map(|r| (r.method.as_str(), r.target.as_str()))
        .collect();
    assert_eq!(
        targets,
        [
            ("GET", "/"),
            ("GET", "/portal/"),
            ("GET", "/sso/start?x=1"),
            ("POST", "/sso/start?x=1"),
            ("POST", "/sso/start?x=1")
        ]
    );
    assert!(requests[3].body.contains(&format!(
        "<group-access>https://{}/sso/start?x=1</group-access>",
        gw.host()
    )));
}

#[test]
fn the_fifth_redirect_is_not_followed_and_its_url_is_used() {
    let gw = Gateway::start(|req| match (req.method.as_str(), req.target.as_str()) {
        ("GET", target) => {
            let n: u32 = target.trim_start_matches("/r").parse().unwrap_or(0);
            Response::redirect(302, &format!("/r{}", n + 1))
        }
        _ => Response::status(500),
    });
    let fakes = Fakes::new(0);
    let out = connect(&gw, &fakes, &[], "");
    // The probe succeeds on the last 302; the auth-init POST then hits a 500.
    assert_eq!(out.stderr, "ERROR: {}\n");
    assert_eq!(out.code, 4);
    let requests = gw.requests();
    let targets: Vec<_> = requests.iter().map(|r| r.target.as_str()).collect();
    assert_eq!(targets, ["/", "/r1", "/r2", "/r3", "/r4", "/r4"]);
    assert_eq!(requests[5].method, "POST");
}

#[test]
fn a_redirect_without_location_is_a_network_error() {
    let gw = Gateway::start(|_| Response::status(302));
    let out = connect(&gw, &Fakes::new(0), &[], "");
    assert_eq!(out.stderr, "ERROR: Network error probing gateway: {}\n");
    assert_eq!(out.code, 4);
}

#[test]
fn redirects_to_plain_http_are_not_followed() {
    let gw = Gateway::start(|req| match req.method.as_str() {
        "GET" => Response::redirect(302, "http://localhost:1/x"),
        _ => Response::status(503),
    });
    let out = connect(&gw, &Fakes::new(0), &[], "");
    assert_eq!(
        gw.requests().len(),
        2,
        "probe, then the auth-init POST to the original URL"
    );
    assert_eq!(out.code, 4);
}

#[test]
fn probe_http_error_status_is_reported_as_a_network_error() {
    let gw = Gateway::start(|_| Response::status(500));
    let out = connect(&gw, &Fakes::new(0), &[], "");
    assert_eq!(out.stdout, PROBING);
    assert_eq!(out.stderr, "ERROR: Network error probing gateway: {}\n");
    assert_eq!(out.code, 4);
}

#[test]
fn auth_init_http_error_prints_the_bare_template() {
    let gw = Gateway::start(|req| {
        if req.method == "GET" {
            Response::ok("")
        } else {
            Response::status(503)
        }
    });
    let out = connect(&gw, &Fakes::new(0), &[], "");
    assert_eq!(out.stdout, PROBING);
    assert_eq!(out.stderr, "ERROR: {}\n");
    assert_eq!(out.code, 4);
}

#[test]
fn auth_init_redirect_is_returned_not_followed_and_fails_parsing() {
    let gw = Gateway::start(|req| {
        if req.method == "GET" {
            Response::ok("")
        } else {
            Response::redirect(302, "/elsewhere")
        }
    });
    let out = connect(&gw, &Fakes::new(0), &[], "");
    assert_eq!(out.stderr, "ERROR: Gateway protocol error: {}\n");
    assert_eq!(out.code, 3);
    assert_eq!(gw.requests().len(), 2);
}

#[test]
fn auth_init_protocol_errors_exit_3() {
    for body in [
        "not xml",
        "<config-auth type=\"complete\"/>",
        "<config-auth><error>nope</error></config-auth>",
        // no <opaque>
        "<config-auth><sso-v2-login>u</sso-v2-login></config-auth>",
        // no sso-v2-login
        "<config-auth><opaque/></config-auth>",
    ] {
        let gw =
            Gateway::start(move |req| Response::ok(if req.method == "GET" { "" } else { body }));
        let out = connect(&gw, &Fakes::new(0), &[], "");
        assert_eq!(out.stderr, "ERROR: Gateway protocol error: {}\n", "{body}");
        assert_eq!(out.code, 3, "{body}");
    }
}

#[test]
fn a_truncated_opaque_tag_is_a_generic_auth_init_failure() {
    let gw = Gateway::start(|req| {
        Response::ok(if req.method == "GET" {
            ""
        } else {
            "<config-auth><opaque"
        })
    });
    let out = connect(&gw, &Fakes::new(0), &[], "");
    assert_eq!(out.stderr, "ERROR: Auth-init failed: {}\n");
    assert_eq!(out.code, 4);
}

#[test]
fn browser_that_cannot_start_exits_2() {
    let gw = happy_gateway();
    let out = jauth(
        &[
            "connect",
            &format!("--host={}", gw.host()),
            "--no-cert-check=true",
            "--browser=/nonexistent/browser",
        ],
        "tok\n",
    );
    assert_eq!(out.stdout, format!("{PROBING}INFO: Login URL: {{}}\n"));
    assert_eq!(out.stderr, "ERROR: Could not launch browser: {}\n");
    assert_eq!(out.code, 2);
}

#[test]
fn missing_cookie_exits_2() {
    for input in ["", "\n", "   \t\n"] {
        let gw = happy_gateway();
        let out = connect(&gw, &Fakes::new(0), &[], input);
        assert_eq!(
            out.stderr,
            format!(
                "{}ERROR: Cookie capture aborted: {{}}\n",
                banner(&gw.host(), "acSamlv2Token")
            )
        );
        assert_eq!(out.code, 2, "{input:?}");
        assert_eq!(gw.requests().len(), 2, "no auth-reply is sent");
    }
}

#[test]
fn auth_reply_rejections_exit_3() {
    for body in [
        "<config-auth type=\"auth-request\"/>",
        "<config-auth type=\"complete\"><error>denied</error></config-auth>",
        "<config-auth><session-token>t</session-token></config-auth>",
        "<config-auth><session-token> </session-token><server-cert-hash>h</server-cert-hash></config-auth>",
        "garbage",
    ] {
        let gw = Gateway::start(move |req| match req.method.as_str() {
            "GET" => Response::ok(""),
            _ if req.body.contains("type=\"init\"") => Response::ok(AUTH_REQUEST),
            _ => Response::ok(body),
        });
        let out = connect(&gw, &Fakes::new(0), &[], "tok\n");
        assert!(
            out.stderr
                .ends_with("ERROR: Gateway rejected auth-reply: {}\n"),
            "{body}: {}",
            out.stderr
        );
        assert_eq!(out.code, 3, "{body}");
    }
}

#[test]
fn auth_reply_http_error_exits_4() {
    let gw = Gateway::start(|req| match req.method.as_str() {
        "GET" => Response::ok(""),
        _ if req.body.contains("type=\"init\"") => Response::ok(AUTH_REQUEST),
        _ => Response::status(401),
    });
    let out = connect(&gw, &Fakes::new(0), &[], "tok\n");
    assert!(out.stderr.ends_with("ERROR: {}\n"));
    assert_eq!(out.code, 4);
}

#[test]
fn openconnect_that_cannot_start_exits_3() {
    let gw = happy_gateway();
    let fakes = Fakes::new(0);
    let out = jauth(
        &[
            "connect",
            &format!("--host={}", gw.host()),
            "--no-cert-check=true",
            &format!("--browser={}", fakes.browser().display()),
            "--openconnect=/nonexistent/openconnect",
            "--no-sudo=true",
        ],
        "tok\n",
    );
    assert!(out.stdout.ends_with("INFO: Launching: {}\n"));
    assert!(
        out.stderr
            .ends_with("ERROR: openconnect launch failed: {}\n")
    );
    assert_eq!(out.code, 3);
}

#[test]
fn openconnect_signal_death_is_128_plus_the_signal() {
    let gw = happy_gateway();
    let fakes = Fakes::new(0);
    let dir = tempfile::tempdir().unwrap();
    let killer = dir.path().join("killer");
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = &fakes;
        std::fs::write(&killer, "#!/bin/sh\nkill -TERM $$\nsleep 5\n").unwrap();
        std::fs::set_permissions(&killer, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let out = jauth(
        &[
            "connect",
            &format!("--host={}", gw.host()),
            "--no-cert-check=true",
            &format!("--browser={}", fakes.browser().display()),
            &format!("--openconnect={}", killer.display()),
            "--no-sudo=true",
        ],
        "tok\n",
    );
    assert_eq!(out.code, 143);
}

#[test]
fn tls_failure_with_default_verification_points_at_no_cert_check() {
    let gw = happy_gateway();
    let out = jauth(&["connect", &format!("--host={}", gw.host())], "");
    assert_eq!(out.stdout, PROBING);
    assert_eq!(
        out.stderr,
        "ERROR: TLS verification failed against the gateway. If it's a self-signed corporate cert, \
         rerun with --no-cert-check. ({})\n"
    );
    assert_eq!(out.code, 4);
}

#[test]
fn no_cert_check_still_verifies_the_host_name() {
    let gw = Gateway::start_with_names(&["some.other.name"], |_| Response::ok(""));
    let out = connect(&gw, &Fakes::new(0), &[], "");
    assert!(
        out.stderr
            .starts_with("ERROR: TLS verification failed against the gateway."),
        "{}",
        out.stderr
    );
    assert_eq!(out.code, 4);
}

#[test]
fn no_cert_check_accepts_an_ip_with_an_ip_san_and_rejects_one_without() {
    let gw = Gateway::start_with_names(&["127.0.0.1"], |_| Response::status(500));
    let host = format!("--host=127.0.0.1:{}", gw.port);
    let out = jauth(&["connect", &host, "--no-cert-check=true"], "");
    assert_eq!(
        out.stderr, "ERROR: Network error probing gateway: {}\n",
        "TLS passed, the 500 failed"
    );

    let gw = Gateway::start_with_names(&["localhost"], |_| Response::status(500));
    let host = format!("--host=127.0.0.1:{}", gw.port);
    let out = jauth(&["connect", &host, "--no-cert-check=true"], "");
    assert!(
        out.stderr.starts_with("ERROR: TLS verification failed"),
        "{}",
        out.stderr
    );
}

#[test]
fn a_gateway_that_does_not_speak_tls_is_a_tls_failure() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            use std::io::{Read, Write};
            let mut buf = [0u8; 512];
            let _ = stream.read(&mut buf);
            let _ = stream.write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n");
        }
    });
    let out = jauth(
        &[
            "connect",
            &format!("--host=localhost:{port}"),
            "--no-cert-check=true",
        ],
        "",
    );
    assert!(
        out.stderr.starts_with("ERROR: TLS verification failed"),
        "{}",
        out.stderr
    );
}

#[test]
fn a_probe_is_retried_once_when_the_connection_dies_before_any_answer() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let accepted = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counter = accepted.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            drop(stream);
        }
    });
    let out = jauth(
        &[
            "connect",
            &format!("--host=localhost:{port}"),
            "--no-cert-check=true",
        ],
        "",
    );
    assert!(
        out.stderr.starts_with("ERROR: TLS verification failed"),
        "{}",
        out.stderr
    );
    assert_eq!(accepted.load(std::sync::atomic::Ordering::SeqCst), 2);
}

#[test]
fn a_gateway_that_never_answers_times_out() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        let held: Vec<_> = listener.incoming().flatten().collect();
        std::thread::sleep(std::time::Duration::from_secs(10));
        drop(held);
    });
    let started = std::time::Instant::now();
    let out = jauth(
        &[
            "connect",
            &format!("--host=localhost:{port}"),
            "--no-cert-check=true",
            "--timeout=1",
        ],
        "",
    );
    assert!(started.elapsed() < std::time::Duration::from_secs(8));
    assert_eq!(out.stderr, "ERROR: Network error probing gateway: {}\n");
    assert_eq!(out.code, 4);
}

/// A gateway whose probe answer is `probe`, followed by the happy path.
fn gateway_probing_with(probe: impl Fn() -> Response + Send + Sync + 'static) -> Gateway {
    Gateway::start(move |req| match (req.method.as_str(), req.body.as_str()) {
        ("GET", _) => probe(),
        (_, body) if body.contains("type=\"init\"") => Response::ok(AUTH_REQUEST),
        _ => Response::ok(AUTH_COMPLETE),
    })
}

#[test]
fn the_timeout_is_a_deadline_for_the_response_head_not_for_each_read() {
    // Java's request timeout fires after 2s however steadily the bytes keep coming.
    let head = b"HTTP/1.1 404 Not Found Here Ok\r\nContent-Length: 0\r\n\r\n";
    let gw = gateway_probing_with(move || Response::raw(head).paced(0, Duration::from_millis(250)));
    let fakes = Fakes::new(0);
    let started = std::time::Instant::now();
    let out = connect(&gw, &fakes, &["--timeout=2"], "");
    let elapsed = started.elapsed();
    assert_eq!(out.stderr, "ERROR: Network error probing gateway: {}\n");
    assert_eq!(out.code, 4);
    assert!(elapsed >= Duration::from_secs(2), "{elapsed:?}");
    assert!(elapsed < Duration::from_secs(5), "{elapsed:?}");
}

#[test]
fn the_probe_body_is_not_covered_by_the_timeout() {
    // The JDK drops the timer once the headers are in, so a slow body is just slow.
    let wire = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nabcde";
    let gw = gateway_probing_with(move || {
        Response::raw(wire).paced(wire.len() - 5, Duration::from_millis(600))
    });
    let fakes = Fakes::new(0);
    let out = connect(&gw, &fakes, &["--timeout=2"], "tok\n");
    assert_eq!(out.code, 0, "{}", out.stderr);
}

#[test]
fn a_truncated_probe_body_is_a_network_error() {
    let gw = gateway_probing_with(|| {
        Response::raw(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nabc")
    });
    let fakes = Fakes::new(0);
    let out = connect(&gw, &fakes, &[], "");
    assert_eq!(out.stderr, "ERROR: Network error probing gateway: {}\n");
    assert_eq!(out.code, 4);
}

#[test]
fn a_truncated_body_on_a_followed_redirect_is_ignored() {
    let gw = Gateway::start(|req| match (req.method.as_str(), req.target.as_str()) {
        ("GET", "/") => {
            Response::raw(b"HTTP/1.1 302 Found\r\nLocation: /n\r\nContent-Length: 100\r\n\r\nabc")
        }
        ("GET", _) => Response::ok(""),
        _ if req.body.contains("type=\"init\"") => Response::ok(AUTH_REQUEST),
        _ => Response::ok(AUTH_COMPLETE),
    });
    let fakes = Fakes::new(0);
    let out = connect(&gw, &fakes, &[], "tok\n");
    assert_eq!(out.code, 0, "{}", out.stderr);
    assert_eq!(gw.requests()[1].target, "/n");
}

#[test]
fn chunked_bodies_the_jdk_rejects_are_network_errors() {
    for chunked in [
        // A trailer section: the JDK wants a bare CRLF after the last chunk.
        &b"3\r\nabc\r\n0\r\nX-T: y\r\n\r\n"[..],
        // A sign is not a hex digit.
        b"+3\r\nabc\r\n0\r\n\r\n",
        b"3\r\nabc\n0\r\n\r\n",
        b"\r\n0\r\n\r\n",
        b" 3\r\nabc\r\n0\r\n\r\n",
    ] {
        let mut wire = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
        wire.extend_from_slice(chunked);
        let gw = gateway_probing_with(move || Response::raw(&wire));
        let fakes = Fakes::new(0);
        let out = connect(&gw, &fakes, &[], "");
        assert_eq!(
            out.stderr,
            "ERROR: Network error probing gateway: {}\n",
            "{:?}",
            String::from_utf8_lossy(chunked)
        );
        assert_eq!(out.code, 4);
    }
}

#[test]
fn chunk_extensions_and_odd_spacing_after_the_size_are_fine() {
    let wire = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n\
                 3 ;x=1\r\nabc\r\nA;y\r\n0123456789\r\n0\r\n\r\n";
    let gw = gateway_probing_with(move || Response::raw(wire));
    let fakes = Fakes::new(0);
    let out = connect(&gw, &fakes, &[], "tok\n");
    assert_eq!(out.code, 0, "{}", out.stderr);
}

#[test]
fn chunked_and_close_delimited_bodies_are_read_in_full() {
    for framing in [Framing::Chunked, Framing::UntilClose] {
        let gw = Gateway::start(move |req| {
            let body = match req.method.as_str() {
                "GET" => "",
                _ if req.body.contains("type=\"init\"") => AUTH_REQUEST,
                _ => AUTH_COMPLETE,
            };
            Response::ok(body).framed(framing)
        });
        let fakes = Fakes::new(0);
        let out = connect(&gw, &fakes, &[], "tok\n");
        assert_eq!(out.code, 0, "{}", out.stderr);
        assert_eq!(
            fakes.openconnect_stdin().as_deref(),
            Some("SESSION-TOKEN-123")
        );
    }
}

fn is_root() -> bool {
    // SAFETY: geteuid has no preconditions.
    unsafe { libc::geteuid() == 0 }
}

/// A runner that records its argv next to itself and then runs the command it was given.
const RUNNER: &str = "#!/bin/sh\nprintf '%s\\n' \"$@\" > \"$0.args\"\nexec \"$@\"\n";

/// Connects without `--no-sudo` and with `PATH` set to `path`.
fn connect_with_runner(gw: &Gateway, fakes: &Fakes, path: &str) -> Output {
    let host = format!("--host={}", gw.host());
    let browser = format!("--browser={}", fakes.browser().display());
    let openconnect = format!("--openconnect={}", fakes.openconnect().display());
    jauth_with(
        &[
            "connect",
            &host,
            "--no-cert-check=true",
            &browser,
            &openconnect,
        ],
        "tok\n",
        &[("PATH", path)],
    )
}

#[test]
fn doas_is_preferred_over_sudo_when_present() {
    if is_root() {
        return; // root never prepends a runner
    }
    let gw = happy_gateway();
    let fakes = Fakes::new(0);
    fakes.script("doas", RUNNER);
    fakes.script("sudo", RUNNER);
    let out = connect_with_runner(&gw, &fakes, &fakes.dir().display().to_string());
    assert_eq!(out.code, 0, "{out:?}");
    let seen = std::fs::read_to_string(fakes.dir().join("doas.args")).unwrap();
    assert_eq!(
        seen.lines().next(),
        Some(fakes.openconnect().display().to_string().as_str())
    );
    assert!(!fakes.dir().join("sudo.args").exists());
    assert_eq!(
        fakes.openconnect_stdin().as_deref(),
        Some("SESSION-TOKEN-123")
    );
}

#[test]
fn sudo_is_used_when_there_is_no_doas() {
    if is_root() {
        return;
    }
    let gw = happy_gateway();
    let fakes = Fakes::new(0);
    fakes.script("sudo", RUNNER);
    let out = connect_with_runner(&gw, &fakes, &fakes.dir().display().to_string());
    assert_eq!(out.code, 0, "{out:?}");
    let seen = std::fs::read_to_string(fakes.dir().join("sudo.args")).unwrap();
    let expected = [
        fakes.openconnect().display().to_string(),
        "--useragent".into(),
        "AnyConnect Linux_64 5.1.4.74".into(),
        "--version-string".into(),
        "5.1.4.74".into(),
        "--cookie-on-stdin".into(),
        "--servercert".into(),
        "pin-sha256:SERVERHASH=".into(),
        gw.host(),
    ];
    assert_eq!(seen.lines().collect::<Vec<_>>(), expected);
}

#[test]
fn verification_succeeds_against_a_trusted_certificate() {
    let gw = happy_gateway();
    let fakes = Fakes::new(0);
    let ca = fakes.dir().join("ca.pem");
    std::fs::write(&ca, &gw.cert_pem).unwrap();
    let host = format!("--host={}", gw.host());
    let browser = format!("--browser={}", fakes.browser().display());
    let openconnect = format!("--openconnect={}", fakes.openconnect().display());
    let out = jauth_with(
        &["connect", &host, &browser, &openconnect, "--no-sudo=true"],
        "tok\n",
        &[
            ("SSL_CERT_FILE", &ca.display().to_string()),
            ("SSL_CERT_DIR", "/nonexistent"),
        ],
    );
    assert_eq!(out.code, 0, "{out:?}");
    assert_eq!(gw.requests().len(), 3);
}

#[test]
fn an_empty_trust_store_rejects_everything() {
    let gw = happy_gateway();
    let out = jauth_with(
        &["connect", &format!("--host={}", gw.host())],
        "",
        &[
            ("SSL_CERT_FILE", "/dev/null"),
            ("SSL_CERT_DIR", "/nonexistent"),
        ],
    );
    assert!(
        out.stderr.starts_with("ERROR: TLS verification failed"),
        "{out:?}"
    );
    assert_eq!(out.code, 4);
}
