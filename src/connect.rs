//! The `connect` command: probe the gateway, run the SAML login in a browser, trade the cookie
//! for a session token and hand it to openconnect.
//!
//! Exit codes: 2 browser or cookie capture, 3 protocol or launch failure, 4 network or HTTP
//! failure. Log lines print their raw `{}` templates (see `log`).

use crate::http::{Client, Failure};
use crate::java;
use crate::launch::{self, Openconnect};
use crate::log;
use crate::options::{Kind, Options, Spec};
use crate::uri::Uri;
use crate::xml;

pub const NAME: &str = "connect";
pub const HELP: &str = "Connect to openconnect VPN via AnyConnect SAML";

const HOST: &str = "--host";
const TIMEOUT: &str = "--timeout";
const BROWSER: &str = "--browser";
const AC_VERSION: &str = "--ac-version";
const NO_CERT_CHECK: &str = "--no-cert-check";
const OPENCONNECT: &str = "--openconnect";
const NO_SUDO: &str = "--no-sudo";

/// In `help` order.
pub const SPECS: &[Spec] = &[
    Spec {
        name: HOST,
        description: "VPN gateway hostname",
        default: None,
        kind: Kind::Text,
        required: true,
    },
    Spec {
        name: TIMEOUT,
        description: "Per-request timeout in seconds",
        default: Some("30"),
        kind: Kind::Int,
        required: false,
    },
    Spec {
        name: BROWSER,
        description: "Path to browser to use",
        default: None,
        kind: Kind::Text,
        required: false,
    },
    Spec {
        name: AC_VERSION,
        description: "AnyConnect version string",
        default: Some("5.1.4.74"),
        kind: Kind::Text,
        required: false,
    },
    Spec {
        name: NO_CERT_CHECK,
        description: "Skip TLS verification of the gateway",
        default: Some("false"),
        kind: Kind::Flag,
        required: false,
    },
    Spec {
        name: OPENCONNECT,
        description: "Path to openconnect binary",
        default: Some("openconnect"),
        kind: Kind::Text,
        required: false,
    },
    Spec {
        name: NO_SUDO,
        description: "Don't prepend sudo when launching openconnect",
        default: Some("false"),
        kind: Kind::Flag,
        required: false,
    },
];

pub struct Config {
    host: String,
    timeout_secs: i32,
    browser: Option<String>,
    ac_version: String,
    no_cert_check: bool,
    openconnect: String,
    no_sudo: bool,
}

impl Config {
    /// Reads the parsed options; the required `--host` has already been enforced.
    pub fn from_options(opts: &Options) -> Config {
        let text = |name| opts.text(name).unwrap_or_default().to_owned();
        Config {
            host: text(HOST),
            timeout_secs: opts.int(TIMEOUT).unwrap_or(30),
            browser: opts.text(BROWSER).map(str::to_owned),
            ac_version: text(AC_VERSION),
            no_cert_check: opts.flag(NO_CERT_CHECK),
            openconnect: text(OPENCONNECT),
            no_sudo: opts.flag(NO_SUDO),
        }
    }
}

pub fn execute(cfg: &Config) -> i32 {
    // The Java HttpClient builder rejects a non-positive connect timeout, uncaught.
    if cfg.timeout_secs <= 0 {
        java::uncaught(&format!(
            "java.lang.IllegalArgumentException: Invalid duration: {}",
            java::duration_to_string(i64::from(cfg.timeout_secs))
        ));
    }
    let http = Client::new(
        &cfg.ac_version,
        cfg.timeout_secs.unsigned_abs().into(),
        !cfg.no_cert_check,
    );

    let gateway = Uri::create(&format!("https://{}/", cfg.host)).unwrap_or_else(|msg| {
        java::uncaught(&format!("java.lang.IllegalArgumentException: {msg}"))
    });
    log::info("Probing {}");
    let endpoint = match http.probe(&gateway) {
        Ok(endpoint) => endpoint,
        Err(Failure::Tls) => {
            log::error(
                "TLS verification failed against the gateway. If it's a self-signed corporate \
                 cert, rerun with --no-cert-check. ({})",
            );
            return 4;
        }
        Err(_) => {
            log::error("Network error probing gateway: {}");
            return 4;
        }
    };
    log::debug("Auth endpoint resolved to {}");

    let request = match auth_init(&http, cfg, &endpoint) {
        Ok(request) => request,
        Err(code) => return code,
    };

    if launch::open_browser(cfg.browser.as_deref(), &request.login_url).is_err() {
        log::error("Could not launch browser: {}");
        return 2;
    }

    let Ok(sso_token) = launch::prompt_cookie(&request.token_cookie_name, &cfg.host) else {
        log::error("Cookie capture aborted: {}");
        return 2;
    };

    let complete = match auth_reply(&http, cfg, &endpoint, &request, &sso_token) {
        Ok(complete) => complete,
        Err(code) => return code,
    };

    let openconnect = Openconnect {
        program: &cfg.openconnect,
        ac_version: &cfg.ac_version,
        server_cert_hash: &complete.server_cert_hash,
        host: &cfg.host,
        use_sudo: !cfg.no_sudo,
    };
    match openconnect.run(&complete.session_token) {
        Ok(status) => status,
        Err(_) => {
            log::error("openconnect launch failed: {}");
            3
        }
    }
}

fn auth_init(http: &Client, cfg: &Config, endpoint: &Uri) -> Result<xml::AuthRequest, i32> {
    let init = xml::encode_auth_init(&cfg.host, &endpoint.as_string(), &cfg.ac_version);
    log::debug("auth-init request XML:\n{}");
    let reply = http
        .post_auth(endpoint, &init)
        .map_err(|failure| match failure {
            Failure::Status => {
                log::error("{}");
                4
            }
            _ => {
                log::error("Auth-init failed: {}");
                4
            }
        })?;
    log::debug("auth-init response XML:\n{}");
    let request = xml::parse_auth_request(&reply).map_err(|e| match e {
        xml::Error::Protocol => {
            log::error("Gateway protocol error: {}");
            3
        }
        xml::Error::Unexpected => {
            log::error("Auth-init failed: {}");
            4
        }
    })?;
    log::info("Login URL: {}");
    log::debug("Opaque echo block:\n{}");
    Ok(request)
}

fn auth_reply(
    http: &Client,
    cfg: &Config,
    endpoint: &Uri,
    request: &xml::AuthRequest,
    sso_token: &str,
) -> Result<xml::AuthComplete, i32> {
    let reply_xml = xml::encode_auth_reply(
        &cfg.ac_version,
        &launch::hostname(),
        &request.opaque_xml,
        sso_token,
    );
    log::debug("auth-reply request XML:\n{}");
    let reply = http
        .post_auth(endpoint, &reply_xml)
        .map_err(|failure| match failure {
            Failure::Status => {
                log::error("{}");
                4
            }
            _ => {
                log::error("Auth-reply failed: {}");
                4
            }
        })?;
    log::debug("auth-reply response XML:\n{}");
    xml::parse_auth_complete(&reply).map_err(|_| {
        log::error("Gateway rejected auth-reply: {}");
        3
    })
}
