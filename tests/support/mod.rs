//! Test support: an in-process HTTPS gateway, fake `browser` and `openconnect` scripts and a
//! helper that runs the built `jauth` binary.

#![allow(dead_code)]

use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{ServerConfig, ServerConnection, StreamOwned};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

/// Writing an executable and forking can race (ETXTBSY), so both happen under this lock.
static SPAWN_LOCK: Mutex<()> = Mutex::new(());

#[derive(Clone, Debug)]
pub struct Request {
    pub method: String,
    pub target: String,
    pub headers: Vec<(String, String)>,
    pub body: String,
}

impl Request {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    pub fn header_names(&self) -> Vec<&str> {
        self.headers.iter().map(|(k, _)| k.as_str()).collect()
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Framing {
    ContentLength,
    /// Several small chunks with extensions.
    Chunked,
    /// No length at all: the body ends when the connection closes.
    UntilClose,
}

pub struct Response {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: String,
    pub framing: Framing,
    /// Everything on the wire, status line included, instead of the fields above.
    pub wire: Option<Vec<u8>>,
    /// With `wire`: from this offset on, one byte every so often.
    pub pace: Option<(usize, Duration)>,
}

impl Response {
    pub fn ok(body: &str) -> Response {
        Response {
            status: 200,
            headers: vec![],
            body: body.to_owned(),
            framing: Framing::ContentLength,
            wire: None,
            pace: None,
        }
    }

    pub fn status(status: u16) -> Response {
        Response {
            status,
            headers: vec![],
            body: String::new(),
            framing: Framing::ContentLength,
            wire: None,
            pace: None,
        }
    }

    pub fn redirect(status: u16, location: &str) -> Response {
        Response {
            status,
            headers: vec![("Location".into(), location.into())],
            body: String::new(),
            framing: Framing::ContentLength,
            wire: None,
            pace: None,
        }
    }

    /// A response that is exactly these bytes, however malformed.
    pub fn raw(wire: &[u8]) -> Response {
        Response {
            wire: Some(wire.to_vec()),
            ..Response::status(200)
        }
    }

    /// Dribbles the wire bytes from offset `from` on, `delay` apart.
    pub fn paced(mut self, from: usize, delay: Duration) -> Response {
        self.pace = Some((from, delay));
        self
    }

    pub fn framed(mut self, framing: Framing) -> Response {
        self.framing = framing;
        self
    }
}

type Handler = dyn Fn(&Request) -> Response + Send + Sync;

pub struct Gateway {
    pub port: u16,
    /// The gateway's self-signed certificate, PEM encoded.
    pub cert_pem: String,
    requests: Arc<Mutex<Vec<Request>>>,
}

impl Gateway {
    /// A gateway whose certificate is valid for `localhost` and `127.0.0.1`.
    pub fn start(handler: impl Fn(&Request) -> Response + Send + Sync + 'static) -> Gateway {
        Gateway::start_with_names(&["localhost", "127.0.0.1"], handler)
    }

    pub fn start_with_names(
        names: &[&str],
        handler: impl Fn(&Request) -> Response + Send + Sync + 'static,
    ) -> Gateway {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let (config, cert_pem) = server_config(names);
        let tls = Arc::new(config);
        let handler: Arc<Handler> = Arc::new(handler);
        let log = requests.clone();
        thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let (tls, handler, log) = (tls.clone(), handler.clone(), log.clone());
                thread::spawn(move || {
                    let _ = serve(stream, tls, &*handler, &log);
                });
            }
        });
        Gateway {
            port,
            cert_pem,
            requests,
        }
    }

    /// `localhost:<port>`, the value for `--host`.
    pub fn host(&self) -> String {
        format!("localhost:{}", self.port)
    }

    pub fn requests(&self) -> Vec<Request> {
        self.requests.lock().unwrap().clone()
    }
}

fn server_config(names: &[&str]) -> (ServerConfig, String) {
    let params =
        rcgen::CertificateParams::new(names.iter().map(|n| n.to_string()).collect::<Vec<_>>())
            .unwrap();
    let key = rcgen::KeyPair::generate().unwrap();
    let cert = params.self_signed(&key).unwrap();
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(cert.der().to_vec())],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
        )
        .unwrap();
    (config, cert.pem())
}

fn serve(
    tcp: TcpStream,
    tls: Arc<ServerConfig>,
    handler: &Handler,
    log: &Mutex<Vec<Request>>,
) -> std::io::Result<()> {
    let conn = ServerConnection::new(tls).map_err(std::io::Error::other)?;
    let mut stream = StreamOwned::new(conn, tcp);
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let head_end = loop {
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break i + 4;
        }
        let n = stream.read(&mut chunk)?;
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&chunk[..n]);
    };
    let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
    let mut lines = head.split("\r\n");
    let mut request_line = lines.next().unwrap().split(' ');
    let method = request_line.next().unwrap().to_owned();
    let target = request_line.next().unwrap().to_owned();
    let headers: Vec<(String, String)> = lines
        .filter(|l| !l.is_empty())
        .map(|l| {
            let (k, v) = l.split_once(':').unwrap();
            (k.to_owned(), v.trim().to_owned())
        })
        .collect();
    let length: usize = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
        .map_or(0, |(_, v)| v.parse().unwrap());
    while buf.len() < head_end + length {
        let n = stream.read(&mut chunk)?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    let body = String::from_utf8_lossy(&buf[head_end..head_end + length]).into_owned();
    let request = Request {
        method,
        target,
        headers,
        body,
    };
    log.lock().unwrap().push(request.clone());

    let response = handler(&request);
    if let Some(wire) = &response.wire {
        let (from, delay) = response.pace.unwrap_or((wire.len(), Duration::ZERO));
        stream.write_all(&wire[..from.min(wire.len())])?;
        stream.flush()?;
        for byte in wire.iter().skip(from) {
            thread::sleep(delay);
            stream.write_all(&[*byte])?;
            stream.flush()?;
        }
        stream.conn.send_close_notify();
        return stream.flush();
    }
    let mut out = format!("HTTP/1.1 {} Test\r\n", response.status);
    for (k, v) in &response.headers {
        out.push_str(&format!("{k}: {v}\r\n"));
    }
    let body = response.body.as_bytes();
    let mut payload = Vec::new();
    match response.framing {
        Framing::ContentLength => {
            out.push_str(&format!("Content-Length: {}\r\n", body.len()));
            payload.extend_from_slice(body);
        }
        Framing::Chunked => {
            out.push_str("Transfer-Encoding: chunked\r\n");
            for piece in body.chunks(7) {
                payload.extend_from_slice(format!("{:x};ext=1\r\n", piece.len()).as_bytes());
                payload.extend_from_slice(piece);
                payload.extend_from_slice(b"\r\n");
            }
            payload.extend_from_slice(b"0\r\n\r\n");
        }
        Framing::UntilClose => payload.extend_from_slice(body),
    }
    out.push_str("Connection: close\r\n\r\n");
    stream.write_all(out.as_bytes())?;
    stream.write_all(&payload)?;
    stream.conn.send_close_notify();
    stream.flush()
}

pub const AUTH_REQUEST: &str = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
<config-auth client=\"vpn\" type=\"auth-request\" aggregate-auth-version=\"2\">\n\
<opaque is-for=\"sg\"><tunnel-group>tg</tunnel-group><config-hash>1</config-hash></opaque>\n\
<auth id=\"main\"><sso-v2-login>https://idp.example/login?a=1&amp;b=2</sso-v2-login>\
<sso-v2-token-cookie-name>acSamlv2Token</sso-v2-token-cookie-name></auth></config-auth>";

pub const AUTH_COMPLETE: &str = "<?xml version=\"1.0\"?>\n\
<config-auth client=\"vpn\" type=\"complete\"><session-token>SESSION-TOKEN-123</session-token>\
<config><vpn-base-config><server-cert-hash>pin-sha256:SERVERHASH=</server-cert-hash>\
</vpn-base-config></config></config-auth>";

/// A gateway that serves the whole happy path on `/`.
pub fn happy_gateway() -> Gateway {
    Gateway::start(|req| match (req.method.as_str(), req.body.as_str()) {
        ("GET", _) => Response::ok("<html/>"),
        (_, body) if body.contains("type=\"init\"") => Response::ok(AUTH_REQUEST),
        (_, body) if body.contains("type=\"auth-reply\"") => Response::ok(AUTH_COMPLETE),
        _ => Response::status(400),
    })
}

/// A scratch directory with a fake browser and a fake openconnect that record what they get.
pub struct Fakes {
    dir: tempfile::TempDir,
}

impl Fakes {
    pub fn new(openconnect_exit: i32) -> Fakes {
        let fakes = Fakes {
            dir: tempfile::tempdir().unwrap(),
        };
        fakes.script(
            "browser",
            "#!/bin/sh\nprintf '%s\\n' \"$@\" > \"$0.args\"\n",
        );
        fakes.script(
            "openconnect",
            &format!(
                "#!/bin/sh\nprintf '%s\\n' \"$@\" > \"$0.args\"\nIFS= read -r token; printf '%s' \"$token\" > \"$0.stdin\"\nexit {openconnect_exit}\n"
            ),
        );
        fakes
    }

    /// The scratch directory, for tests that add their own scripts.
    pub fn dir(&self) -> &std::path::Path {
        self.dir.path()
    }

    pub fn script(&self, name: &str, body: &str) {
        let _guard = SPAWN_LOCK.lock().unwrap();
        let path = self.dir.path().join(name);
        std::fs::write(&path, body).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    pub fn browser(&self) -> PathBuf {
        self.dir.path().join("browser")
    }

    pub fn openconnect(&self) -> PathBuf {
        self.dir.path().join("openconnect")
    }

    fn read(&self, name: &str) -> Option<String> {
        std::fs::read_to_string(self.dir.path().join(name)).ok()
    }

    /// The browser's argv, one argument per line.
    pub fn browser_args(&self) -> Option<Vec<String>> {
        self.read("browser.args")
            .map(|s| s.lines().map(str::to_owned).collect())
    }

    pub fn openconnect_args(&self) -> Option<Vec<String>> {
        self.read("openconnect.args")
            .map(|s| s.lines().map(str::to_owned).collect())
    }

    pub fn openconnect_stdin(&self) -> Option<String> {
        self.read("openconnect.stdin")
    }
}

#[derive(Debug)]
pub struct Output {
    pub stdout: String,
    pub stderr: String,
    pub code: i32,
}

pub fn jauth(args: &[&str], stdin: &str) -> Output {
    jauth_with(args, stdin, &[])
}

/// Like [`jauth`], with extra environment variables.
pub fn jauth_with(args: &[&str], stdin: &str, env: &[(&str, &str)]) -> Output {
    let mut child = {
        let _guard = SPAWN_LOCK.lock().unwrap();
        Command::new(env!("CARGO_BIN_EXE_jauth"))
            .args(args)
            .envs(env.iter().copied())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap()
    };
    let mut input = child.stdin.take().unwrap();
    let data = stdin.to_owned();
    let writer = thread::spawn(move || {
        let _ = input.write_all(data.as_bytes());
    });
    let out = child.wait_with_output().unwrap();
    writer.join().unwrap();
    Output {
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        code: out.status.code().unwrap_or(-1),
    }
}
