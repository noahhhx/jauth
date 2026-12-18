//! A small HTTP/1.1-over-TLS client that behaves like the Java `HttpClient` the gateway
//! client was built on: header set and order, `Redirect.NORMAL` for the probe, `Redirect.NEVER`
//! for the auth POSTs, and the same split between TLS failures and everything else.
//!
//! It is hand-rolled rather than built on reqwest because the request target, `Host` header
//! and final URL all come from the `java.net.URI` port, and the caller has to tell a
//! `SSLException` apart from other I/O errors.

use crate::tls;
use crate::uri::Uri;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, StreamOwned};
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// How a request failed, which is all the callers distinguish.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Failure {
    /// A `javax.net.ssl.SSLException`.
    Tls,
    /// HTTP status 400 or above (`GatewayHttpException`).
    Status,
    /// Any other exception.
    Other,
}

/// `HttpClient`'s redirect limit is 5, and the fifth redirect response is returned as is.
const MAX_REDIRECTS: usize = 5;
const MAX_HEAD: usize = 64 * 1024;
/// `ResponseContent.MAX_CHUNK_HEADER_SIZE`.
const MAX_CHUNK_HEADER: usize = 2050;

pub struct Client {
    ac_version: String,
    timeout: Duration,
    tls: Arc<ClientConfig>,
}

/// A response whose head has arrived; the body is still on the wire.
struct Reply {
    status: u16,
    headers: Vec<(String, String)>,
    reader: Reader,
}

/// `Http1Response.MAX_IGNORE`: the largest redirect body the JDK bothers to drain.
const MAX_IGNORE: i64 = 1024;

impl Reply {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    /// Reads the whole body. Like the JDK, which drops its request timer once the headers are
    /// in, this waits as long as the peer takes.
    fn read_body(&mut self) -> Result<Vec<u8>, Failure> {
        if self.status == 204 || self.status == 304 || (100..200).contains(&self.status) {
            return Ok(Vec::new());
        }
        let chunked = self
            .header("Transfer-Encoding")
            .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"));
        if chunked {
            return self.reader.read_chunked();
        }
        let length = self.header("Content-Length").map(str::to_owned);
        match length {
            Some(len) => {
                let len: usize = len.trim().parse().map_err(|_| Failure::Other)?;
                self.reader.read_exact(len)
            }
            None => {
                while self.reader.fill()? > 0 {}
                let rest = self.reader.buf.len() - self.reader.pos;
                Ok(self.reader.take(rest))
            }
        }
    }

    /// `Exchange.ignoreBody` for a redirect that is about to be followed: the JDK drains a body
    /// announced as at most 1024 bytes and shrugs off any failure doing so; any other body is
    /// simply abandoned.
    fn ignore_body(mut self) {
        let small = self
            .header("Content-Length")
            .and_then(|v| v.trim().parse::<i64>().ok())
            .is_some_and(|n| (0..=MAX_IGNORE).contains(&n));
        if small {
            let _ = self.read_body();
        }
    }
}

impl Client {
    pub fn new(ac_version: &str, timeout_secs: u64, verify_tls: bool) -> Client {
        Client {
            ac_version: ac_version.to_owned(),
            timeout: Duration::from_secs(timeout_secs),
            tls: tls::client_config(verify_tls),
        }
    }

    /// GET following redirects like `Redirect.NORMAL`; returns the URI that finally answered.
    pub fn probe(&self, uri: &Uri) -> Result<Uri, Failure> {
        let user_agent = format!("jauth/{}", env!("CARGO_PKG_VERSION"));
        let mut current = uri.clone();
        let mut redirects = 0;
        let status = loop {
            let headers = [
                ("Host", host_header(&current)),
                ("User-Agent", user_agent.clone()),
            ];
            let mut reply = self.exchange(&current, "GET", &headers, &[])?;
            let status = reply.status;
            if !is_redirecting(status) {
                // `BodyHandlers.discarding()` still reads the body through; a short or broken
                // one fails the request.
                reply.read_body()?;
                break status;
            }
            let location = reply.header("Location").ok_or(Failure::Other)?;
            let target = current.resolve(&Uri::create(location).map_err(|_| Failure::Other)?);
            let same_scheme = target
                .scheme()
                .zip(current.scheme())
                .is_some_and(|(a, b)| a.eq_ignore_ascii_case(b));
            let https = target
                .scheme()
                .is_some_and(|s| s.eq_ignore_ascii_case("https"));
            redirects += 1;
            if !(same_scheme || https) || redirects >= MAX_REDIRECTS {
                reply.read_body()?;
                break status;
            }
            if target.host().is_none() {
                return Err(Failure::Other);
            }
            reply.ignore_body();
            current = target;
        };
        if status >= 400 {
            Err(Failure::Status)
        } else {
            Ok(current)
        }
    }

    /// POST the aggregate-auth XML to `endpoint`, never following redirects.
    pub fn post_auth(&self, endpoint: &Uri, xml: &str) -> Result<Vec<u8>, Failure> {
        let headers = [
            ("Content-Length", xml.len().to_string()),
            ("Host", host_header(endpoint)),
            ("Accept", "*/*".to_owned()),
            ("Accept-Encoding", "identity".to_owned()),
            (
                "Content-Type",
                "application/x-www-form-urlencoded".to_owned(),
            ),
            (
                "User-Agent",
                format!("AnyConnect Linux_64 {}", self.ac_version),
            ),
            ("X-Aggregate-Auth", "1".to_owned()),
            ("X-Support-HTTP-Auth", "true".to_owned()),
            ("X-Transcend-Version", "1".to_owned()),
        ];
        let mut reply = self.exchange(endpoint, "POST", &headers, xml.as_bytes())?;
        let body = reply.read_body()?;
        if reply.status >= 400 {
            return Err(Failure::Status);
        }
        Ok(body)
    }
}

fn is_redirecting(status: u16) -> bool {
    matches!(status, 301 | 302 | 303 | 307 | 308)
}

/// `Http1Request.hostString`: the port is left out when it is the scheme's default.
fn host_header(uri: &Uri) -> String {
    let host = uri.host().unwrap_or_default();
    match uri.port() {
        -1 | 443 => host.to_owned(),
        port => format!("{host}:{port}"),
    }
}

/// `Utils.encode` without the NFC step: non-ASCII becomes percent-encoded UTF-8.
fn request_target(uri: &Uri) -> String {
    let path = uri.raw_path().filter(|p| !p.is_empty()).unwrap_or("/");
    let mut target = path.to_owned();
    if let Some(query) = uri.raw_query().filter(|q| !q.is_empty()) {
        target.push('?');
        target.push_str(query);
    }
    let mut out = String::with_capacity(target.len());
    for c in target.chars() {
        if c.is_ascii() {
            out.push(c);
        } else {
            let mut buf = [0; 4];
            for b in c.encode_utf8(&mut buf).bytes() {
                out.push_str(&format!("%{b:02X}"));
            }
        }
    }
    out
}

/// Classifies an I/O error from the TLS stack the way the JDK would raise it.
fn classify(e: &io::Error) -> Failure {
    let is_rustls = e.get_ref().is_some_and(|inner| inner.is::<rustls::Error>());
    if is_rustls || e.kind() == io::ErrorKind::UnexpectedEof {
        Failure::Tls
    } else {
        Failure::Other
    }
}

struct Deadline(Option<Instant>);

impl Deadline {
    fn new(timeout: Duration) -> Deadline {
        Deadline(Instant::now().checked_add(timeout))
    }

    fn remaining(&self) -> Result<Duration, Failure> {
        match self.0 {
            None => Ok(Duration::from_secs(u32::MAX.into())),
            Some(at) => at
                .checked_duration_since(Instant::now())
                .filter(|d| !d.is_zero())
                .ok_or(Failure::Other),
        }
    }
}

/// A failed attempt, and whether the JDK client would transparently try the request again:
/// it does so (once) for an idempotent request when the connection ends or is reset before a
/// single response byte arrived, including during the TLS handshake.
struct Attempt {
    failure: Failure,
    retry: bool,
}

impl From<Failure> for Attempt {
    fn from(failure: Failure) -> Attempt {
        Attempt {
            failure,
            retry: false,
        }
    }
}

/// An I/O error that means the peer went away rather than answered or timed out.
fn peer_gone(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::UnexpectedEof
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::BrokenPipe
    )
}

fn io_attempt(e: &io::Error) -> Attempt {
    Attempt {
        failure: classify(e),
        retry: peer_gone(e),
    }
}

impl Client {
    /// One request, with the JDK's single automatic retry for `GET`s that hit a dead connection.
    fn exchange(
        &self,
        uri: &Uri,
        method: &str,
        headers: &[(&str, String)],
        body: &[u8],
    ) -> Result<Reply, Failure> {
        let mut attempts = 0;
        loop {
            attempts += 1;
            match self.attempt(uri, method, headers, body) {
                Ok(reply) => return Ok(reply),
                Err(a) if a.retry && method == "GET" && attempts < 2 => {}
                Err(a) => return Err(a.failure),
            }
        }
    }

    fn attempt(
        &self,
        uri: &Uri,
        method: &str,
        headers: &[(&str, String)],
        body: &[u8],
    ) -> Result<Reply, Attempt> {
        check_uri(uri)?;
        let deadline = Deadline::new(self.timeout);
        let host = uri.host().ok_or(Failure::Other)?;
        let bare_host = host.trim_start_matches('[').trim_end_matches(']');
        let port = match uri.port() {
            -1 => 443,
            p => u16::try_from(p).map_err(|_| Failure::Other)?,
        };

        let tcp = self.connect(bare_host, port, &deadline)?;
        tcp.set_nodelay(true).map_err(|_| Failure::Other)?;
        let name = ServerName::try_from(bare_host.to_owned()).map_err(|_| Failure::Other)?;
        let mut conn = ClientConnection::new(self.tls.clone(), name).map_err(|_| Failure::Other)?;
        let mut tcp = tcp;

        while conn.is_handshaking() {
            set_timeouts(&tcp, deadline.remaining()?)?;
            conn.complete_io(&mut tcp).map_err(|e| io_attempt(&e))?;
        }
        let mut stream = StreamOwned::new(conn, tcp);

        let mut head = format!("{method} {} HTTP/1.1\r\n", request_target(uri));
        for (name, value) in headers {
            head.push_str(&format!("{name}: {value}\r\n"));
        }
        head.push_str("\r\n");
        let mut request = head.into_bytes();
        request.extend_from_slice(body);
        set_timeouts(&stream.sock, deadline.remaining()?)?;
        stream
            .write_all(&request)
            .and_then(|_| stream.flush())
            .map_err(|e| io_attempt(&e))?;

        let mut reader = Reader {
            stream,
            buf: Vec::new(),
            pos: 0,
            received: false,
            gone: false,
            deadline: Some(deadline),
        };
        let (status, headers) = reader.read_head().map_err(|failure| Attempt {
            failure,
            retry: reader.gone && !reader.received,
        })?;
        // The request timeout only runs until the head is in; see `Reply::read_body`.
        reader.deadline = None;
        reader
            .stream
            .sock
            .set_read_timeout(None)
            .map_err(|_| Failure::Other)?;
        Ok(Reply {
            status,
            headers,
            reader,
        })
    }

    fn connect(&self, host: &str, port: u16, deadline: &Deadline) -> Result<TcpStream, Failure> {
        let mut addrs: Vec<SocketAddr> = (host, port)
            .to_socket_addrs()
            .map_err(|_| Failure::Other)?
            .collect();
        // The JDK prefers IPv4 addresses.
        addrs.sort_by_key(|a| a.is_ipv6());
        let mut last = Failure::Other;
        for addr in addrs {
            let timeout = deadline.remaining()?.min(self.timeout);
            match TcpStream::connect_timeout(&addr, timeout) {
                Ok(tcp) => return Ok(tcp),
                Err(_) => last = Failure::Other,
            }
        }
        Err(last)
    }
}

fn set_timeouts(tcp: &TcpStream, timeout: Duration) -> Result<(), Failure> {
    tcp.set_read_timeout(Some(timeout))
        .map_err(|_| Failure::Other)?;
    tcp.set_write_timeout(Some(timeout))
        .map_err(|_| Failure::Other)
}

/// `HttpRequestBuilderImpl.checkURI`.
fn check_uri(uri: &Uri) -> Result<(), Failure> {
    match uri.scheme().map(str::to_ascii_lowercase).as_deref() {
        Some("https") if uri.host().is_some() => Ok(()),
        _ => Err(Failure::Other),
    }
}

struct Reader {
    stream: StreamOwned<ClientConnection, TcpStream>,
    buf: Vec<u8>,
    pos: usize,
    /// Whether any response byte has arrived.
    received: bool,
    /// Whether the last read failed because the peer ended or reset the connection.
    gone: bool,
    /// The request deadline, while it still applies: every read gets only the time left, so a
    /// peer trickling bytes cannot stretch it.
    deadline: Option<Deadline>,
}

impl Reader {
    /// Reads more bytes; `Ok(0)` is end of stream. A TLS stream that ends without close_notify
    /// counts as a normal end, like a plain socket.
    fn fill(&mut self) -> Result<usize, Failure> {
        if self.pos > 0 && self.pos == self.buf.len() {
            self.buf.clear();
            self.pos = 0;
        }
        if let Some(deadline) = &self.deadline {
            let left = deadline.remaining()?;
            set_timeouts(&self.stream.sock, left)?;
        }
        let mut chunk = [0u8; 8192];
        match self.stream.read(&mut chunk) {
            Ok(n) => {
                self.received |= n > 0;
                self.gone = n == 0;
                self.buf.extend_from_slice(&chunk[..n]);
                Ok(n)
            }
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => {
                self.gone = true;
                Ok(0)
            }
            Err(e) => {
                self.gone = peer_gone(&e);
                Err(classify(&e))
            }
        }
    }

    fn read_head(&mut self) -> Result<(u16, Vec<(String, String)>), Failure> {
        loop {
            let mut slots = [httparse::EMPTY_HEADER; 128];
            let mut response = httparse::Response::new(&mut slots);
            match response.parse(&self.buf[self.pos..]) {
                Ok(httparse::Status::Complete(used)) => {
                    let status = response.code.ok_or(Failure::Other)?;
                    let headers = response
                        .headers
                        .iter()
                        .map(|h| {
                            (
                                h.name.to_owned(),
                                String::from_utf8_lossy(h.value).into_owned(),
                            )
                        })
                        .collect();
                    self.pos += used;
                    if (100..200).contains(&status) && status != 101 {
                        continue;
                    }
                    return Ok((status, headers));
                }
                Ok(httparse::Status::Partial) => {
                    if self.buf.len() - self.pos > MAX_HEAD || self.fill()? == 0 {
                        return Err(Failure::Other);
                    }
                }
                Err(_) => return Err(Failure::Other),
            }
        }
    }

    fn take(&mut self, n: usize) -> Vec<u8> {
        let out = self.buf[self.pos..self.pos + n].to_vec();
        self.pos += n;
        out
    }

    fn read_exact(&mut self, n: usize) -> Result<Vec<u8>, Failure> {
        while self.buf.len() - self.pos < n {
            if self.fill()? == 0 {
                return Err(Failure::Other);
            }
        }
        Ok(self.take(n))
    }

    fn next_byte(&mut self) -> Result<u8, Failure> {
        while self.pos >= self.buf.len() {
            if self.fill()? == 0 {
                return Err(Failure::Other);
            }
        }
        self.pos += 1;
        Ok(self.buf[self.pos - 1])
    }

    fn expect_crlf(&mut self) -> Result<(), Failure> {
        if self.next_byte()? == b'\r' && self.next_byte()? == b'\n' {
            Ok(())
        } else {
            Err(Failure::Other)
        }
    }

    /// `ResponseContent.ChunkedBodyParser.tryReadChunkLen`: hex digits, then anything up to the
    /// CR is a chunk extension. Nothing but digits may precede it, and the CR needs an LF.
    fn read_chunk_size(&mut self) -> Result<usize, Failure> {
        let (mut size, mut digits, mut extension, mut cr) = (0usize, 0usize, 0usize, false);
        loop {
            if extension + digits >= MAX_CHUNK_HEADER {
                return Err(Failure::Other);
            }
            let c = self.next_byte()?;
            if cr {
                return if c == b'\n' {
                    Ok(size)
                } else {
                    Err(Failure::Other)
                };
            }
            if c == b'\r' {
                cr = true;
                if digits == 0 {
                    return Err(Failure::Other);
                }
            } else if extension > 0 {
                extension += 1;
            } else if let Some(digit) = char::from(c).to_digit(16) {
                digits += 1;
                size = size * 16 + digit as usize;
                if size > i32::MAX as usize {
                    return Err(Failure::Other);
                }
            } else if digits > 0 {
                extension += 1;
            } else {
                return Err(Failure::Other);
            }
        }
    }

    /// The JDK has no notion of trailers: the last chunk must be followed by a bare CRLF.
    fn read_chunked(&mut self) -> Result<Vec<u8>, Failure> {
        let mut body = Vec::new();
        loop {
            let size = self.read_chunk_size()?;
            if size > 0 {
                body.extend(self.read_exact(size)?);
            }
            self.expect_crlf()?;
            if size == 0 {
                return Ok(body);
            }
        }
    }
}
