//! A port of the parts of `java.net.URI` (JDK 17) that the gateway client depends on:
//! RFC 2396 parsing with Java's quirks, `resolve`, and `toString`. The HTTP client and the
//! `<group-access>` element both go through this, so the exact strings matter.

#[derive(Clone, Copy)]
struct Mask(u64, u64);

impl Mask {
    const fn or(self, o: Mask) -> Mask {
        Mask(self.0 | o.0, self.1 | o.1)
    }

    fn matches(self, c: u16) -> bool {
        match c {
            0 => false,
            1..=63 => (1u64 << c) & self.0 != 0,
            64..=127 => (1u64 << (c - 64)) & self.1 != 0,
            _ => false,
        }
    }
}

const DIGIT: Mask = Mask(0x3FF000000000000, 0);
const ALPHA: Mask = Mask(0, 0x7FFFFFE | 0x7FFFFFE00000000);
const ALPHANUM: Mask = DIGIT.or(ALPHA);
const HEX: Mask = Mask(DIGIT.0, 0x7E0000007E);
const MARK: Mask = Mask(0x678200000000, 0x4000000080000000);
const UNRESERVED: Mask = ALPHANUM.or(MARK);
const RESERVED: Mask = Mask(0xAC00985000000000, 0x28000001);
const ESCAPED: Mask = Mask(1, 0);
const URIC: Mask = RESERVED.or(UNRESERVED).or(ESCAPED);
const PCHAR: Mask = UNRESERVED.or(ESCAPED).or(Mask(0x2400185000000000, 0x1));
const PATH: Mask = PCHAR.or(Mask(0x800800000000000, 0));
const DASH: Mask = Mask(0x200000000000, 0);
const DOT: Mask = Mask(0x400000000000, 0);
const USERINFO: Mask = UNRESERVED.or(ESCAPED).or(Mask(0x2C00185000000000, 0));
const REG_NAME: Mask = UNRESERVED.or(ESCAPED).or(Mask(0x2C00185000000000, 0x1));
const SERVER: Mask = USERINFO
    .or(ALPHANUM)
    .or(DASH)
    .or(Mask(0x400400000000000, 0x28000001));
const SERVER_PERCENT: Mask = SERVER.or(Mask(0x2000000000, 0));
const SCHEME: Mask = ALPHA.or(DIGIT).or(Mask(0x680000000000, 0));
const SCOPE_ID: Mask = ALPHANUM.or(Mask(0x400000000000, 0x80000000));

#[derive(Debug)]
pub struct SyntaxError {
    reason: String,
    index: i32,
    input: String,
}

impl SyntaxError {
    /// `URISyntaxException.getMessage()`, which `URI.create` passes on unchanged.
    pub fn message(&self) -> String {
        let at = if self.index > -1 {
            format!(" at index {}", self.index)
        } else {
            String::new()
        };
        format!("{}{at}: {}", self.reason, self.input)
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Uri {
    scheme: Option<String>,
    /// Only set for opaque URIs.
    scheme_specific_part: Option<String>,
    authority: Option<String>,
    user_info: Option<String>,
    host: Option<String>,
    port: i32,
    /// `None` makes the URI opaque.
    path: Option<String>,
    query: Option<String>,
    fragment: Option<String>,
    /// The original text for parsed URIs; built on demand for resolved ones.
    string: Option<String>,
}

impl Uri {
    /// `URI.create`. The error is the `IllegalArgumentException` message.
    pub fn create(s: &str) -> Result<Uri, String> {
        let mut parser = Parser::new(s);
        parser.parse().map_err(|e| e.message())?;
        Ok(parser.uri)
    }

    pub fn scheme(&self) -> Option<&str> {
        self.scheme.as_deref()
    }

    pub fn host(&self) -> Option<&str> {
        self.host.as_deref()
    }

    pub fn port(&self) -> i32 {
        self.port
    }

    pub fn raw_path(&self) -> Option<&str> {
        self.path.as_deref()
    }

    pub fn raw_query(&self) -> Option<&str> {
        self.query.as_deref()
    }

    fn is_opaque(&self) -> bool {
        self.path.is_none()
    }

    /// `URI.toString()`.
    pub fn as_string(&self) -> String {
        if let Some(s) = &self.string {
            return s.clone();
        }
        let mut sb = String::new();
        if let Some(scheme) = &self.scheme {
            sb.push_str(scheme);
            sb.push(':');
        }
        if self.is_opaque() {
            sb.push_str(self.scheme_specific_part.as_deref().unwrap_or("null"));
        } else {
            if let Some(host) = &self.host {
                sb.push_str("//");
                if let Some(ui) = &self.user_info {
                    sb.push_str(ui);
                    sb.push('@');
                }
                let brackets = host.contains(':') && !host.starts_with('[') && !host.ends_with(']');
                if brackets {
                    sb.push('[');
                }
                sb.push_str(host);
                if brackets {
                    sb.push(']');
                }
                if self.port != -1 {
                    sb.push_str(&format!(":{}", self.port));
                }
            } else if let Some(authority) = &self.authority {
                sb.push_str("//");
                sb.push_str(authority);
            }
            if let Some(path) = &self.path {
                sb.push_str(path);
            }
            if let Some(q) = &self.query {
                sb.push('?');
                sb.push_str(q);
            }
        }
        if let Some(f) = &self.fragment {
            sb.push('#');
            sb.push_str(f);
        }
        sb
    }

    /// `URI.resolve(URI)` (RFC 2396 section 5.2).
    pub fn resolve(&self, child: &Uri) -> Uri {
        let base = self;
        if child.is_opaque() || base.is_opaque() {
            return child.clone();
        }
        let child_path = child.path.as_deref().unwrap_or("");
        if child.scheme.is_none()
            && child.authority.is_none()
            && child_path.is_empty()
            && child.fragment.is_some()
            && child.query.is_none()
        {
            if base.fragment.is_some() && child.fragment == base.fragment {
                return base.clone();
            }
            return Uri {
                scheme: base.scheme.clone(),
                authority: base.authority.clone(),
                user_info: base.user_info.clone(),
                host: base.host.clone(),
                port: base.port,
                path: base.path.clone(),
                fragment: child.fragment.clone(),
                query: base.query.clone(),
                ..Uri::default()
            };
        }
        if child.scheme.is_some() {
            return child.clone();
        }
        let mut ru = Uri {
            scheme: base.scheme.clone(),
            query: child.query.clone(),
            fragment: child.fragment.clone(),
            ..Uri::default()
        };
        if child.authority.is_none() {
            ru.authority = base.authority.clone();
            ru.host = base.host.clone();
            ru.user_info = base.user_info.clone();
            ru.port = base.port;
            ru.path = Some(if child_path.starts_with('/') {
                child_path.to_owned()
            } else {
                resolve_path(
                    base.path.as_deref().unwrap_or(""),
                    child_path,
                    base.scheme.is_some(),
                )
            });
        } else {
            ru.authority = child.authority.clone();
            ru.host = child.host.clone();
            ru.user_info = child.user_info.clone();
            ru.port = child.port;
            ru.path = child.path.clone();
        }
        ru
    }
}

fn resolve_path(base: &str, child: &str, absolute: bool) -> String {
    let base_chars: Vec<char> = base.chars().collect();
    let last_slash = base_chars.iter().rposition(|&c| c == '/');
    let path = if child.is_empty() {
        match last_slash {
            Some(i) => base_chars[..=i].iter().collect(),
            None => String::new(),
        }
    } else {
        let mut sb = String::new();
        match last_slash {
            Some(i) => sb.extend(&base_chars[..=i]),
            None if !absolute => {}
            None => sb.push('/'),
        }
        sb.push_str(child);
        sb
    };
    normalize(&path)
}

// --- path normalisation (RFC 2396 5.2 (6c-f)), a literal port of URI.normalize ---

fn needs_normalization(path: &[char]) -> Option<usize> {
    let mut normal = true;
    let mut ns = 0;
    let end = path.len() as isize - 1;
    let mut p: isize = 0;
    let at = |i: isize| path[i as usize];

    while p <= end {
        if at(p) != '/' {
            break;
        }
        p += 1;
    }
    if p > 1 {
        normal = false;
    }
    while p <= end {
        if at(p) == '.'
            && (p == end
                || at(p + 1) == '/'
                || (at(p + 1) == '.' && (p + 1 == end || at(p + 2) == '/')))
        {
            normal = false;
        }
        ns += 1;
        while p <= end {
            let c = at(p);
            p += 1;
            if c != '/' {
                continue;
            }
            while p <= end {
                if at(p) != '/' {
                    break;
                }
                normal = false;
                p += 1;
            }
            break;
        }
    }
    if normal { None } else { Some(ns) }
}

fn split(path: &mut [char], segs: &mut [isize]) {
    let end = path.len() as isize - 1;
    let mut p: isize = 0;
    let mut i = 0;
    while p <= end {
        if path[p as usize] != '/' {
            break;
        }
        path[p as usize] = '\0';
        p += 1;
    }
    while p <= end {
        segs[i] = p;
        i += 1;
        p += 1;
        while p <= end {
            let c = path[p as usize];
            p += 1;
            if c != '/' {
                continue;
            }
            path[(p - 1) as usize] = '\0';
            while p <= end {
                if path[p as usize] != '/' {
                    break;
                }
                path[p as usize] = '\0';
                p += 1;
            }
            break;
        }
    }
}

fn join(path: &mut [char], segs: &[isize]) -> usize {
    let end = path.len() as isize - 1;
    let mut p: isize = 0;
    if path[0] == '\0' {
        path[0] = '/';
        p += 1;
    }
    for &q0 in segs {
        let mut q = q0;
        if q == -1 {
            continue;
        }
        if p == q {
            while p <= end && path[p as usize] != '\0' {
                p += 1;
            }
            if p <= end {
                path[p as usize] = '/';
                p += 1;
            }
        } else if p < q {
            while q <= end && path[q as usize] != '\0' {
                path[p as usize] = path[q as usize];
                p += 1;
                q += 1;
            }
            if q <= end {
                path[p as usize] = '/';
                p += 1;
            }
        }
    }
    p as usize
}

fn remove_dots(path: &[char], segs: &mut [isize]) {
    let ns = segs.len();
    let end = path.len() as isize - 1;
    let at = |i: isize| path[i as usize];
    let mut i = 0;
    while i < ns {
        let mut dots = 0;
        loop {
            let p = segs[i];
            if at(p) == '.' {
                if p == end || at(p + 1) == '\0' {
                    dots = 1;
                    break;
                } else if at(p + 1) == '.' && (p + 1 == end || at(p + 2) == '\0') {
                    dots = 2;
                    break;
                }
            }
            i += 1;
            if i >= ns {
                break;
            }
        }
        if i > ns || dots == 0 {
            break;
        }
        if dots == 1 {
            segs[i] = -1;
        } else {
            let mut j = i as isize - 1;
            while j >= 0 {
                if segs[j as usize] != -1 {
                    break;
                }
                j -= 1;
            }
            if j >= 0 {
                let q = segs[j as usize];
                if !(at(q) == '.' && at(q + 1) == '.' && at(q + 2) == '\0') {
                    segs[i] = -1;
                    segs[j as usize] = -1;
                }
            }
        }
        i += 1;
    }
}

fn maybe_add_leading_dot(path: &mut [char], segs: &mut [isize]) {
    if path[0] == '\0' {
        return;
    }
    let ns = segs.len();
    let mut f = 0;
    while f < ns {
        if segs[f] >= 0 {
            break;
        }
        f += 1;
    }
    if f >= ns || f == 0 {
        return;
    }
    let mut p = segs[f] as usize;
    while p < path.len() && path[p] != ':' && path[p] != '\0' {
        p += 1;
    }
    if p >= path.len() || path[p] == '\0' {
        return;
    }
    path[0] = '.';
    path[1] = '\0';
    segs[0] = 0;
}

fn normalize(ps: &str) -> String {
    let mut path: Vec<char> = ps.chars().collect();
    let Some(ns) = needs_normalization(&path) else {
        return ps.to_owned();
    };
    let mut segs = vec![0isize; ns];
    split(&mut path, &mut segs);
    remove_dots(&path, &mut segs);
    maybe_add_leading_dot(&mut path, &mut segs);
    let n = join(&mut path, &segs);
    path[..n].iter().collect()
}

// --- parser, a port of java.net.URI.Parser ---

type PResult<T> = Result<T, SyntaxError>;

struct Parser {
    text: String,
    input: Vec<u16>,
    uri: Uri,
    ipv6_byte_count: i32,
}

impl Parser {
    fn new(s: &str) -> Parser {
        Parser {
            text: s.to_owned(),
            input: s.encode_utf16().collect(),
            uri: Uri {
                port: -1,
                string: Some(s.to_owned()),
                ..Uri::default()
            },
            ipv6_byte_count: 0,
        }
    }

    fn err(&self, reason: &str, index: i32) -> SyntaxError {
        SyntaxError {
            reason: reason.to_owned(),
            index,
            input: self.text.clone(),
        }
    }

    fn expecting(&self, what: &str, p: i32) -> SyntaxError {
        self.err(&format!("Expected {what}"), p)
    }

    fn sub(&self, start: i32, end: i32) -> String {
        String::from_utf16_lossy(&self.input[start as usize..end as usize])
    }

    fn at(&self, start: i32, end: i32, c: char) -> bool {
        start < end && self.input[start as usize] == c as u16
    }

    fn at_str(&self, start: i32, end: i32, s: &str) -> bool {
        let units: Vec<u16> = s.encode_utf16().collect();
        let n = units.len() as i32;
        n <= end - start && self.input[start as usize..(start + n) as usize] == units[..]
    }

    fn scan_char(&self, start: i32, end: i32, c: char) -> i32 {
        if self.at(start, end, c) {
            start + 1
        } else {
            start
        }
    }

    /// `scan(start, end, err, stop)`: -1 when an `err` character is hit first.
    fn scan_err_stop(&self, start: i32, end: i32, err: &str, stop: &str) -> i32 {
        let mut p = start;
        while p < end {
            let c = self.input[p as usize];
            if err.encode_utf16().any(|e| e == c) {
                return -1;
            }
            if stop.encode_utf16().any(|s| s == c) {
                break;
            }
            p += 1;
        }
        p
    }

    fn scan_stop(&self, start: i32, end: i32, stop: &str) -> i32 {
        let mut p = start;
        while p < end {
            let c = self.input[p as usize];
            if stop.encode_utf16().any(|s| s == c) {
                break;
            }
            p += 1;
        }
        p
    }

    fn scan_escape(&self, start: i32, n: i32, first: u16) -> PResult<i32> {
        if first == u16::from(b'%') {
            if start + 3 <= n
                && HEX.matches(self.input[(start + 1) as usize])
                && HEX.matches(self.input[(start + 2) as usize])
            {
                return Ok(start + 3);
            }
            return Err(self.err("Malformed escape pair", start));
        }
        if first > 128 && !is_space_char(first) && !is_iso_control(first) {
            return Ok(start + 1);
        }
        Ok(start)
    }

    fn scan_mask(&self, start: i32, n: i32, mask: Mask) -> PResult<i32> {
        let mut p = start;
        while p < n {
            let c = self.input[p as usize];
            if mask.matches(c) {
                p += 1;
                continue;
            }
            if mask.0 & ESCAPED.0 != 0 {
                let q = self.scan_escape(p, n, c)?;
                if q > p {
                    p = q;
                    continue;
                }
            }
            break;
        }
        Ok(p)
    }

    fn check_chars(&self, start: i32, end: i32, mask: Mask, what: &str) -> PResult<()> {
        let p = self.scan_mask(start, end, mask)?;
        if p < end {
            return Err(self.err(&format!("Illegal character in {what}"), p));
        }
        Ok(())
    }

    fn parse(&mut self) -> PResult<()> {
        let n = self.input.len() as i32;
        let mut p = self.scan_err_stop(0, n, "/?#", ":");
        if p >= 0 && self.at(p, n, ':') {
            if p == 0 {
                return Err(self.expecting("scheme name", 0));
            }
            self.check_chars(0, 1, ALPHA, "scheme name")?;
            self.check_chars(1, p, SCHEME, "scheme name")?;
            self.uri.scheme = Some(self.sub(0, p));
            p += 1;
            if self.at(p, n, '/') {
                p = self.parse_hierarchical(p, n)?;
            } else {
                let q = self.scan_stop(p, n, "#");
                if q <= p {
                    return Err(self.expecting("scheme-specific part", p));
                }
                self.check_chars(p, q, URIC, "opaque part")?;
                self.uri.scheme_specific_part = Some(self.sub(p, q));
                p = q;
            }
        } else {
            p = self.parse_hierarchical(0, n)?;
        }
        if self.at(p, n, '#') {
            self.check_chars(p + 1, n, URIC, "fragment")?;
            self.uri.fragment = Some(self.sub(p + 1, n));
            p = n;
        }
        if p < n {
            return Err(self.err("end of URI", p));
        }
        Ok(())
    }

    fn parse_hierarchical(&mut self, start: i32, n: i32) -> PResult<i32> {
        let mut p = start;
        if self.at(p, n, '/') && self.at(p + 1, n, '/') {
            p += 2;
            let q = self.scan_stop(p, n, "/?#");
            if q > p {
                p = self.parse_authority(p, q)?;
            } else if q >= n {
                return Err(self.expecting("authority", p));
            }
        }
        let mut q = self.scan_stop(p, n, "?#");
        self.check_chars(p, q, PATH, "path")?;
        self.uri.path = Some(self.sub(p, q));
        p = q;
        if self.at(p, n, '?') {
            p += 1;
            q = self.scan_stop(p, n, "#");
            self.check_chars(p, q, URIC, "query")?;
            self.uri.query = Some(self.sub(p, q));
            p = q;
        }
        Ok(p)
    }

    fn parse_authority(&mut self, start: i32, n: i32) -> PResult<i32> {
        let p = start;
        let mut q = p;
        let mut deferred: Option<SyntaxError> = None;

        let server_chars = if self.scan_stop(p, n, "]") > p {
            self.scan_mask(p, n, SERVER_PERCENT)? == n
        } else {
            self.scan_mask(p, n, SERVER)? == n
        };
        let reg_chars = self.scan_mask(p, n, REG_NAME)? == n;

        if reg_chars && !server_chars {
            self.uri.authority = Some(self.sub(p, n));
            return Ok(n);
        }

        // URI.create never requires a server-based authority.
        let skip_parse_exception = reg_chars;
        if server_chars {
            match self.parse_server(p, n, skip_parse_exception) {
                Ok(parsed) => {
                    q = parsed;
                    if q < n {
                        // Java throws inside the try block, so the catch below defers it.
                        self.reset_server();
                        if !skip_parse_exception {
                            deferred = Some(self.expecting("end of authority", q));
                        }
                        q = p;
                    } else {
                        self.uri.authority = Some(self.sub(p, n));
                    }
                }
                Err(e) => {
                    self.reset_server();
                    deferred = Some(e);
                    q = p;
                }
            }
        }
        if q < n {
            if reg_chars {
                self.uri.authority = Some(self.sub(p, n));
            } else if let Some(e) = deferred {
                return Err(e);
            } else {
                return Err(self.err("Illegal character in authority", q));
            }
        }
        Ok(n)
    }

    fn reset_server(&mut self) {
        self.uri.user_info = None;
        self.uri.host = None;
        self.uri.port = -1;
    }

    fn parse_server(&mut self, start: i32, n: i32, skip_parse_exception: bool) -> PResult<i32> {
        let mut p = start;
        let mut q = self.scan_err_stop(p, n, "/?#", "@");
        if q >= p && self.at(q, n, '@') {
            self.check_chars(p, q, USERINFO, "user info")?;
            self.uri.user_info = Some(self.sub(p, q));
            p = q + 1;
        }
        if self.at(p, n, '[') {
            p += 1;
            q = self.scan_err_stop(p, n, "/?#", "]");
            if q > p && self.at(q, n, ']') {
                let r = self.scan_stop(p, q, "%");
                if r > p {
                    self.parse_ipv6_reference(p, r)?;
                    if r + 1 == q {
                        return Err(self.err("scope id expected", -1));
                    }
                    self.check_chars(r + 1, q, SCOPE_ID, "scope id")?;
                } else {
                    self.parse_ipv6_reference(p, q)?;
                }
                self.uri.host = Some(self.sub(p - 1, q + 1));
                p = q + 1;
            } else {
                return Err(self.expecting("closing bracket for IPv6 address", q));
            }
        } else {
            q = self.parse_ipv4_address(p, n);
            if q <= p {
                q = self.parse_hostname(p, n, skip_parse_exception)?;
            }
            p = q;
        }
        if self.at(p, n, ':') {
            p += 1;
            q = self.scan_stop(p, n, "/");
            if q > p {
                self.check_chars(p, q, DIGIT, "port number")?;
                let digits = self.sub(p, q);
                match digits.parse::<i32>() {
                    Ok(port) => self.uri.port = port,
                    Err(_) => return Err(self.err("Malformed port number", p)),
                }
                p = q;
            }
        } else if p < n && skip_parse_exception {
            return Ok(p);
        }
        if p < n {
            return Err(self.expecting("port number", p));
        }
        Ok(p)
    }

    fn scan_byte(&self, start: i32, n: i32) -> PResult<i32> {
        let p = start;
        let q = self.scan_mask(p, n, DIGIT)?;
        if q <= p {
            return Ok(q);
        }
        match self.sub(p, q).parse::<i64>() {
            Ok(v) if v > 255 => Ok(p),
            Ok(_) => Ok(q),
            Err(_) => Err(self.err("NumberFormatException", p)),
        }
    }

    fn scan_ipv4_address(&self, start: i32, n: i32, strict: bool) -> PResult<i32> {
        let mut p = start;
        let m = self.scan_mask(p, n, DIGIT.or(DOT))?;
        if m <= p || (strict && m != n) {
            return Ok(-1);
        }
        let mut q = self.scan_byte(p, m)?;
        'parse: {
            if q <= p {
                break 'parse;
            }
            p = q;
            for _ in 0..3 {
                q = self.scan_char(p, m, '.');
                if q <= p {
                    break 'parse;
                }
                p = q;
                q = self.scan_byte(p, m)?;
                if q <= p {
                    break 'parse;
                }
                p = q;
            }
            if q < m {
                break 'parse;
            }
            return Ok(q);
        }
        Err(self.err("Malformed IPv4 address", q))
    }

    fn take_ipv4_address(&self, start: i32, n: i32, expected: &str) -> PResult<i32> {
        let p = self.scan_ipv4_address(start, n, true)?;
        if p <= start {
            return Err(self.expecting(expected, start));
        }
        Ok(p)
    }

    fn parse_ipv4_address(&mut self, start: i32, n: i32) -> i32 {
        let Ok(p) = self.scan_ipv4_address(start, n, false) else {
            return -1;
        };
        let mut p = p;
        if p > start && p < n && self.input[p as usize] != u16::from(b':') {
            p = -1;
        }
        if p > start {
            self.uri.host = Some(self.sub(start, p));
        }
        p
    }

    fn parse_hostname(&mut self, start: i32, n: i32, skip_parse_exception: bool) -> PResult<i32> {
        let mut p = start;
        let mut l = -1;
        loop {
            let mut q = self.scan_mask(p, n, ALPHANUM)?;
            if q <= p {
                break;
            }
            l = p;
            p = q;
            q = self.scan_mask(p, n, ALPHANUM.or(DASH))?;
            if q > p {
                if self.input[(q - 1) as usize] == u16::from(b'-') {
                    return Err(self.err("Illegal character in hostname", q - 1));
                }
                p = q;
            }
            q = self.scan_char(p, n, '.');
            if q <= p {
                break;
            }
            p = q;
            if p >= n {
                break;
            }
        }
        if p < n && !self.at(p, n, ':') {
            if skip_parse_exception {
                return Ok(p);
            }
            return Err(self.err("Illegal character in hostname", p));
        }
        if l < 0 {
            return Err(self.expecting("hostname", start));
        }
        if l > start && !ALPHA.matches(self.input[l as usize]) {
            return Err(self.err("Illegal character in hostname", l));
        }
        self.uri.host = Some(self.sub(start, p));
        Ok(p)
    }

    fn parse_ipv6_reference(&mut self, start: i32, n: i32) -> PResult<i32> {
        let mut p = start;
        let mut compressed_zeros = false;
        let q = self.scan_hex_seq(p, n)?;
        if q > p {
            p = q;
            if self.at_str(p, n, "::") {
                compressed_zeros = true;
                p = self.scan_hex_post(p + 2, n)?;
            } else if self.at(p, n, ':') {
                p = self.take_ipv4_address(p + 1, n, "IPv4 address")?;
                self.ipv6_byte_count += 4;
            }
        } else if self.at_str(p, n, "::") {
            compressed_zeros = true;
            p = self.scan_hex_post(p + 2, n)?;
        }
        if p < n {
            return Err(self.err("Malformed IPv6 address", start));
        }
        if self.ipv6_byte_count > 16 {
            return Err(self.err("IPv6 address too long", start));
        }
        if !compressed_zeros && self.ipv6_byte_count < 16 {
            return Err(self.err("IPv6 address too short", start));
        }
        if compressed_zeros && self.ipv6_byte_count == 16 {
            return Err(self.err("Malformed IPv6 address", start));
        }
        Ok(p)
    }

    fn scan_hex_post(&mut self, start: i32, n: i32) -> PResult<i32> {
        let mut p = start;
        if p == n {
            return Ok(p);
        }
        let q = self.scan_hex_seq(p, n)?;
        if q > p {
            p = q;
            if self.at(p, n, ':') {
                p += 1;
                p = self.take_ipv4_address(p, n, "hex digits or IPv4 address")?;
                self.ipv6_byte_count += 4;
            }
        } else {
            p = self.take_ipv4_address(p, n, "hex digits or IPv4 address")?;
            self.ipv6_byte_count += 4;
        }
        Ok(p)
    }

    fn scan_hex_seq(&mut self, start: i32, n: i32) -> PResult<i32> {
        let mut p = start;
        let mut q = self.scan_mask(p, n, HEX)?;
        if q <= p {
            return Ok(-1);
        }
        if self.at(q, n, '.') {
            return Ok(-1);
        }
        if q > p + 4 {
            return Err(self.err("IPv6 hexadecimal digit sequence too long", p));
        }
        self.ipv6_byte_count += 2;
        p = q;
        while p < n {
            if !self.at(p, n, ':') {
                break;
            }
            if self.at(p + 1, n, ':') {
                break;
            }
            p += 1;
            q = self.scan_mask(p, n, HEX)?;
            if q <= p {
                return Err(self.expecting("digits for an IPv6 address", p));
            }
            if self.at(q, n, '.') {
                p -= 1;
                break;
            }
            if q > p + 4 {
                return Err(self.err("IPv6 hexadecimal digit sequence too long", p));
            }
            self.ipv6_byte_count += 2;
            p = q;
        }
        Ok(p)
    }
}

/// `Character.isSpaceChar` for code units above U+0080.
fn is_space_char(c: u16) -> bool {
    matches!(
        c,
        0xA0 | 0x1680 | 0x2000..=0x200A | 0x2028 | 0x2029 | 0x202F | 0x205F | 0x3000
    )
}

/// `Character.isISOControl` for code units above U+0080.
fn is_iso_control(c: u16) -> bool {
    (0x7F..=0x9F).contains(&c)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn resolved(base: &str, child: &str) -> String {
        let base = Uri::create(base).unwrap();
        base.resolve(&Uri::create(child).unwrap()).as_string()
    }

    /// Observed on JDK 17 (see the table in the port notes).
    #[test]
    fn resolve_matches_the_jdk() {
        let base = "https://Host:443/p/q/r";
        for (child, expected) in [
            ("/a/../b", "https://Host:443/a/../b"),
            ("x/y", "https://Host:443/p/q/x/y"),
            ("../../z", "https://Host:443/z"),
            ("?q", "https://Host:443/p/q/?q"),
            ("#f", "https://Host:443/p/q/r#f"),
            ("//other/p", "https://other/p"),
            ("https://o/./a/../b", "https://o/./a/../b"),
            ("", "https://Host:443/p/q/"),
            ("/..//a", "https://Host:443/..//a"),
            ("./", "https://Host:443/p/q/"),
        ] {
            assert_eq!(resolved(base, child), expected, "child {child:?}");
        }
    }

    #[test]
    fn resolve_keeps_a_matching_fragment_base() {
        assert_eq!(resolved("https://h/p#f", "#f"), "https://h/p#f");
        assert_eq!(resolved("https://h/p#f", "#g"), "https://h/p#g");
    }

    #[test]
    fn opaque_children_replace_the_base() {
        assert_eq!(resolved("https://h/", "mailto:x@y"), "mailto:x@y");
    }

    #[test]
    fn to_string_of_a_parsed_uri_is_the_input() {
        for s in [
            "https://VPN.ex:443/",
            "https://h",
            "https://[::1]:8443/a?b#c",
            "https:///",
        ] {
            assert_eq!(Uri::create(s).unwrap().as_string(), s);
        }
    }

    #[test]
    fn components() {
        let u = Uri::create("https://user@Host.example:8443/a%20b?x=1#f").unwrap();
        assert_eq!(u.scheme(), Some("https"));
        assert_eq!(u.host(), Some("Host.example"));
        assert_eq!(u.port(), 8443);
        assert_eq!(u.raw_path(), Some("/a%20b"));
        assert_eq!(u.raw_query(), Some("x=1"));
        let u = Uri::create("https://h/").unwrap();
        assert_eq!(u.port(), -1);
    }

    #[test]
    fn registry_authority_has_no_host() {
        let u = Uri::create("https://my_host/").unwrap();
        assert_eq!(u.host(), None);
        let u = Uri::create("https:///x").unwrap();
        assert_eq!(u.host(), None);
        assert_eq!(u.raw_path(), Some("/x"));
    }

    #[test]
    fn syntax_errors_match_the_jdk_messages() {
        assert_eq!(
            Uri::create("https://a b/").unwrap_err(),
            "Illegal character in authority at index 8: https://a b/"
        );
        assert_eq!(
            Uri::create("a b").unwrap_err(),
            "Illegal character in path at index 1: a b"
        );
        assert_eq!(
            Uri::create("https://h/%zz").unwrap_err(),
            "Malformed escape pair at index 10: https://h/%zz"
        );
        assert_eq!(
            Uri::create("http:").unwrap_err(),
            "Expected scheme-specific part at index 5: http:"
        );
        assert_eq!(
            Uri::create("https://").unwrap_err(),
            "Expected authority at index 8: https://"
        );
    }

    #[test]
    fn a_bad_port_falls_back_to_a_registry_authority() {
        let u = Uri::create("https://h:99999999999/").unwrap();
        assert_eq!(u.host(), None);
        assert_eq!(u.port(), -1);
    }

    #[test]
    fn ipv6_and_ipv4_hosts() {
        assert_eq!(
            Uri::create("https://[::1]:1/").unwrap().host(),
            Some("[::1]")
        );
        assert_eq!(
            Uri::create("https://127.0.0.1:1/").unwrap().host(),
            Some("127.0.0.1")
        );
        assert!(Uri::create("https://[::1/").is_err());
    }

    #[test]
    fn non_ascii_is_allowed_but_controls_are_not() {
        assert!(Uri::create("https://h/é").is_ok());
        assert!(Uri::create("https://h/\u{7}").is_err());
        assert!(Uri::create("https://h/\u{a0}").is_err());
    }
}
