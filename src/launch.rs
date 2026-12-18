//! Everything that touches the local machine: the browser, the cookie prompt, the host name and
//! the openconnect child process.

use crate::java;
use crate::log;
use std::ffi::CString;
use std::io::{self, BufRead, Read, Write};
use std::net::ToSocketAddrs;
use std::os::unix::process::ExitStatusExt;
use std::process::{Command, Stdio};

/// Starts the browser on `url` without waiting for it.
pub fn open_browser(explicit: Option<&str>, url: &str) -> io::Result<()> {
    let program = match explicit.filter(|b| !java::is_blank(b)) {
        Some(browser) => browser,
        None => default_browser(),
    };
    Command::new(program).arg(url).spawn().map(drop)
}

#[cfg(target_os = "macos")]
fn default_browser() -> &'static str {
    log::error("Get off mac...");
    std::process::exit(1)
}

#[cfg(target_os = "windows")]
fn default_browser() -> &'static str {
    log::error("Get off windows....");
    std::process::exit(1)
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
fn default_browser() -> &'static str {
    "xdg-open"
}

fn banner(cookie_name: &str, host: &str) -> String {
    format!(
        "\n\
         --------------------------------------------------------------\n\
         \x20 Sign in in the browser window that just opened.\n\
         \x20 Once you land on the post-login page, copy the cookie value:\n\
         \n\
         \x20   1. Open devtools (F12) on the {host} page.\n\
         \x20   2. Go to the Cookies section:\n\
         \x20       - Chromium: Application tab → Cookies → https://{host}\n\
         \x20       - Firefox: Storage tab → Cookies → https://{host}\n\
         \x20   3. Find the row named '{cookie_name}'.\n\
         \x20   4. Copy its Value, paste it below, press Enter.\n\
         --------------------------------------------------------------\n\
         {cookie_name}="
    )
}

/// `BufferedReader.readLine`: up to the first `\n`, `\r` or `\r\n`; `None` at end of input.
fn read_line(input: &mut impl BufRead) -> io::Result<Option<String>> {
    let mut line = Vec::new();
    for byte in input.bytes() {
        match byte? {
            b'\n' | b'\r' => return Ok(Some(String::from_utf8_lossy(&line).into_owned())),
            b => line.push(b),
        }
    }
    Ok((!line.is_empty()).then(|| String::from_utf8_lossy(&line).into_owned()))
}

/// Shows the instructions on stderr and reads the cookie value from stdin.
pub fn prompt_cookie(cookie_name: &str, host: &str) -> io::Result<String> {
    let mut err = io::stderr().lock();
    let _ = err.write_all(banner(cookie_name, host).as_bytes());
    let _ = err.flush();
    drop(err);
    cookie_from(&mut io::stdin().lock())
}

fn cookie_from(input: &mut impl BufRead) -> io::Result<String> {
    let Some(line) = read_line(input)? else {
        return Err(io::Error::other(
            "EOF on stdin before cookie value was provided",
        ));
    };
    let value = java::trim(&line);
    if value.is_empty() {
        return Err(io::Error::other("Empty cookie value"));
    }
    log::debug("Captured cookie value ({} chars)");
    Ok(value.to_owned())
}

/// `InetAddress.getLocalHost().getHostName()`: the host name, if it resolves.
pub fn hostname() -> String {
    let mut buf = [0u8; 256];
    // SAFETY: the buffer is valid for `buf.len()` bytes; gethostname NUL-terminates on success
    // unless the name was truncated, and we bound the string by the buffer anyway.
    let rc = unsafe { libc::gethostname(buf.as_mut_ptr().cast(), buf.len()) };
    if rc != 0 {
        return "localhost".to_owned();
    }
    let len = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    let name = String::from_utf8_lossy(&buf[..len]).into_owned();
    match (name.as_str(), 0).to_socket_addrs() {
        Ok(_) => name,
        Err(_) => "localhost".to_owned(),
    }
}

pub struct Openconnect<'a> {
    pub program: &'a str,
    pub ac_version: &'a str,
    pub server_cert_hash: &'a str,
    pub host: &'a str,
    pub use_sudo: bool,
}

impl Openconnect<'_> {
    fn command_line(&self, runner: Option<String>) -> Vec<String> {
        let mut cmd: Vec<String> = runner.into_iter().collect();
        cmd.extend([
            self.program.to_owned(),
            "--useragent".to_owned(),
            format!("AnyConnect Linux_64 {}", self.ac_version),
            "--version-string".to_owned(),
            self.ac_version.to_owned(),
            "--cookie-on-stdin".to_owned(),
            "--servercert".to_owned(),
            self.server_cert_hash.to_owned(),
            self.host.to_owned(),
        ]);
        cmd
    }

    /// Runs openconnect with the session token on its stdin; returns its exit status the way
    /// `Process.waitFor` reports it (128 + signal when killed).
    pub fn run(&self, session_token: &str) -> io::Result<i32> {
        let runner = (self.use_sudo && !is_root()).then(privileged_runner);
        let cmd = self.command_line(runner);
        log::info("Launching: {}");

        let mut child = Command::new(&cmd[0])
            .args(&cmd[1..])
            .stdin(Stdio::piped())
            .spawn()?;
        let mut stdin = child.stdin.take().expect("stdin was piped");
        stdin.write_all(session_token.as_bytes())?;
        drop(stdin);

        let status = child.wait()?;
        Ok(status
            .code()
            .unwrap_or_else(|| 128 + status.signal().unwrap_or(0)))
    }
}

/// `doas` when an executable of that name is on PATH, otherwise `sudo`.
fn privileged_runner() -> String {
    let path = std::env::var_os("PATH").map(|p| p.to_string_lossy().into_owned());
    if path
        .as_deref()
        .is_some_and(|p| path_has_executable(p, "doas"))
    {
        "doas".to_owned()
    } else {
        "sudo".to_owned()
    }
}

/// `String.split(":")`: no separator gives `[path]`, otherwise trailing empty strings go.
fn java_split_path(path: &str) -> Vec<&str> {
    if !path.contains(':') {
        return vec![path];
    }
    let mut parts: Vec<&str> = path.split(':').collect();
    while parts.last().is_some_and(|p| p.is_empty()) {
        parts.pop();
    }
    parts
}

fn path_has_executable(path: &str, name: &str) -> bool {
    java_split_path(path).into_iter().any(|dir| {
        // `new File("", name)` is `/name`.
        let candidate = format!("{dir}/{name}");
        CString::new(candidate)
            // SAFETY: `c` is a valid NUL-terminated string.
            .is_ok_and(|c| unsafe { libc::access(c.as_ptr(), libc::X_OK) } == 0)
    })
}

/// The effective uid from `/proc/self/status`, falling back to the real user.
fn is_root() -> bool {
    if let Ok(status) = std::fs::read_to_string("/proc/self/status")
        && let Some(line) = status.lines().find(|l| l.starts_with("Uid:"))
    {
        let parts: Vec<&str> = line.split_whitespace().collect();
        return parts.get(2) == Some(&"0");
    }
    // SAFETY: getuid has no preconditions.
    unsafe { libc::getuid() == 0 }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn banner_text() {
        let b = banner("webvpn", "vpn.example");
        assert!(b.starts_with("\n------"));
        assert!(b.contains("\n  Sign in in the browser window that just opened.\n"));
        assert!(b.contains("\n    1. Open devtools (F12) on the vpn.example page.\n"));
        assert!(
            b.contains("\n        - Chromium: Application tab → Cookies → https://vpn.example\n")
        );
        assert!(b.contains("\n    3. Find the row named 'webvpn'.\n"));
        assert!(
            b.ends_with("--------------------------------------------------------------\nwebvpn=")
        );
    }

    #[test]
    fn read_line_terminators() {
        let line = |s: &str| read_line(&mut s.as_bytes()).unwrap();
        assert_eq!(line(""), None);
        assert_eq!(line("abc"), Some("abc".into()));
        assert_eq!(line("abc\nrest"), Some("abc".into()));
        assert_eq!(line("abc\r\nrest"), Some("abc".into()));
        assert_eq!(line("abc\rrest"), Some("abc".into()));
        assert_eq!(line("\n"), Some(String::new()));
    }

    #[test]
    fn cookie_is_trimmed_and_must_be_non_empty() {
        assert_eq!(cookie_from(&mut "  tok \t\n".as_bytes()).unwrap(), "tok");
        assert!(cookie_from(&mut "".as_bytes()).is_err());
        assert!(cookie_from(&mut " \t\n".as_bytes()).is_err());
        assert!(cookie_from(&mut "\n".as_bytes()).is_err());
    }

    #[test]
    fn command_lines() {
        let oc = Openconnect {
            program: "openconnect",
            ac_version: "5.1.4.74",
            server_cert_hash: "pin-sha256:abc",
            host: "vpn.example",
            use_sudo: true,
        };
        assert_eq!(
            oc.command_line(Some("sudo".into())),
            [
                "sudo",
                "openconnect",
                "--useragent",
                "AnyConnect Linux_64 5.1.4.74",
                "--version-string",
                "5.1.4.74",
                "--cookie-on-stdin",
                "--servercert",
                "pin-sha256:abc",
                "vpn.example"
            ]
        );
        assert_eq!(oc.command_line(None)[0], "openconnect");
    }

    #[test]
    fn path_splitting_matches_java() {
        assert_eq!(java_split_path("/a:/b"), ["/a", "/b"]);
        assert_eq!(java_split_path("/a::/b:"), ["/a", "", "/b"]);
        assert_eq!(java_split_path(":/b"), ["", "/b"]);
        assert_eq!(java_split_path(""), [""]);
        assert!(java_split_path(":").is_empty());
    }

    #[test]
    fn executable_lookup_uses_access() {
        assert!(path_has_executable(
            "/nonexistent:/bin:/usr/bin:/run/current-system/sw/bin",
            "sh"
        ));
        assert!(!path_has_executable("/nonexistent", "sh"));
        // an empty entry means `/name`
        assert!(!path_has_executable("", "definitely-not-a-file-here"));
    }
}
