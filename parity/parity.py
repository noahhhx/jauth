#!/usr/bin/env python3
"""Black-box differential parity harness for the jauth CLI (stdlib only).

Runs two implementations of the CLI (A and B) against identical scenarios and
diffs everything observable: exit code, stdout, stderr, every HTTP request the
mock gateway received, argv the fake browser received, argv+stdin the fake
openconnect received (and the fake sudo/doas wrapper argv).

See parity/README.md.  Must be run with `java`, `javac` (only for the default
reference build), `openssl` and `python3` on PATH, e.g.:

    nix shell nixpkgs#jdk17 nixpkgs#openssl nixpkgs#python3 -c \
        python3 parity/parity.py --b "target/release/jauth"
"""
import argparse
import base64
import concurrent.futures as cf
import difflib
import http.server
import json
import os
import re
import shlex
import shutil
import socketserver
import ssl
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
DEFAULT_REV = "698d4ec"
RUN_TIMEOUT = 60

# ---------------------------------------------------------------------------
# Scenario data
# ---------------------------------------------------------------------------

XML_DECL = '<?xml version="1.0" encoding="UTF-8"?>\n'
OPAQUE = '<opaque is-for="sg"><tunnel-group>TG</tunnel-group><config-hash>1234</config-hash></opaque>'
LOGIN = "https://idp.example/login?a=1&amp;b=2"


def auth_request(login=LOGIN, final="https://idp.example/final", cookie="acSamlv2Token",
                 opaque=OPAQUE, typ=' type="auth-request"', extra=""):
    parts = [XML_DECL, f'<config-auth client="vpn"{typ} aggregate-auth-version="2">\n']
    if opaque is not None:
        parts.append(opaque + "\n")
    parts.append('<auth id="main"><title>Login</title></auth>\n')
    if login is not None:
        parts.append(f"<sso-v2-login>{login}</sso-v2-login>\n")
    if final is not None:
        parts.append(f"<sso-v2-login-final>{final}</sso-v2-login-final>\n")
    if cookie is not None:
        parts.append(f"<sso-v2-token-cookie-name>{cookie}</sso-v2-token-cookie-name>\n")
    parts.append(extra + "</config-auth>\n")
    return "".join(parts)


def complete_xml(token="TOKEN-123", hashes=("pin-sha256:ABCDEF",), typ=' type="complete"', extra=""):
    h = "".join(f"<server-cert-hash>{x}</server-cert-hash>" for x in hashes)
    t = "" if token is None else f"<session-token>{token}</session-token>"
    return (XML_DECL + f'<config-auth client="vpn"{typ}><session-id>1</session-id>{t}'
            f"<config><vpn-base-config>{h}</vpn-base-config></config>{extra}</config-auth>\n")


def R(status=200, body="", headers=None, **kw):
    """One scripted response (data)."""
    d = {"status": status, "body": body, "headers": headers or {}}
    d.update(kw)
    return d


INIT = auth_request()
DONE = complete_xml()
DEFAULT_ROUTES = {"GET /": [R(200, "ok")], "POST /": [R(200, INIT), R(200, DONE)]}

# Placeholders in args/routes: {HOST} {PORT} {BROWSER} {OC} {TMP}
CONN = ["connect", "--host={HOST}", "--no-cert-check=true", "--no-sudo=true",
        "--browser={BROWSER}", "--openconnect={OC}"]
COOKIE = "cookie-value\n"


def S(name, args=None, stdin=COOKIE, routes=None, **kw):
    d = {"name": name, "args": CONN if args is None else args, "stdin": stdin,
         "routes": routes or {}}
    d.update(kw)
    return d


def conn(*extra, drop=()):
    return [a for a in CONN if not any(a.startswith(x) for x in drop)] + list(extra)


WIRE_200 = b"HTTP/1.1 200 OK\r\n"
WIRE_CHUNKED = WIRE_200 + b"Transfer-Encoding: chunked\r\n\r\n"


def chunks(text, ext=b"", trailer=b""):
    """`text` as one chunk (size line carries `ext`), then the last chunk and `trailer` lines."""
    data = text.encode()
    return b"%x%s\r\n%s\r\n0\r\n%s\r\n" % (len(data), ext, data, trailer)


def post_init(*resps):
    """Scripted POST / sequence. A lone response is followed by the happy 'complete' reply."""
    resps = list(resps)
    if len(resps) == 1:
        resps.append(R(200, DONE))
    return {"POST /": resps}


def redirect_probe(hop2_location, status=302, then="/p/q/r"):
    """GET / -> 302 then (a different path) -> hop2; the POST endpoint is where it lands."""
    return {"GET /": [R(302, headers={"Location": then})],
            f"GET {then}": [R(status, headers={"Location": hop2_location})]}


def landing(path):
    return {f"GET {path}": [R(200, "ok")], f"POST {path}": [R(200, INIT), R(200, DONE)]}


SCENARIOS = [
    # ---- CLI parsing, no network involved ----
    S("cli/no-args", args=[]),
    S("cli/help", args=["help"]),
    S("cli/help-extra-flag", args=["help", "--x"]),
    S("cli/help-log-level", args=["help", "--log-level=error"]),
    S("cli/unknown-command", args=["frobnicate"]),
    S("cli/unknown-command-global-flag-first", args=["--log-level=debug"]),
    S("cli/connect-missing-host", args=["connect"]),
    S("cli/connect-host-flag-no-value", args=["connect", "--host"]),
    S("cli/connect-host-next-is-flag", args=["connect", "--host", "--timeout=5"]),
    S("cli/timeout-abc", args=conn("--timeout=abc")),
    S("cli/timeout-empty", args=conn("--timeout=")),
    S("cli/timeout-zero", args=conn("--timeout=0")),
    S("cli/timeout-negative", args=conn("--timeout=-1")),
    S("cli/timeout-overflow", args=conn("--timeout=99999999999")),
    S("cli/timeout-space-in-int", args=conn("--timeout= 5")),
    S("cli/timeout-plus5-happy", args=conn("--timeout=+5")),
    S("cli/timeout-arabic-digit-happy", args=conn("--timeout=\u0663\u0660")),
    S("cli/timeout-space-form", args=conn("--timeout", "7")),
    S("cli/timeout-minus-space-form", args=conn("--timeout", "-7")),
    S("cli/host-empty", args=conn("--host=")),
    S("cli/host-with-space", args=conn("--host=a b")),
    S("cli/host-hyphen-todos", args=["connect", "--host", "my-vpn.invalid", "--timeout=3",
                                     "--no-sudo=true", "--browser={BROWSER}", "--openconnect={OC}"]),
    S("cli/hyphen-stray-short-flag-todos", args=conn("-x")),
    S("cli/short-flag-with-value-ignored", args=conn("-t", "5")),
    S("cli/unknown-long-flag-ignored", args=conn("--bogus", "--bogus2=3")),
    S("cli/duplicate-host-last-wins", args=conn("--host=localhost:1")),
    S("cli/log-level-debug-happy", args=conn("--log-level=debug")),
    S("cli/log-level-debug-uppercase", args=conn("--log-level=DEBUG")),
    S("cli/log-level-warn-happy", args=conn("--log-level=warn")),
    S("cli/log-level-error-happy", args=conn("--log-level=error")),
    S("cli/log-level-bogus", args=conn("--log-level=bogus")),
    S("cli/log-level-empty", args=conn("--log-level=")),
    S("cli/log-level-dotless-i", args=conn("--log-level=\u0131nfo")),
    S("cli/log-level-two-flags", args=conn("--log-level=debug", "--log-level=error")),
    S("cli/log-level-two-flags-middle", args=conn("--log-level=error", "--log-level=debug",
                                                  "--timeout=9")),
    S("cli/log-level-space-form", args=conn("--log-level", "debug")),
    S("cli/log-level-before-command-is-command", args=["--log-level=debug", "connect"]),
    S("cli/ac-version-custom-specials", args=conn("--ac-version=9.<&>\"'x"), ),
    S("cli/ac-version-debug", args=conn("--ac-version=4.10.1", "--log-level=debug")),

    # ---- end to end ----
    S("e2e/happy-oc-exit-0", oc_exit=0),
    S("e2e/happy-oc-exit-7", oc_exit=7),
    S("e2e/happy-oc-exit-255", oc_exit=255),
    S("e2e/happy-oc-killed-by-signal-9", oc_exit="kill:9"),
    S("e2e/happy-debug-all-xml", args=conn("--log-level=debug"), oc_exit=0),
    S("e2e/happy-xdg-open-default-browser", args=conn(drop=("--browser",)), oc_exit=0),
    S("e2e/browser-blank-uses-xdg-open", args=conn("--browser=   ", drop=("--browser",))),
    S("e2e/browser-empty-uses-xdg-open", args=conn("--browser=", drop=("--browser",))),
    S("e2e/ac-version-in-argv-and-headers", args=conn("--ac-version=7.7.7")),
    S("e2e/sudo-only-on-path", args=conn(drop=("--no-sudo",)), path_tools=["sudo"]),
    S("e2e/doas-only-on-path", args=conn(drop=("--no-sudo",)), path_tools=["doas"]),
    S("e2e/sudo-and-doas-prefers-doas", args=conn(drop=("--no-sudo",)), path_tools=["sudo", "doas"]),
    S("e2e/no-sudo-no-doas-spawn-fails", args=conn(drop=("--no-sudo",)), path_tools=[]),
    S("e2e/no-sudo-false-explicit", args=conn("--no-sudo=false", drop=("--no-sudo",)),
      path_tools=["sudo"]),
    S("e2e/no-sudo-bare-flag-is-false", args=conn("--no-sudo", drop=("--no-sudo",)),
      path_tools=["sudo"]),

    # ---- probe: redirects ----
    S("probe/redirect-relative-path", routes={**redirect_probe("x/y"), **landing("/p/q/x/y")}),
    S("probe/redirect-dotdot", routes={**redirect_probe("../../z"), **landing("/z")}),
    S("probe/redirect-absolute-path-not-normalized",
      routes={**redirect_probe("/a/../b"), **landing("/a/../b")}),
    S("probe/redirect-query-only-rfc2396", routes={**redirect_probe("?q"), **landing("/p/q/")}),
    S("probe/redirect-fragment-only", routes={**redirect_probe("#f"), **landing("/p/q/r")}),
    S("probe/redirect-empty-location", routes={**redirect_probe(""), **landing("/p/q/")}),
    S("probe/redirect-dot-slash", routes={**redirect_probe("./"), **landing("/p/q/")}),
    S("probe/redirect-double-slash-root", routes={**redirect_probe("/..//a"), **landing("/..//a")}),
    S("probe/redirect-authority-relative", routes={**redirect_probe("//127.0.0.1:{PORT}/auth"),
                                                   **landing("/auth")}),
    S("probe/redirect-absolute-url-verbatim",
      routes={**redirect_probe("https://localhost:{PORT}/./a/../b"), **landing("/./a/../b")}),
    S("probe/redirect-uppercase-host-verbatim",
      routes={**redirect_probe("https://LOCALHOST:{PORT}/up"), **landing("/up")}),
    S("probe/redirect-default-port-spelled",
      routes={"GET /": [R(302, headers={"Location": "https://localhost:443/"})]}),
    S("probe/redirect-space-in-location", routes=redirect_probe("a b")),
    S("probe/redirect-301", routes={**redirect_probe("/n", 301), **landing("/n")}),
    S("probe/redirect-303", routes={**redirect_probe("/n", 303), **landing("/n")}),
    S("probe/redirect-307", routes={**redirect_probe("/n", 307), **landing("/n")}),
    S("probe/redirect-308", routes={**redirect_probe("/n", 308), **landing("/n")}),
    S("probe/redirect-300-not-followed", routes={"GET /": [R(300, headers={"Location": "/n"})]}),
    S("probe/redirect-304-no-follow", routes={"GET /": [R(304)]}),
    S("probe/redirect-no-location-header", routes={"GET /": [R(302, "body")]}),
    S("probe/redirect-https-to-http-not-followed",
      routes={"GET /": [R(302, headers={"Location": "http://localhost:{PORT}/plain"})]}),
    S("probe/redirect-chain-4-hops",
      routes={"GET /": [R(302, headers={"Location": "/1"})],
              "GET /1": [R(302, headers={"Location": "/2"})],
              "GET /2": [R(302, headers={"Location": "/3"})],
              "GET /3": [R(302, headers={"Location": "/4"})], **landing("/4")}),
    S("probe/redirect-chain-5-hops",
      routes={"GET /": [R(302, headers={"Location": "/1"})],
              "GET /1": [R(302, headers={"Location": "/2"})],
              "GET /2": [R(302, headers={"Location": "/3"})],
              "GET /3": [R(302, headers={"Location": "/4"})],
              "GET /4": [R(302, headers={"Location": "/5"})], **landing("/5")}),
    S("probe/redirect-chain-6-hops",
      routes={"GET /": [R(302, headers={"Location": "/1"})],
              "GET /1": [R(302, headers={"Location": "/2"})],
              "GET /2": [R(302, headers={"Location": "/3"})],
              "GET /3": [R(302, headers={"Location": "/4"})],
              "GET /4": [R(302, headers={"Location": "/5"})],
              "GET /5": [R(302, headers={"Location": "/6"})], **landing("/6")}),
    S("probe/redirect-loop", routes={"GET /": [R(302, headers={"Location": "/"})]}),
    S("probe/redirect-then-404",
      routes={**redirect_probe("/gone"), "GET /gone": [R(404, "nope")]}),
    S("probe/status-404", routes={"GET /": [R(404, "not found")]}),
    S("probe/status-400", routes={"GET /": [R(400)]}),
    S("probe/status-399-ish-204", routes={"GET /": [R(204)], "POST /": [R(200, INIT), R(200, DONE)]}),
    S("probe/status-500", routes={"GET /": [R(500, "boom")]}),
    S("probe/connection-dropped", routes={"GET /": [R(200, close=True)]}),
    S("probe/connection-dropped-once-then-ok",
      routes={"GET /": [R(200, close=True), R(200, "ok")], "POST /": [R(200, INIT), R(200, DONE)]}),
    S("probe/connection-dropped-on-redirect-hop",
      routes={"GET /": [R(302, headers={"Location": "/n"})], "GET /n": [R(200, close=True)]}),
    S("probe/connection-dropped-per-hop-retry",
      routes={"GET /": [R(200, close=True), R(302, headers={"Location": "/n"})],
              "GET /n": [R(200, close=True), R(200, "ok")], "POST /n": [R(200, INIT), R(200, DONE)]}),
    S("probe/connection-refused", host="localhost:1"),
    S("probe/timeout-1s", args=conn("--timeout=1"), routes={"GET /": [R(200, "slow", delay=3)]}),
    S("probe/timeout-2s-trickled-head", args=conn("--timeout=2"),
      routes={"GET /": [R(wire=b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", pace=0.25)],
              "POST /": [R(200, INIT), R(200, DONE)]}),
    S("probe/body-truncated", routes={"GET /": [R(wire=WIRE_200 + b"Content-Length: 100\r\n\r\nabc")]}),
    S("probe/body-truncated-then-404-is-network-error",
      routes={"GET /": [R(wire=b"HTTP/1.1 404 NF\r\nContent-Length: 100\r\n\r\nabc")]}),
    S("probe/body-slower-than-timeout-is-fine", args=conn("--timeout=1"),
      routes={"GET /": [R(wire=WIRE_200 + b"Content-Length: 3\r\n\r\nabc", pace=1.1, pace_from=-3)],
              "POST /": [R(200, INIT), R(200, DONE)]}),
    S("probe/redirect-truncated-body-ignored",
      routes={"GET /": [R(wire=b"HTTP/1.1 302 Found\r\nLocation: /n\r\nContent-Length: 100\r\n\r\nabc")],
              **landing("/n")}),
    S("probe/redirect-loop-truncated-bodies-last-one-is-fatal",
      routes={"GET /": [R(wire=b"HTTP/1.1 302 Found\r\nLocation: /\r\nContent-Length: 100\r\n\r\nabc")]}),
    S("probe/chunked-ok", routes={"GET /": [R(wire=WIRE_CHUNKED + b"3;x=1\r\nabc\r\n0\r\n\r\n")],
                                  "POST /": [R(200, INIT), R(200, DONE)]}),
    S("probe/chunked-trailer", routes={"GET /": [R(wire=WIRE_CHUNKED + b"3\r\nabc\r\n0\r\nX-T: y\r\n\r\n")]}),
    S("probe/chunked-plus-size", routes={"GET /": [R(wire=WIRE_CHUNKED + b"+3\r\nabc\r\n0\r\n\r\n")]}),
    S("probe/chunked-bare-lf-after-data", routes={"GET /": [R(wire=WIRE_CHUNKED + b"3\r\nabc\n0\r\n\r\n")]}),
    S("probe/chunked-leading-space", routes={"GET /": [R(wire=WIRE_CHUNKED + b" 3\r\nabc\r\n0\r\n\r\n")]}),
    S("probe/chunked-truncated", routes={"GET /": [R(wire=WIRE_CHUNKED + b"3\r\nabc\r\n")]}),
    S("probe/endpoint-path-with-query",
      routes={**redirect_probe("/auth?x=1&y=2"), **landing("/auth")}),

    # ---- auth-init response ----
    S("init/status-500", routes=post_init(R(500, "boom"))),
    S("init/status-404", routes=post_init(R(404, ""))),
    S("init/status-400-with-xml", routes=post_init(R(400, INIT))),
    S("init/status-302-not-followed-body-used",
      routes=post_init(R(302, INIT, {"Location": "/elsewhere"}), R(200, DONE))),
    S("init/status-302-empty-body", routes=post_init(R(302, "", {"Location": "/elsewhere"}))),
    S("init/connection-dropped", routes=post_init(R(200, close=True))),
    S("init/timeout-1s", args=conn("--timeout=1"), routes=post_init(R(200, INIT, delay=3))),
    S("init/body-truncated", routes=post_init(R(wire=WIRE_200 + b"Content-Length: 100\r\n\r\nabc"))),
    S("init/chunked-ok", routes=post_init(R(wire=WIRE_CHUNKED + chunks(INIT, b";x=1")))),
    S("init/chunked-trailer", routes=post_init(R(wire=WIRE_CHUNKED + chunks(INIT, trailer=b"X-T: y\r\n")))),
    S("init/chunked-plus-size", routes=post_init(R(wire=WIRE_CHUNKED + b"+" + chunks(INIT)))),
    S("init/empty-body", routes=post_init(R(200, ""))),
    S("init/not-xml", routes=post_init(R(200, "hello"))),
    S("init/malformed-xml-unclosed", routes=post_init(R(200, "<config-auth><opaque/>"))),
    S("init/malformed-mismatched-tags",
      routes=post_init(R(200, auth_request(extra="<a></b>")))),
    S("init/error-element", routes=post_init(R(200, auth_request(extra="<error>Bad things</error>")))),
    S("init/error-element-empty", routes=post_init(R(200, auth_request(extra="<error></error>")))),
    S("init/error-element-self-closing", routes=post_init(R(200, auth_request(extra="<error/>")))),
    S("init/type-mismatch", routes=post_init(R(200, auth_request(typ=' type="complete"')))),
    S("init/type-absent-is-ok", routes=post_init(R(200, auth_request(typ="")))),
    S("init/type-empty-string", routes=post_init(R(200, auth_request(typ=' type=""')))),
    S("init/type-mismatch-with-error",
      routes=post_init(R(200, auth_request(typ=' type="x"', extra="<error>why</error>")))),
    S("init/missing-sso-v2-login", routes=post_init(R(200, auth_request(login=None)))),
    S("init/missing-opaque", routes=post_init(R(200, auth_request(opaque=None)))),
    S("init/opaque-self-closing", routes=post_init(R(200, auth_request(opaque="<opaque/>")))),
    S("init/opaque-self-closing-with-attrs",
      routes=post_init(R(200, auth_request(opaque='<opaque is-for="sg" />')))),
    S("init/opaque-at-end-of-body",
      routes=post_init(R(200, "<config-auth><sso-v2-login>u</sso-v2-login><opaque"))),
    S("init/opaque-near-end-gt", routes=post_init(R(200, "<config-auth><sso-v2-login>u</sso-v2-login></config-auth><opaque>"))),
    S("init/opaque-unclosed", routes=post_init(R(200, auth_request(opaque="<opaque><a>")))),
    S("init/opaque-decoy-first",
      routes=post_init(R(200, auth_request(opaque="<opaque-foo>x</opaque-foo>" + OPAQUE)))),
    S("init/opaque-only-decoy",
      routes=post_init(R(200, auth_request(opaque="<opaque-foo>x</opaque-foo>")))),
    S("init/opaque-whitespace-and-attr-order-verbatim",
      routes=post_init(R(200, auth_request(
          opaque='<opaque\n\tz="1"   a="2"  >\n  <x   y = "1" />\n</opaque>')))),
    S("init/opaque-nonascii", routes=post_init(R(200, auth_request(
        opaque="<opaque>h\u00e9llo \u4e16\u754c \U0001f600</opaque>")))),
    S("init/opaque-contains-sso-login-decoy",
      routes=post_init(R(200, auth_request(
          opaque="<opaque><sso-v2-login>BAD</sso-v2-login></opaque>")))),
    S("init/opaque-inside-comment", routes=post_init(R(200, auth_request(
        opaque="<!-- <opaque>c</opaque> -->" + OPAQUE)))),
    S("init/opaque-with-gt-in-attr", routes=post_init(R(200, auth_request(
        opaque='<opaque a="x>y">z</opaque>')))),
    S("init/opaque-nested-close-first-wins", routes=post_init(R(200, auth_request(
        opaque="<opaque><opaque>in</opaque>out</opaque>")))),
    S("init/login-url-whitespace-not-trimmed",
      routes=post_init(R(200, auth_request(login="  https://idp/x \n")))),
    S("init/login-url-empty", routes=post_init(R(200, auth_request(login="")))),
    S("init/login-url-self-closing", routes=post_init(R(200, auth_request(login=None, extra="<sso-v2-login/>")))),
    S("init/login-url-cdata", routes=post_init(R(200, auth_request(login="<![CDATA[https://i/?a=1&b=2]]>")))),
    S("init/login-url-entities", routes=post_init(R(200, auth_request(
        login="https://i/?a=&lt;&gt;&amp;&quot;&apos;&#65;&#x42;")))),
    S("init/login-url-comment-and-pi-skipped", routes=post_init(R(200, auth_request(
        login="https://i/<!-- c -->x<?pi data?>y")))),
    S("init/login-url-child-element-is-error", routes=post_init(R(200, auth_request(
        login="https://i/<b>x</b>")))),
    S("init/login-url-last-wins", routes=post_init(R(200, auth_request(
        extra="<sso-v2-login>https://second/</sso-v2-login>")))),
    S("init/login-url-nonascii", routes=post_init(R(200, auth_request(login="https://i/\u00e9\u4e16")))),
    S("init/login-final-default-and-cookie-default",
      routes=post_init(R(200, auth_request(final=None, cookie=None)))),
    S("init/cookie-name-custom-in-prompt",
      routes=post_init(R(200, auth_request(cookie="my<&>cookie")))),
    S("init/cookie-name-empty", routes=post_init(R(200, auth_request(cookie="")))),
    S("init/cookie-name-whitespace", routes=post_init(R(200, auth_request(cookie=" x ")))),
    S("init/namespaced-elements", routes=post_init(R(200, XML_DECL +
        '<c:config-auth xmlns:c="urn:x" client="vpn" type="auth-request">' + OPAQUE +
        "<c:sso-v2-login>https://ns/login</c:sso-v2-login>"
        "<c:sso-v2-token-cookie-name>nsc</c:sso-v2-token-cookie-name></c:config-auth>"))),
    S("init/namespaced-type-attribute", routes=post_init(R(200, XML_DECL +
        '<c:config-auth xmlns:c="urn:x" c:type="complete">' + OPAQUE +
        "<sso-v2-login>u</sso-v2-login></c:config-auth>"))),
    S("init/default-namespace", routes=post_init(R(200, XML_DECL +
        '<config-auth xmlns="urn:d" type="auth-request">' + OPAQUE +
        "<sso-v2-login>https://dflt/</sso-v2-login></config-auth>"))),
    S("init/undeclared-prefix", routes=post_init(R(200, XML_DECL +
        "<x:config-auth>" + OPAQUE + "<sso-v2-login>u</sso-v2-login></x:config-auth>"))),
    S("init/bom-prefixed-utf8", routes=post_init(R(200, b"\xef\xbb\xbf" + INIT.encode()))),
    S("init/invalid-utf8-bytes", routes=post_init(R(200,
        auth_request(login="https://i/@@").encode().replace(b"@@", b"\xff\xfe")))),
    S("init/invalid-utf8-in-opaque", routes=post_init(R(200,
        auth_request(opaque="<opaque>@@</opaque>").encode().replace(b"@@", b"\xc3\x28")))),
    S("init/invalid-utf8-after-malformed-xml", routes=post_init(R(200,
        b"<config-auth><a></b>" + b"\xff"))),
    S("init/invalid-utf8-after-complete-document", routes=post_init(R(200,
        INIT.encode() + b"\xc3"))),
    S("init/invalid-utf8-truncated-sequence", routes=post_init(R(200,
        INIT.encode() + b"<x>\xe2\x82"))),
    S("init/invalid-utf8-surrogate-bits", routes=post_init(R(200,
        auth_request(login="https://i/@@").encode().replace(b"@@", b"\xf4\x90\x80\x80")))),
    S("init/xml-decl-latin1-encoding", routes=post_init(R(200,
        INIT.replace("UTF-8", "ISO-8859-1").replace("Login", "L\u00f6gin").encode("latin-1")))),
    S("init/doctype-tolerated", routes=post_init(R(200,
        '<?xml version="1.0"?><!DOCTYPE config-auth [<!ENTITY e "x">]>\n' +
        auth_request().split("\n", 1)[1]))),
    S("init/doctype-entity-reference-error", routes=post_init(R(200,
        '<?xml version="1.0"?><!DOCTYPE config-auth [<!ENTITY e "x">]>\n' +
        auth_request(login="u&e;").split("\n", 1)[1]))),
    S("init/xxe-external-entity", routes=post_init(R(200,
        '<?xml version="1.0"?><!DOCTYPE a [<!ENTITY e SYSTEM "file:///etc/hostname">]>\n' +
        auth_request(login="&e;").split("\n", 1)[1]))),
    S("init/second-root-element-trailing-junk", routes=post_init(R(200, INIT + "<a/>"))),
    S("init/text-trailing-junk", routes=post_init(R(200, INIT + "junk"))),
    S("init/large-body", routes=post_init(R(200, auth_request(extra="<pad>" + "x" * 200000 + "</pad>")))),
    S("init/content-type-irrelevant", routes=post_init(R(200, INIT, {"Content-Type": "text/plain"}), R(200, DONE))),
    S("init/gzip-header-ignored", routes=post_init(R(200, INIT, {"Content-Encoding": "gzip"}))),
    S("init/no-newline-in-xml-decl", routes=post_init(R(200, INIT.replace("?>\n", "?>", 1)))),

    # ---- cookie capture ----
    S("cookie/eof-immediately", stdin=""),
    S("cookie/empty-line", stdin="\n"),
    S("cookie/whitespace-only", stdin="   \t  \n"),
    S("cookie/crlf", stdin="abc123\r\n"),
    S("cookie/cr-only", stdin="abc123\rignored\n"),
    S("cookie/no-trailing-newline", stdin="abc123"),
    S("cookie/only-cr", stdin="\r"),
    S("cookie/trim-spaces-tabs", stdin="  \t abc \t \n"),
    S("cookie/trim-control-chars", stdin="\x01\x02abc\x1f\n"),
    S("cookie/del-and-nbsp-not-trimmed", stdin="\x7f\u00a0abc\u00a0\n"),
    S("cookie/extra-lines-ignored", stdin="first\nsecond\nthird\n"),
    S("cookie/xml-specials-escaped", stdin="a&b<c>d\"e'f\n"),
    S("cookie/unicode", stdin="caf\u00e9-\u4e16\u754c-\U0001f600\n"),
    S("cookie/invalid-utf8", stdin=b"ab\xff\xfecd\n"),
    S("cookie/long", stdin="x" * 100000 + "\n"),
    S("cookie/debug-char-count", args=conn("--log-level=debug"), stdin="\U0001f600ab\n"),
    S("cookie/custom-name-prompt", routes=post_init(R(200, auth_request(cookie="sessCookie")), R(200, DONE))),
    S("cookie/prompt-host-in-text", args=conn("--log-level=error")),

    # ---- browser / openconnect spawn ----
    S("spawn/browser-nonexistent", browser="missing"),
    S("spawn/browser-is-directory", args=conn("--browser={TMP}", drop=("--browser",))),
    S("spawn/browser-not-executable", args=conn("--browser={TMP}/notexec", drop=("--browser",)),
      make_notexec=True),
    S("spawn/browser-gets-login-url-with-specials", routes=post_init(
        R(200, auth_request(login="https://i/?a=b&amp;c=d e;f"))), oc_exit=0),
    S("spawn/openconnect-nonexistent", oc="missing"),
    S("spawn/openconnect-nonexistent-sudo", args=conn(drop=("--no-sudo",)), oc="missing",
      path_tools=["sudo"]),
    S("spawn/openconnect-stdin-token-exact", routes=post_init(R(200, INIT), R(200,
        complete_xml(token="  tok &<>  ")))),
    S("spawn/openconnect-hash-with-specials", routes=post_init(R(200, INIT), R(200,
        complete_xml(hashes=("pin-sha256:a b&c",))))),
    S("spawn/openconnect-host-in-argv", args=conn("--host=localhost:{PORT}")),

    # ---- auth-reply request + response ----
    S("reply/request-xml-debug", args=conn("--log-level=debug"),
      routes=post_init(R(200, INIT), R(200, DONE))),
    S("reply/status-500", routes=post_init(R(200, INIT), R(500, "boom"))),
    S("reply/status-403", routes=post_init(R(200, INIT), R(403, DONE))),
    S("reply/status-302-body-parsed", routes=post_init(R(200, INIT), R(302, DONE, {"Location": "/z"}))),
    S("reply/connection-dropped", routes=post_init(R(200, INIT), R(200, close=True))),
    S("reply/timeout-1s", args=conn("--timeout=1"),
      routes=post_init(R(200, INIT), R(200, DONE, delay=3))),
    S("reply/empty-body", routes=post_init(R(200, INIT), R(200, ""))),
    S("reply/malformed", routes=post_init(R(200, INIT), R(200, "<config-auth><x>"))),
    S("reply/not-xml", routes=post_init(R(200, INIT), R(200, "OK"))),
    S("reply/type-mismatch", routes=post_init(R(200, INIT), R(200, complete_xml(typ=' type="auth-request"')))),
    S("reply/type-absent-ok", routes=post_init(R(200, INIT), R(200, complete_xml(typ="")))),
    S("reply/error-element", routes=post_init(R(200, INIT), R(200, complete_xml(extra="<error>denied</error>")))),
    S("reply/type-mismatch-with-error", routes=post_init(R(200, INIT), R(200,
        complete_xml(typ=' type="x"', extra="<error>denied</error>")))),
    S("reply/missing-session-token", routes=post_init(R(200, INIT), R(200, complete_xml(token=None)))),
    S("reply/blank-session-token", routes=post_init(R(200, INIT), R(200, complete_xml(token=" \n\t ")))),
    S("reply/empty-session-token-self-closing", routes=post_init(R(200, INIT), R(200,
        complete_xml(token=None, extra="<session-token/>")))),
    S("reply/session-token-nbsp-is-not-blank-or-is", routes=post_init(R(200, INIT), R(200,
        complete_xml(token="\u00a0")))),
    S("reply/session-token-unicode-space-blank", routes=post_init(R(200, INIT), R(200,
        complete_xml(token="\u2003\u3000")))),
    S("reply/session-token-last-wins", routes=post_init(R(200, INIT), R(200,
        complete_xml(extra="<session-token>second</session-token>")))),
    S("reply/session-token-child-element-error", routes=post_init(R(200, INIT), R(200,
        complete_xml(token="a<b/>c")))),
    S("reply/session-token-cdata", routes=post_init(R(200, INIT), R(200,
        complete_xml(token="<![CDATA[ a&b ]]>")))),
    S("reply/missing-server-cert-hash", routes=post_init(R(200, INIT), R(200, complete_xml(hashes=())))),
    S("reply/blank-server-cert-hash", routes=post_init(R(200, INIT), R(200, complete_xml(hashes=("  ",))))),
    S("reply/empty-server-cert-hash", routes=post_init(R(200, INIT), R(200, complete_xml(hashes=("",))))),
    S("reply/two-server-cert-hash-first-wins", routes=post_init(R(200, INIT), R(200,
        complete_xml(hashes=("first", "second"))))),
    S("reply/two-server-cert-hash-first-blank", routes=post_init(R(200, INIT), R(200,
        complete_xml(hashes=("", "second"))))),
    S("reply/second-server-cert-hash-has-child-no-error", routes=post_init(R(200, INIT), R(200,
        complete_xml(hashes=("first", "x<y/>z"))))),
    S("reply/first-server-cert-hash-has-child-error", routes=post_init(R(200, INIT), R(200,
        complete_xml(hashes=("x<y/>z", "second"))))),
    S("reply/server-cert-hash-whitespace-not-trimmed", routes=post_init(R(200, INIT), R(200,
        complete_xml(hashes=(" pin \n",))))),
    S("reply/namespaced", routes=post_init(R(200, INIT), R(200, XML_DECL +
        '<c:config-auth xmlns:c="urn:x" type="complete"><c:session-token>T</c:session-token>'
        "<c:server-cert-hash>H</c:server-cert-hash></c:config-auth>"))),
    S("reply/session-token-inside-opaque-like-nesting", routes=post_init(R(200, INIT), R(200,
        XML_DECL + '<config-auth type="complete"><x><y><session-token>T</session-token></y></x>'
        "<server-cert-hash>H</server-cert-hash></config-auth>"))),
    S("reply/invalid-utf8", routes=post_init(R(200, INIT), R(200,
        complete_xml(token="@@").encode().replace(b"@@", b"\xff")))),
    S("reply/debug-logs-response", args=conn("--log-level=debug"),
      routes=post_init(R(200, INIT), R(200, complete_xml(token="a"), {"X": "y"}))),
    S("reply/opaque-nonascii-roundtrip", routes=post_init(R(200, auth_request(
        opaque="<opaque>\u00e9\U0001f600</opaque>")), R(200, DONE))),
    S("reply/xml-specials-in-ac-version", args=conn("--ac-version=1<2&3>\"'")),
    S("reply/extra-posts-not-sent", routes=post_init(R(200, INIT), R(200, DONE), R(500))),

    # ---- TLS ----
    S("tls/verify-on-self-signed", args=[a for a in CONN if a != "--no-cert-check=true"]),
    S("tls/bare-no-cert-check-is-false", args=conn("--no-cert-check", drop=("--no-cert-check",))),
    S("tls/no-cert-check-space-true-is-false",
      args=conn("--no-cert-check", "true", drop=("--no-cert-check",))),
    S("tls/no-cert-check-TRUE-uppercase", args=conn("--no-cert-check=TRUE", drop=("--no-cert-check",))),
    S("tls/no-cert-check-yes-is-false", args=conn("--no-cert-check=yes", drop=("--no-cert-check",))),
    S("tls/no-cert-check-false", args=conn("--no-cert-check=false", drop=("--no-cert-check",))),
    S("tls/no-cert-check-empty-value", args=conn("--no-cert-check=", drop=("--no-cert-check",))),
    S("tls/no-cert-check-san-mismatch-name", cert="mismatch"),
    S("tls/no-cert-check-ip-san-mismatch-127.0.0.2", host="127.0.0.2:{PORT}", bind="0.0.0.0"),
    S("tls/no-cert-check-ip-san-match-127.0.0.1", host="127.0.0.1:{PORT}"),
    S("tls/verify-on-san-mismatch", args=[a for a in CONN if a != "--no-cert-check=true"],
      cert="mismatch"),
    S("tls/server-speaks-plain-http", plain=True),
    S("tls/redirect-to-mismatched-name-during-probe",
      routes={"GET /": [R(302, headers={"Location": "https://127.0.0.2:{PORT}/"})]},
      bind="0.0.0.0"),
]

# ---------------------------------------------------------------------------
# Fake executables (python scripts; recorded to $REC)
# ---------------------------------------------------------------------------

FAKE_TMPL = r'''#!{py}
import json, os, sys, base64
name = {name!r}
rec = {rec!r}
mode = {mode!r}
entry = {{"argv": sys.argv[1:]}}
if mode == "oc":
    entry["stdin"] = base64.b64encode(sys.stdin.buffer.read()).decode()
with open(os.path.join(rec, name + ".jsonl"), "ab") as f:
    f.write((json.dumps(entry) + "\n").encode())
if mode == "oc":
    sys.stdout.write("OC-STDOUT\n"); sys.stdout.flush()
    sys.stderr.write("OC-STDERR\n"); sys.stderr.flush()
    code = {exit!r}
    if isinstance(code, str) and code.startswith("kill:"):
        import signal
        os.kill(os.getpid(), int(code[5:]))
    sys.exit(int(code))
if mode == "wrap":
    try:
        os.execv(sys.argv[1], sys.argv[1:])
    except OSError:
        try:
            os.execvp(sys.argv[1], sys.argv[1:])
        except OSError:
            sys.exit(127)
sys.exit(0)
'''

MUTATOR = r'''import subprocess, sys
mode = sys.argv[1]
cmd = sys.argv[2:]
if mode == "ac":
    cmd = cmd + ["--ac-version=9.9.9"] if "connect" in cmd else cmd
p = subprocess.run(cmd, stdin=sys.stdin, capture_output=True)
out, err, rc = p.stdout, p.stderr, p.returncode
if mode == "stdout":
    out += b"x"
elif mode == "exit":
    rc = 0 if rc else 1
elif mode == "stderr":
    err = err.rsplit(b"\n", 2)[0] + b"\n" if err.count(b"\n") > 1 else b""
elif mode == "stdout-case":
    out = out.replace(b"INFO", b"info")
sys.stdout.buffer.write(out); sys.stdout.buffer.flush()
sys.stderr.buffer.write(err); sys.stderr.buffer.flush()
sys.exit(rc)
'''

# ---------------------------------------------------------------------------
# Mock gateway
# ---------------------------------------------------------------------------

POST_HEADERS = ["user-agent", "accept", "accept-encoding", "x-transcend-version",
                "x-aggregate-auth", "x-support-http-auth", "content-type"]
IGNORED_HEADERS = {"host", "connection", "content-length"}  # always ignored


class Gateway:
    def __init__(self, routes, cert, bind="127.0.0.1", plain=False):
        self.routes = {k: list(v) for k, v in routes.items()}
        self.counts = {}
        self.log = []
        self.lock = threading.Lock()
        gw = self

        class H(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def setup(self):
                if not plain:
                    self.request.do_handshake()
                super().setup()

            def log_message(self, *a):
                pass

            def _serve(self):
                n = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(n) if n else b""
                gw.record(self, body)
                resp = gw.pick(self.command, self.path)
                if resp.get("delay"):
                    time.sleep(resp["delay"])
                if resp.get("close"):
                    self.close_connection = True
                    return
                if resp.get("wire") is not None:
                    # Verbatim bytes (status line included), optionally dribbled from `pace_from`
                    # on, one byte per `pace` seconds; then the connection is closed.
                    wire, cut = resp["wire"], resp.get("pace_from", 0) % (len(resp["wire"]) + 1)
                    self.wfile.write(wire[:cut])
                    self.wfile.flush()
                    for i in range(cut, len(wire)):
                        time.sleep(resp.get("pace", 0))
                        self.wfile.write(wire[i:i + 1])
                        self.wfile.flush()
                    self.close_connection = True
                    return
                data = gw.subst_body(resp.get("body", ""))
                self.send_response(resp.get("status", 200))
                for k, v in resp.get("headers", {}).items():
                    self.send_header(k, gw.subst_str(v))
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            do_GET = do_POST = do_HEAD = do_PUT = do_DELETE = _serve

        class Srv(socketserver.ThreadingMixIn, http.server.HTTPServer):
            daemon_threads = True

            def get_request(s):
                sock, addr = s.socket.accept()
                if not plain:
                    sock = ctx.wrap_socket(sock, server_side=True, do_handshake_on_connect=False)
                return sock, addr

            def handle_error(s, request, client_address):
                pass

        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(*cert)
        self.srv = Srv((bind, 0), H)
        self.port = self.srv.server_address[1]
        self.thread = threading.Thread(target=self.srv.serve_forever, daemon=True)
        self.thread.start()

    def subst_str(self, s):
        return s.replace("{HOST}", f"localhost:{self.port}").replace("{PORT}", str(self.port))

    def subst_body(self, b):
        if isinstance(b, str):
            b = b.encode("utf-8")
        return (b.replace(b"{HOST}", f"localhost:{self.port}".encode())
                 .replace(b"{PORT}", str(self.port).encode()))

    def pick(self, method, path):
        p = path.split("?", 1)[0]
        with self.lock:
            for key in (f"{method} {p}", f"{method} {path}"):
                if key in self.routes:
                    i = self.counts.get(key, 0)
                    self.counts[key] = i + 1
                    seq = self.routes[key]
                    return seq[min(i, len(seq) - 1)]
        return R(404, "unscripted")

    def record(self, h, body):
        hdrs = [(k.lower(), v) for k, v in h.headers.items()]
        with self.lock:
            self.log.append({"method": h.command, "path": h.path, "headers": hdrs, "body": body})

    def close(self):
        self.srv.shutdown()
        self.srv.server_close()


def make_certs(d):
    certs = {}
    for name, cn, san in (("good", "localhost", "DNS:localhost,IP:127.0.0.1"),
                          ("mismatch", "other.example", "DNS:other.example")):
        key, crt = str(d / f"{name}.key"), str(d / f"{name}.crt")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt",
                        "ec_paramgen_curve:prime256v1", "-nodes", "-keyout", key, "-out", crt,
                        "-days", "2", "-subj", f"/CN={cn}", "-addext", f"subjectAltName={san}"],
                       check=True, capture_output=True)
        certs[name] = (crt, key)
    return certs


# ---------------------------------------------------------------------------
# Running one implementation against one scenario
# ---------------------------------------------------------------------------

def resolve_cmd(cmd):
    argv = shlex.split(cmd) if isinstance(cmd, str) else list(cmd)
    exe = shutil.which(argv[0]) if os.sep not in argv[0] else os.path.abspath(argv[0])
    if exe is None:
        sys.exit(f"parity: cannot find executable {argv[0]!r}")
    return [exe] + argv[1:]


def run_impl(cmd_argv, sc, certs, global_args=()):
    tmp = Path(tempfile.mkdtemp(prefix="parity-run-"))
    try:
        rec = tmp / "rec"; rec.mkdir()
        fakebin = tmp / "bin"; fakebin.mkdir()

        def fake(path, mode, exit_code=0):
            path.write_text(FAKE_TMPL.format(py=sys.executable, name=path.name, rec=str(rec),
                                             mode=mode, exit=exit_code))
            path.chmod(0o755)

        fake(tmp / "browser", "plain")
        fake(tmp / "oc", "oc", sc.get("oc_exit", 0))
        fake(fakebin / "xdg-open", "plain")
        for t in sc.get("path_tools", ["sudo"]):
            fake(fakebin / t, "wrap")
        if sc.get("make_notexec"):
            (tmp / "notexec").write_text("#!/bin/sh\n"); (tmp / "notexec").chmod(0o644)

        gw = Gateway({**DEFAULT_ROUTES, **sc["routes"]}, certs[sc.get("cert", "good")],
                     bind=sc.get("bind", "127.0.0.1"), plain=sc.get("plain", False))
        port = gw.port
        subs = {"{HOST}": sc.get("host", "localhost:{PORT}"),
                "{PORT}": str(port),
                "{BROWSER}": "/nonexistent/browser" if sc.get("browser") == "missing" else str(tmp / "browser"),
                "{OC}": "/nonexistent/openconnect" if sc.get("oc") == "missing" else str(tmp / "oc"),
                "{TMP}": str(tmp)}

        def sub(s):
            s = s.replace("{HOST}", subs["{HOST}"])
            for k, v in subs.items():
                s = s.replace(k, v)
            return s

        args = [sub(a) for a in sc["args"]]
        stdin = sc["stdin"]
        if isinstance(stdin, str):
            stdin = stdin.encode("utf-8")
        env = {"PATH": str(fakebin), "HOME": str(tmp), "LC_ALL": "C.UTF-8", "LANG": "C.UTF-8",
               "TMPDIR": str(tmp)}
        t0 = time.time()
        try:
            p = subprocess.run(cmd_argv + list(global_args) + args, input=stdin, env=env, cwd=tmp,
                               capture_output=True, timeout=RUN_TIMEOUT)
            code, out, err = p.returncode, p.stdout, p.stderr
        except subprocess.TimeoutExpired as e:
            code, out, err = "TIMEOUT", e.stdout or b"", e.stderr or b""
        # The browser is spawned without being waited on; give it a moment to record.
        if b"Login URL" in out and not (rec / "browser.jsonl").exists() \
                and not (rec / "xdg-open.jsonl").exists():
            for _ in range(40):
                time.sleep(0.05)
                if (rec / "browser.jsonl").exists() or (rec / "xdg-open.jsonl").exists():
                    break
        time.sleep(0.05)
        fakes = {}
        for f in sorted(rec.glob("*.jsonl")):
            fakes[f.stem] = [json.loads(l) for l in f.read_text().splitlines()]
        with gw.lock:
            reqs = list(gw.log)
        gw.close()
        return {"code": code, "out": out, "err": err, "reqs": reqs, "fakes": fakes,
                "port": port, "tmp": str(tmp), "scrub": sc.get("scrub", []),
                "secs": time.time() - t0}
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


# ---------------------------------------------------------------------------
# Transcript rendering + normalisation
# ---------------------------------------------------------------------------

def esc(s):
    return "".join(c if c == "\t" or (ord(c) >= 32 and c != "\x7f") else "\\x%02x" % ord(c)
                   for c in s)


def block(title, text, out):
    out.append(f"--- {title}")
    if text == "":
        out.append("  (empty)")
        return
    lines = text.split("\n")
    tail = lines.pop()
    for l in lines:
        out.append("  | " + esc(l))
    if tail != "":
        out.append("  | " + esc(tail))
        out.append("  (no trailing newline)")


def normalize_text(res, data):
    t = data.decode("utf-8", "backslashreplace")
    t = t.replace(res["tmp"], "<TMP>")
    t = re.sub(rf"(?<!\d){res['port']}(?!\d)", "<PORT>", t)
    return t


def strip_jvm_trace(t):
    """Drop everything after the `Exception in thread "main"` line (Rust omits traces)."""
    lines = t.split("\n")
    for i, l in enumerate(lines):
        if l.startswith('Exception in thread "main"'):
            return "\n".join(lines[:i + 1]) + "\n"
    return t


def transcript(res, ignore_headers):
    out = [f"exit: {res['code']}"]
    so = normalize_text(res, res["out"])
    se = strip_jvm_trace(normalize_text(res, res["err"]))
    for pat, repl in res["scrub"]:
        so, se = re.sub(pat, repl, so), re.sub(pat, repl, se)
    block("stdout", so, out)
    block("stderr", se, out)
    out.append(f"--- gateway requests ({len(res['reqs'])})")
    for i, r in enumerate(res["reqs"], 1):
        out.append(f"  [{i}] {r['method']} {normalize_text(res, r['path'].encode())}")
        hs = r["headers"]
        if r["method"] == "POST":
            for k in POST_HEADERS:
                vals = [v for kk, v in hs if kk == k]
                out.append(f"      {k}: {normalize_text(res, ' | '.join(vals).encode()) if vals else '<absent>'}")
            extra = sorted({k for k, _ in hs} - set(POST_HEADERS) - IGNORED_HEADERS - ignore_headers)
            if extra:
                out.append(f"      extra header names: {extra}")
        else:
            skip = IGNORED_HEADERS | {"user-agent"} | ignore_headers
            for k, v in sorted(hs):
                if k not in skip:
                    out.append(f"      {k}: {v}")
        body = normalize_text(res, r["body"])
        out.append(f"      body ({len(r['body'])} bytes):")
        for l in (body.split("\n") if body else []):
            out.append("        | " + esc(l))
    for name in ("browser", "xdg-open", "sudo", "doas", "oc"):
        calls = res["fakes"].get(name, [])
        out.append(f"--- {name}: {len(calls)} call(s)")
        for c in calls:
            out.append("  argv: " + json.dumps([normalize_text(res, a.encode()) for a in c["argv"]],
                                                 ensure_ascii=False))
            if "stdin" in c:
                raw = base64.b64decode(c["stdin"])
                out.append(f"  stdin ({len(raw)} bytes): "
                           + json.dumps(normalize_text(res, raw), ensure_ascii=False))
    return out


# ---------------------------------------------------------------------------
# Building the Java reference
# ---------------------------------------------------------------------------

def build_java(repo, rev):
    d = Path(tempfile.mkdtemp(prefix="jauth-ref-"))
    p = subprocess.Popen(["git", "-C", str(repo), "archive", rev, "src"], stdout=subprocess.PIPE)
    with tarfile.open(fileobj=p.stdout, mode="r|") as tf:
        tf.extractall(d / "src", filter="data") if sys.version_info >= (3, 12) else tf.extractall(d / "src")
    if p.wait() != 0:
        sys.exit(f"parity: git archive {rev} failed in {repo}")
    # archive root contains 'src/...' so sources are at d/src/src
    srcs = [str(x) for x in (d / "src").rglob("*.java")]
    if not srcs:
        sys.exit(f"parity: no java sources in {rev}")
    (d / "classes").mkdir()
    r = subprocess.run(["javac", "--release", "17", "-d", str(d / "classes")] + srcs,
                       capture_output=True, text=True)
    if r.returncode:
        sys.exit("parity: javac failed:\n" + r.stderr)
    java = shutil.which("java") or sys.exit("parity: java not on PATH")
    return f"{java} -cp {d / 'classes'} com.noah.jauth.Main", d


# ---------------------------------------------------------------------------
# Driver
# ---------------------------------------------------------------------------

def compare(sc, a_argv, b_argv, certs, ignore_headers):
    ra = run_impl(a_argv, sc, certs)
    rb = run_impl(b_argv, sc, certs)
    ta, tb = transcript(ra, ignore_headers), transcript(rb, ignore_headers)
    diff = [] if ta == tb else list(difflib.unified_diff(ta, tb, "A", "B", lineterm="", n=2))
    return sc["name"], not diff, diff, ra["secs"] + rb["secs"]


def run_all(scs, a_cmd, b_cmd, certs, jobs, ignore_headers, quiet=False):
    a_argv, b_argv = resolve_cmd(a_cmd), resolve_cmd(b_cmd)
    results = []
    with cf.ThreadPoolExecutor(max_workers=jobs) as ex:
        futs = [ex.submit(compare, sc, a_argv, b_argv, certs, ignore_headers) for sc in scs]
        for f in futs:
            name, ok, diff, secs = f.result()
            results.append((name, ok, diff))
            if not quiet:
                print(f"{'PASS' if ok else 'FAIL'}  {name}")
                if not ok:
                    print("\n".join("      " + l for l in diff))
                sys.stdout.flush()
    return results


def selftest(a_cmd, scs, certs, jobs, ignore_headers):
    d = Path(tempfile.mkdtemp(prefix="parity-mut-"))
    (d / "mut.py").write_text(MUTATOR)
    ok_all = True
    print("== self-check: A vs A (x2, flakiness)")
    for i in (1, 2):
        res = run_all(scs, a_cmd, a_cmd, certs, jobs, ignore_headers, quiet=True)
        bad = [n for n, ok, _ in res if not ok]
        print(f"   run {i}: {len(res) - len(bad)}/{len(res)} identical" + (f"  FAILED: {bad}" if bad else ""))
        ok_all &= not bad
    for mode in ("stdout", "exit", "stderr", "stdout-case", "ac"):
        b = f"{sys.executable} {d / 'mut.py'} {mode} {a_cmd}"
        res = run_all(scs, a_cmd, b, certs, jobs, ignore_headers, quiet=True)
        bad = [(n, df) for n, ok, df in res if not ok]
        caught = bool(bad)
        ok_all &= caught
        print(f"== mutant '{mode}': {'CAUGHT' if caught else 'MISSED'} in {len(bad)}/{len(res)} scenarios")
        if bad:
            print("   sample diff (" + bad[0][0] + "):")
            print("\n".join("      " + l for l in bad[0][1][:14]))
    shutil.rmtree(d, ignore_errors=True)
    return ok_all


def main():
    ap = argparse.ArgumentParser(description="jauth black-box parity harness")
    ap.add_argument("--a", help="command prefix for implementation A (default: build Java from --rev)")
    ap.add_argument("--b", help="command prefix for implementation B")
    ap.add_argument("-k", action="append", default=[], help="only scenarios whose name contains this (repeatable)")
    ap.add_argument("--rev", default=DEFAULT_REV, help=f"git rev for the default Java reference (default {DEFAULT_REV})")
    ap.add_argument("--repo", default=str(REPO), help="git repo holding the Java sources")
    ap.add_argument("-j", "--jobs", type=int, default=min(8, os.cpu_count() or 4))
    ap.add_argument("--list", action="store_true", help="list scenario names and exit")
    ap.add_argument("--dump", action="store_true", help="print A's transcript for the selected scenarios and exit")
    ap.add_argument("--ignore-header", action="append", default=[],
                    help="extra header name to ignore on all requests (repeatable)")
    ap.add_argument("--selftest", action="store_true", help="verify the harness: A vs A twice, A vs mutants")
    a = ap.parse_args()

    scs = [s for s in SCENARIOS if not a.k or any(k in s["name"] for k in a.k)]
    if a.list:
        print("\n".join(s["name"] for s in scs)); return 0
    if not scs:
        sys.exit("parity: no scenarios match -k")
    ignore = {h.lower() for h in a.ignore_header}

    tmpdirs = []
    a_cmd = a.a
    if a_cmd is None:
        a_cmd, d = build_java(a.repo, a.rev)
        tmpdirs.append(d)
        print(f"A = Java reference @ {a.rev}: {a_cmd}")
    cert_dir = Path(tempfile.mkdtemp(prefix="parity-certs-"))
    tmpdirs.append(cert_dir)
    t0 = time.time()
    try:
        certs = make_certs(cert_dir)
        if a.dump:
            argv = resolve_cmd(a_cmd)
            for sc in scs:
                print(f"##### {sc['name']}")
                print("\n".join(transcript(run_impl(argv, sc, certs), ignore)))
            return 0
        if a.selftest:
            ok = selftest(a_cmd, scs, certs, a.jobs, ignore)
            print(f"selftest {'OK' if ok else 'FAILED'} in {time.time() - t0:.1f}s")
            return 0 if ok else 1
        if not a.b:
            ap.error("--b is required")
        res = run_all(scs, a_cmd, a.b, certs, a.jobs, ignore)
        failed = [n for n, ok, _ in res if not ok]
        print(f"\n{len(res) - len(failed)}/{len(res)} scenarios match in {time.time() - t0:.1f}s"
              + (f"; FAILED: {len(failed)}" if failed else ""))
        return 1 if failed else 0
    finally:
        for d in tmpdirs:
            shutil.rmtree(d, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
