# jauth parity harness

Black-box differential test: runs two implementations of the `jauth` CLI
(A = reference, B = candidate) against the same scripted scenarios and diffs
everything observable. Python 3 stdlib only; needs `openssl` on PATH, and
`java`/`javac` (JDK 17+) for the default Java reference.

```sh
nix shell nixpkgs#jdk17 nixpkgs#openssl nixpkgs#python3 -c \
  python3 parity/parity.py --b "target/release/jauth"          # A = Java built from 698d4ec
python3 parity/parity.py --a "<cmd A>" --b "<cmd B>" [-k substr]... [-j N]
python3 parity/parity.py --list | --dump -k NAME | --selftest
```

* `--a` omitted: builds the Java reference with
  `git -C <repo> archive <rev> src` + `javac --release 17` into a temp dir
  (`--rev`, default `698d4ec`; `--repo`, default this repo), so it works after
  the Java is deleted from the tree.
* Exit 0 iff every scenario matches. Prints `PASS`/`FAIL` per scenario and a
  unified diff (A = `-`, B = `+`) for failures. ~250 scenarios, ~70 s at `-j8`.
* `-k` filters by name substring (repeatable); `--dump` prints A's full
  transcript for the selected scenarios (use it to see what a scenario does);
  `--ignore-header NAME` ignores a header on every request.

## What is compared (per scenario, both impls)

exit code; stdout; stderr; every request the mock gateway got (method, raw
path+query, the 7 AnyConnect headers on POSTs plus any *extra* header names,
all non-ignored headers on the GET probe, body bytes); argv of the fake
browser / `xdg-open`; argv + stdin of the fake openconnect; argv of fake
`sudo`/`doas`. Child output (fake openconnect prints `OC-STDOUT`/`OC-STDERR`)
is inherited, so stdout/stderr ordering is checked too.

Ignored: `Host`, `Connection`, `Content-Length`, and `User-Agent` on the GET
probe. Normalised: the per-run port → `<PORT>`, temp dir → `<TMP>`, and every
stderr line after `Exception in thread "main"` (JVM stack trace; Rust omits it).

## Environment given to each impl

Piped stdin (no TTY → uncoloured logs), cwd and `HOME` = a fresh temp dir,
`LC_ALL=C.UTF-8`, `PATH` = a temp dir holding only fake `xdg-open` and
(per scenario `path_tools`, default `sudo`) fake `sudo`/`doas` that record argv
then `exec` the rest. Fake browser and openconnect are temp scripts passed by
absolute path. If the harness runs as root, impls skip sudo/doas (same for
both, so still comparable). One gateway per impl run: HTTPS on
127.0.0.1:random, throwaway EC cert (`openssl req -x509 ... -addext
subjectAltName=DNS:localhost,IP:127.0.0.1`), plus a second cert whose SAN is
`other.example` for hostname-mismatch scenarios.

## Scenarios

`SCENARIOS` in `parity.py` is plain data: `args`, `stdin` (str/bytes),
`routes` (`"METHOD /path"` → list of responses, consumed in order, last
repeats; each has `status`, `headers`, `body` (str/bytes), `delay`, `close`, or
`wire` (verbatim response bytes, optionally dribbled from `pace_from` on, one byte per
`pace` seconds, for malformed framing and trickling),
and knobs `host`, `bind`, `cert`, `plain`, `oc_exit` (int or `kill:SIG`),
`path_tools`, `browser`/`oc` (`missing`). Placeholders `{HOST} {PORT}
{BROWSER} {OC} {TMP}` work in args and routes. Add a scenario by appending a
dict.

## Verifying the harness

`--selftest` runs A vs A twice (flakiness check) and A vs mutant wrappers
(stdout +1 char, flipped exit code, dropped stderr line, changed log-level
case, `--ac-version` override); each mutant must FAIL some scenarios.

## Notes on Java behaviour found while building this

* Log messages are never formatted (`{}` prints raw), so exception texts
  (JDK TLS/NIO messages) never reach stdout/stderr; only exit codes and
  templates do.
* Redirect limit: Java follows at most 4 redirects after the first request;
  the 5th 3xx response is *not* an error — it is returned as the final
  response, and its URI becomes the auth endpoint (see
  `probe/redirect-chain-*-hops`, `probe/redirect-loop`). The spec says
  "exceeding the limit is an exception"; the Java disagrees.
* Java is deterministic across runs for every scenario; no extra
  normalisation beyond the above was needed. The browser is spawned without
  being awaited, so the harness polls (≤2 s) for its record file when
  `Login URL` was printed.
