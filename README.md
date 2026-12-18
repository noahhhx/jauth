# JAuth

Inspired by [openconnect-saml](https://github.com/mschabhuettl/openconnect-saml), but simplified for
my need and written in Rust (it used to be Java, hence the name).

## Requirements

- [`openconnect`](https://gitlab.com/openconnect/openconnect) on `PATH`
- `sudo` (or `doas`, which is preferred when present)
- A browser

jauth is a single binary with no runtime dependencies. A Rust toolchain (or nix) is only needed to
build it.

## Easy Install

One line command to download and install
```shell
curl -fsSL https://raw.githubusercontent.com/noahhhx/jauth/main/install.sh | bash
```
it should then be executable via
```shell
jauth help
```

## Manual

### Build

```shell
cargo build --release
```

Outputs `target/release/jauth`.

With nix:

```shell
nix build          # ./result/bin/jauth
nix run . -- help
```

### Develop

[devenv](https://devenv.sh) gives you the toolchain, or use `nix develop`:

```shell
devenv shell
check              # cargo fmt --check, clippy -D warnings, cargo test
```

Without nix it's plain cargo: `cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test`.

### Usage

```shell
jauth connect --host="vpnhost"
```

Everything the Java version did, it still does, bugs included on purpose (see below).

### Parity with the Java version

The Rust rewrite is meant to be indistinguishable from the Java one: same stdout, stderr, exit
codes, bytes on the wire and arguments handed to `openconnect`. `parity/parity.py` runs both
against the same scripted fake gateway and diffs everything, so quirks like the log lines printing
`{}` instead of their arguments are deliberate.

```shell
cargo build --release
nix shell nixpkgs#jdk17 nixpkgs#openssl nixpkgs#python3 -c \
  python3 parity/parity.py --b target/release/jauth
```

It builds the Java reference from git rev `698d4ec` itself. See `parity/README.md`.

Known differences: JVM stack traces after an uncaught exception are not reproduced (the
`Exception in thread "main" ...` line is), the probe's default `User-Agent` differs, and a few
exotic XML inputs that mix malformed UTF-8 and a well-formedness error in the same token may print
the Xerces `[Fatal Error]` line differently.
