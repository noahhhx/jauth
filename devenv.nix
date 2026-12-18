{ ... }:

{
  languages.rust.enable = true;

  scripts.check.exec = ''
    cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test
  '';

  enterTest = ''
    cargo test
  '';
}
