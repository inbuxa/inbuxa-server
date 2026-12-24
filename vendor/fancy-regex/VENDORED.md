# fancy-regex, vendored

The published [fancy-regex](https://crates.io/crates/fancy-regex) **0.19.2**,
taken from crates.io (`.crate` sha256
`d301f5bf187b3c295fce6468d3875037a0bccc5f6b151c63cac2f85babf21912`, the
checksum the server's `Cargo.lock` had for it) under MIT. `vendor/sieve-rs`
takes it by path, for the `:regex` tests of Sieve scripts. Nothing else uses
this version.

Left out: `tests/`, `benches/`, `examples/` and their targets and `criterion`
in `Cargo.toml`, `.github/`, the maintainers' documents, `Cargo.lock`,
`Cargo.toml.orig`, `.cargo_vcs_info.json` and `.cargo-ok`.

## Changes

Every changed file carries a Coffey Labs notice in its header.

- `src/lib.rs`, `src/vm.rs`: `RegexBuilder::time_limit` ends a search that
  backtracks for longer than it says, with the error the backtrack limit has.
  One step of such a search can scan all of the text, so a million steps, the
  backtrack limit, can take hours. The `time_limit` tests in `src/vm.rs` cover
  it; CI runs them (`tools/ci/unit-tests.sh`).

0.20 limits the size of the compiled program (`max_prog_size`) and of the lazy
DFA's cache, but has no time limit either. It also changes what some patterns
match. When a release has a time limit, this copy goes and the published crate
comes back.
