# ldap3, vendored

The published [ldap3](https://crates.io/crates/ldap3) **0.12.1**, taken
from crates.io (`.crate` sha256
`01fe89f5e7cfb7e4701e3a38ff9f00358e026a9aee940355d88ee9d81e5c7503`, the
checksum the server's `Cargo.lock` had for it) under MIT OR Apache-2.0.
INBUXA takes it under MIT. The root `Cargo.toml` patches it in with
`[patch.crates-io]`.

Left out: `.github/`, and `Cargo.toml.orig`, `.cargo_vcs_info.json` and
`.cargo-ok`. The filter parser's tests run in CI (`tools/ci/unit-tests.sh`),
and from this directory with:

    cp ../../Cargo.lock . && cargo test --lib --target-dir ../../target/ldap3-tests filter:: ; rm Cargo.lock

## Changes

Every changed file carries a Coffey Labs notice in its header.

- `src/filter.rs`: in an extensible match, `:dn` is the dnAttributes flag
  only when a `:` follows it. Upstream took the start of any matching rule
  whose name begins with "dn" (`dnSubtreeMatch`, `dnOneLevelMatch`) for the
  flag, and the filter failed to parse (#820). Three tests cover the rule
  with and without an attribute and with the flag.
- `src/ldap.rs`: `std::i32::MAX` becomes `i32::MAX`. The old path is
  deprecated and was the build's only warning from this crate. Same value.

The filter change is offered upstream (https://github.com/inejge/ldap3/pull/165);
when a release carries it, this copy
goes and the published crate comes back.
