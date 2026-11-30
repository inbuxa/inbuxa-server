# mail-parser, vendored

The published [mail-parser](https://crates.io/crates/mail-parser) **0.11.9**,
taken from crates.io (`.crate` sha256
`4ec00bda90c6e645a54506c630c2820cd6b1890cfd2b0a169b50f74b2b8c7c86`, the
checksum the server's `Cargo.lock` had for it) under Apache-2.0 OR MIT.
INBUXA takes it under MIT. The root `Cargo.toml` patches it in with
`[patch.crates-io]`, so every crate in the build that parses mail (the
server's own and its dependencies, such as sieve-rs and mail-auth) uses this
copy.

Left out: the top-level `resources/` (5 MB of sample messages), `tests/`,
`examples/`, `.github/` and `flamegraph.sh`, which the server never builds,
and `Cargo.lock`, `Cargo.toml.orig`, `.cargo_vcs_info.json` and `.cargo-ok`.
`Cargo.toml` drops the `[[example]]` and `[[test]]` targets that pointed at
them. The crate's own tests need `resources/` and dev-dependencies the server
doesn't otherwise use, so they aren't run here; the server's tests cover the
changes below.

## Changes

Every changed file carries a Coffey Labs notice in its header.

- `src/parsers/message.rs`: message/rfc822 (and message/global) parts
  without a Content-Transfer-Encoding nest at most `MAX_NESTED_MESSAGES`
  (20) deep in one parse. A part deeper than that is kept as an attachment
  (`PartType::Binary`, its raw bytes) and not parsed. Upstream limited only
  encoded nested messages (`MAX_NESTED_ENCODED`, 3); unencoded ones nested to
  any depth, each a `Message` inside its parent, and dropping the tree took
  a stack frame per level. A 1.6 MB message nested 50,000 deep overflowed a
  2 MiB thread stack in a release build and aborted the server, once when
  SMTP finished with it and again on every attempt to deliver it to a
  mailbox with a Sieve script. With both limits no tree is more than 80
  deep. The `deeply_nested_messages_drop_on_a_small_stack` test in
  `crates/email` covers it.
- `src/parsers/message.rs` and `src/parsers/header.rs`: a part keeps at
  most `MAX_HEADERS_PER_PART` (10,000) header fields and a message, with
  all its parts and nested messages (encoded ones too), at most
  `MAX_HEADERS_PER_MESSAGE` (262,144). Fields past either limit are read
  past and left out. Upstream kept every field, each a struct of over a
  hundred bytes for as little as four bytes of input, so a 100 MB header
  block took gigabytes. SMTP DATA refuses a message the parser left fields
  out of. The `header_fields_are_capped` test in `crates/email` covers it.
- `src/parsers/mime.rs` and `src/parsers/message.rs`: the search for a
  multipart part's boundary stops at the enclosing part's boundary. Upstream
  searched to the end of the whole message and, when the boundary wasn't
  there, read the part as text and moved on, so a message of many parts that
  each named a missing boundary cost the message length once per part: 1.2 MB
  took 51 s in a debug build. Well-formed mail parses as before; only a part
  whose boundary appears after its parent's next boundary is now read as
  text. The `missing_part_boundaries_parse_in_linear_time` test in
  `crates/email` covers it.
- `src/parsers/message.rs`: a multipart boundary longer than
  `MAX_BOUNDARY_LEN` (256; RFC 2046 allows 70) is ignored, and the part is
  read as text, as one whose boundary isn't found. Every scan compared the
  boundary at each "--" in the body, so a 64 KiB boundary over 8 MB of
  dashes took 7.5 s, and the 100 MB default message size about 90 s. The
  `long_boundaries_are_ignored` test in `crates/email` covers it.
- `src/parsers/fields/content_type.rs`: RFC 2231 parameter continuations
  are joined once per name. Upstream copied the value built so far for
  every piece and looked its name up among every parameter, so 300,000
  pieces in one 700 KB Content-Type took 11 s. The result is the same. The
  `parameter_continuations_merge_in_linear_time` test in `crates/email`
  covers it.

## Updating

When the server's `Cargo.lock` moves mail-parser to a new version, Cargo
stops using this copy and only warns that the patch went unused, so check
`Cargo.lock` has no `mail-parser` entry with a `source` line; the tests
above also fail once a version without the limit is in use. Re-vendor the new
version from `~/.cargo/registry/src/*/mail-parser-*`, leaving out what's
listed above, repeat the changes, and update the version here and in the root
`Cargo.toml` comment.
