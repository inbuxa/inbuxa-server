# sieve-rs, vendored

The published [sieve-rs](https://crates.io/crates/sieve-rs) **0.7.3**, taken
from crates.io under AGPL-3.0-only, with the upstream project's name taken
out of the identifiers it spells into the Sieve language (docs/spec/SPEC.md
§2.4). The root `Cargo.toml` patches it in with `[patch.crates-io]`.

## Changes

Every changed file carries the AGPL 5(a) notice in its header.

- `src/compiler/grammar/mod.rs`: the extensions scripts `require` and
  ManageSieve advertises are `vnd.inbuxa.while` and
  `vnd.inbuxa.expressions`. The pre-rename `vnd.stalwart.*` spellings are
  still accepted, never advertised, so a script written for upstream compiles
  when it's edited. Without them, the name is treated as an unknown extension
  and `let` or `eval` fails with "Undeclared capability". The
  `legacy_extension_names` tests cover both.
- `src/runtime/mod.rs`: the default `environment "name"` is `inbuxa Sieve`
  (the server sets its own name on both of its runtimes anyway), and the
  test-only capability is `vnd.inbuxa.testsuite`.
- `src/lib.rs`: the test-suite environment variables are `vnd.inbuxa.*`.
- `src/compiler/regex_limit.rs` (new), `src/compiler/mod.rs`,
  `src/compiler/grammar/mod.rs`, `src/compiler/grammar/instruction.rs`,
  `src/compiler/lexer/string.rs`, `src/runtime/tests/comparator.rs`: what
  `:regex` patterns may cost. Every pattern is built through `build_regex`,
  which holds the matcher of each piece of it to 1 MiB (fancy-regex's default
  is 10 MiB) and first works out the cost of the whole pattern from its parse
  tree, with group calls (`\g<1>`) followed as fancy-regex expands them. A
  pattern over `MAX_PATTERN_COST`, or a script whose patterns cost more than
  `MAX_SCRIPT_COST` together, doesn't compile. Only the first patterns of a
  script stay compiled in it (`MAX_KEPT_COST`); a run compiles the others,
  those of a stored script and those built from variables, when they are
  tested, and keeps as many (`RegexCache`, a field of `Context` in
  `src/lib.rs` and `src/runtime/context.rs`). A run ends with
  `CPULimitReached` when its patterns have cost too much, when compiling and
  matching them has taken `RUN_TIME_LIMIT`, or when a text is too large for a
  pattern (`MAX_SCAN`); a single search that backtracks ends after
  `SEARCH_TIME_LIMIT`, for which the crate takes `../fancy-regex` by path.
  Every caller of `Comparator::regex` passes the cache. The tests in
  `regex_limit.rs`, and `sieve_regexes_are_size_limited` and
  `sieve_variable_patterns_compile_once` in `crates/common`, cover it.
- `src/runtime/context.rs`, `src/lib.rs`, `src/runtime/tests/test_header.rs`,
  `test_address.rs`, `test_body.rs`, `test_string.rs`, `test_exists.rs`,
  `src/runtime/actions/action_editheader.rs`: the bytes that tests scan count
  against the cpu limit, one instruction for every 64 KiB
  (`SCAN_BYTES_PER_INSTRUCTION`). Header, address, body and string tests and
  `deleteheader` charge each value they compare times the number of keys, and
  every search for a header charges the part's header block; the total is
  `Context::scanned_bytes`. A test stops scanning once the run is over the
  limit, and the run fails with `CPULimitReached` as it does for too many
  instructions (`deleteheader` then deletes nothing). The `scan_limit_tests`
  in `context.rs` cover it; they run from this directory with `cargo test
  --offline --target-dir ../../target/sieve-rs-tests scan_limit` (the crate's
  `test_suite` and `parse_rfc` need upstream's `tests/`, which isn't kept).
- `src/runtime/actions/action_mime.rs`, `src/runtime/tests/mime.rs`,
  `action_editheader.rs`: `replace` removes the replaced part's children
  with `Context::remove_parts`, which renumbers the parts left (every
  multipart's child list, the body and attachment lists, and every
  `foreverypart` iterator with the part it returns to), and `enclose` ends
  any `foreverypart` loop it runs in. Upstream shifted the parts with
  `Vec::remove` and left the loop's ids stale, so `replace` or `enclose`
  inside `foreverypart` (RFC 5703's attachment stripping) panicked the
  delivery on a message with nested parts. Headers are added and removed
  only on a part that exists, and the message size can't wrap below zero.
  The `sieve_replace_inside_foreverypart` test in `crates/common` covers it.
- `src/runtime/actions/action_vacation.rs`, `action_notify.rs`,
  `action_mime.rs`, `action_editheader.rs`, `src/runtime/context.rs`: every
  header value written into a message the runtime builds (the vacation
  reply, the notify mailto message, `enclose`, `replace`, `addheader`) goes
  through `remove_crlf`, which drops CR, LF and every other control but tab
  and caps it at the runtime's `max_header_size`. That covers values from
  the script (`:subject`, `:from`, `:message`), from the mailto URI and
  from the inbound message (its Subject, decoded, so an RFC 2047 word can
  carry a CR or LF; its Message-ID), and the account's name in From. Upstream wrote the
  vacation and notify headers raw and enclose's Subject fallback raw, so a
  Subject like `=?utf-8?b?eA0KQmNjOiB2aWN0aW1AZXhhbXBsZS5jb20=?=` put a
  `Bcc:` line into a signed auto-reply. A mailto URI whose parameter name
  isn't a field name, or whose address holds a control (a `%0D%0A`), is
  refused. The `header_injection_tests` in `action_editheader.rs` cover it
  (run like `scan_limit_tests`).
- `src/runtime/expression.rs`: a string or array that `+` builds holds at
  most `max_variable_size` bytes (counted as `Variable::len` counts them),
  cut at a character or before the item that doesn't fit
  (`Variable::op_add_limited`). Upstream built every sum in full, and only
  `let` truncated the end result, so one expression of thousands of terms
  copied gigabytes in one instruction, which the cpu limit doesn't see. The
  `concat_limit_tests` in `expression.rs` cover it (run like
  `scan_limit_tests`).
- `src/runtime/actions/action_mime.rs`: the message `enclose` builds
  carries the Received headers of the message it encloses at its top level
  (CR and LF taken out, each cut to `max_header_size`). Upstream started it
  with none, so the server's hop limit, which counts the Received headers
  of each message it delivers, never stopped a script that encloses and
  redirects to an account that sends the mail back. The
  `enclose_hop_tests` in `action_mime.rs` cover it (run like
  `scan_limit_tests`).
- `Cargo.toml`: the example target is dropped, with the top-level
  `examples/` and `tests/`, which the server never builds. (`src/` keeps its
  own `tests` modules: the crate declares them.)

## Updating

When the server's `Cargo.lock` moves sieve-rs to a new version, Cargo stops
using this copy and only warns that the patch went unused. The unit test
`sieve_extensions_carry_the_fork_name` in `crates/common` fails when that
happens. Re-vendor the new version from `~/.cargo/registry/src/*/sieve-rs-*`,
dropping the top-level `tests/` and `examples/` (only those: `rsync
--exclude /tests --exclude /examples`), `Cargo.lock` and `Cargo.toml.orig`, repeat
the changes above, and update the version here and in the root `Cargo.toml`
comment. `tools/fork/name-check.py` covers `vendor/` too, so a rename missed
in a new version fails CI.
