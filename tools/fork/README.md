# Fork tooling

Imports ended with upstream v0.16.27, and the `upstream` branch these tools
wrote to was removed on 3 December 2026 (docs/spec/SPEC.md §2.2a). `strip.py`
still makes stripped snapshots for reading upstream changes side by side; the
checks below run in CI on every push.

## strip.py

Makes an Enterprise-free snapshot of an upstream release. See the docstring
and docs/spec/SPEC.md §2.2 for what it does and why.

```bash
git clone https://github.com/stalwartlabs/stalwart.git ~/src/stalwart-upstream   # outside this repo
git -C ~/src/stalwart-upstream fetch --tags
tools/fork/strip.py --upstream ~/src/stalwart-upstream --ref v0.16.22 --out /tmp/strip-v0.16.22
```

It writes `OUT/tree` (the stripped source) and `OUT/STRIP-REPORT.md` and
`.json`. Exit 0 means verified clean. Exit 1 means malformed markers, or
something Enterprise-only survived. Read the report's Problems section.

The report's Third-party code section lists upstream code under other
licenses. Files marked **new** need their notice added to `THIRD-PARTY.md`
at the repository root before the import is merged.

It needs Python 3.12+ (for `tarfile`'s `data` filter), git and cargo.

Two passes run after the strip:

- **Renames.** The upstream name is replaced where it's an identifier
  clients, users or operators meet: wire-protocol names, the web interface's
  client id, store keys, configuration defaults and the served schema, as
  `renames.py` lists them. `main` was renamed with the same module. A
  re-import arrives purged, so those lines never conflict. Copyright notices
  and prose are left alone. The report lists every substitution by file.
- **Build check.** The stripped tree is compiled (`cargo check --workspace
  --all-targets`) into `target/strip-check`, which stays warm between
  imports. A file that survived the strip but calls code that didn't fails
  the run; the report names it. Handle it in the merge into `main`, never on
  `upstream`: `upstream` holds the strip's output and nothing else. Imports
  the strip left unused are listed without failing. `--no-build-check`
  skips the pass.

## name-check.py

Fails when the upstream project's name appears in a Rust string literal that
`name-allowlist.txt` doesn't list. CI runs it on every push and pull request,
so an upstream merge can't bring the name back into what users and operators
see. Comments, copyright headers and test directories aren't checked.

```bash
tools/fork/name-check.py          # exit 1 on anything new
tools/fork/name-check.py --list   # every finding, in allowlist format
```

Rename what it reports. If a string has to stay, such as a key-derivation
context or a wire-protocol identifier, add its `--list` line to the allowlist
under the reason it stays.

## notice-check.py

Fails when an upstream file the fork changed doesn't carry the AGPL 5(a)
notice, `Modified by Coffey Labs in <year> for INBUXA.`, under upstream's
license line. "Changed" means it differs from the newest `upstream` snapshot
in the checked-out history (found by its "Import upstream v…" subject, so CI
needs a full clone), so the list comes from the diff, not from memory. A
branch merging a new release is checked against that release, and other
branches aren't affected when the `upstream` branch moves. CI runs it beside
the name check.

```bash
tools/fork/notice-check.py          # exit 1 on a missing notice
tools/fork/notice-check.py --fix    # add it where it's missing
```

Run `--fix` after resolving an upstream merge: a conflict resolved by taking
upstream's side can drop a notice the file had.

## privacy-check.py

Fails when the personal-data catalog (`resources/privacy/catalog.toml`) and
the code disagree: an object in the schema or one of inbuxa's own JMAP
objects with no entry, a property the schema types as an address, an IP or
a secret left to its object's default, or an entry naming an object,
property, setting or code path that no longer exists. CI runs it beside the
name check, with its tests (`python3 -m unittest discover -s tools/fork/tests`).
See `docs/spec/features/personal-data-catalog.md`.

```bash
tools/fork/privacy-check.py              # exit 1 on any finding
tools/fork/privacy-check.py --unlisted   # starting entries for what's missing
```

After an upstream import, the strip report lists what is new and unclassified
under "Unclassified in the privacy catalog". `--unlisted` types each from the
schema alone; read the field's description before trusting it.

## record-compat.py

Records what the `*_compat` tests compare against, from the Enterprise
server, while it is still running. Read-only: `/get` and `/query` only.
See `docs/spec/compat-tests.md`.

```bash
tools/fork/record-compat.py --server https://mail.example.org \
    --admin 'admin@example.org:PASSWORD' --out ./compat \
    --tenant-admin 'tenant-admin@example.org:PASSWORD'
```

## run-compat.sh

Runs the `*_compat` tests against a copy of INBUXA's RocksDB store, making
a fresh copy for each one. See `docs/spec/compat-tests.md`.

```bash
tools/fork/run-compat.sh --store /srv/inbuxa-copy/rocks.db \
    --admin 'admin@example.org:PASSWORD' --recordings ~/compat
```

## expr-schema.py

Writes each expression field's allowed constants and variables, read from the
generated registry code, into the schema the server serves INBUXA Admin
(`resources/schema/schema.json.gz` and its checksum). The admin uses them to
offer plain choices instead of a free-text box.

```bash
tools/fork/expr-schema.py          # update the schema
tools/fork/expr-schema.py --check  # exit 1 if it's out of date (CI)
```

Re-run it after anything that regenerates the registry, an upstream import
included.

## docs-only.py

Says whether a branch changes only top-level `*.md` files and `docs/`. GitHub's
`ci.yml` uses the answer to skip the build for those branches, and still reports
success to Gitea. `main` always builds. `fork-checks` runs either way.

## divergence/

Measures how far the server, the console and inbuxa-migrate have moved from
upstream's code, line by line, and scans every file version in a release's
history for code licensed only under upstream's commercial license. These
produce the numbers on the documentation's provenance page; the
[README](divergence/README.md) there gives the commands and the lists they
use. Not run in CI, except for its tests.
