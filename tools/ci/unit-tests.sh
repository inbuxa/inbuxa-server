#!/bin/bash
# SPDX-FileCopyrightText: 2026 Coffey Labs LLC
# SPDX-License-Identifier: AGPL-3.0-only
#
# Builds every test target in the workspace, then runs them all except the
# `tests` crate (its suites need the stores and the network; they run
# separately, see tests/). Each binary runs from its own package directory
# with CARGO_MANIFEST_DIR set, as `cargo test` would run it.
#
# Then the tests the workspace build can't make (#640 R-F174): those of the
# vendored crates with changes of ours, and those behind an optional feature.
#
# Why not `cargo test --workspace --exclude tests`: leaving that crate out
# changes which features the other crates are built with (it turns on
# test_mode), so it would compile most of the workspace a second time.
# This runs the binaries the one build already made.
#
#   tools/ci/unit-tests.sh            build and run
#   UNIT_TEST_ARGS=--quiet ...        passed to every test binary
set -euo pipefail

json=$(mktemp)
trap 'rm -f "$json"' EXIT
cargo test --workspace --locked --no-run --message-format=json > "$json"

# Proc-macro crates' test binaries link the standard library dynamically;
# cargo test adds the toolchain's lib directory to the library path.
rustlib="$(rustc --print sysroot)/lib/rustlib/$(rustc -vV | sed -n 's/^host: //p')/lib"
export LD_LIBRARY_PATH="$rustlib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"

ran=0
failed=()
while IFS= read -r line; do
    # Only artifacts built with the test profile and runnable.
    profile=$(grep -o '"profile":{[^}]*}' <<< "$line") || continue
    [[ $profile == *'"test":true'* ]] || continue
    exe=$(grep -o '"executable":"[^"]*"' <<< "$line" | cut -d'"' -f4) || continue
    id=$(grep -o '"package_id":"[^"]*"' <<< "$line" | cut -d'"' -f4)
    manifest=$(grep -o '"manifest_path":"[^"]*"' <<< "$line" | cut -d'"' -f4)
    target=$(grep -o '"target":{"kind":\[[^]]*\],"crate_types":\[[^]]*\],"name":"[^"]*"' <<< "$line" | sed 's/.*"name":"//; s/"$//')

    # path+file:///…/dir#name@version, or path+file:///…/name#version when
    # the directory has the package's name.
    fragment=${id##*#}
    if [[ $fragment == *@* ]]; then
        package=${fragment%@*}
    else
        package=${id%#*}
        package=${package##*/}
    fi
    [ "$package" = tests ] && continue

    echo "==> $package ($target)"
    dir=${manifest%/Cargo.toml}
    # shellcheck disable=SC2086 # UNIT_TEST_ARGS is a list of flags
    if ! (cd "$dir" && CARGO_MANIFEST_DIR="$dir" "$exe" ${UNIT_TEST_ARGS:-}); then
        failed+=("$package ($target)")
    fi
    ran=$((ran + 1))
done < <(grep '"reason":"compiler-artifact"' "$json")
[ "$ran" -gt 0 ] || { echo "!! no test binaries found" >&2; exit 1; }

# The vendored crates are patched in, not workspace members, so the build
# above makes no test targets for them, and the workspace's lockfile has
# none of their dev-dependencies. Each is tested as a package of its own:
# its lockfile starts as a copy of the server's, so it builds with the same
# versions and only its dev-dependencies are added (the copy is ignored by
# the crate's .gitignore and removed after), and the other vendored crates
# are patched in as the server's Cargo.toml does. Only the crates whose own
# tests guard changes of ours run; see each crate's VENDORED.md.
root=$(pwd)
vendored_patches=(calcard sieve-rs mail-parser mail-auth ldap3)
run_vendored() {
    local crate=$1
    shift
    local args=()
    for dep in "${vendored_patches[@]}"; do
        [ "$dep" = "$crate" ] && continue
        args+=(--config "patch.crates-io.$dep.path=\"$root/vendor/$dep\"")
    done
    echo "==> vendor/$crate"
    cp "$root/Cargo.lock" "$root/vendor/$crate/Cargo.lock"
    # shellcheck disable=SC2086 # UNIT_TEST_ARGS is a list of flags
    if ! (cd "$root/vendor/$crate" && CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$root/target}" cargo test --lib "${args[@]}" -- ${UNIT_TEST_ARGS:-} "$@"); then
        failed+=("vendor/$crate")
    fi
    rm -f "$root/vendor/$crate/Cargo.lock"
    ran=$((ran + 1))
}
# calcard: the tests that read the left-out resources/ can't run here (its
# VENDORED.md lists them)
run_vendored calcard \
    --skip expand_rrule --skip parse_ical --skip parse_vcard \
    --skip convert_jscalendar --skip convert_jscontact --skip remove_component_ids
# sieve-rs: test_suite and parse_rfc read upstream's tests/, not kept
run_vendored sieve-rs --skip tests::test_suite --skip compiler::tests::parse_rfc
# fancy-regex: the copy sieve-rs takes by path, for its time limit
run_vendored fancy-regex

# ldap3: the filter parser's tests (the crate's other tests need a live
# directory server)
run_vendored ldap3 filter::

# The coordinator's NATS backend is optional and off in the build above.
echo "==> coordinator (nats)"
# shellcheck disable=SC2086 # UNIT_TEST_ARGS is a list of flags
if ! cargo test -p coordinator --features nats --locked --lib -- ${UNIT_TEST_ARGS:-}; then
    failed+=("coordinator (nats)")
fi
ran=$((ran + 1))

# So is the PostgreSQL store. These need no database.
echo "==> store (postgres)"
# shellcheck disable=SC2086 # UNIT_TEST_ARGS is a list of flags
if ! cargo test -p store --features postgres --locked --lib -- ${UNIT_TEST_ARGS:-} backend::postgres; then
    failed+=("store (postgres)")
fi
ran=$((ran + 1))

# fuzz/ and tools/sieve-playground are their own workspaces with their own
# Cargo.lock, which nothing above reads. A manifest change in a crate they
# use leaves their lockfile stale; `cargo update -w` there fixes it.
for ws in fuzz tools/sieve-playground; do
    echo "==> $ws/Cargo.lock"
    if ! (cd "$root/$ws" && cargo metadata --locked --format-version 1 > /dev/null); then
        echo "$ws/Cargo.lock is out of date: run \`cargo update -w\` in $ws" >&2
        failed+=("$ws/Cargo.lock")
    fi
done

echo
echo "ran $ran test binaries"
if [ ${#failed[@]} -gt 0 ]; then
    printf '!! failed: %s\n' "${failed[@]}" >&2
    exit 1
fi
