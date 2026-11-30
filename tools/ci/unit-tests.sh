#!/bin/bash
# SPDX-FileCopyrightText: 2026 Coffey Labs LLC
# SPDX-License-Identifier: AGPL-3.0-only
#
# Builds every test target in the workspace, then runs them all except the
# `tests` crate (its suites need the stores and the network; they run
# separately, see tests/). Each binary runs from its own package directory
# with CARGO_MANIFEST_DIR set, as `cargo test` would run it.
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

echo
echo "ran $ran test binaries"
[ "$ran" -gt 0 ] || { echo "!! no test binaries found" >&2; exit 1; }
if [ ${#failed[@]} -gt 0 ]; then
    printf '!! failed: %s\n' "${failed[@]}" >&2
    exit 1
fi
