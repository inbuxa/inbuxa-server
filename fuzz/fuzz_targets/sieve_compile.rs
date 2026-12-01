/*
 * SPDX-FileCopyrightText: 2026 Coffey Labs LLC
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! Sieve script compilation with the vendored sieve crate: once with the
//! limits a user's script gets (SieveUserInterpreter defaults, as in
//! crates/common/src/config/mailstore/scripts.rs), once with the compiler's
//! own defaults.

#![no_main]

use libfuzzer_sys::fuzz_target;
use sieve::Compiler;
use std::sync::LazyLock;

static UNTRUSTED: LazyLock<Compiler> = LazyLock::new(|| {
    Compiler::new()
        .with_max_script_size(102400)
        .with_max_string_size(4096)
        .with_max_variable_name_size(32)
        .with_max_nested_blocks(15)
        .with_max_nested_tests(15)
        .with_max_nested_foreverypart(3)
        .with_max_match_variables(30)
        .with_max_local_variables(128)
        .with_max_header_size(1024)
        .with_max_includes(3)
});

static DEFAULTS: LazyLock<Compiler> = LazyLock::new(Compiler::new);

fuzz_target!(|data: &[u8]| {
    let _ = UNTRUSTED.compile(data);
    let _ = DEFAULTS.compile(data);
});
