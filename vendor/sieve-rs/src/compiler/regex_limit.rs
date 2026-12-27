/*
 * SPDX-FileCopyrightText: 2026 Coffey Labs LLC
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! inbuxa: what a script's `:regex` patterns may cost.
//!
//! fancy-regex limits the size of each piece it hands to the regex engine,
//! not of the whole pattern: it copies a group into every place that calls it
//! (`\g<1>`), so a few hundred bytes of nested calls grow without bound, and a
//! script can hold thousands of patterns that are each within the limit. A
//! pattern's cost is worked out from its parse tree before it is compiled.

use std::{fmt::Display, time::Duration};

use fancy_regex::{Expr, RegexBuilder};

/// The most the matcher of one piece of a pattern may take, in bytes. The
/// engine's default of 10 MiB let every key of a stored script hold that much.
const PIECE_SIZE_LIMIT: usize = 1024 * 1024;

/// The most one pattern may cost: about four times the most expensive piece
/// that fits in PIECE_SIZE_LIMIT.
pub(crate) const MAX_PATTERN_COST: usize = 64 * 1024;

/// The most a script's patterns may cost together.
pub(crate) const MAX_SCRIPT_COST: usize = 1024 * 1024;

/// What a compiled pattern costs to keep, whatever its size: the engine's
/// lazy DFA takes up to 2 MiB once the pattern has run on enough text.
pub(crate) const KEEP_COST: usize = 2 * 1024;

/// The most the compiled patterns kept at a time may cost: 32 small ones, or
/// a single one of any allowed size.
pub(crate) const MAX_KEPT_COST: usize = MAX_PATTERN_COST + KEEP_COST;

/// What a node that splits a pattern into pieces costs; every piece has an
/// engine, and a lazy DFA, of its own.
const SPLIT_COST: usize = KEEP_COST;

/// How often fancy-regex expands a group inside itself before it gives up.
const MAX_GROUP_RECURSION: usize = 19;

/// How deep the expanded pattern may nest, to stay clear of the stack's end.
const MAX_DEPTH: usize = 512;

/// How long one search may take, for a pattern that backtracks. The others
/// take time in proportion to the text, see MAX_SCAN.
const SEARCH_TIME_LIMIT: Duration = Duration::from_secs(1);

/// How long the patterns of a run may take together, to compile and to match.
pub(crate) const RUN_TIME_LIMIT: Duration = Duration::from_secs(2);

/// The most bytes a pattern may be tested against, times the places in the
/// pattern the engine may have to follow at once (`CompiledRegex::places`).
const MAX_SCAN: usize = 1 << 31;

/// What a character counts for in `places` when a counted repeat copies it.
/// Those are the patterns that make the engine follow many places.
const COPIED_PLACE: usize = 16;

/// With no more classes and alternations than this, the lazy DFA has room for
/// every combination of places, and the length of the pattern doesn't matter:
/// a list of a thousand words is as fast as one word.
const MAX_FAST_BRANCHES: usize = 12;

#[derive(Debug)]
pub(crate) enum RegexError {
    Invalid(Box<fancy_regex::Error>),
    TooComplex,
    ScriptTooComplex,
}

#[derive(Debug, Clone)]
pub(crate) struct CompiledRegex {
    pub(crate) regex: fancy_regex::Regex,
    pub(crate) cost: usize,
    places: usize,
}

impl CompiledRegex {
    /// Whether a text of this size is too much for the pattern.
    pub(crate) fn is_too_large(&self, bytes: usize) -> bool {
        self.places.saturating_mul(bytes) > MAX_SCAN
    }
}

/// Runs `work` and tells how long it took. There is no clock in the browser,
/// where the Sieve playground runs.
pub(crate) fn timed<T>(work: impl FnOnce() -> T) -> (T, Duration) {
    #[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
    {
        let start = std::time::Instant::now();
        let result = work();
        (result, start.elapsed())
    }
    #[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
    {
        (work(), Duration::ZERO)
    }
}

impl Display for RegexError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RegexError::Invalid(err) => err.fmt(f),
            RegexError::TooComplex => f.write_str("the pattern is too complex"),
            RegexError::ScriptTooComplex => {
                f.write_str("the script's patterns are too complex together")
            }
        }
    }
}

impl From<fancy_regex::Error> for RegexError {
    fn from(err: fancy_regex::Error) -> Self {
        RegexError::Invalid(Box::new(err))
    }
}

/// Compiles a pattern, unless it costs more than MAX_PATTERN_COST.
pub(crate) fn build_regex(expr: &str) -> Result<CompiledRegex, RegexError> {
    let (cost, places) = pattern_cost(expr)?;
    let regex = RegexBuilder::new(expr)
        .delegate_size_limit(PIECE_SIZE_LIMIT)
        .delegate_dfa_size_limit(PIECE_SIZE_LIMIT)
        .time_limit(SEARCH_TIME_LIMIT)
        .build()?;
    Ok(CompiledRegex {
        regex,
        cost,
        places,
    })
}

fn pattern_cost(expr: &str) -> Result<(usize, usize), RegexError> {
    let tree = Expr::parse_tree(expr)?;
    let mut groups = Vec::new();
    if tree.contains_subroutines {
        collect_groups(&tree.expr, &mut groups);
    }
    let mut walk = CostWalk {
        root: &tree.expr,
        groups,
        open_calls: Vec::new(),
        cost: 0,
        places: 1,
        branches: 1,
    };
    if walk.visit(&tree.expr, 1, 0) {
        let places = if walk.branches <= MAX_FAST_BRANCHES {
            walk.branches
        } else {
            walk.places
        };
        Ok((walk.cost, places))
    } else {
        Err(RegexError::TooComplex)
    }
}

/// The content of every capture group, in the order they are numbered.
fn collect_groups<'x>(expr: &'x Expr, groups: &mut Vec<&'x Expr>) {
    if let Expr::Group(child) = expr {
        groups.push(child);
    }
    for child in expr.children_iter() {
        collect_groups(child, groups);
    }
}

/// Walks a pattern the way fancy-regex compiles it, with every group call
/// followed, and stops as soon as it costs too much.
struct CostWalk<'x> {
    root: &'x Expr,
    groups: Vec<&'x Expr>,
    open_calls: Vec<usize>,
    cost: usize,
    places: usize,
    branches: usize,
}

impl<'x> CostWalk<'x> {
    fn visit(&mut self, expr: &'x Expr, copies: usize, depth: usize) -> bool {
        let (cost, copies) = match expr {
            Expr::Literal { val, .. } => (val.len(), copies),
            Expr::Delegate { inner, .. } => (class_cost(inner), copies),
            Expr::Any { .. } | Expr::GeneralNewline { .. } => (10, copies),
            Expr::Repeat { lo, hi, .. } => {
                let times = if *hi == usize::MAX { *lo } else { *hi };
                (1, copies.saturating_mul(times.max(1)))
            }
            Expr::LookAround(..)
            | Expr::AtomicGroup(_)
            | Expr::Conditional { .. }
            | Expr::Backref { .. }
            | Expr::BackrefWithRelativeRecursionLevel { .. }
            | Expr::BackrefExistsCondition { .. }
            | Expr::KeepOut
            | Expr::ContinueFromPreviousMatchEnd
            | Expr::Absent(_)
            | Expr::SubroutineCall(_) => (SPLIT_COST, copies),
            _ => (1, copies),
        };
        let (chars, branches) = match expr {
            Expr::Literal { val, .. } => (val.len(), 0),
            Expr::Delegate { .. } | Expr::Any { .. } | Expr::GeneralNewline { .. } => (1, 1),
            Expr::Alt(_) => (0, 1),
            _ => (0, 0),
        };
        self.branches = self
            .branches
            .saturating_add(copies.saturating_mul(branches));
        let weight = if copies > 1 {
            copies.saturating_mul(COPIED_PLACE)
        } else {
            1
        };
        self.places = self.places.saturating_add(chars.saturating_mul(weight));
        self.cost = self.cost.saturating_add(cost.max(1).saturating_mul(copies));
        if self.cost > MAX_PATTERN_COST || depth > MAX_DEPTH {
            return false;
        }

        if let Expr::SubroutineCall(group) = expr {
            let target = match group.checked_sub(1) {
                None => Some(self.root),
                Some(idx) => self.groups.get(idx).copied(),
            };
            let open = self.open_calls.iter().filter(|&open| open == group);
            if let Some(target) = target
                && open.count() < MAX_GROUP_RECURSION
            {
                self.open_calls.push(*group);
                let fits = self.visit(target, copies, depth + 1);
                self.open_calls.pop();
                return fits;
            }
            return true;
        }

        expr.children_iter()
            .all(|child| self.visit(child, copies, depth + 1))
    }
}

/// A character class costs about as much as the ranges it has: hundreds for
/// the Unicode classes, a few for one that is spelled out.
fn class_cost(class: &str) -> usize {
    let mut cost = 10 + class.len() / 8;
    let mut chars = class.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            cost += match chars.next() {
                Some('w' | 'W' | 'p' | 'P') => 800,
                Some('d' | 'D') => 80,
                Some(_) => 10,
                None => 0,
            };
        }
    }
    cost
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Compiler, Context, Input, Runtime, runtime::RuntimeError};
    use mail_parser::MessageParser;

    fn script(patterns: impl IntoIterator<Item = String>) -> String {
        let keys = patterns
            .into_iter()
            .map(|p| format!("\"{}\"", p.replace('\\', "\\\\")))
            .collect::<Vec<_>>()
            .join(", ");
        format!("require \"regex\";\nif header :regex \"subject\" [{keys}] {{ discard; }}\n")
    }

    fn nested_calls(levels: usize) -> String {
        let mut pattern = "(a)".to_string();
        for group in 1..=levels {
            pattern.push_str(&format!(r"(\g<{group}>\g<{group}>)"));
        }
        pattern
    }

    fn assert_too_complex(pattern: &str) {
        assert!(
            matches!(build_regex(pattern), Err(RegexError::TooComplex)),
            "{pattern:.60}"
        );
    }

    #[test]
    fn everyday_patterns_compile() {
        for pattern in [
            r"^20[0-9]{2}$",
            r"(.+)@(.+)$",
            r"<([a-z0-9-]+)\.([a-z0-9.-]+)>",
            r"(?i)^(re|fwd?|aw|wg):\s*",
            r"[[:alpha:]]+[[:digit:]]{1,4}",
            r"^\w{20}$",
            r"\p{Cyrillic}{3,}",
            r"[^\x00-\x7F]{10,}",
            r"(?i)\b(viagra|c[i1]al[i1]s|lottery)\b.*\$\d+(,\d{3})*",
            r"^(?=.*invoice)(?!.*paid).*\d{4,}",
            r"(\w+) \1",
            // group calls that stay small, a recursive one too
            r"(\d{1,3})\.\g<1>\.\g<1>\.\g<1>",
            r"\((?:[^()]|\g<0>)*\)",
        ] {
            if let Err(err) = build_regex(pattern) {
                panic!("{pattern}: {err}");
            }
        }
    }

    #[test]
    fn group_calls_are_limited() {
        assert!(build_regex(&nested_calls(3)).is_ok());
        // these took from a gigabyte to more than any server has
        for levels in [20, 24, 60, 200] {
            assert_too_complex(&nested_calls(levels));
        }
        // a group that calls itself twice
        assert_too_complex(r"(a\g<1>?\g<1>?)");
        // groups that call each other, a long way down
        let ring = (1..=200)
            .map(|group| format!(r"(a\g<{}>?)", group % 200 + 1))
            .collect::<String>();
        assert_too_complex(&ring);
    }

    #[test]
    fn pieces_and_repeats_are_limited() {
        let split = |n: usize| {
            (0..n)
                .map(|i| format!(r"(?=[a-z]{{{}}})x", i + 1))
                .collect::<String>()
        };
        assert!(build_regex(&split(10)).is_ok());
        assert_too_complex(&split(100));
        assert_too_complex(r"((\w{50}){50}){50}");
        assert_too_complex(r"(((?=a)a){900}){900}");
    }

    // the deepest pattern that is accepted must not run out of stack
    #[test]
    fn deep_patterns_fit_on_a_small_stack() {
        std::thread::Builder::new()
            .stack_size(2 * 1024 * 1024)
            .spawn(|| {
                for depth in [10, 50, 60, 64, 100, 1000] {
                    let _ =
                        build_regex(&format!("{}a{}", "(?:b|".repeat(depth), ")+".repeat(depth)));
                    let ring = (1..=depth)
                        .map(|group| format!(r"((?:b|(?:c|\g<{}>))?)", group % depth + 1))
                        .collect::<String>();
                    let _ = build_regex(&ring);
                }
            })
            .unwrap()
            .join()
            .unwrap();
    }

    #[test]
    fn a_script_s_patterns_are_limited_together() {
        let compile = |patterns: Vec<String>| {
            Compiler::new()
                .with_max_script_size(1024 * 1024)
                .compile(script(patterns).as_bytes())
        };
        let small = |n: usize| (0..n).map(|i| format!("^spam{i}.*(foo|bar)")).collect();
        let large = |n: usize| (0..n).map(|i| format!(r"\w{{20}}{i}")).collect();
        assert!(compile(small(5000)).is_ok());
        assert!(compile(large(50)).is_ok());
        let err = compile(large(100)).unwrap_err().to_string();
        assert!(err.contains("too complex together"), "{err}");
    }

    // a run ends when its patterns take too long, and one search does too
    #[test]
    fn a_run_s_patterns_are_limited_in_time() {
        let run = |patterns: Vec<String>, headers: String| {
            let script = Compiler::new()
                .compile(script(patterns).as_bytes())
                .unwrap();
            let runtime = Runtime::new();
            let raw = format!("From: a@example.org\r\n{headers}\r\nhi\r\n");
            let message = MessageParser::new().parse(raw.as_bytes()).unwrap();
            let mut ctx = Context::new(&runtime, message);
            let mut input = Input::script("test", script);
            let start = std::time::Instant::now();
            let result = loop {
                match ctx.run(input) {
                    Some(Ok(_)) => input = Input::True,
                    Some(Err(err)) => break Err(err),
                    None => break Ok(()),
                }
            };
            (result, start.elapsed())
        };
        let assert_limited = |(result, time): (Result<(), RuntimeError>, Duration)| {
            assert!(
                matches!(result, Err(RuntimeError::CPULimitReached)),
                "{result:?}"
            );
            assert!(time < Duration::from_secs(30), "{time:?}");
        };
        let subject = |text: &str| format!("Subject: {text}\r\n");
        let folded = |text: &str, lines: usize| subject(&vec![text; lines].join("\r\n "));

        // backtracking, over and over
        assert_limited(run(
            (0..100).map(|i| format!("^(a|a)*(?=b)c{i}")).collect(),
            subject(&"a".repeat(40)).repeat(100),
        ));
        // one search that scans the whole text at every step
        assert_limited(run(
            (0..5).map(|i| format!("(?=[^z]*y)a{i}")).collect(),
            folded(&"a".repeat(900), 1000),
        ));
        // a pattern that has the engine follow hundreds of places
        assert_limited(run(
            vec!["[ab]*a[ab]{900}c".to_string()],
            folded(&"ab".repeat(450), 1000),
        ));
        // written out, it's the same
        assert_limited(run(
            vec![format!("[ab]*a{}c", "(a|b)".repeat(400))],
            folded(&"ab".repeat(450), 4000),
        ));
        // what people write is far from the limits, a long list of words too
        let (result, time) = run(
            vec![format!(
                r"(?i)\b({})\b",
                (0..300)
                    .map(|i| format!("word{i}"))
                    .collect::<Vec<_>>()
                    .join("|")
            )],
            folded(&"lorem ipsum ".repeat(75), 9000),
        );
        assert!(result.is_ok(), "{result:?} {time:?}");
        let (result, time) = run(
            [
                r"(?i)\b(viagra|c[i1]al[i1]s|lottery)\b",
                r"\b(\w+) \1\b",
                r"^(?=.*invoice)(?!.*paid)",
                r"\w+@\w+\.\w{2,6}",
            ]
            .map(String::from)
            .to_vec(),
            folded("lorem ipsum dolor sit amet", 2000),
        );
        assert!(result.is_ok(), "{result:?} {time:?}");
    }

    // a filter may take its pattern from the message, and so from its sender
    #[test]
    fn patterns_from_a_message_are_limited() {
        let script = Compiler::new()
            .compile(
                br#"require ["regex", "variables"];
set "p" "";
if header :matches "subject" "*" { set "p" "${1}"; }
if header :regex "from" "${p}" { discard; }
"#,
            )
            .unwrap();
        let runtime = Runtime::new();
        for (subject, matches) in [("^a@.*org$".to_string(), true), (nested_calls(24), false)] {
            let raw = format!("From: a@example.org\r\nSubject: {subject}\r\n\r\nhi\r\n");
            let message = MessageParser::new().parse(raw.as_bytes()).unwrap();
            let mut ctx = Context::new(&runtime, message);
            let mut input = Input::script("test", script.clone());
            let mut discarded = false;
            while let Some(event) = ctx.run(input) {
                discarded |= matches!(event.unwrap(), crate::Event::Discard);
                input = Input::True;
            }
            assert_eq!(discarded, matches, "{subject}");
        }
    }

    // what a delivery does: the stored script has no compiled patterns
    #[test]
    fn stored_scripts_keep_few_patterns_compiled() {
        let run = |patterns: Vec<String>, subject: &str, cpu_limit: usize| {
            let compiled = Compiler::new()
                .with_max_script_size(1024 * 1024)
                .compile(script(patterns).as_bytes())
                .unwrap();
            let stored = serde_json::to_string(&compiled).unwrap();
            let compiled: crate::Sieve = serde_json::from_str(&stored).unwrap();
            let runtime = Runtime::new().with_cpu_limit(cpu_limit);
            let raw = format!("From: a@example.org\r\nSubject: {subject}\r\n\r\nhi\r\n");
            let message = MessageParser::new().parse(raw.as_bytes()).unwrap();
            let mut ctx = Context::new(&runtime, message);
            let mut input = Input::script("test", compiled);
            let mut discarded = false;
            while let Some(event) = ctx.run(input) {
                discarded |= matches!(event?, crate::Event::Discard);
                input = Input::True;
            }
            Ok::<_, RuntimeError>((discarded, ctx.regex_cache.kept()))
        };
        let small = |n: usize| (0..n).map(|i| format!("^spam{i}$")).collect::<Vec<_>>();
        let (discarded, (count, cost)) = run(small(500), "spam499", 5000).unwrap();
        assert!(discarded);
        assert!(count > 10 && cost <= MAX_KEPT_COST, "{count} {cost}");
        assert!(!run(small(500), "ham", 5000).unwrap().0);

        // a run that keeps compiling the same patterns ends; few enough that
        // compiling them once stays well under RUN_TIME_LIMIT in a debug build
        // on a slow machine
        let large = || (0..15).map(|i| format!(r"\w{{20}}{i}")).collect::<Vec<_>>();
        assert!(!run(large(), "ham", 5000).unwrap().0);
        let many = ["ham"; 20].join("\r\nSubject: ");
        assert!(matches!(
            run(large(), &many, 5000),
            Err(RuntimeError::CPULimitReached)
        ));
    }
}
