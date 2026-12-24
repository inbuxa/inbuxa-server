/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs Ltd <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 *
 * Modified by Coffey Labs in 2026 for INBUXA.
 */

use std::{
    borrow::Cow,
    cell::{Cell, RefCell},
    time::Duration,
};

use crate::{
    MatchAs,
    compiler::{
        Number, Value,
        grammar::{Comparator, RelationalMatch},
        regex_limit::{
            CompiledRegex, KEEP_COST, MAX_KEPT_COST, MAX_PATTERN_COST, MAX_SCRIPT_COST,
            RUN_TIME_LIMIT, RegexError, build_regex, timed,
        },
    },
    runtime::Variable,
};

use super::glob::GlobPattern;

// inbuxa: the most the patterns a run compiles may cost, those it compiles
// again included; a run that needs more ends as one over its cpu limit
const MAX_RUN_COST: usize = 4 * MAX_SCRIPT_COST;

// inbuxa: what compiling any pattern costs, however small it is
const BUILD_COST: usize = 128;

// inbuxa: the patterns a run has compiled, so that each isn't compiled once
// for every value it's tested against: those built from variables ("${x}"),
// and those of a stored script, which is loaded without them. The oldest go
// when all of them cost more than MAX_KEPT_COST.
#[derive(Debug, Clone, Default)]
pub(crate) struct RegexCache {
    kept: RefCell<Vec<KeptRegex>>,
    run_cost: Cell<usize>,
    run_time: Cell<Duration>,
    too_large: Cell<bool>,
}

#[derive(Debug, Clone)]
struct KeptRegex {
    expr: String,
    regex: Option<CompiledRegex>,
    cost: usize,
}

impl RegexCache {
    /// Whether the patterns of the run have cost as much as they may, or one
    /// was to be tested against a text that is too large for it.
    pub(crate) fn is_spent(&self) -> bool {
        self.run_cost.get() > MAX_RUN_COST
            || self.run_time.get() > RUN_TIME_LIMIT
            || self.too_large.get()
    }

    /// Tests a pattern, unless the run may do no more of it.
    fn matches(
        &self,
        regex: &CompiledRegex,
        value: &str,
        capture_positions: u64,
        captured_values: &mut Vec<(usize, String)>,
    ) -> bool {
        if regex.is_too_large(value.len()) {
            self.too_large.set(true);
        }
        if self.is_spent() {
            return false;
        }
        let (result, time) =
            timed(|| eval_regex(&regex.regex, value, capture_positions, captured_values));
        self.run_time.set(self.run_time.get().saturating_add(time));
        result
    }

    #[cfg(test)]
    pub(crate) fn kept(&self) -> (usize, usize) {
        let kept = self.kept.borrow();
        (kept.len(), kept.iter().map(|kept| kept.cost).sum())
    }

    fn eval(
        &self,
        expr: &str,
        value: &str,
        capture_positions: u64,
        captured_values: &mut Vec<(usize, String)>,
    ) -> bool {
        let mut kept = self.kept.borrow_mut();
        let idx = if let Some(idx) = kept.iter().position(|kept| kept.expr == expr) {
            idx
        } else {
            if self.is_spent() {
                return false;
            }
            let (result, time) = timed(|| build_regex(expr));
            self.run_time.set(self.run_time.get().saturating_add(time));
            let (regex, cost) = match result {
                Ok(compiled) => {
                    let cost = compiled.cost;
                    (Some(compiled), cost)
                }
                Err(RegexError::Invalid(_)) => (None, 0),
                Err(_) => (None, MAX_PATTERN_COST),
            };
            self.run_cost
                .set(self.run_cost.get().saturating_add(cost + BUILD_COST));
            let cost = if regex.is_some() { cost } else { 0 } + KEEP_COST;
            let mut total = kept.iter().map(|kept| kept.cost).sum::<usize>() + cost;
            let mut drop = 0;
            while total > MAX_KEPT_COST && drop < kept.len() {
                total -= kept[drop].cost;
                drop += 1;
            }
            kept.drain(..drop);
            kept.push(KeptRegex {
                expr: expr.to_string(),
                regex,
                cost,
            });
            kept.len() - 1
        };
        kept[idx]
            .regex
            .as_ref()
            .is_some_and(|regex| self.matches(regex, value, capture_positions, captured_values))
    }
}

pub(crate) trait Comparable {
    fn to_str(&'_ self) -> Cow<'_, str>;
    fn to_number(&self) -> Number;
}

impl Comparator {
    pub(crate) fn is(&self, a: &impl Comparable, b: &impl Comparable) -> bool {
        match self {
            Comparator::Octet => a.to_str() == b.to_str(),
            Comparator::AsciiNumeric => RelationalMatch::Eq.cmp(&a.to_number(), &b.to_number()),
            _ => a.to_str().to_lowercase() == b.to_str().to_lowercase(),
        }
    }

    pub(crate) fn contains(&self, haystack: &str, needle: &str) -> bool {
        needle.is_empty()
            || match self {
                Comparator::Octet => haystack.contains(needle),
                _ => haystack.to_lowercase().contains(&needle.to_lowercase()),
            }
    }

    pub(crate) fn relational(
        &self,
        relation: &RelationalMatch,
        a: &impl Comparable,
        b: &impl Comparable,
    ) -> bool {
        match self {
            Comparator::Octet => relation.cmp(a.to_str().as_ref(), b.to_str().as_ref()),
            Comparator::AsciiNumeric => relation.cmp(&a.to_number(), &b.to_number()),
            _ => relation.cmp(&a.to_str().to_lowercase(), &b.to_str().to_lowercase()),
        }
    }

    pub(crate) fn matches(
        &self,
        value: &str,
        pattern: &str,
        capture_positions: u64,
        captured_values: &mut Vec<(usize, String)>,
    ) -> bool {
        let pattern = GlobPattern::compile(pattern, matches!(self, Comparator::AsciiCaseMap));
        match self {
            Comparator::AsciiCaseMap if capture_positions == 0 => pattern.matches(value),
            Comparator::AsciiCaseMap => pattern.capture(value, capture_positions, captured_values),
            _ if capture_positions == 0 => pattern.matches(value),
            _ => pattern.capture(value, capture_positions, captured_values),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn regex(
        &self,
        cache: &RegexCache,
        pattern: &Value,
        pattern_expr: &Variable,
        value: &str,
        capture_positions: u64,
        captured_values: &mut Vec<(usize, String)>,
    ) -> bool {
        if let Value::Regex(regex) = pattern {
            let lazy_regex = regex.regex.0.load();
            if let Some(regex) = lazy_regex.as_ref() {
                cache.matches(regex, value, capture_positions, captured_values)
            } else {
                // inbuxa: not stored in the script, where it would stay for
                // as long as the script does
                cache.eval(&regex.expr, value, capture_positions, captured_values)
            }
        } else {
            cache.eval(
                pattern_expr.to_string().as_ref(),
                value,
                capture_positions,
                captured_values,
            )
        }
    }

    pub(crate) fn as_match(&self) -> MatchAs {
        match self {
            Comparator::AsciiCaseMap => MatchAs::Lowercase,
            Comparator::AsciiNumeric => MatchAs::Number,
            _ => MatchAs::Octet,
        }
    }
}

fn eval_regex(
    regex: &fancy_regex::Regex,
    value: &str,
    mut capture_positions: u64,
    captured_values: &mut Vec<(usize, String)>,
) -> bool {
    if capture_positions == 0 {
        regex.is_match(value).unwrap_or_default()
    } else if let Ok(Some(captures)) = regex.captures(value) {
        captured_values.clear();
        while capture_positions != 0 {
            let index = 63 - capture_positions.leading_zeros();
            capture_positions ^= 1 << index;
            if let Some(match_var) = captures.get(index as usize) {
                captured_values.push((index as usize, match_var.as_str().to_string()));
            }
        }
        true
    } else {
        false
    }
}

impl Comparable for Variable {
    fn to_str(&'_ self) -> Cow<'_, str> {
        self.to_string()
    }

    fn to_number(&self) -> Number {
        self.to_number()
    }
}

impl Comparable for &str {
    fn to_str(&'_ self) -> Cow<'_, str> {
        (*self).into()
    }

    fn to_number(&self) -> Number {
        self.parse::<f64>()
            .map(Number::Float)
            .unwrap_or(Number::Float(0.0))
    }
}

impl RelationalMatch {
    pub fn cmp<T>(&self, a: &T, b: &T) -> bool
    where
        T: PartialOrd + ?Sized,
    {
        match self {
            RelationalMatch::Gt => a.gt(b),
            RelationalMatch::Ge => a.ge(b),
            RelationalMatch::Lt => a.lt(b),
            RelationalMatch::Le => a.le(b),
            RelationalMatch::Eq => a.eq(b),
            RelationalMatch::Ne => a.ne(b),
        }
    }
}
