#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Coffey Labs LLC
# SPDX-License-Identifier: AGPL-3.0-only
"""
Sum a blame-split.py table by kind of file.

    classify.py OUT.tsv [--generated LIST] [--third-party REGEX]

Kinds:

- **generated**: the files in LIST, one path per line (files headed
  "auto-generated, do not edit");
- **third-party**: paths matching REGEX, code taken from another project,
  counted on neither side;
- **tests**: tests/, fuzz/, any tests/ or __tests__/ directory, *_test.rs and
  *_tests.rs, *.test.* files, test-data/ and fixtures/;
- **docs**: Markdown, docs/, UPGRADING/, LICENSE*;
- **source**: hand-written code (Rust, Python, JavaScript, TypeScript, shell,
  HTML, CSS, Sieve);
- **other**: everything else, such as build files, CI and data.

Prints lines from upstream, the fork's own, and mechanical ones, and the own
share, for each kind, for all files, and for all but generated and third-party.
"""
import argparse
import csv
import re
import sys

SOURCE = re.compile(r"\.(rs|py|js|mjs|ts|tsx|sh|html|css|sieve)$")
TEST = re.compile(r"(^|/)(tests|fuzz|__tests__|test-data|fixtures)/|_tests?\.rs$|\.test\.[a-z]+$")
FIELDS = ("upstream", "own", "mechanical", "upstream_nb", "own_nb", "mechanical_nb")


def kind(path, generated, third_party):
    if path in generated:
        return "generated"
    if third_party and third_party.search(path):
        return "third-party"
    if TEST.search(path):
        return "tests"
    if path.endswith(".md") or path.startswith(("docs/", "UPGRADING/", "LICENSE")):
        return "docs"
    if SOURCE.search(path):
        return "source"
    return "other"


def summarize(rows, generated=frozenset(), third_party=None):
    totals = {}
    for row in rows:
        k = kind(row["path"], generated, third_party)
        t = totals.setdefault(k, dict.fromkeys(FIELDS + ("files",), 0))
        for f in FIELDS:
            t[f] += int(row[f])
        t["files"] += 1
    return totals


def add(parts):
    out = dict.fromkeys(FIELDS + ("files",), 0)
    for p in parts:
        for f in out:
            out[f] += p[f]
    return out


def share(t, nb=False):
    s = "_nb" if nb else ""
    whole = t["upstream" + s] + t["own" + s] + t["mechanical" + s]
    return 100 * t["own" + s] / whole if whole else 0.0


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("table")
    ap.add_argument("--generated")
    ap.add_argument("--third-party")
    a = ap.parse_args(argv[1:])
    generated = set()
    if a.generated:
        with open(a.generated) as f:
            generated = {l.split("#", 1)[0].strip() for l in f} - {""}
    third = re.compile(a.third_party) if a.third_party else None
    with open(a.table) as f:
        totals = summarize(csv.DictReader(f, delimiter="\t"), generated, third)
    print(f"{'kind':12}{'files':>7}{'upstream':>10}{'own':>10}{'mech':>7}{'own %':>8}{'non-blank':>11}")
    rows = [(k, totals[k]) for k in ("source", "tests", "generated", "docs", "other", "third-party") if k in totals]
    rows.append(("all", add(totals.values())))
    rows.append(("all but gen/3p", add(v for k, v in totals.items() if k not in ("generated", "third-party"))))
    for name, t in rows:
        print(f"{name:12}{t['files']:7}{t['upstream']:10}{t['own']:10}{t['mechanical']:7}"
              f"{share(t):8.1f}{share(t, True):11.1f}")


if __name__ == "__main__":
    main(sys.argv)
