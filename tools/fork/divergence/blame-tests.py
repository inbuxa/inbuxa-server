#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Coffey Labs LLC
# SPDX-License-Identifier: AGPL-3.0-only
"""
Count Rust test functions by where they came from.

    blame-tests.py REV IMPORTS MECHANICAL [EXCLUDE-REGEX]

Run it inside the repository, with the same lists as blame-split.py. Each
`#[test]` or `#[tokio::test]` attribute at REV is blamed the same way, and the
test counts as upstream's, the fork's own or mechanical by its attribute's
line. Prints the totals, and the totals for the tests/ crate alone.
"""
import collections
import re
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor

ATTR = re.compile(rb"^\s*#\[(tokio::)?test(\(|\])")
SHA = re.compile(rb"^[0-9a-f]{40} ")


def read_list(path):
    with open(path) as f:
        return {l.split("#", 1)[0].strip() for l in f} - {""}


def main(argv):
    if len(argv) not in (4, 5):
        sys.exit(__doc__)
    rev, imports_file, mech_file = argv[1:4]
    exclude = re.compile(argv[4]) if len(argv) == 5 else None
    imports, mechanical = read_list(imports_file), read_list(mech_file)
    found = subprocess.run(["git", "grep", "-l", "-E", r"#\[(tokio::)?test", rev, "--", "*.rs"],
                           capture_output=True, text=True).stdout.split("\n")
    files = [f.split(":", 1)[1] for f in found if f]
    if exclude:
        files = [f for f in files if not exclude.search(f)]

    def one(path):
        out = subprocess.run(["git", "blame", "-w", "-M", "-C", "--line-porcelain",
                              "--ignore-revs-file", mech_file, rev, "--", path],
                             capture_output=True, check=True).stdout
        counts, sha = collections.Counter(), None
        for line in out.split(b"\n"):
            if line.startswith(b"\t"):
                if ATTR.match(line[1:]):
                    counts["upstream" if sha in imports else "mechanical" if sha in mechanical else "own"] += 1
            elif SHA.match(line):
                sha = line[:40].decode()
        return path, counts

    total, tests_crate = collections.Counter(), collections.Counter()
    with ThreadPoolExecutor() as pool:
        for path, counts in pool.map(one, files):
            total.update(counts)
            if path.startswith("tests/"):
                tests_crate.update(counts)
    keys = ("upstream", "own", "mechanical")
    print("all:", ", ".join(f"{k} {total[k]}" for k in keys))
    print("tests/ crate:", ", ".join(f"{k} {tests_crate[k]}" for k in keys))


if __name__ == "__main__":
    main(sys.argv)
