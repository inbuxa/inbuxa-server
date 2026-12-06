#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Coffey Labs LLC
# SPDX-License-Identifier: AGPL-3.0-only
"""
Line-by-line provenance of a tree: which lines come from a commit that brought
upstream's code in, which from the fork's own commits, and which a mechanical
commit last touched.

    blame-split.py REV IMPORTS MECHANICAL OUT.tsv [EXCLUDE-REGEX]

Run it inside the repository. IMPORTS lists the commits that brought upstream
code in; MECHANICAL lists commits that only renamed, reformatted, added a
notice or bumped a version. Both take one full commit id per line; anything
after a `#` is a comment.

Every text file at REV is blamed with

    git blame -w -M -C --line-porcelain --ignore-revs-file MECHANICAL

so code moved or copied between files is traced to where it came from,
whitespace-only changes don't count, and a line a mechanical commit changed is
traced to the commit before it. A line is **upstream** if it traces to an
IMPORTS commit, **mechanical** if it still traces to a MECHANICAL commit (one
that added the line rather than changed it), and **own** otherwise. Binary
files and paths matching EXCLUDE-REGEX are skipped.

OUT.tsv has one row per file: the path; upstream, own and mechanical lines,
each also counted without blank lines; and the own lines by the month of their
commit, as YYYY-MM=count pairs. classify.py sums it.
"""
import collections
import os
import re
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor

SHA = re.compile(rb"^[0-9a-f]{40} ")


def read_list(path):
    """Commit ids from a list file: one per line, `#` starts a comment."""
    out = set()
    with open(path) as f:
        for line in f:
            line = line.split("#", 1)[0].strip()
            if line:
                out.add(line)
    return out


def git(*args):
    return subprocess.run(["git", *args], capture_output=True, check=True).stdout


def text_files(rev, exclude):
    files = [p for p in git("ls-tree", "-r", "--name-only", "-z", rev).decode().split("\0") if p]
    if exclude:
        files = [p for p in files if not exclude.search(p)]
    empty = git("hash-object", "-t", "tree", "/dev/null").decode().strip()
    binary = set()
    for entry in git("diff", "--numstat", "-z", empty, rev).decode().split("\0"):
        if entry.startswith("-\t-\t"):
            binary.add(entry.split("\t", 2)[2])
    return [p for p in files if p not in binary]


def blame(rev, mech_file, imports, mechanical, path):
    out = git("blame", "-w", "-M", "-C", "--line-porcelain",
              "--ignore-revs-file", mech_file, rev, "--", path)
    counts = {"upstream": [0, 0], "own": [0, 0], "mechanical": [0, 0]}
    own_commits = collections.Counter()
    sha = None
    for line in out.split(b"\n"):
        if line.startswith(b"\t"):
            kind = "upstream" if sha in imports else "mechanical" if sha in mechanical else "own"
            counts[kind][0] += 1
            if line[1:].strip():
                counts[kind][1] += 1
            if kind == "own":
                own_commits[sha] += 1
        elif SHA.match(line):
            sha = line[:40].decode()
    return path, counts, own_commits


def main(argv):
    if len(argv) not in (5, 6):
        sys.exit(__doc__)
    rev, imports_file, mech_file, out_file = argv[1:5]
    exclude = re.compile(argv[5]) if len(argv) == 6 else None
    imports, mechanical = read_list(imports_file), read_list(mech_file)
    files = text_files(rev, exclude)
    months = {}

    def month(sha):
        if sha not in months:
            months[sha] = git("log", "-1", "--format=%cd", "--date=format:%Y-%m", sha).decode().strip()
        return months[sha]

    with ThreadPoolExecutor(max_workers=os.cpu_count()) as pool, open(out_file, "w") as out:
        out.write("path\tupstream\tupstream_nb\town\town_nb\tmechanical\tmechanical_nb\town_by_month\n")
        jobs = pool.map(lambda p: blame(rev, mech_file, imports, mechanical, p), files)
        for path, counts, own_commits in jobs:
            by_month = collections.Counter()
            for sha, n in own_commits.items():
                by_month[month(sha)] += n
            cells = [str(counts[k][i]) for k in ("upstream", "own", "mechanical") for i in (0, 1)]
            pairs = " ".join(f"{m}={n}" for m, n in sorted(by_month.items()))
            out.write("\t".join([path, *cells, pairs]) + "\n")
    print(f"{len(files)} files -> {out_file}", file=sys.stderr)


if __name__ == "__main__":
    main(sys.argv)
