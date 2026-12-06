#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Coffey Labs LLC
# SPDX-License-Identifier: AGPL-3.0-only
"""
Scan every version of every file in a revision's history for code licensed
only under upstream's commercial license.

    history-scan.py REV

Run it inside the repository. Every file version reachable from REV, deleted
ones included, is read once and searched for:

- an `SPDX-License-Identifier` whose only license is `LicenseRef-SEL`;
- an `SPDX-SnippetBegin` marker, which upstream uses to mark a passage under a
  different license.

LICENSES/ directories are skipped: they hold license texts, not code. It
prints the paths of any hits, then every license expression seen, with how
many file versions carry it. Exit 1 if any file version is licensed only
under `LicenseRef-SEL`.
"""
import collections
import re
import subprocess
import sys
import threading

SPDX = re.compile(rb"SPDX-License-Identifier:\s*([^\r\n*]+?)\s*(?:\*/|-->|$)", re.M)
SEL_ONLY = re.compile(r"\(?\s*LicenseRef-SEL\s*\)?")


def scan(rev):
    objects = subprocess.run(["git", "rev-list", "--objects", rev],
                             capture_output=True, text=True, check=True).stdout.splitlines()
    commits = int(subprocess.run(["git", "rev-list", "--count", rev],
                                 capture_output=True, text=True, check=True).stdout)
    paths = {}
    for line in objects:
        if " " in line:
            sha, path = line.split(" ", 1)
            if not path.startswith("LICENSES/") and "/LICENSES/" not in path:
                paths.setdefault(sha, path)
    kinds = subprocess.run(["git", "cat-file", "--batch-check=%(objectname) %(objecttype)"],
                           input="\n".join(paths), capture_output=True, text=True, check=True).stdout
    blobs = [l.split()[0] for l in kinds.splitlines() if l.endswith(" blob")]

    cat = subprocess.Popen(["git", "cat-file", "--batch"], stdin=subprocess.PIPE, stdout=subprocess.PIPE)

    def feed():
        # From a thread: writing every id before reading deadlocks once both pipes fill.
        cat.stdin.write(("\n".join(blobs) + "\n").encode())
        cat.stdin.close()

    threading.Thread(target=feed, daemon=True).start()
    licenses, sel_only, snippets = collections.Counter(), [], []
    for sha in blobs:
        size = int(cat.stdout.readline().split()[2])
        data = cat.stdout.read(size)
        cat.stdout.read(1)
        seen = {m.group(1).strip().decode(errors="replace") for m in SPDX.finditer(data)}
        licenses.update(seen)
        if any(SEL_ONLY.fullmatch(s) for s in seen):
            sel_only.append(paths[sha])
        if b"SPDX-SnippetBegin" in data:
            snippets.append(paths[sha])
    cat.wait()
    return commits, len(blobs), licenses, sel_only, snippets


def main(argv):
    if len(argv) != 2:
        sys.exit(__doc__)
    commits, versions, licenses, sel_only, snippets = scan(argv[1])
    print(f"{argv[1]}: {commits} commits, {versions} file versions")
    print(f"  licensed only under LicenseRef-SEL: {len(sel_only)}")
    for p in sorted(set(sel_only)):
        print(f"    {p}")
    print(f"  with an SPDX-SnippetBegin marker: {len(snippets)}")
    for p in sorted(set(snippets)):
        print(f"    {p}")
    print("  license expressions, by file versions:")
    for expr, n in licenses.most_common():
        print(f"    {n:7}  {expr}")
    return 1 if sel_only else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
