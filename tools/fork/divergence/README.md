# How far each piece has moved from upstream

These scripts produce the numbers on the provenance page of the
documentation ("Where the code comes from"). Anyone with the repositories
can run them and get the same numbers.

| Script | What it does |
| --- | --- |
| `blame-split.py` | Traces every line of a tree to the commit that last changed it, and counts each file's lines as upstream's, the fork's own or mechanical |
| `classify.py` | Sums that table by kind of file: hand-written source, tests, generated code, docs, other |
| `blame-tests.py` | Counts Rust test functions the same way, by their `#[test]` line |
| `history-scan.py` | Reads every version of every file in a revision's history and reports any licensed only under upstream's commercial license |

Each script's docstring says exactly what it counts. They need Python 3.12+
and git, and nothing else.

## The lists

`lists/` holds, for each repository that started from upstream's code, the
commits that brought that code in (`*-imports.txt`) and the commits that only
renamed, reformatted, added a notice or bumped a version
(`*-mechanical.txt`). Each line gives the commit, its date and its subject, so
every entry can be checked against the repository's history. The server's
files generated from its schema are in `lists/server-generated.txt`.

When a candidate or release adds a version commit, add it to that
repository's mechanical list before measuring.

## Measuring 27.1

Run each from a checkout of that repository, with `S` set to this directory.
Lockfiles are left out everywhere, and the server's vendored libraries are
counted on their own.

```bash
# inbuxa-server
python3 -I $S/blame-split.py v27.1-rc.53 $S/lists/server-imports.txt $S/lists/server-mechanical.txt server.tsv \
    '^vendor/|(^|/)(Cargo\.lock|package-lock\.json|yarn\.lock)$'
python3 -I $S/classify.py server.tsv --generated $S/lists/server-generated.txt
python3 -I $S/blame-tests.py v27.1-rc.53 $S/lists/server-imports.txt $S/lists/server-mechanical.txt '^vendor/'

# inbuxa-admin: shadcn/ui components are third-party, counted on neither side
python3 -I $S/blame-split.py v27.1-rc.27 $S/lists/admin-imports.txt $S/lists/admin-mechanical.txt admin.tsv \
    '(^|/)package-lock\.json$'
python3 -I $S/classify.py admin.tsv --third-party '^src/components/ui/'

# inbuxa-migrate
python3 -I $S/blame-split.py v27.1-rc.16 $S/lists/migrate-imports.txt $S/lists/migrate-mechanical.txt migrate.tsv \
    '(^|/)Cargo\.lock$'
python3 -I $S/classify.py migrate.tsv

# any repository
python3 -I $S/history-scan.py <tag>
```

The server takes a few minutes; the others take seconds.

## What it gave on 6 December 2026

| | Upstream's lines | **inbuxa**'s | **inbuxa**'s share |
| --- | --- | --- | --- |
| Server, hand-written source | 252,845 | 151,404 | 37.4% |
| Server, tests | 116,460 | 49,254 | 29.7% |
| Server, generated from the schema | 90,692 | 1,127 | 1.2% |
| Server, everything | 471,748 | 224,711 | 32.2% |
| Console, everything but shadcn/ui | 12,935 | 80,211 | 86.0% |
| inbuxa-migrate, everything | 96,875 | 30,587 | 24.0% |

Shares are of all three columns, mechanical lines included, so they read the
same whichever way the few mechanical lines fall. Server test functions: 969
**inbuxa**'s, 381 upstream's, 5 mechanical.

## Limits

- Blame credits a line to the last commit that changed it. A line the fork
  changed in any way beyond whitespace counts as the fork's, however small the
  change; a line the fork wrote that happens to match an upstream line stays
  upstream's only if blame finds it there.
- Code that was only moved or copied stays upstream's (`-M -C`), so these
  shares are lower than a plain diff against the last import gives.
- The Sieve playground is counted as **inbuxa**'s, but it is a port of the
  playground in Stalwart Labs' sieve-rs repository; the provenance page says so.
