# SPDX-FileCopyrightText: 2026 Coffey Labs LLC
# SPDX-License-Identifier: AGPL-3.0-only
"""tools/fork/divergence/: each script against a small repository whose answer is known."""
import csv
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent / "divergence"
ENV = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.test",
       "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.test",
       "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}

# Long enough lines that blame -C recognizes them as moved (it wants 20+ characters).
UPSTREAM = """fn parse_the_first_header_value(input: &str) -> usize {
    input.split_whitespace().map(|word| word.len()).sum::<usize>()
}
fn count_every_recipient_in_the_envelope(list: &[String]) -> usize {
    list.iter().filter(|address| address.contains('@')).count()
}
"""


@unittest.skipUnless(shutil.which("git"), "needs git")
class Divergence(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.git("init", "-q")

    def tearDown(self):
        shutil.rmtree(self.dir)

    def git(self, *args):
        return subprocess.run(["git", "-c", "commit.gpgsign=false", *args], cwd=self.dir, env=ENV,
                              capture_output=True, text=True, check=True).stdout.strip()

    def write(self, name, text):
        Path(self.dir, name).write_text(text)

    def commit(self, message):
        self.git("add", "-A")
        self.git("commit", "-q", "-m", message)
        return self.git("rev-parse", "HEAD")

    def run_script(self, name, *args):
        return subprocess.run([sys.executable, "-I", str(HERE / name), *args], cwd=self.dir, env=ENV,
                              capture_output=True, text=True)

    def test_blame_split(self):
        self.write("a.rs", UPSTREAM)
        imported = self.commit("Import upstream, stripped")
        # Mechanical: a notice line on top, and an identifier renamed in one line.
        self.write("a.rs", "// Modified for the fork.\n" + UPSTREAM.replace("word.len()", "word.len() /* renamed */"))
        renamed = self.commit("Rename identifiers")
        # Own: move the second function into a new file and add one of our own.
        text = Path(self.dir, "a.rs").read_text()
        cut = text.index("fn count_every")
        self.write("a.rs", text[:cut])
        self.write("b.rs", text[cut:] + "fn a_function_the_fork_wrote_itself() -> bool { true }\n")
        self.commit("Move the recipient count, and add our own")
        Path(self.dir, "imports.txt").write_text(f"{imported}  # the import\n")
        Path(self.dir, "mech.txt").write_text(f"# mechanical\n{renamed}  # rename\n")
        out = Path(self.dir, "out.tsv")
        r = self.run_script("blame-split.py", "HEAD", "imports.txt", "mech.txt", str(out), r"\.txt$|\.tsv$")
        self.assertEqual(r.returncode, 0, r.stderr)
        with out.open() as f:
            rows = {row["path"]: row for row in csv.DictReader(f, delimiter="\t")}
        # a.rs: three upstream lines (the renamed one traced through), the notice mechanical.
        self.assertEqual((rows["a.rs"]["upstream"], rows["a.rs"]["own"], rows["a.rs"]["mechanical"]), ("3", "0", "1"))
        # b.rs: the moved function stays upstream's; only the new line is own.
        self.assertEqual((rows["b.rs"]["upstream"], rows["b.rs"]["own"], rows["b.rs"]["mechanical"]), ("3", "1", "0"))

        r = self.run_script("classify.py", str(out))
        self.assertEqual(r.returncode, 0, r.stderr)
        source = next(l for l in r.stdout.splitlines() if l.startswith("source"))
        self.assertEqual(source.split()[1:5], ["2", "6", "1", "1"])

    def test_blame_tests(self):
        self.write("t.rs", "#[test]\nfn upstream_test_of_the_parser() {}\n")
        imported = self.commit("Import upstream")
        self.write("t.rs", "#[test]\nfn upstream_test_of_the_parser() {}\n#[tokio::test]\nasync fn ours() {}\n")
        self.commit("Our test")
        Path(self.dir, "imports.txt").write_text(imported + "\n")
        Path(self.dir, "mech.txt").write_text("")
        r = self.run_script("blame-tests.py", "HEAD", "imports.txt", "mech.txt")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("all: upstream 1, own 1, mechanical 0", r.stdout)

    def test_history_scan_finds_a_deleted_file_and_a_snippet(self):
        self.write("sel.rs", "// SPDX-License-Identifier: LicenseRef-SEL\nfn x() {}\n")
        self.write("dual.rs", "/*\n * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL\n */\n// SPDX-SnippetBegin\n")
        Path(self.dir, "LICENSES").mkdir()
        self.write("LICENSES/LicenseRef-SEL.txt", "SPDX-License-Identifier: LicenseRef-SEL\n")
        self.commit("one")
        self.git("rm", "-q", "sel.rs")
        self.commit("two")
        r = self.run_script("history-scan.py", "HEAD")
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("licensed only under LicenseRef-SEL: 1\n    sel.rs", r.stdout)
        self.assertIn("SPDX-SnippetBegin marker: 1\n    dual.rs", r.stdout)
        self.assertNotIn("LICENSES/", r.stdout)

    def test_history_scan_clean(self):
        self.write("ok.rs", "// SPDX-License-Identifier: AGPL-3.0-only\n")
        self.commit("one")
        r = self.run_script("history-scan.py", "HEAD")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("1  AGPL-3.0-only", r.stdout)


if __name__ == "__main__":
    unittest.main()
