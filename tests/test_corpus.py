# Copyright 2026 rattle-warden contributors
# SPDX-License-Identifier: Apache-2.0
"""Tests against a real checkout of anthropics/rattle. Set RATTLE_SRC to its root (the folder that holds
rattle/ and antt/); they are skipped otherwise. CI clones it."""

import os
import shutil
import tempfile
import unittest

from warden import rattle, review, source

ROOT = os.environ.get("RATTLE_SRC")
LANG = os.path.join(ROOT, "rattle") if ROOT else None


@unittest.skipUnless(ROOT and os.path.isdir(LANG or ""), "set RATTLE_SRC to a rattle checkout")
class Corpus(unittest.TestCase):
    def test_every_rt_file_reads(self):
        files = fns = 0
        warnings = []
        for d, dirs, names in os.walk(LANG):
            dirs[:] = [x for x in dirs if not x.startswith("bazel-")]
            for name in names:
                if name.endswith(".rt"):
                    path = os.path.join(d, name)
                    with open(path, encoding="utf-8", errors="replace") as f:
                        r = rattle.parse_rt(f.read(), path)
                    files += 1
                    fns += len(r["functions"])
                    warnings += r["warnings"]
        self.assertGreater(files, 1000)
        self.assertGreater(fns, files)
        # A few deliberately odd lexical tests (raw identifiers) may be unreadable; they must be reported, not hidden.
        self.assertLess(len(warnings), files // 500 + 5, warnings[:10])

    def test_every_build_file_reads(self):
        bad = []
        for d, dirs, names in os.walk(LANG):
            dirs[:] = [x for x in dirs if not x.startswith("bazel-")]
            if "BUILD.bazel" in names:
                path = os.path.join(d, "BUILD.bazel")
                with open(path, encoding="utf-8") as f:
                    bad += rattle.parse_build(f.read(), path)["warnings"]
        self.assertEqual(bad, [])

    def test_whole_tree_against_itself_is_clean(self):
        result = review.review(source.Folder(LANG), source.Folder(LANG))
        self.assertEqual(result["findings"], [])


@unittest.skipUnless(ROOT and os.path.isdir(os.path.join(ROOT or "", ".git")), "set RATTLE_SRC to a rattle git checkout")
class GitMatchesFolder(unittest.TestCase):
    def test_same_files_and_link_contents(self):
        git, folder = source.GitCommit(ROOT, "HEAD"), source.Folder(ROOT)
        gi, fi = git.files(), folder.files()
        # Compare paths under rattle/, which the CI's sparse checkout holds on disk.
        gi = {p for p in gi if p.startswith("rattle/")}
        fi = {p for p in fi if p.startswith("rattle/")}
        self.assertEqual(gi, fi)
        self.assertEqual(git.broken, {})
        links = sorted(p for p in git.links if p.startswith("rattle/"))
        self.assertGreater(len(links), 100)
        for p in links[::max(1, len(links) // 25)]:  # a spread of links, chains included
            self.assertEqual(git.read(p), folder.read(p), p)


@unittest.skipUnless(ROOT and os.path.isdir(LANG or ""), "set RATTLE_SRC to a rattle checkout")
class RealMutations(unittest.TestCase):
    """The README's own example: Vec::at, whose callers prove the index is in bounds."""

    CRATE = os.path.join("tests", "programs", "vec", "vec")

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.base = os.path.join(self.tmp, "base")
        self.head = os.path.join(self.tmp, "head")
        src = os.path.join(LANG, self.CRATE)
        shutil.copytree(src, self.base)
        shutil.copytree(src, self.head)
        self.lib = os.path.join(self.head, "src", "lib.rt")
        with open(self.lib, encoding="utf-8") as f:
            self.text = f.read()

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def mutate(self, old, new):
        self.assertIn(old, self.text)
        with open(self.lib, "w", encoding="utf-8") as f:
            f.write(self.text.replace(old, new, 1))
        return review.review(source.Folder(self.base), source.Folder(self.head))["findings"]

    def codes(self, findings):
        return {(f["level"], f["code"]) for f in findings}

    def test_dropping_the_bounds_precondition_is_read(self):
        found = self.mutate("    requires { index < length self.now }\n", "")
        self.assertIn(("read", "requires-removed"), self.codes(found))

    def test_dropping_the_postcondition_is_red(self):
        found = self.mutate("    ensures { specs.IsAt self.now index result.now }\n", "")
        self.assertIn(("red", "clause-removed"), self.codes(found))

    def test_emptying_the_postcondition_is_red(self):
        found = self.mutate("ensures { specs.IsAt self.now index result.now }", "ensures { ⊤ }")
        self.assertIn(("red", "clause-changed"), self.codes(found))

    def test_body_change_is_skip(self):
        found = self.mutate("unsafe { &*self.buffer.as_ptr().add(index) }", "unsafe { &*self.buffer.as_ptr().add(index + 0) }")
        self.assertEqual(self.codes(found), {("skip", "code")})


if __name__ == "__main__":
    unittest.main()
