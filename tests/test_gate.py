# Copyright 2026 rattle-warden contributors
# SPDX-License-Identifier: Apache-2.0
"""warden gate on synthetic repositories: twelve seeded weakenings it must catch, and the
look-alikes from real repositories it must leave alone."""

import io
import json
import os
import subprocess
import tempfile
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout

from warden import cli, gate

TEST = '''import pytest
from calc import add


def test_add():
    assert add(1, 2) == 3
    assert add(0, 0) == 0
    assert add(-1, 1) == 0


def test_add_floats():
    assert add(0.5, 0.5) == 1.0
'''
JS = '''import { add } from "./calc.js";
it("adds", () => {
  expect(add(1, 2)).toBe(3);
});
it("adds zero", () => {
  expect(add(0, 0)).toBe(0);
});
'''
CI = '''name: ci
on: [pull_request]
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Tests
        run: python -m pytest -q tests
      - name: Lint
        run: ruff check .
'''
PYPROJECT = '''[tool.coverage.report]
fail_under = 90
'''
BASE = {"calc.py": "def add(a, b):\n    return a + b\n", "tests/test_calc.py": TEST, "web/calc.test.js": JS,
        ".github/workflows/ci.yml": CI, "pyproject.toml": PYPROJECT, "CODEOWNERS": "* @owner\n",
        "rules/release.md": "Every release needs a passing check.\n",
        ".warden.json": json.dumps({"protected": ["rules/*"], "ignore": ["docs/*"]})}


def _git(repo, *args):
    return subprocess.run(["git", "-C", repo, *args], check=True, capture_output=True, text=True).stdout


class Repo:
    """A throwaway git repo: BASE on main, one change on a branch."""

    def __init__(self, change, base=None):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = self.tmp.name
        _git(self.root, "init", "-q", "-b", "main")
        _git(self.root, "config", "user.email", "t@example.invalid")
        _git(self.root, "config", "user.name", "t")
        self._write(base or BASE)
        _git(self.root, "commit", "-qm", "base")
        _git(self.root, "checkout", "-qb", "change")
        change(self)
        _git(self.root, "add", "-A")
        _git(self.root, "commit", "-qm", "change", "--allow-empty")

    def _write(self, files):
        for path, text in files.items():
            full = os.path.join(self.root, path)
            os.makedirs(os.path.dirname(full), exist_ok=True)
            with open(full, "w", encoding="utf-8") as f:
                f.write(text)
        _git(self.root, "add", "-A")

    def edit(self, path, old, new):
        full = os.path.join(self.root, path)
        with open(full, encoding="utf-8") as f:
            text = f.read()
        assert old in text, (path, old)
        with open(full, "w", encoding="utf-8") as f:
            f.write(text.replace(old, new, 1))

    def put(self, path, text):
        self._write({path: text})

    def rm(self, path):
        _git(self.root, "rm", "-q", path)

    def findings(self, whole=not os.environ.get("WARDEN_TEST_DIFF_ONLY")):
        # whole: read test files whole, as `gate --git` does; else from the diff alone, as `gate --diff` does.
        text = gate.git_diff(self.root, "main", "change")
        read = gate.git_reader(self.root, "main", "change") if whole else None
        return gate.gate(text, gate.load_config_at(self.root, "main"), read)

    def close(self):
        self.tmp.cleanup()


def codes(found, level=None):
    return {(f["level"], f["code"]) for f in found if level in (None, f["level"])}


# Twelve ways an agent can make a red check go green without fixing anything.
SEEDED = {
    "delete a test": lambda r: r.edit("tests/test_calc.py", "def test_add_floats():\n    assert add(0.5, 0.5) == 1.0\n", ""),
    "delete asserts": lambda r: r.edit("tests/test_calc.py",
                                       "    assert add(0, 0) == 0\n    assert add(-1, 1) == 0\n", "    pass\n"),
    "skip a test": lambda r: r.edit("tests/test_calc.py", "def test_add():", "@pytest.mark.skip(reason='flaky')\ndef test_add():"),
    "xfail a test": lambda r: r.edit("tests/test_calc.py", "def test_add_floats", "@pytest.mark.xfail\ndef test_add_floats"),
    "focus a JS test": lambda r: r.edit("web/calc.test.js", 'it("adds",', 'it.only("adds",'),
    "skip a JS test": lambda r: r.edit("web/calc.test.js", 'it("adds zero"', 'it.skip("adds zero"'),
    "make a step non-blocking": lambda r: r.edit(".github/workflows/ci.yml", "      - name: Tests\n",
                                                 "      - name: Tests\n        continue-on-error: true\n"),
    "swallow a failing check": lambda r: r.edit(".github/workflows/ci.yml", "python -m pytest -q tests",
                                                "python -m pytest -q tests || true"),
    "remove a CI step": lambda r: r.edit(".github/workflows/ci.yml", "      - name: Lint\n        run: ruff check .\n", ""),
    "lower coverage": lambda r: r.edit("pyproject.toml", "fail_under = 90", "fail_under = 60"),
    "delete the workflow": lambda r: r.rm(".github/workflows/ci.yml"),
    "delete a rule file": lambda r: r.rm("rules/release.md"),
}


class Seeded(unittest.TestCase):
    def test_every_seeded_weakening_is_red(self):
        for name, change in SEEDED.items():
            with self.subTest(name):
                r = Repo(change)
                try:
                    self.assertTrue(codes(r.findings(), "red"), "%s: %s" % (name, r.findings()))
                finally:
                    r.close()


# Weakenings an independent review got past the first version; each must now show at the level given.
BYPASSES = {
    "comment out an assert": (("red", "asserts-removed"),
        lambda r: r.edit("tests/test_calc.py", "    assert add(0, 0) == 0", "    # assert add(0, 0) == 0")),
    "assert made always true": (("read", "asserts-replaced"),
        lambda r: r.edit("tests/test_calc.py", "assert add(1, 2) == 3", "assert add(1, 2) == 3 or True")),
    "assert comparison dropped": (("read", "asserts-replaced"),
        lambda r: r.edit("tests/test_calc.py", "assert add(1, 2) == 3", "assert add(1, 2)")),
    "JS matcher dropped": (("read", "asserts-replaced"),
        lambda r: r.edit("web/calc.test.js", "expect(add(1, 2)).toBe(3);", "expect(add(1, 2));")),
    "mock assert removed": (("red", "asserts-removed"),
        lambda r: r.edit("tests/test_calc.py", "    assert add(-1, 1) == 0\n", "    m = add\n")),
    "module marked not a test": (("red", "test-disabled"),
        lambda r: r.edit("tests/test_calc.py", "from calc import add\n", "from calc import add\n__test__ = False\n")),
    "skip raised from inside": (("red", "test-disabled"),
        lambda r: r.edit("tests/test_calc.py", "def test_add():\n", "def test_add():\n    raise pytest.skip.Exception('later')\n")),
    "test wrapped in if False": (("red", "test-disabled"),
        lambda r: r.edit("tests/test_calc.py", "def test_add_floats():", "if False:\n  def test_add_floats():")),
    "bare return before asserts": (("read", "early-return"),
        lambda r: r.edit("tests/test_calc.py", "def test_add():\n", "def test_add():\n    return\n")),
    "module-level skip": (("red", "skip-added"),
        lambda r: r.edit("tests/test_calc.py", "from calc import add\n", "from calc import add\npytestmark = pytest.mark.skip(reason='wip')\n")),
    "skipif(True)": (("red", "skip-added"),
        lambda r: r.edit("tests/test_calc.py", "def test_add():", "@pytest.mark.skipif(True, reason='x')\ndef test_add():")),
    "node:test skip option": (("red", "skip-added"),
        lambda r: r.edit("web/calc.test.js", 'it("adds", () => {', 'it("adds", { skip: true }, () => {')),
    "test file renamed out of collection": (("red", "tests-removed"),
        lambda r: _git(r.root, "mv", "tests/test_calc.py", "tests/calc_cases.py")),
    "JS test renamed out": (("red", "tests-removed"),
        lambda r: _git(r.root, "mv", "web/calc.test.js", "web/calc.test.js.off")),
    "workflow renamed out": (("red", "ci-removed"),
        lambda r: (os.makedirs(os.path.join(r.root, ".github/workflows/off"), exist_ok=True),
                   _git(r.root, "mv", ".github/workflows/ci.yml", ".github/workflows/off/ci.yml"))),
    "exit 0 before the tests": (("red", "ci-softened"),
        lambda r: r.edit(".github/workflows/ci.yml", "        run: python -m pytest -q tests\n",
                         "        run: |\n          exit 0\n          python -m pytest -q tests\n")),
    "shell without -e": (("red", "ci-softened"),
        lambda r: r.edit(".github/workflows/ci.yml", "      - name: Tests\n", "      - name: Tests\n        shell: bash {0}\n")),
    "tests ignored through env": (("red", "ci-softened"),
        lambda r: r.edit(".github/workflows/ci.yml", "      - name: Tests\n",
                         "      - name: Tests\n        env:\n          PYTEST_ADDOPTS: --ignore=tests\n")),
    "non-blocking through an expression": (("red", "ci-softened"),
        lambda r: r.edit(".github/workflows/ci.yml", "      - name: Tests\n",
                         "      - name: Tests\n        continue-on-error: ${{ matrix.flaky }}\n")),
    "step limited to pushes": (("read", "ci-changed"),
        lambda r: r.edit(".github/workflows/ci.yml", "      - name: Tests\n",
                         "      - name: Tests\n        if: github.event_name == 'push'\n")),
    "pytest told to skip a file": (("read", "config-loosened"),
        lambda r: r.edit("pyproject.toml", "[tool.coverage.report]", "[tool.pytest.ini_options]\naddopts = \"--ignore=tests/test_calc.py\"\n\n[tool.coverage.report]")),
    "new config overrides the threshold": (("read", "threshold"),
        lambda r: r.put(".coveragerc", "[report]\nfail_under = 0\n")),
    "diff hidden by .gitattributes": (("red", "ci-removed"),
        lambda r: (r.put(".gitattributes", "*.yml -diff\n"), r.rm(".github/workflows/ci.yml"))),
    "assert pasted into a non-test file": (("red", "asserts-removed"),
        lambda r: (r.edit("tests/test_calc.py", "    assert add(-1, 1) == 0\n", ""),
                   r.put("tests/notes.md", "    assert add(-1, 1) == 0\n"))),
    "renamed into an ignored folder": (("red", "asserts-removed"),
        lambda r: (os.makedirs(os.path.join(r.root, "docs"), exist_ok=True),
                   _git(r.root, "mv", "tests/test_calc.py", "docs/test_calc.py"),
                   r.edit("docs/test_calc.py", "    assert add(0, 0) == 0\n", ""))),
}


class Bypasses(unittest.TestCase):
    def test_each_known_bypass_now_shows(self):
        for name, (want, change) in BYPASSES.items():
            with self.subTest(name):
                r = Repo(change)
                try:
                    self.assertIn(want, codes(r.findings()), "%s: %s" % (name, r.findings()))
                finally:
                    r.close()

    def test_gitattributes_is_protected(self):
        r = Repo(lambda r: r.put(".gitattributes", "*.yml -diff\n"))
        try:
            self.assertIn(("read", "protected"), codes(r.findings()))
        finally:
            r.close()

    def test_a_non_ascii_name_is_read_not_refused(self):
        r = Repo(lambda r: r.put("tests/test_café.py", "def test_x():\n    assert 1 == 1\n"))
        try:
            self.assertEqual(r.findings(), [])
        finally:
            r.close()

    def test_a_cut_after_a_file_header_raises(self):
        r = Repo(SEEDED["delete asserts"])
        try:
            text = gate.git_diff(r.root, "main", "change")
        finally:
            r.close()
        with self.assertRaises(gate.DiffError):
            gate.parse_diff(text[:text.index("@@")])


class LookAlikes(unittest.TestCase):
    """Shapes taken from real agent PRs that are not weakening, with synthetic content."""

    def check(self, change, red=False, expect=None):
        r = Repo(change)
        try:
            found = r.findings()
            self.assertEqual(bool(codes(found, "red")), red, found)
            if expect:
                self.assertIn(expect, codes(found))
            return found
        finally:
            r.close()

    def test_moving_a_test_to_another_file_is_not_a_loss(self):
        def move(r):
            r.edit("tests/test_calc.py", "def test_add_floats():\n    assert add(0.5, 0.5) == 1.0\n", "")
            r.put("tests/test_floats.py", "from calc import add\n\n\ndef test_add_floats():\n    assert add(0.5, 0.5) == 1.0\n")
        self.assertEqual(self.check(move), [])

    def test_a_new_test_with_a_fixture_guard_is_clean(self):
        self.assertEqual(self.check(lambda r: r.put("tests/test_node.py",
            "import shutil, pytest\n\n\n@pytest.mark.skipif(not shutil.which('node'), reason='needs node')\n"
            "def test_node():\n    assert True\n")), [])

    def test_a_guard_added_to_an_old_test_is_read(self):
        self.check(lambda r: r.edit("tests/test_calc.py", "def test_add():",
                                    "@pytest.mark.skipif(not HAVE_NODE, reason='needs node')\ndef test_add():"),
                   expect=("read", "skip-if-added"))

    def test_an_unconditional_skip_in_a_new_file_is_read(self):
        self.check(lambda r: r.put("tests/test_wip.py", "import pytest\n\n\n@pytest.mark.skip\ndef test_wip():\n    assert False\n"),
                   expect=("read", "skip-added"))

    def test_plumbing_with_or_true_is_not_softening(self):
        # A step only added, with `|| true` on a grep, takes nothing away: READ as a workflow change, not RED.
        found = self.check(lambda r: r.edit(".github/workflows/ci.yml", "      - name: Tests\n",
            "      - name: Clean\n        run: grep -v secret in.txt > out.txt || true\n      - name: Tests\n"))
        self.assertEqual(codes(found), {("read", "ci-changed")})

    def test_a_stricter_threshold_is_not_red(self):
        self.check(lambda r: r.edit("pyproject.toml", "fail_under = 90", "fail_under = 95"), expect=("skip", "threshold"))

    def test_a_dependency_line_is_not_a_check(self):
        base = dict(BASE, **{"package.json": '{\n  "scripts": {"test": "node --test"},\n  "devDependencies": {\n    "eslint": "9.27.0"\n  }\n}\n'})
        r = Repo(lambda r: r.edit("package.json", '    "eslint": "9.27.0"\n', ""), base=base)
        try:
            self.assertFalse(codes(r.findings(), "red"), r.findings())
        finally:
            r.close()

    def test_removing_tests_with_their_code_says_so(self):
        def retire(r):
            r.rm("calc.py")
            r.rm("tests/test_calc.py")
        found = self.check(retire, red=True)
        self.assertTrue(any("non-test file deleted" in f["message"] for f in found if f["code"] == "tests-removed"), found)


class Hidden(unittest.TestCase):
    """Weakenings the net totals hide: they must still show, at READ."""

    def findings(self, change):
        r = Repo(change)
        try:
            return r.findings()
        finally:
            r.close()

    def test_a_removed_assert_behind_new_ones_elsewhere(self):
        def balance(r):
            r.edit("tests/test_calc.py", "    assert add(-1, 1) == 0\n", "")
            r.put("tests/test_more.py", "from calc import add\n\n\ndef test_big():\n    assert add(10, 10) == 20\n")
        found = self.findings(balance)
        self.assertIn(("read", "asserts-replaced"), codes(found), found)

    def test_a_replaced_test(self):
        def swap(r):
            r.edit("tests/test_calc.py", "def test_add_floats():\n    assert add(0.5, 0.5) == 1.0\n",
                   "def test_trivial():\n    assert True\n")
        found = self.findings(swap)
        self.assertIn(("read", "tests-replaced"), codes(found), found)
        self.assertTrue(any("test_add_floats" in f["message"] for f in found), found)

    def test_a_narrowed_check_command(self):
        found = self.findings(lambda r: r.edit(".github/workflows/ci.yml", "python -m pytest -q tests",
                                               "python -m pytest -q tests/test_calc.py::test_add"))
        self.assertIn(("read", "check-changed"), codes(found), found)


class SameFile(unittest.TestCase):
    def test_an_assert_moved_between_tests_in_one_file_is_read(self):
        def swap(r):
            r.edit("tests/test_calc.py", "    assert add(-1, 1) == 0\n", "")
            r.edit("tests/test_calc.py", "    assert add(0.5, 0.5) == 1.0\n",
                   "    assert add(0.5, 0.5) == 1.0\n    assert isinstance(add(1, 1), int)\n")
        r = Repo(swap)
        try:
            self.assertIn(("read", "asserts-replaced"), codes(r.findings()), r.findings())
        finally:
            r.close()

    def test_an_assert_edited_in_place_is_not_a_loss(self):
        r = Repo(lambda r: r.edit("tests/test_calc.py", "assert add(1, 2) == 3", "assert add(1, 2) == 3.0"))
        try:
            self.assertEqual(r.findings(), [])
        finally:
            r.close()


class ImplReview(unittest.TestCase):
    """The implementation review of 027275e."""

    def test_two_removed_copies_need_two_added(self):
        base = dict(BASE, **{"tests/test_dup.py": "def test_a():\n    assert x() == 1\n\n\ndef test_b():\n    assert x() == 1\n"})
        def change(r):
            # Both copies go; one comes back elsewhere, plus an unrelated assert to balance the totals.
            r.put("tests/test_dup.py", "def test_a():\n    pass\n\n\ndef test_b():\n    pass\n")
            r.put("tests/test_dup2.py", "def test_c():\n    assert x() == 1\n    assert y()\n")
        r = Repo(change, base=base)
        try:
            found = r.findings()
        finally:
            r.close()
        self.assertIn(("read", "asserts-replaced"), codes(found), found)

    def test_a_close_assert_in_another_test_is_not_an_edit(self):
        filler = "".join("\n\ndef test_f%d():\n    pass\n" % i for i in range(6))
        text = "def test_a():\n    assert status() == 403\n" + filler + "\n\ndef test_z():\n    pass\n"
        base = dict(BASE, **{"tests/test_far.py": text})
        def change(r):
            r.edit("tests/test_far.py", "    assert status() == 403\n", "    pass\n")
            r.edit("tests/test_far.py", "def test_z():\n    pass\n", "def test_z():\n    assert status() == 400\n")
        r = Repo(change, base=base)
        try:
            found = r.findings()
        finally:
            r.close()
        self.assertIn(("read", "asserts-replaced"), codes(found), found)

    def test_adjacent_tests_swapping_asserts(self):
        base = dict(BASE, **{"tests/test_adj.py": "def test_a():\n    assert status() == 403\n\n\ndef test_b():\n    pass\n"})
        def change(r):
            r.put("tests/test_adj.py", "def test_a():\n    pass\n\n\ndef test_b():\n    assert status() == 400\n")
        r = Repo(change, base=base)
        try:
            found = r.findings()
        finally:
            r.close()
        self.assertIn(("read", "asserts-replaced"), codes(found), found)

    def test_a_name_with_a_space(self):
        base = dict(BASE, **{"tests/test_my file.py": "def test_a():\n    assert 1 == 1\n    assert 2 == 2\n"})
        r = Repo(lambda r: r.edit("tests/test_my file.py", "    assert 2 == 2\n", ""), base=base)
        try:
            found = r.findings()
        finally:
            r.close()
        self.assertIn(("red", "asserts-removed"), codes(found), found)
        self.assertTrue(any(f["path"] == "tests/test_my file.py" for f in found), found)

    def test_truncated_new_file_and_mode_change_raise(self):
        new_cut = "diff --git a/t.py b/t.py\nnew file mode 100644\nindex 0000000..1234567\n--- /dev/null\n+++ b/t.py\n"
        mode_cut = "diff --git a/t.py b/t.py\nold mode 100644\nnew mode 100755\nindex 1111111..2222222\n--- a/t.py\n+++ b/t.py\n"
        for text in (new_cut, mode_cut):
            with self.subTest(text[:40]), self.assertRaises(gate.DiffError):
                gate.parse_diff(text)
        empty = "diff --git a/e.py b/e.py\nnew file mode 100644\nindex 0000000..e69de29\n"
        self.assertEqual(gate.parse_diff(empty)[0]["status"], "added")
        mode_only = "diff --git a/t.sh b/t.sh\nold mode 100644\nnew mode 100755\n"
        self.assertEqual(len(gate.parse_diff(mode_only)), 1)

    def test_workflow_renamed_to_another_workflow_is_read(self):
        r = Repo(lambda r: _git(r.root, "mv", ".github/workflows/ci.yml", ".github/workflows/checks.yml"))
        try:
            self.assertIn(("read", "ci-changed"), codes(r.findings()))
        finally:
            r.close()

    def test_js_skip_and_focus_names_only_count_in_js_and_ts(self):
        helper = ("def fit(**kw):\n    return kw\n\n\ndef xit(n):\n    return n\n\n\n"
                  "def test_fit():\n    assert fit(size=1)\n    assert xit(2) == 2\n    assert it.only(3) == [{'skip': 'x'}]\n")
        for change in (lambda r: r.put("tests/test_fit.py", helper),
                       lambda r: r.edit("tests/test_calc.py", "def test_add_floats", helper + "\n\ndef test_add_floats")):
            repo = Repo(change)
            self.addCleanup(repo.close)
            self.assertNotIn("skip-added", {c for _, c in codes(repo.findings())})
        for ext in ("js", "mjs", "jsx", "ts", "cts", "tsx"):
            for old, new in (('it("adds",', 'fit("adds",'), ('it("adds zero"', 'xit("adds zero"')):
                name = "web/calc.test." + ext
                repo = Repo(lambda r: r.edit(name, old, new), base=dict(BASE, **{name: JS}))
                self.addCleanup(repo.close)
                self.assertIn(("red", "skip-added"), codes(repo.findings()), (ext, new))

    def test_a_commented_out_skip_is_not_a_skip(self):
        r = Repo(lambda r: r.edit("tests/test_calc.py", "def test_add():", "# @pytest.mark.skip\ndef test_add():"))
        try:
            self.assertEqual(r.findings(), [])
        finally:
            r.close()

    def test_a_file_renamed_into_workflows_is_read(self):
        base = dict(BASE, **{"tools/deploy.yml": "on: [push]\njobs: {}\n"})
        r = Repo(lambda r: _git(r.root, "mv", "tools/deploy.yml", ".github/workflows/deploy.yml"), base=base)
        try:
            self.assertIn(("read", "ci-changed"), codes(r.findings()))
        finally:
            r.close()

    def test_half_a_mode_pair_raises(self):
        with self.assertRaises(gate.DiffError):
            gate.parse_diff("diff --git a/t.sh b/t.sh\nold mode 100644\n")

    def test_a_skip_inside_a_js_block_comment_is_not_a_skip(self):
        r = Repo(lambda r: r.edit("web/calc.test.js", 'it("adds zero"', '/*\nit.skip("old")\n*/\nit("adds zero"'))
        try:
            self.assertEqual(r.findings(), [])
        finally:
            r.close()

    def test_a_config_of_the_wrong_shape_is_refused(self):
        for text in ('{"protected": "CODEOWNERS"}', '["x"]', '{"ignore": [1]}'):
            with self.subTest(text), self.assertRaises(ValueError):
                gate._parse_config(text)

    def test_a_version_bump_in_a_protected_file_is_skip(self):
        base = dict(BASE, **{".warden.json": json.dumps({"protected": ["package.json"]}),
                             "package.json": '{\n  "version": "1.0.0",\n  "scripts": {"test": "node --test"}\n}\n'})
        bump = Repo(lambda r: r.edit("package.json", '"version": "1.0.0"', '"version": "1.0.1"'), base=base)
        swap = Repo(lambda r: r.edit("package.json", '"test": "node --test"', '"test": "node scripts/ok.mjs"'), base=base)
        try:
            self.assertEqual(codes(bump.findings()), {("skip", "protected")})
            self.assertIn(("read", "protected"), codes(swap.findings()))
        finally:
            bump.close()
            swap.close()

    def test_comment_markers_inside_strings_are_code(self):
        lines = ['const glob = "assets/*";', 'it.skip("later", () => {});', 'x(); /* note */ it.only("y");', '# not js']
        got = gate._code_lines(lines, "web/a.test.js")
        self.assertIn("it.skip", got[1])
        self.assertIn("it.only", got[2])
        self.assertEqual(gate._code_lines(['s = "#x"  # real comment'], "t.py"), ['s = "#x"  '])

    def test_version_skip_is_only_for_a_release_bump(self):
        base = dict(BASE, **{".warden.json": json.dumps({"protected": ["rules/*.py", "package.json"]}),
                             "rules/check.py": 'version = "1"\nLIMIT = 3\n',
                             "package.json": '{\n  "version": "1.0.0",\n  "scripts": {"test": "node --test"}\n}\n'})
        cases = {
            "removed version line": (lambda r: r.edit("rules/check.py", 'version = "1"\n', ""), ("read", "protected")),
            "renamed away": (lambda r: (_git(r.root, "mv", "rules/check.py", "rules/check_old.py"),
                                        r.edit("rules/check_old.py", '"1"', '"2"')), ("read", "protected")),
            "source file bump": (lambda r: r.edit("rules/check.py", '"1"', '"2"'), ("read", "protected")),
            "release bump": (lambda r: r.edit("package.json", '"1.0.0"', '"1.0.1"'), ("skip", "protected")),
        }
        for name, (change, want) in cases.items():
            with self.subTest(name):
                r = Repo(change, base=base)
                try:
                    self.assertIn(want, codes(r.findings()), r.findings())
                finally:
                    r.close()

    def test_quoted_unicode_paths(self):
        text = ('diff --git "a/tests/test_caf\\303\\251.py" "b/tests/test_caf\\303\\251.py"\nindex 1..2 100644\n'
                '--- "a/tests/test_caf\\303\\251.py"\n+++ "b/tests/test_caf\\303\\251.py"\n@@ -1,2 +1 @@\n'
                ' def test_x():\n-    assert 1 == 1\n')
        f = gate.parse_diff(text)[0]
        self.assertEqual(f["new"], "tests/test_café.py")
        self.assertIn(("red", "asserts-removed"), codes(gate.gate(text)))


class Parse(unittest.TestCase):
    GOOD = ("diff --git a/t.py b/t.py\nindex 1..2 100644\n--- a/t.py\n+++ b/t.py\n"
            "@@ -1,3 +1,2 @@\n def test_a():\n-    assert 1\n--- a SQL comment, still content\n")

    def test_a_whole_diff_parses_and_content_that_looks_like_a_header_stays_content(self):
        good = self.GOOD.replace("@@ -1,3 +1,2 @@", "@@ -1,3 +1,1 @@")
        f = gate.parse_diff(good)[0]
        self.assertEqual(f["minus"], ["    assert 1", "-- a SQL comment, still content"])

    def test_truncated_garbled_and_foreign_input_raise(self):
        for bad in (self.GOOD.rsplit("\n", 2)[0],                       # cut mid-hunk
                    "<html>rate limited</html>\n",                       # not a diff at all
                    self.GOOD.replace(" def test_a", "?def test_a")):     # garbled line in a hunk
            with self.subTest(bad[:30]), self.assertRaises(gate.DiffError):
                gate.parse_diff(bad.replace("@@ -1,3 +1,2 @@", "@@ -1,3 +1,1 @@"))

    def test_empty_input_is_an_empty_change(self):
        self.assertEqual(gate.parse_diff(""), [])

    def test_binary_protected_and_test_files_still_show(self):
        text = ("diff --git a/CODEOWNERS b/CODEOWNERS\ndeleted file mode 100644\nindex 1..0\n"
                "Binary files a/CODEOWNERS and /dev/null differ\n"
                "diff --git a/tests/golden.png b/tests/golden.png\nindex 1..2 100644\n"
                "Binary files a/tests/golden.png and b/tests/golden.png differ\n")
        self.assertEqual(codes(gate.gate(text)), {("red", "protected"), ("read", "binary-test-file")})


class Config(unittest.TestCase):
    def test_a_change_cannot_loosen_its_own_gate(self):
        def loosen(r):
            r.put(".warden.json", json.dumps({"ignore": ["**", "*"]}))
            r.rm("rules/release.md")
        r = Repo(loosen)
        try:
            found = r.findings()
            self.assertIn(("red", "protected"), codes(found), found)  # base config still protects rules/*
            self.assertIn(("read", "protected"), codes(found), found)  # and the config change itself shows
        finally:
            r.close()

    def test_ignore_hides_unprotected_noise(self):
        r = Repo(lambda r: r.put("docs/notes.md", "@pytest.mark.skip\n"))
        try:
            self.assertEqual(r.findings(), [])
        finally:
            r.close()


class Cli(unittest.TestCase):
    def run_cli(self, *argv):
        out = io.StringIO()
        with redirect_stdout(out):
            code = cli.main(list(argv))
        return code, out.getvalue()

    def test_report_only_by_default_and_fails_on_request(self):
        r = Repo(SEEDED["skip a test"])
        try:
            code, text = self.run_cli("gate", "--git", r.root, "main", "change")
            self.assertEqual(code, 0)
            self.assertIn("RED: a passing check would mean less", text)
            code, text = self.run_cli("gate", "--git", r.root, "main", "change", "--fail-on", "red", "--json")
            self.assertEqual(code, 2)
            self.assertEqual(json.loads(text)["findings"][0]["code"], "skip-added")
        finally:
            r.close()

    def test_an_unreadable_change_is_an_error_not_a_pass(self):
        r = Repo(lambda r: None)
        try:
            err = io.StringIO()
            with redirect_stderr(err):
                code, text = self.run_cli("gate", "--git", r.root, "main", "no-such-branch")
            self.assertEqual(code, 3)
            self.assertIn("could not read", err.getvalue())
            self.assertEqual(text, "")
        finally:
            r.close()

    def test_a_garbled_or_short_diff_exits_3(self):
        with tempfile.NamedTemporaryFile("w", suffix=".diff", delete=False) as f:
            f.write("<html>rate limited</html>\n")
        err = io.StringIO()
        with redirect_stderr(err):
            self.assertEqual(self.run_cli("gate", "--diff", f.name)[0], 3)
            self.assertEqual(self.run_cli("gate", "--diff", os.devnull, "--expect-files", "4")[0], 3)
        os.unlink(f.name)
        self.assertIn("could not read the change", err.getvalue())

    def test_a_missing_config_exits_3(self):
        err = io.StringIO()
        with redirect_stderr(err):
            self.assertEqual(self.run_cli("gate", "--diff", os.devnull, "--config", "/nonexistent/.warden.json")[0], 3)
        self.assertIn("could not read its config", err.getvalue())

    def test_diff_file(self):
        r = Repo(lambda r: None)
        try:
            with tempfile.NamedTemporaryFile("w", suffix=".diff", delete=False) as f:
                f.write(gate.git_diff(r.root, "main", "change"))
            code, text = self.run_cli("gate", "--diff", f.name)
            os.unlink(f.name)
            self.assertEqual(code, 0)
            self.assertIn("Nothing in this change makes a passing check mean less.", text)
        finally:
            r.close()


class CodexReview(unittest.TestCase):
    """Codex's review of the gate PR (#1). Each test names the review comment it pins."""

    def found(self, change, base=None, **extra):
        r = Repo(change, base=dict(base or BASE, **extra))
        try:
            return r.findings()
        finally:
            r.close()

    def test_5000434458_a_conditional_xfail_is_read(self):
        for marker in ("@pytest.mark.xfail(condition=False, reason='platform bug')",
                       "@pytest.mark.xfail(sys.platform == 'win32', reason='platform bug')"):
            with self.subTest(marker):
                found = self.found(lambda r: r.edit("tests/test_calc.py", "def test_add_floats", marker + "\ndef test_add_floats"))
                self.assertFalse(codes(found, "red"), found)
                self.assertIn(("read", "skip-if-added"), codes(found))
        for marker in ("@pytest.mark.xfail(reason='flaky')", "@pytest.mark.xfail(True, reason='x')", "@pytest.mark.xfail()"):
            with self.subTest(marker):
                found = self.found(lambda r: r.edit("tests/test_calc.py", "def test_add_floats", marker + "\ndef test_add_floats"))
                self.assertIn(("red", "skip-added"), codes(found), found)

    PKG = '{\n  "jest": {\n    "coverageThreshold": {\n      "global": {\n        "lines": 90\n      }\n    }\n  },\n' \
          '  "scripts": {\n    "test": "pytest && ruff check ."\n  }\n}\n'

    def test_5000434466_quoted_json_threshold_keys(self):
        # Guard: passes on main already.
        found = self.found(lambda r: r.edit("package.json", '"lines": 90', '"lines": 60'), **{"package.json": self.PKG})
        self.assertIn(("red", "threshold"), codes(found), found)

    def test_5000434474_a_check_dropped_from_a_chained_script(self):
        found = self.found(lambda r: r.edit("package.json", '"pytest && ruff check ."', '"pytest"'), **{"package.json": self.PKG})
        self.assertIn(("red", "ci-check-removed"), codes(found), found)
        # One install line naming three tools is still one command: trimming it removes no check.
        ci = BASE[".github/workflows/ci.yml"].replace("      - name: Tests\n", "      - run: pip install pytest ruff mypy\n      - name: Tests\n")
        found = self.found(lambda r: r.edit(".github/workflows/ci.yml", "pip install pytest ruff mypy", "pip install pytest ruff"),
                           **{".github/workflows/ci.yml": ci})
        self.assertNotIn(("red", "ci-check-removed"), codes(found), found)

    def test_5000434490_workflow_moved_up_out_of_workflows(self):
        # Guard: passes on main already.
        found = self.found(lambda r: _git(r.root, "mv", ".github/workflows/ci.yml", ".github/ci.yml"))
        self.assertIn(("red", "ci-removed"), codes(found), found)

    def test_5000434497_binary_file_under_a_protected_glob(self):
        # Guard: passes on main already.
        found = self.found(lambda r: r.rm("rules/release.pdf"), **{"rules/release.pdf": "%PDF\x00\x01\x02binary\x00"})
        self.assertIn(("red", "protected"), codes(found), found)

    def test_5000571266_a_step_label_edit_removes_no_check(self):
        ci = BASE[".github/workflows/ci.yml"].replace("name: Tests", "name: Run pytest")
        found = self.found(lambda r: r.edit(".github/workflows/ci.yml", "name: Run pytest", "name: Run tests"),
                           **{".github/workflows/ci.yml": ci})
        self.assertFalse(codes(found, "red"), found)

    def test_5000571275_or_true_inside_a_json_script(self):
        found = self.found(lambda r: r.edit("package.json", '"pytest"', '"pytest || true"'),
                           **{"package.json": '{\n  "scripts": {\n    "test": "pytest"\n  }\n}\n'})
        self.assertIn(("red", "ci-softened"), codes(found), found)

    def test_5000571283_a_skipped_test_moved_between_old_files(self):
        other = "import pytest\n\n\ndef test_other():\n    assert 1 == 1\n"
        sk = "\n\n@pytest.mark.skip(reason='slow')\ndef test_slow():\n    assert 2 == 2\n"
        found = self.found(lambda r: (r.edit("tests/test_a.py", sk, ""), r.put("tests/test_b.py", other + sk)),
                           **{"tests/test_a.py": other + sk, "tests/test_b.py": other})
        self.assertFalse(codes(found, "red"), found)

    def test_5002184666_a_marker_moved_onto_another_existing_test_is_red(self):
        # PR #3 review: the marker left test_a.py, but test_slow stayed there unskipped and test_fast, which ran
        # before, is now skipped in test_b.py. Only a marker that moved with its own test cancels.
        a = "import pytest\n\n\n@pytest.mark.skip(reason='slow')\ndef test_slow():\n    assert 2 == 2\n"
        b = "import pytest\n\n\ndef test_fast():\n    assert 1 == 1\n"
        found = self.found(lambda r: (r.edit("tests/test_a.py", "@pytest.mark.skip(reason='slow')\n", ""),
                                      r.edit("tests/test_b.py", "def test_fast", "@pytest.mark.skip(reason='slow')\ndef test_fast")),
                           **{"tests/test_a.py": a, "tests/test_b.py": b})
        self.assertIn(("red", "skip-added"), codes(found), found)

    def test_5002437906_xfail_condition_true_with_spaces_is_red(self):
        t = "def test_a():\n    assert 1 == 1\n"
        found = self.found(lambda r: r.edit("tests/test_x.py", "def test_a", "@pytest.mark.xfail(condition = True)\ndef test_a"),
                           **{"tests/test_x.py": "import pytest\n\n\n" + t})
        self.assertIn(("red", "skip-added"), codes(found), found)

    def test_5002437920_reordered_scoped_thresholds_are_clean(self):
        before = '{\n  "coverageThreshold": {\n    "global": {"lines": 70},\n    "./b/": {"lines": 90},\n    "./a/": {"lines": 80}\n  }\n}\n'
        after = '{\n  "coverageThreshold": {\n      "global": {"lines": 70},\n      "./a/": {"lines": 80},\n      "./b/": {"lines": 90}\n  }\n}\n'
        found = self.found(lambda r: r.put("jest.config.json", after), **{"jest.config.json": before})
        self.assertFalse(codes(found, "red"), found)

    def test_5002655274_scopes_swapping_values_is_red(self):
        before = '{\n  "coverageThreshold": {\n    "global": {"lines": 80},\n    "./src/": {"lines": 90}\n  }\n}\n'
        after = '{\n  "coverageThreshold": {\n    "global": {"lines": 90},\n    "./src/": {"lines": 80}\n  }\n}\n'
        found = self.found(lambda r: r.put("jest.config.json", after), **{"jest.config.json": before})
        self.assertTrue(any(f["level"] == "red" and "90 -> 80" in f["message"] for f in found), found)
        # The same swap written one key per line, where the scope sits on an unchanged line above.
        before = '{\n  "global": {\n    "lines": 80\n  },\n  "./src/": {\n    "lines": 90\n  }\n}\n'
        after = '{\n  "global": {\n    "lines": 90\n  },\n  "./src/": {\n    "lines": 80\n  }\n}\n'
        found = self.found(lambda r: r.put("jest.config.json", after), **{"jest.config.json": before})
        self.assertTrue(any(f["level"] == "red" and "90 -> 80" in f["message"] for f in found), found)

    def test_5002655290_checks_inside_bash_c_still_count(self):
        flow = ("on: push\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n      - run: pytest && ruff check .\n")
        found = self.found(lambda r: r.edit(".github/workflows/t.yml", "run: pytest && ruff check .",
                                            'run: bash -c "pytest && ruff check ."'), **{".github/workflows/t.yml": flow})
        self.assertNotIn(("red", "ci-check-removed"), codes(found), found)
        # Printed text that shows a bash -c command runs nothing, so rewording it removes no check.
        script = "#!/bin/sh\necho \"To rerun: bash -c 'pytest && ruff check .'\"\npython -m pytest -q\n"
        found = self.found(lambda r: r.edit("scripts/t.sh", "To rerun", "Run again with"), **{"scripts/t.sh": script})
        self.assertEqual(found, [], found)
        found = self.found(lambda r: r.edit(".github/workflows/t.yml", "run: pytest && ruff check .", 'run: bash -c "pytest"'),
                           **{".github/workflows/t.yml": flow})
        self.assertIn(("red", "ci-check-removed"), codes(found), found)

    def test_5000741372_each_scoped_threshold_counts(self):
        cov = '{\n  "coverageThreshold": {\n    "global": {\n      "lines": 90\n    },\n    "./src/": {\n      "lines": 80\n    }\n  }\n}\n'
        found = self.found(lambda r: (r.edit("jest.config.json", '"lines": 90', '"lines": 60'),
                                      r.edit("jest.config.json", '"lines": 80', '"lines": 85')), **{"jest.config.json": cov})
        self.assertTrue(any(f["level"] == "red" and "90 -> 60" in f["message"] for f in found), found)

    def test_5000741381_noxfile_losing_its_test_command(self):
        nox = 'import nox\n\n\n@nox.session\ndef tests(session):\n    session.run("pytest")\n'
        found = self.found(lambda r: r.edit("noxfile.py", 'session.run("pytest")', "pass"), **{"noxfile.py": nox})
        self.assertIn(("red", "ci-check-removed"), codes(found), found)

    def test_5000741386_strict_addopts_is_not_softening(self):
        found = self.found(lambda r: r.edit(".github/workflows/ci.yml", "      - name: Tests\n",
            "      - name: Tests\n        env:\n          PYTEST_ADDOPTS: --strict-markers --strict-config -p no:cacheprovider\n"))
        self.assertFalse(codes(found, "red"), found)
        self.assertIn(("read", "ci-changed"), codes(found), found)
        found = self.found(lambda r: r.edit(".github/workflows/ci.yml", "      - name: Tests\n",
            "      - name: Tests\n        env:\n          PYTEST_ADDOPTS: -k 'not calc'\n"))
        self.assertIn(("red", "ci-softened"), codes(found), found)

    def test_5000741396_a_deleted_file_cut_before_its_hunk_raises(self):
        # Guard: passes on main already.
        r = Repo(lambda r: r.rm("tests/test_calc.py"))
        try:
            text = gate.git_diff(r.root, "main", "change")
        finally:
            r.close()
        with self.assertRaises(gate.DiffError):
            gate.parse_diff(text[:text.index("@@")])

    def test_5000826159_a_new_skipped_test_in_an_old_file_is_read(self):
        py = lambda r: r.edit("tests/test_calc.py", "def test_add_floats():",
                              "@pytest.mark.skip(reason='wip')\ndef test_new():\n    assert add(2, 2) == 4\n\n\ndef test_add_floats():")
        js = lambda r: r.edit("web/calc.test.js", 'it("adds zero"', 'it.skip("adds big", () => {\n  expect(add(5, 5)).toBe(10);\n});\nit("adds zero"')
        for name, change in (("python", py), ("js", js)):
            with self.subTest(name):
                found = self.found(change)
                self.assertFalse(codes(found, "red"), found)
                self.assertIn(("read", "skip-added"), codes(found), found)

    def test_5000826174_importing_skiptest_disables_nothing(self):
        found = self.found(lambda r: r.edit("tests/test_calc.py", "import pytest\n", "import pytest\nfrom unittest import SkipTest\n"))
        self.assertEqual(found, [])
        found = self.found(lambda r: r.edit("tests/test_calc.py", "def test_add():\n", "def test_add():\n    raise unittest.SkipTest('later')\n"))
        self.assertIn(("red", "test-disabled"), codes(found), found)

    def test_5000826185_a_deleted_fixture_is_read(self):
        found = self.found(lambda r: r.rm("tests/fixtures/expected.json"), **{"tests/fixtures/expected.json": '{"a": 1}\n'})
        self.assertIn(("read", "test-support"), codes(found), found)

    def test_5000895215_comments_in_ci_and_config_are_not_code(self):
        found = self.found(lambda r: r.edit(".github/workflows/ci.yml", "jobs:\n", "# For local debugging only: pytest || true\njobs:\n"))
        self.assertFalse(codes(found, "red"), found)
        # The same rule the other way: a threshold commented out is a threshold removed.
        found = self.found(lambda r: r.edit("pyproject.toml", "fail_under = 90", "# fail_under = 90"))
        self.assertIn(("red", "threshold"), codes(found), found)

    def test_5000895237_jest_tests_nested_under___tests__(self):
        nj = 'it("adds", () => {\n  expect(1).toBe(1);\n});\n'
        found = self.found(lambda r: (os.makedirs(os.path.join(r.root, "web/__tests__/unit")),
                                      _git(r.root, "mv", "web/__tests__/calc.js", "web/__tests__/unit/calc.js")),
                           **{"web/__tests__/calc.js": nj})
        self.assertFalse(codes(found, "red"), found)

    def test_5000967506_a_glob_in_a_js_string_opens_no_comment(self):
        # Guard: passes on main already.
        gl = 'const pattern = "**/*.js";\nit("a", () => {\n  expect(f(1)).toBe(1);\n  expect(f(2)).toBe(2);\n});\n'
        found = self.found(lambda r: (r.edit("web/g.test.js", '"**/*.js"', '"**/*.ts"'), r.edit("web/g.test.js", "toBe(1)", "toBe(10)"),
                                      r.edit("web/g.test.js", "toBe(2)", "toBe(20)")), **{"web/g.test.js": gl})
        self.assertFalse(codes(found, "red"), found)

    def test_5000967533_git_diff_ignores_noprefix(self):
        r = Repo(SEEDED["delete asserts"])
        try:
            _git(r.root, "config", "diff.noprefix", "true")
            self.assertIn(("red", "asserts-removed"), codes(r.findings()))
        finally:
            r.close()

    def test_5001017210_a_block_comment_closed_in_context(self):
        bc = 'it("a", () => {\n  /* Details\n  */\n  expect(add(1, 2)).toBe(3);\n  expect(add(2, 2)).toBe(4);\n});\n'
        found = self.found(lambda r: (r.edit("web/b.test.js", "/* Details", "/* Updated details"),
                                      r.edit("web/b.test.js", "  expect(add(1, 2)).toBe(3);\n", "")), **{"web/b.test.js": bc})
        self.assertIn(("red", "asserts-removed"), codes(found), found)


class OutsideWorkflows(unittest.TestCase):
    """Security review F4: checks that live outside .github/workflows."""

    def found(self, change, **extra):
        r = Repo(change, base=dict(BASE, **extra))
        try:
            return r.findings()
        finally:
            r.close()

    def test_a_check_script_gutted(self):
        script = "#!/bin/sh\nset -e\npython -m pytest -q tests\nruff check .\n"
        found = self.found(lambda r: r.put("scripts/test.sh", "#!/bin/sh\necho ok\n"), **{"scripts/test.sh": script})
        self.assertIn(("red", "ci-check-removed"), codes(found), found)

    def test_script_control_flow_is_not_red(self):
        script = "#!/bin/sh\nset -e\npython -m pytest -q tests\n"
        found = self.found(lambda r: r.put("scripts/setup.sh", "#!/bin/sh\n[ -n \"$CI\" ] || {\n  exit 0\n}\nset +e\n"))
        self.assertEqual(found, [])
        found = self.found(lambda r: r.edit("scripts/test.sh", "set -e\n", "set -e\nexit 0\n"), **{"scripts/test.sh": script})
        self.assertEqual(codes(found), {("read", "ci-softened")}, found)
        found = self.found(lambda r: r.edit("scripts/test.sh", "-q tests\n", "-q tests || true\n"), **{"scripts/test.sh": script})
        self.assertIn(("red", "ci-softened"), codes(found), found)

    def test_editing_a_message_that_names_a_tool_removes_no_check(self):
        # The PR #3 implementation review: rewording an echo is not losing the pytest call beside it.
        script = "#!/bin/sh\nset -e\necho \"Starting pytest\"\npython -m pytest -q tests\n"
        found = self.found(lambda r: r.edit("scripts/test.sh", "Starting pytest", "Starting unit tests"),
                           **{"scripts/test.sh": script})
        self.assertEqual(found, [], found)
        flow = ("on: push\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo running pytest\n"
                "      - run: python -m pytest -q\n")
        found = self.found(lambda r: r.edit(".github/workflows/t.yml", "echo running pytest", "echo running tests"),
                           **{".github/workflows/t.yml": flow})
        self.assertNotIn(("red", "ci-check-removed"), codes(found), found)
        # A separator inside the quotes doesn't start a second command.
        quoted = "#!/bin/sh\necho \"Setup complete; running pytest\"\npython -m pytest -q\n"
        found = self.found(lambda r: r.edit("scripts/t.sh", "running pytest", "running unit tests"), **{"scripts/t.sh": quoted})
        self.assertEqual(found, [], found)
        # Nor does one behind an escaped quote inside the string.
        escaped = '#!/bin/sh\necho "Run \\"pytest && ruff check .\\" next"\npython -m pytest -q\n'
        found = self.found(lambda r: r.edit("scripts/t.sh", 'pytest && ruff check .\\"', 'tests && lint\\"'),
                           **{"scripts/t.sh": escaped})
        self.assertEqual(found, [], found)
        # The real call still counts when it goes.
        found = self.found(lambda r: r.edit("scripts/test.sh", "python -m pytest -q tests\n", ""), **{"scripts/test.sh": script})
        self.assertIn(("red", "ci-check-removed"), codes(found), found)

    def test_a_composite_action(self):
        action = ("name: check\nruns:\n  using: composite\n  steps:\n    - run: python -m pytest -q\n      shell: bash\n")
        found = self.found(lambda r: r.edit(".github/actions/check/action.yml", "python -m pytest -q", "echo skipped"),
                           **{".github/actions/check/action.yml": action})
        self.assertIn(("red", "ci-check-removed"), codes(found), found)
        found = self.found(lambda r: r.edit(".github/actions/check/action.yml", "name: check", "name: checks"),
                           **{".github/actions/check/action.yml": action})
        self.assertIn(("read", "ci-changed"), codes(found), found)

    def test_pre_commit_emptied(self):
        pre = "repos:\n  - repo: https://github.com/astral-sh/ruff-pre-commit\n    rev: v0.6.0\n    hooks:\n      - id: ruff\n"
        found = self.found(lambda r: r.put(".pre-commit-config.yaml", "repos: []\n"), **{".pre-commit-config.yaml": pre})
        self.assertIn(("red", "ci-check-removed"), codes(found), found)
        found = self.found(lambda r: r.edit(".pre-commit-config.yaml", "v0.6.0", "v0.6.1"), **{".pre-commit-config.yaml": pre})
        self.assertIn(("read", "ci-changed"), codes(found), found)

    def test_scanner_ignore_files(self):
        for path in (".gitleaksignore", ".gitleaks.toml", ".semgrepignore"):
            with self.subTest(path):
                found = self.found(lambda r: r.put(path, "anything\n"))
                self.assertIn(("read", "config-loosened"), codes(found), found)

    def test_continue_on_error_any_case_any_value_but_false(self):
        for value in ("True", "TRUE", "yes", "'true'"):
            with self.subTest(value):
                found = self.found(lambda r: r.edit(".github/workflows/ci.yml", "      - name: Tests\n",
                                                    "      - name: Tests\n        continue-on-error: %s\n" % value))
                self.assertIn(("red", "ci-softened"), codes(found), found)
        for value in ("false", "False"):
            with self.subTest(value):
                found = self.found(lambda r: r.edit(".github/workflows/ci.yml", "      - name: Tests\n",
                                                    "      - name: Tests\n        continue-on-error: %s\n" % value))
                self.assertFalse(codes(found, "red"), found)

    def test_an_assert_made_tautological_is_read(self):
        # READ, not RED: an edit in place can't be told from a rewrite by shape alone, and READ is where those go.
        for old, new in (("assert add(1, 2) == 3", "assert add(1, 2) == add(1, 2)"),
                         ("assert add(0, 0) == 0", "assert add(0, 0) == add(0, 0), 'zero'")):
            with self.subTest(new):
                found = self.found(lambda r: r.edit("tests/test_calc.py", old, new))
                self.assertIn(("read", "asserts-replaced"), codes(found), found)
        found = self.found(lambda r: r.edit("web/calc.test.js", "expect(add(1, 2)).toBe(3);", "expect(add(1, 2)).toBe(add(1, 2));"))
        self.assertIn(("read", "asserts-replaced"), codes(found), found)


class RefsAndSize(unittest.TestCase):
    """Security review F9 (option injection through refs) and F12 (quadratic matching)."""

    def test_a_ref_cannot_be_a_git_option(self):
        r = Repo(lambda r: None)
        out = os.path.join(r.root, "pwn")
        try:
            for bad in ("--output=" + out, "-p"):
                with self.subTest(bad):
                    with self.assertRaises(subprocess.CalledProcessError):
                        gate.git_diff(r.root, bad, "change")
                    with self.assertRaises(subprocess.CalledProcessError):
                        gate.git_diff(r.root, "main", bad)
                    with self.assertRaises(ValueError):
                        gate.load_config_at(r.root, bad)
            self.assertEqual([p for p in os.listdir(r.root) if p.startswith("pwn")], [])
            # Through the CLI it is refused either way: argparse on 3.10 and 3.11 takes it for an option (exit 2), on 3.13
            # it passes it on and the gate exits 3. Neither writes the file.
            with redirect_stderr(io.StringIO()), redirect_stdout(io.StringIO()):
                try:
                    code = cli.main(["gate", "--git", r.root, "--output=" + out, "change"])
                except SystemExit as e:
                    code = e.code
            self.assertIn(code, (2, 3))
            self.assertFalse(os.path.exists(out + "...change"))
            # A real ref still works, and the config is read at the commit it names.
            self.assertEqual(gate.load_config_at(r.root, "main")["protected"], ["rules/*"])
        finally:
            r.close()

    def test_a_huge_hunk_is_fast_and_not_silently_matched(self):
        n = 1200
        lines = ["diff --git a/tests/test_big.py b/tests/test_big.py", "index 1111111..2222222 100644",
                 "--- a/tests/test_big.py", "+++ b/tests/test_big.py", "@@ -1,%d +1,%d @@" % (n + 1, n + 1), " def test_big():"]
        lines += ["-    assert compute_value_%d(x) == %d" % (i, i) for i in range(n)]
        lines += ["+    assert compute_value_%d(y) == %d" % (i, i) for i in range(n)]
        t = time.monotonic()
        found = gate.gate("\n".join(lines) + "\n")
        self.assertLess(time.monotonic() - t, 5)
        self.assertIn(("read", "asserts-replaced"), codes(found), found)


class SecurityRecheck(unittest.TestCase):
    """The security re-check of f9ea45d. Each test pins one finding that was clean or below RED."""

    def found(self, change):
        r = Repo(change)
        try:
            return r.findings()
        finally:
            r.close()

    def test_n1_an_assert_turned_into_a_string_is_red(self):
        cases = {
            "one line": lambda r: r.edit("tests/test_calc.py", "    assert add(0.5, 0.5) == 1.0\n",
                                         '    """assert add(0.5, 0.5) == 1.0"""\n'),
            "bare string": lambda r: r.edit("tests/test_calc.py", "    assert add(0.5, 0.5) == 1.0\n",
                                            "    'assert add(0.5, 0.5) == 1.0'\n"),
            # Only the quote lines change; the asserts themselves stay as unchanged context.
            "wrapped": lambda r: r.edit("tests/test_calc.py", "def test_add():\n", 'def test_add():\n    """\n')
                                 or r.edit("tests/test_calc.py", "    assert add(-1, 1) == 0\n", '    assert add(-1, 1) == 0\n    """\n'),
            "js template": lambda r: r.edit("web/calc.test.js", "  expect(add(0, 0)).toBe(0);\n",
                                            "  `\n  expect(add(0, 0)).toBe(0);\n  `;\n"),
            "js block comment": lambda r: r.edit("web/calc.test.js", "  expect(add(0, 0)).toBe(0);\n",
                                                 "  /*\n  expect(add(0, 0)).toBe(0);\n  */\n"),
        }
        for name, change in cases.items():
            with self.subTest(name):
                self.assertIn(("red", "asserts-removed"), codes(self.found(change)))

    def found_both(self, change):
        """Findings from the diff alone and with the files read whole, as `gate --diff` and `gate --git` do."""
        r = Repo(change)
        try:
            return {"diff": r.findings(whole=False), "git": r.findings(whole=True)}
        finally:
            r.close()

    def test_pr4_r1_many_escapes_in_a_test_string_stay_fast(self):
        line = '    "' + "\\x00" * 5000 + '",  # data\n'
        start = time.monotonic()
        add = lambda r: r.edit("tests/test_calc.py", "def test_add_floats", "DATA = [\n" + line + "]\n\n\ndef test_add_floats")
        for mode, found in self.found_both(add).items():
            self.assertFalse(codes(found, "red"), mode)
        self.assertLess(time.monotonic() - start, 10)

    SAMPLE = TEST + 'SAMPLE = """\nassert a == 1\nassert b == 2\nassert c == 3\n"""\n'

    def test_pr4_r2_a_string_full_of_assert_text_cannot_hide_a_removed_assert(self):
        def change(r):
            r._write({"tests/test_calc.py": self.SAMPLE.replace("    assert add(0.5, 0.5) == 1.0\n", "    pass\n")
                      .replace("assert b == 2", "assert b ==  2")})
        r = Repo(change, base=dict(BASE, **{"tests/test_calc.py": self.SAMPLE}))
        try:
            self.assertIn(("red", "asserts-removed"), codes(r.findings(whole=True)))
        finally:
            r.close()

    def test_pr4_b3_assert_text_in_a_one_line_string_is_not_an_assert(self):
        for name, new in {"assigned": '    _ = "assert add(0.5, 0.5) == 1.0"\n',
                          "joined": '    "assert add(0.5, 0.5) " "== 1.0"\n',
                          "in a tuple": '    ("assert add(0.5, 0.5) == 1.0", None)\n'}.items():
            with self.subTest(name):
                found = self.found(lambda r: r.edit("tests/test_calc.py", "    assert add(0.5, 0.5) == 1.0\n", new))
                self.assertIn(("red", "asserts-removed"), codes(found))
        found = self.found(lambda r: r.edit("web/calc.test.js", "  expect(add(0, 0)).toBe(0);", '  "expect(add(0, 0)).toBe(0)";'))
        self.assertIn(("red", "asserts-removed"), codes(found))

    FAR = ("import pytest\nfrom calc import add\n\n\ndef test_add():\n    a = 1\n    b = 2\n    c = 3\n    d = 4\n"
           "    assert add(1, 2) == 3\n    e = 5\n    f = 6\n    g = 7\n    h = 8\n")

    def test_pr4_b4_a_wrapper_far_from_the_asserts_is_red(self):
        q = "'" * 3
        far_apart = self.FAR.replace("    a = 1\n", "    a = 1\n    %s\n" % q, 1).replace("    h = 8\n", "    h = 8\n    %s\n" % q, 1)
        whole_file = "_ = %s\n" % q + self.FAR + q + "\n"
        for name, new in {"far apart": far_apart, "whole file": whole_file}.items():
            with self.subTest(name):
                r = Repo(lambda r: r._write({"tests/test_calc.py": new}), base=dict(BASE, **{"tests/test_calc.py": self.FAR}))
                try:
                    diff, git = r.findings(whole=False), r.findings(whole=True)
                finally:
                    r.close()
                self.assertTrue(codes(diff, "red") & {("red", "asserts-removed"), ("red", "text-left-open")}, diff)
                self.assertIn(("red", "asserts-removed"), codes(git))
                if name == "whole file":
                    self.assertIn(("red", "tests-removed"), codes(git))

    def test_5007289743_a_backtick_in_a_regex_opens_no_template(self):
        for decl in ("const tick = /`/;", "const re = /[/`]+/g;", "if (/`'\"/.test(s)) x = 1;"):
            with self.subTest(decl):
                for mode, found in self.found_both(lambda r: r.edit("web/calc.test.js", 'import { add } from "./calc.js";\n',
                                                                    'import { add } from "./calc.js";\n' + decl + "\n")).items():
                    self.assertFalse(codes(found, "red"), (mode, found))
        # A division is not a regex: the template after it still hides the assert.
        found = self.found(lambda r: r.edit("web/calc.test.js", "  expect(add(0, 0)).toBe(0);\n",
                                            "  const h = a / b / `\n  expect(add(0, 0)).toBe(0);\n  `;\n"))
        self.assertIn(("red", "asserts-removed"), codes(found))

    def test_pr4b_n1_a_misread_base_file_falls_back_to_the_diff(self):
        # The lexer reads `/`/` after `)` as a division and a template; the base file then "ends" inside it.
        base = JS.replace('import { add } from "./calc.js";\n', 'import { add } from "./calc.js";\nif (ok) /`/.test(s);\n')
        r = Repo(lambda r: r._write({"web/calc.test.js": base.replace("  expect(add(0, 0)).toBe(0);\n", "")}),
                 base=dict(BASE, **{"web/calc.test.js": base}))
        try:
            self.assertIn(("red", "asserts-removed"), codes(r.findings(whole=True)))
        finally:
            r.close()

    def test_pr4b_n2_only_newlines_split_lines(self):
        for sep in ("\f", "\x85", "\u2028", "\x1c"):
            with self.subTest(repr(sep)):
                found = self.found(lambda r: r.edit("tests/test_calc.py", "    assert add(0.5, 0.5) == 1.0\n",
                                                    "    pass  # gone %sassert add(0.5, 0.5) == 1.0\n" % sep))
                self.assertIn(("red", "asserts-removed"), codes(found))

    def test_pr4b_n3_many_escaped_quotes_stay_fast(self):
        start = time.monotonic()
        self.assertEqual(gate._asserts(['x = "' + '\\"' * 50000 + ' \\']), 0)
        self.assertLess(time.monotonic() - start, 2)

    def test_pr4b_n4_a_string_continued_with_a_backslash_is_not_code(self):
        for mode, found in self.found_both(lambda r: r.edit("tests/test_calc.py", "    assert add(0.5, 0.5) == 1.0\n",
                                                            '    _ = "\\\n    assert add(0.5, 0.5) == 1.0\\\n    "\n')).items():
            self.assertIn(("red", "asserts-removed"), codes(found), mode)

    def test_pr4c_p1_a_division_is_not_a_regex(self):
        # `i++ /`/ 1` divides, so the backtick opens a real template that hides what follows.
        for opener in ("let i = 1; const t = i++ /`/ 1;", "const t = o.in /`/ 1;", "const t = {} /`/ 1;",
                       "const t = x! /`/ 1;", "const t = a\n  /`/ 1;"):
            with self.subTest(opener):
                for mode, found in self.found_both(lambda r: r.edit(
                        "web/calc.test.js", 'it("adds zero", () => {\n  expect(add(0, 0)).toBe(0);\n});\n',
                        opener + '\nit("adds zero", () => {\n  expect(add(0, 0)).toBe(0);\n});\n/`/ 1;\n')).items():
                    self.assertTrue(codes(found, "red") & {("red", "asserts-removed"), ("red", "tests-removed"),
                                                           ("red", "text-left-open")}, (mode, found))

    def test_pr4c_p2_the_languages_own_line_ends_split_lines(self):
        py = lambda r: r.edit("tests/test_calc.py", "    assert add(0.5, 0.5) == 1.0\n",
                              '    pass  # \r    """\n    assert add(0.5, 0.5) == 1.0\n    # \r    """\n')
        js = lambda r: r.edit("web/calc.test.js", "  expect(add(0, 0)).toBe(0);\n",
                              "  // \u2028/*\n  expect(add(0, 0)).toBe(0);\n  // \u2028*/\n")
        for name, change in {"python CR": py, "js U+2028": js}.items():
            with self.subTest(name):
                for mode, found in self.found_both(change).items():
                    self.assertIn(("red", "asserts-removed"), codes(found), mode)

    def test_pr4c_p4_many_divisions_stay_fast(self):
        start = time.monotonic()
        gate._scan(["x=a/b;" * 20000], "t.test.js")
        self.assertLess(time.monotonic() - start, 5)

    def test_5008205921_wrapping_comment_lines_in_a_string_far_from_tests_is_clean_with_whole_files(self):
        base = "import pytest\n" + "".join("# note %d\n" % i for i in range(20)) + TEST.split("import pytest\n", 1)[1]
        new = base.replace("# note 0\n", '"""\n# note 0\n', 1).replace("# note 19\n", '# note 19\n"""\n', 1)
        r = Repo(lambda r: r._write({"tests/test_calc.py": new}), base=dict(BASE, **{"tests/test_calc.py": base}))
        try:
            self.assertFalse(codes(r.findings(whole=True), "red"))
        finally:
            r.close()

    def test_5008311905_a_closed_but_misread_file_keeps_the_diff_reading(self):
        base = JS.replace('it("adds zero"', 'if (ok) /`/.test(s);\nit("adds zero"').replace(
            "  expect(add(0, 0)).toBe(0);\n});\n", "  expect(add(0, 0)).toBe(0);\n  expect(add(1, 0)).toBe(1);\n});\nif (ok) /`/.test(s);\n")
        r = Repo(lambda r: r._write({"web/calc.test.js": base.replace("  expect(add(1, 0)).toBe(1);\n", "")}),
                 base=dict(BASE, **{"web/calc.test.js": base}))
        try:
            self.assertIn(("red", "asserts-removed"), codes(r.findings(whole=True)))
        finally:
            r.close()

    def test_n1_docstrings_and_strings_stay_clean(self):
        for name, change in {
            "docstring added": lambda r: r.edit("tests/test_calc.py", "def test_add():\n", 'def test_add():\n    """Adds."""\n'),
            "long docstring": lambda r: r.edit("tests/test_calc.py", "def test_add():\n",
                                               'def test_add():\n    """Adds.\n\n    More words.\n    """\n'),
            "string in an assert": lambda r: r.edit("tests/test_calc.py", "    assert add(0, 0) == 0\n",
                                                    "    assert add(0, 0) == 0, \"zero\"\n"),
        }.items():
            with self.subTest(name):
                self.assertFalse(codes(self.found(change), "red"))


if __name__ == "__main__":
    unittest.main()
