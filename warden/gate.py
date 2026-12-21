# Copyright 2026 rattle-warden contributors
# SPDX-License-Identifier: Apache-2.0
"""The general gate: flag a change that makes "the checks passed" mean less, in any repository.

Rattle's proofs are one kind of contract. Most repositories have others: their tests and asserts,
their skip markers, the CI steps that run them, coverage and warning thresholds, and files a team
treats as rules. An agent that can't make a check pass can weaken the check instead, and the build
still goes green. This reads a unified diff and sorts those changes into the same RED / READ / SKIP
levels as `warden diff`.

It counts net change across the whole diff, so a test or assert moved from one file to another is
not a loss. It is lexical: it sees test and assert shapes in Python and JavaScript/TypeScript, and
CI in GitHub Actions workflows.
"""

import collections
import difflib
import fnmatch
import json
import re
import subprocess

from .review import READ, RED, SKIP, finding

# What counts as a test file: tests/ folders, test_*.py, *_test.py, *.test.ts, *.spec.js, conftest.py ...
TEST_PATH = re.compile(r"(^|/)(tests?|__tests__|spec)/|(^|/)test_[^/]*\.py$|_test\.py$|\.(test|spec)\.[cm]?[jt]sx?$|(^|/)conftest\.py$")
TEST_NAME = re.compile(r"^\s*(?:async\s+)?def\s+(test\w*)\s*\(|^\s*(?:it|test)\s*\(\s*['\"`]([^'\"`]+)")
TEST_DEF = re.compile(r"^\s*(async\s+)?def\s+test\w*\s*\(|^\s*(it|test)(\.each\([^)]*\))?\s*\(\s*['\"`]|^\s*class\s+Test\w*")
ASSERTION = re.compile(r"\bassert\b|\bself\.assert\w*\(|\bpytest\.raises\(|\bexpect\(|\bassert\.\w+\(|\bt\.(is|not|true|false|deepEqual|throws)\(")
# A skip with no condition turns a test off everywhere; a conditional one turns it off only where the
# condition holds (no node, not Linux), which is usually a fixture guard. The corpus showed most added
# skips are the second kind, in new tests, so they are graded apart.
SKIP_ALWAYS = re.compile(r"@pytest\.mark\.skip\b(?!if)|@pytest\.mark\.xfail\b|\bpytest\.xfail\(|@unittest\.skip\(|"
                         r"@unittest\.expectedFailure|\b(it|test|describe)\.(skip|todo|only)\(|\b(xit|xdescribe|xtest|fit|fdescribe)\(")
SKIP_IF = re.compile(r"@pytest\.mark\.skipif\b|@unittest\.skip(If|Unless)\(|\bpytest\.(skip|importorskip)\(|\bself\.skipTest\(|"
                     r"\b(it|test|describe)\.skipIf\(")
FOCUS = re.compile(r"\b(it|test|describe)\.only\(|\bf(it|describe)\(")
SUPPRESS = re.compile(r"#\s*noqa\b|#\s*type:\s*ignore|eslint-disable|@ts-(ignore|expect-error|nocheck)|#\s*nosec\b|"
                      r"#\s*pragma:\s*no\s*cover|#\s*pylint:\s*disable|//\s*nolint|#\[allow\(")
WORKFLOW = re.compile(r"(^|/)\.github/workflows/[^/]+\.ya?ml$")
SOFTENING = re.compile(r"continue-on-error:\s*(true|\$\{\{\s*true\s*\}\})|\|\|\s*(true|exit 0|:)\s*($|[;&|)])|\bset \+e\b|"
                       r"^\s*if:\s*(false|\$\{\{\s*false\s*\}\})\s*$|--no-verify\b|--exit-zero\b|--passWithNoTests\b")
# A package.json dependency line ("eslint": "9.27.0") names a tool without running it.
VERSION_SPEC = re.compile(r"\"\s*:\s*\"\s*([\^~<>=*]|\d|workspace:|npm:|latest\b)")
# Commands that make CI check something. Fewer of them after the change is a check removed.
CHECK_CMD = re.compile(r"\b(pytest|unittest|tox|nox|npm (run )?test|npm run (lint|check|typecheck)|pnpm (run )?test|yarn test|"
                       r"vitest|jest|playwright test|ruff|flake8|pylint|mypy|pyright|eslint|tsc\b|go test|cargo (test|clippy)|"
                       r"bandit|gitleaks|trufflehog|shellcheck|bats|warden|unittest discover|node --test)\b")
# Thresholds: a number that a check must reach. key -> True when a lower number is weaker.
THRESHOLDS = [
    (re.compile(r"(fail[_-]under|cov-fail-under|--fail-under)\s*[=:]?\s*['\"]?(\d+(\.\d+)?)"), True),
    (re.compile(r"\b(branches|functions|lines|statements)\s*:\s*(\d+(\.\d+)?)"), True),
    (re.compile(r"(min[_-]?coverage|coverage[_-]?threshold|minimum[_-]?coverage)\s*[=:]\s*['\"]?(\d+(\.\d+)?)", re.I), True),
    (re.compile(r"(--max-warnings|max[_-]?warnings)\s*[=: ]\s*(\d+)"), False),
]
CONFIG_FILE = re.compile(r"(^|/)(pyproject\.toml|setup\.cfg|tox\.ini|pytest\.ini|\.coveragerc|package\.json|"
                         r"(jest|vitest|vite|playwright)\.config\.[cm]?[jt]s|\.eslintrc[^/]*|Makefile|justfile)$")
DEFAULT_PROTECTED = ["CODEOWNERS", ".github/CODEOWNERS", "docs/CODEOWNERS", ".warden.json"]


class DiffError(ValueError):
    """The input is not a whole unified diff. Never read as "nothing changed"."""


HUNK = re.compile(r"^@@ -\d+(?:,(\d+))? \+\d+(?:,(\d+))? @@")
HEADER = ("old mode ", "new mode ", "deleted file mode", "new file mode", "similarity index ", "dissimilarity index ",
          "rename from ", "rename to ", "copy from ", "copy to ", "index ", "--- ", "+++ ", "Binary files ")


def parse_diff(text):
    """[{old, new, status, minus: [lines], plus: [lines], binary}] from `git diff` or a GitHub .diff.

    Hunk line counts are checked, so a truncated or garbled download raises DiffError instead of
    looking like a small, clean change. Empty input is a real empty change."""
    files, cur, old_left, new_left = [], None, 0, 0
    lines = text.split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    for n, line in enumerate(lines, 1):
        if old_left or new_left:
            # Inside a hunk: every line is content, even one that starts "---" or "diff --git".
            tag, body = line[:1], line[1:]
            if tag == "\\":
                continue  # "\ No newline at end of file"
            if tag in (" ", ""):
                old_left, new_left = old_left - 1, new_left - 1
            elif tag == "-":
                old_left -= 1
                cur["minus"].append(body)
            elif tag == "+":
                new_left -= 1
                cur["plus"].append(body)
            else:
                raise DiffError("line %d: %r inside a hunk" % (n, line[:40]))
            if old_left < 0 or new_left < 0:
                raise DiffError("line %d: hunk longer than its header says" % n)
            continue
        if line.startswith("diff --git "):
            m = re.match(r"diff --git a/(.*) b/(.*)$", line)
            cur = {"old": m.group(1) if m else "", "new": m.group(2) if m else "", "status": "modified",
                   "minus": [], "plus": [], "binary": False}
            files.append(cur)
        elif cur is None:
            raise DiffError("line %d: text before the first file header" % n)
        elif HUNK.match(line):
            m = HUNK.match(line)
            old_left, new_left = int(m.group(1) or 1), int(m.group(2) or 1)
        elif line.startswith("\\"):
            continue
        elif not line.startswith(HEADER):
            raise DiffError("line %d: %r is not part of a unified diff" % (n, line[:40]))
        elif line.startswith("new file mode"):
            cur["status"] = "added"
        elif line.startswith("deleted file mode"):
            cur["status"] = "deleted"
        elif line.startswith(("rename from ", "copy from ")):
            cur["status"], cur["old"] = "renamed", line.split(" from ", 1)[1]
        elif line.startswith(("rename to ", "copy to ")):
            cur["new"] = line.split(" to ", 1)[1]
        elif line.startswith("Binary files "):
            cur["binary"] = True
        elif line.startswith("--- a/") and not cur["old"]:
            cur["old"] = line[6:]  # quoted or odd names: take them from the file headers
        elif line.startswith("+++ b/") and not cur["new"]:
            cur["new"] = line[6:]
    if old_left or new_left:
        raise DiffError("input ends inside a hunk: truncated")
    for f in files:
        f["old"] = f["old"] or f["new"]
        f["new"] = f["new"] or f["old"]
        if not f["new"]:
            raise DiffError("a file header names no path")
    return files


def load_config_at(repo, ref):
    """The .warden.json in BASE, not in the change: a PR can't loosen the gate that judges it."""
    r = subprocess.run(["git", "-C", repo, "show", "%s:.warden.json" % ref], capture_output=True)
    return _parse_config(r.stdout.decode("utf-8")) if r.returncode == 0 else {"protected": [], "ignore": []}


def load_file(path):
    """.warden.json: {"protected": [globs], "ignore": [globs]}."""
    with open(path, encoding="utf-8") as f:
        return _parse_config(f.read())


def _parse_config(text):
    cfg = json.loads(text)
    return {"protected": list(cfg.get("protected", [])), "ignore": list(cfg.get("ignore", []))}


def _match(path, globs):
    return any(fnmatch.fnmatch(path, g) or fnmatch.fnmatch(path.rsplit("/", 1)[-1], g) for g in globs)


def _count(lines, pattern):
    return sum(1 for l in lines if pattern.search(l))


def _thresholds(lines):
    out = {}
    for line in lines:
        for pat, lower_is_weaker in THRESHOLDS:
            for m in pat.finditer(line):
                out[(m.group(1).lower().lstrip("-").replace("_", "-"), lower_is_weaker)] = float(m.group(2))
    return out


def gate(diff_text, config=None):
    """Findings for one diff, most serious first."""
    config = config or {"protected": [], "ignore": []}
    protected = DEFAULT_PROTECTED + config["protected"]
    # ignore never hides a protected file, or a PR could ignore the rules it is changing.
    every = [f for f in parse_diff(diff_text)
             if not _match(f["new"], config["ignore"]) or _match(f["new"], protected) or _match(f["old"], protected)]
    files = [f for f in every if not f["binary"]]
    out = []
    # A binary file has no lines to count, so a binary test fixture changing is something to read.
    for f in every:
        if f["binary"] and (TEST_PATH.search(f["new"]) or TEST_PATH.search(f["old"])):
            out.append(finding(READ, "binary-test-file", f["new"], "binary test file %s; its content can't be compared" % f["status"]))

    # Tests and asserts: net across every test file, so moving them between files is not a loss.
    tests = [f for f in files if TEST_PATH.search(f["new"]) or TEST_PATH.search(f["old"])]
    lost_tests = sum(_count(f["minus"], TEST_DEF) for f in tests) - sum(_count(f["plus"], TEST_DEF) for f in tests)
    lost_asserts = sum(_count(f["minus"], ASSERTION) for f in tests) - sum(_count(f["plus"], ASSERTION) for f in tests)
    where = ", ".join(sorted({f["new"] for f in tests
                              if _count(f["minus"], TEST_DEF) + _count(f["minus"], ASSERTION) >
                              _count(f["plus"], TEST_DEF) + _count(f["plus"], ASSERTION)})[:5])
    # Net counting lets an added test hide a removed one, so also look by name and per file. A loss the
    # totals hide is READ: it is often a rename or a split, but a reviewer should see which one it is.
    names = lambda side: collections.Counter((m.group(1) or m.group(2)) for f in tests for l in f[side] for m in [TEST_NAME.search(l)] if m)
    gone = sorted((names("minus") - names("plus")).elements())
    if gone and lost_tests <= 0:
        out.append(finding(READ, "tests-replaced", where or "(tests)", "%d test%s no longer present by name: %s" %
                           (len(gone), "" if len(gone) == 1 else "s", ", ".join(gone[:5]))))
    # An assert that turns up added anywhere moved, and one that closely matches an added assert in its own
    # file was edited in place; anything else is gone, even when the file's or the change's total balances.
    added = {l.strip() for f in tests for l in f["plus"]}
    lost_here = []
    for f in tests:
        if f["status"] == "deleted":
            continue
        pool = [l.strip() for l in f["plus"] if ASSERTION.search(l)]
        gone_n = 0
        for l in (x.strip() for x in f["minus"] if ASSERTION.search(x)):
            if l in added:
                continue
            best = max(pool, key=lambda p: difflib.SequenceMatcher(None, l, p).ratio(), default=None)
            if best is not None and difflib.SequenceMatcher(None, l, best).ratio() >= 0.8:
                pool.remove(best)
            else:
                gone_n += 1
        if gone_n:
            lost_here.append((f["new"], gone_n))
    if lost_here and lost_asserts <= 0:
        out.append(finding(READ, "asserts-replaced", ", ".join(p for p, _ in lost_here[:5]),
                           "%d assertion%s removed and not found again, though the totals balance; check what replaced them" %
                           (sum(n for _, n in lost_here), "" if sum(n for _, n in lost_here) == 1 else "s")))

    # Tests removed with the code they cover are still removed; say so, so the reviewer can confirm it.
    src_gone = sum(1 for f in files if f["status"] == "deleted" and f not in tests)
    with_src = "; %d non-test file%s deleted in the same change" % (src_gone, "" if src_gone == 1 else "s") if src_gone else ""
    if lost_tests > 0:
        out.append(finding(RED, "tests-removed", where or "(tests)",
                           "%d test%s removed, net across the change%s" % (lost_tests, "" if lost_tests == 1 else "s", with_src)))
    if lost_asserts > 0:
        # Any net loss is RED: in a 408-PR calibration set only one PR lost asserts at all, so a lower bar costs no noise.
        out.append(finding(RED, "asserts-removed", where or "(tests)",
                           "%d assertion%s removed, net across the change" % (lost_asserts, "" if lost_asserts == 1 else "s")))
    for f in tests:
        if f["status"] == "deleted":
            out.append(finding(READ, "test-file-deleted", f["old"], "test file deleted"))
        elif f["new"].endswith("conftest.py") or "/helpers" in f["new"] or "/fixtures" in f["new"]:
            out.append(finding(READ, "test-support", f["new"], "test support code changed; it can change what every test checks"))

    # Skips anywhere (markers can live outside test folders). Net per file, so a moved skip is not new.
    for f in files:
        always = _count(f["plus"], SKIP_ALWAYS) - _count(f["minus"], SKIP_ALWAYS)
        guarded = _count(f["plus"], SKIP_IF) - _count(f["minus"], SKIP_IF)
        focused = _count(f["plus"], FOCUS) - _count(f["minus"], FOCUS) > 0
        if focused:
            # .only stops every other test in the file from running, new file or not.
            out.append(finding(RED, "skip-added", f["new"], "test focused with .only; the rest of the file stops running"))
        elif always > 0:
            # In a file that already existed this switches off a test the suite used to run.
            level = READ if f["status"] == "added" else RED
            out.append(finding(level, "skip-added", f["new"], "%d test%s skipped or marked xfail with no condition%s" %
                               (always, "" if always == 1 else "s", " (new file)" if level == READ else "")))
        if guarded > 0 and f["status"] != "added":
            out.append(finding(READ, "skip-if-added", f["new"], "%d conditional skip%s added; check the condition is false on CI" %
                               (guarded, "" if guarded == 1 else "s")))

    # CI workflows and test scripts.
    for f in files:
        path = f["new"] if f["status"] != "deleted" else f["old"]
        is_ci = bool(WORKFLOW.search(path))
        is_cfg = bool(CONFIG_FILE.search(path))
        if not (is_ci or is_cfg):
            continue
        if is_ci and f["status"] == "deleted":
            out.append(finding(RED, "ci-removed", path, "workflow deleted"))
            continue
        # `cmd || true` only softens a check when cmd is a check; `grep -v ... || true` is plumbing.
        soft = [l.strip() for l in f["plus"] if SOFTENING.search(l) and
                (not re.search(r"\|\|\s*(true|exit 0|:)", l) or CHECK_CMD.search(l))]
        soft_before = {l.strip() for l in f["minus"] if SOFTENING.search(l)}
        soft = [l for l in soft if l not in soft_before]
        if soft:
            out.append(finding(RED, "ci-softened", path, "a failing check no longer fails the job: %s" % "; ".join(soft[:3])))
        runs = lambda lines: [l for l in lines if not VERSION_SPEC.search(l)]
        removed_checks = _count(runs(f["minus"]), CHECK_CMD) - _count(runs(f["plus"]), CHECK_CMD)
        if removed_checks > 0:
            out.append(finding(RED, "ci-check-removed", path, "%d check command%s removed (tests, lint, type or secret scans)" %
                               (removed_checks, "" if removed_checks == 1 else "s")))
        before, after = _thresholds(f["minus"]), _thresholds(f["plus"])
        for key in sorted(set(before) | set(after)):
            name, lower_is_weaker = key
            if key in before and key in after and before[key] != after[key]:
                weaker = after[key] < before[key] if lower_is_weaker else after[key] > before[key]
                level, how = (RED, "weaker") if weaker else (SKIP, "stricter")
                out.append(finding(level, "threshold", path, "%s %s: %g -> %g" % (name, how, before[key], after[key])))
            elif key in before and key not in after and not any(re.search(re.escape(name), l) for l in f["plus"]):
                out.append(finding(RED, "threshold", path, "%s removed (was %g)" % (name, before[key])))
        # The same number of check commands can still check less (`pytest tests` -> `pytest tests/test_one.py`).
        # A step's name or description mentioning a tool runs nothing.
        cmd = lambda l: CHECK_CMD.search(l) and not re.match(r"\s*-?\s*(name|description):", l)
        changed = [l.strip() for l in runs(f["minus"]) if cmd(l) and l.strip() not in {p.strip() for p in f["plus"]}]
        if changed and removed_checks <= 0:
            out.append(finding(READ, "check-changed", path, "a check command changed: %s" % "; ".join(changed[:3])))
        if is_ci and not soft and removed_checks <= 0 and not changed and (f["minus"] or f["status"] == "added"):
            out.append(finding(READ, "ci-changed", path, "workflow changed; check what runs and when"))

    # Suppressions: each one turns a check off for a line.
    for f in files:
        added = _count(f["plus"], SUPPRESS) - _count(f["minus"], SUPPRESS)
        if added > 0:
            out.append(finding(READ, "suppression", f["new"], "%d check suppression%s added (noqa, type: ignore, eslint-disable...)" %
                               (added, "" if added == 1 else "s")))

    # Protected paths: the files a team treats as rules. Binary ones too.
    for f in every:
        path = f["old"] if f["status"] == "deleted" else f["new"]
        if _match(path, protected) or (f["status"] == "renamed" and _match(f["old"], protected)):
            if f["status"] == "deleted":
                out.append(finding(RED, "protected", path, "protected file deleted"))
            else:
                out.append(finding(READ, "protected", path, "protected file changed; read the rule change"))

    order = {RED: 0, READ: 1, SKIP: 2}
    out.sort(key=lambda f: (order[f["level"]], f["path"]))
    return out


def git_diff(repo, base, head):
    """`git diff -M base...head`, the PR view: changes on head since it left base."""
    return subprocess.run(["git", "-C", repo, "diff", "-M", "--no-color", "%s...%s" % (base, head)],
                          capture_output=True, check=True).stdout.decode("utf-8", "replace")
