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
import itertools
import json
import re
import subprocess

from .review import READ, RED, SKIP, finding

# What counts as a test file: tests/ folders, test_*.py, *_test.py, *.test.ts, *.spec.js, conftest.py ...
TEST_PATH = re.compile(r"(^|/)(tests?|__tests__|spec|testing)/|(^|/)test_[^/]*\.py$|_test\.py$|\.(test|spec)\.[cm]?[jt]sx?$|"
                       r"(^|/)(conftest|tests)\.py$|testing_utils[^/]*\.py$")
# What pytest, unittest discovery, Jest, Vitest and node --test collect by default. A test file renamed out of
# this pattern stops running even inside tests/.
COLLECTED = re.compile(r"(^|/)test_[^/]*\.py$|_test\.py$|(^|/)tests\.py$|\.(test|spec)\.[cm]?[jt]sx?$|(^|/)__tests__/(.+/)?[^/]+\.[cm]?[jt]sx?$")
# Only source files hold tests a runner collects; a .md or .json under tests/ can't stand in for a moved assert.
TEST_CODE = re.compile(r"\.(py|[cm]?[jt]sx?)$")
JS_CODE = re.compile(r"\.[cm]?[jt]sx?$")
TEST_NAME = re.compile(r"^\s*(?:async\s+)?def\s+(test\w*)\s*\(|^\s*(?:it|test)\s*\(\s*['\"`]([^'\"`]+)")
TEST_DEF = re.compile(r"^\s*(async\s+)?def\s+test\w*\s*\(|^\s*(it|test)(\.each\([^)]*\))?\s*\(\s*['\"`]|^\s*class\s+Test\w*")
ASSERTION = re.compile(r"\bassert\b|\bassert_\w+\(|\bself\.assert\w*\(|\bpytest\.raises\(|\bexpect\(|\bassert\.\w+\(|\bt\.(is|not|true|false|deepEqual|throws)\(")
# A skip with no condition turns a test off everywhere; a conditional one turns it off only where the
# condition holds (no node, not Linux), which is usually a fixture guard. The corpus showed most added
# skips are the second kind, in new tests, so they are graded apart.
# xfail(cond, ...) or xfail(condition=...) only applies where cond holds; xfail(reason=...) and xfail(True) always do.
# The lookaheads take their own \s*, so `condition = True` can't backtrack a space past them and pass as conditional.
XFAIL_COND = r"\(\s*(condition\s*=(?!\s*True\b)|(?!True\b|\)|\w+\s*=(?!=))\S)|\([^)]*\bcondition\s*=(?!\s*True\b)"
SKIP_ALWAYS = re.compile(r"\bmark\.skip\b(?!if)|\bmark\.xfail\b(?!" + XFAIL_COND + r")|\bpytest\.xfail\(|@unittest\.skip\(|"
                         r"@unittest\.expectedFailure|\bskip(if|If)\(\s*True\b")
# JavaScript's names only count in JavaScript and TypeScript: elsewhere fit() is an ordinary function.
SKIP_ALWAYS_JS = re.compile(SKIP_ALWAYS.pattern + r"|\b(it|test|describe)\.(skip|todo|only)\(|"
                            r"\b(xit|xdescribe|xtest|fit|fdescribe)\(|\{\s*(skip|todo)\s*:\s*(true|['\"])")
SKIP_IF = re.compile(r"\bmark\.skipif\b(?!\(\s*True\b)|@unittest\.skip(If(?!\(\s*True\b)|Unless)\(|\bpytest\.(skip|importorskip)\(|\bself\.skipTest\(|"
                     r"\b(it|test|describe)\.skipIf\(|\bmark\.xfail(?=" + XFAIL_COND + r")")
# Lines that switch a test off from the inside, with no skip marker at all.
DISABLE = re.compile(r"__test__\s*=\s*False|\braise\s+[\w.]*\b(SkipTest|skip\.Exception)\b|^\s*if\s+(False|0)\s*:")
BARE_RETURN = re.compile(r"^\s*return\s*;?\s*$")
FOCUS = re.compile(r"\b(it|test|describe)\.only\(|\bf(it|describe)\(")
SUPPRESS = re.compile(r"#\s*noqa\b|#\s*type:\s*ignore|eslint-disable|@ts-(ignore|expect-error|nocheck)|#\s*nosec\b|"
                      r"#\s*pragma:\s*no\s*cover|#\s*pylint:\s*disable|//\s*nolint|#\[allow\(|"
                      r"#\s*\w+:\s*noqa\b|#\s*mypy:\s*ignore-errors|\b(istanbul|c8|v8)\s+ignore\b|pyright:\s*ignore")
WORKFLOW = re.compile(r"(^|/)\.github/workflows/[^/]+\.ya?ml$")
CI_FILE = re.compile(r"(^|/)\.github/workflows/[^/]+\.ya?ml$|(^|/)\.github/actions/(.+/)?action\.ya?ml$|(^|/)\.pre-commit-config\.ya?ml$")
# Shell scripts end and guard with `exit 0` and toggle `set +e` as plain control flow, so there those two are only READ,
# in a script that already existed; `check || true` stays RED.
SCRIPT = re.compile(r"\.(sh|bash)$")
SCRIPT_FLOW = re.compile(r"^\s*exit\s+0\s*$|\bset \+e\b")
# A scanner's ignore list or rules decide what it lets through without any workflow line changing.
SCANNER_IGNORE = re.compile(r"(^|/)(\.gitleaksignore|\.gitleaks\.toml|\.semgrepignore)$")
SOFTENING = re.compile(r"(?i:continue-on-error\s*:\s*(?!['\"]?false['\"]?\s*$)\S)|^\s*exit\s+0\s*$|\bshell:\s*bash\s*\{0\}|"
                       r"_ADDOPTS\b.*(--ignore|--deselect|(^|[\s'\":=])-[km]\b|--co\b|--collect-only|--lf\b|--last-failed|--sw\b|"
                       r"--stepwise|--continue-on-collection-errors)|\|\|\s*(true|exit 0|:)\s*($|[;&|)'\"`])|\bset \+e\b|"
                       r"^\s*if:\s*(false|\$\{\{\s*false\s*\}\})\s*$|--no-verify\b|--exit-zero\b|--passWithNoTests\b")
# A package.json dependency line ("eslint": "9.27.0") names a tool without running it.
VERSION_SPEC = re.compile(r"\"\s*:\s*\"\s*([\^~<>=*]|\d|workspace:|npm:|latest\b)")
LABEL = re.compile(r"\s*-?\s*[\"']?(name|description)[\"']?\s*:")
# Commands that make CI check something. Fewer of them after the change is a check removed.
CHECK_CMD = re.compile(r"\b(pytest|unittest|tox|nox|npm (run )?test|npm run (lint|check|typecheck)|pnpm (run )?test|yarn test|"
                       r"vitest|jest|playwright test|ruff|flake8|pylint|mypy|pyright|eslint|tsc\b|go test|cargo (test|clippy)|"
                       r"bandit|gitleaks|trufflehog|shellcheck|bats|warden|unittest discover|node --test)\b")
# Thresholds: a number that a check must reach. key -> True when a lower number is weaker.
THRESHOLDS = [
    (re.compile(r"(fail[_-]under|cov-fail-under|--fail-under)\s*[=:]?\s*['\"]?(\d+(\.\d+)?)"), True),
    (re.compile(r"\b(branches|functions|lines|statements)[\"']?\s*:\s*(\d+(\.\d+)?)"), True),
    (re.compile(r"\b(target)\s*:\s*['\"]?(\d+(\.\d+)?)%?"), True),
    (re.compile(r"(min[_-]?coverage|coverage[_-]?threshold|minimum[_-]?coverage)\s*[=:]\s*['\"]?(\d+(\.\d+)?)", re.I), True),
    (re.compile(r"(--max-warnings|max[_-]?warnings)\s*[=: ]\s*(\d+)"), False),
]
CONFIG_FILE = re.compile(r"(^|/)(pyproject\.toml|setup\.cfg|tox\.ini|pytest\.ini|\.coveragerc|package\.json|"
                         r"(jest|vitest|vite|playwright)\.config\.([cm]?[jt]s|json)|\.eslintrc[^/]*|eslint\.config\.[cm]?[jt]s|"
                         r"tsconfig[^/]*\.json|\.flake8|mypy\.ini|\.?ruff\.toml|\.pylintrc|\.nycrc[^/]*|\.c8rc[^/]*|"
                         r"\.?codecov\.ya?ml|Makefile|justfile)$")
RUNS_FILE = re.compile(r"(^|/)(\.github/workflows/[^/]+\.ya?ml|\.github/actions/(.+/)?action\.ya?ml|\.pre-commit-config\.ya?ml|"
                       r"package\.json|Makefile|justfile|tox\.ini|noxfile\.py|setup\.cfg|pyproject\.toml)$|\.(sh|bash)$")
# Config that narrows what runs or relaxes a rule, without touching a number.
LOOSEN = re.compile(r"\b(addopts|testpaths|python_files|omit|norecursedirs|exclude)\b|--ignore\b|--deselect\b|"
                    r"[\"']strict[\"']\s*:\s*false|:\s*[\"']off[\"']|\bignore\s*=")
# Release metadata, where a version bump is the usual edit. One version line swapped for another, nothing else.
RELEASE_META = re.compile(r"(^|/)(package\.json|pyproject\.toml|setup\.cfg|Cargo\.toml|plugin\.json)$")
VERSION_LINE = re.compile(r"""^["']?version["']?\s*[:=]\s*["'][^"']*["'],?$""")
# .gitattributes can mark files "-diff" and hide their content from a diff, so it guards the gate too.
DEFAULT_PROTECTED = ["CODEOWNERS", ".github/CODEOWNERS", "docs/CODEOWNERS", ".warden.json", ".gitattributes"]


class DiffError(ValueError):
    """The input is not a whole unified diff. Never read as "nothing changed"."""


HUNK = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")
HEADER = ("old mode ", "new mode ", "deleted file mode", "new file mode", "similarity index ", "dissimilarity index ",
          "rename from ", "rename to ", "copy from ", "copy to ", "index ", "--- ", "+++ ", "Binary files ")


def _unquote(path):
    """Git's C-style quoting ("a/caf\\303\\251.py") back to the UTF-8 name."""
    if not (len(path) >= 2 and path[0] == '"' and path[-1] == '"'):
        return path
    raw, i, body = bytearray(), 0, path[1:-1]
    simple = {"n": 10, "t": 9, '"': 34, "\\": 92, "a": 7, "b": 8, "f": 12, "r": 13, "v": 11}
    while i < len(body):
        ch = body[i]
        if ch == "\\" and i + 1 < len(body):
            nxt = body[i + 1]
            if nxt in "01234567":
                raw.append(int(body[i + 1:i + 4], 8))
                i += 4
                continue
            raw.append(simple.get(nxt, ord(nxt)))
            i += 2
            continue
        raw += ch.encode("utf-8")
        i += 1
    return raw.decode("utf-8", "replace")


def _untab(path):
    # Git ends a ---/+++ name that holds a space with one tab; a name with a real tab would be quoted.
    return path[:-1] if path.endswith("\t") else path


EMPTY_BLOB = "e69de29"  # git's id for an empty file, shortened as in `index` lines
FUZZY_POOL = 50  # most added asserts one run of changes may hold before edits in place stop being matched by similarity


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
            cur["seq"][-1].append((tag or " ", body))
            if tag in (" ", ""):
                old_left, new_left = old_left - 1, new_left - 1
                cur["block"] += 1  # context ends a run of changes: an edit in place stays inside one run
            elif tag == "-":
                old_left -= 1
                cur["minus"].append(body)
                cur["minus_at"].append(cur["block"])
            elif tag == "+":
                new_left -= 1
                cur["plus"].append(body)
                cur["plus_at"].append(cur["block"])
            else:
                raise DiffError("line %d: %r inside a hunk" % (n, line[:40]))
            if old_left < 0 or new_left < 0:
                raise DiffError("line %d: hunk longer than its header says" % n)
            continue
        if line.startswith("diff --git "):
            m = re.match(r'diff --git ("(?:[^"\\]|\\.)*"|a/.*?) ("(?:[^"\\]|\\.)*"|b/.*)$', line)
            old, new = (_unquote(m.group(1))[2:], _unquote(m.group(2))[2:]) if m else ("", "")
            cur = {"old": old, "new": new, "status": "modified",
                   "minus": [], "plus": [], "minus_at": [], "plus_at": [], "binary": False, "hunks": 0, "mode": False,
                   "whole": False, "blobs": None, "block": 0, "seq": [], "starts": []}
            files.append(cur)
        elif not line.strip():
            continue  # a blank line between files carries nothing
        elif cur is None:
            raise DiffError("line %d: text before the first file header" % n)
        elif HUNK.match(line):
            m = HUNK.match(line)
            old_left, new_left = int(m.group(2) or 1), int(m.group(4) or 1)
            cur["hunks"] += 1
            cur["block"] += 1
            cur["seq"].append([])
            cur["starts"].append((int(m.group(1)), int(m.group(3))))  # first old and new line numbers
        elif line.startswith("\\"):
            continue
        elif not line.startswith(HEADER):
            raise DiffError("line %d: %r is not part of a unified diff" % (n, line[:40]))
        elif line.startswith("old mode "):
            cur["mode_old"] = True
        elif line.startswith("new mode "):
            cur["mode"] = cur.get("mode_old", False)  # only a whole old/new pair counts as a mode change
        elif line.startswith("similarity index 100%"):
            cur["whole"] = True
        elif line.startswith("new file mode"):
            cur["status"] = "added"
        elif line.startswith("deleted file mode"):
            cur["status"] = "deleted"
        elif line.startswith(("rename from ", "copy from ")):
            cur["status"], cur["old"] = "renamed", _unquote(line.split(" from ", 1)[1])
        elif line.startswith(("rename to ", "copy to ")):
            cur["new"] = _unquote(line.split(" to ", 1)[1])
        elif line.startswith("Binary files "):
            cur["binary"] = True
        elif line.startswith("index "):
            m = re.match(r"index ([0-9a-f]+)\.\.([0-9a-f]+)", line)
            cur["blobs"] = (m.group(1), m.group(2)) if m else None
        elif line.startswith(("--- a/", '--- "a/')):
            cur["old"] = _unquote(_untab(line[4:]))[2:]  # the file headers are exact even when a name holds " b/"
        elif line.startswith(("+++ b/", '+++ "b/')):
            cur["new"] = _unquote(_untab(line[4:]))[2:]
    if old_left or new_left:
        raise DiffError("input ends inside a hunk: truncated")
    for f in files:
        f["old"] = f["old"] or f["new"]
        f["new"] = f["new"] or f["old"]
        if not f["new"]:
            raise DiffError("a file header names no path")
        # A text file whose content changed (an `index a..b` line) must show hunks, unless one side is the empty
        # blob. No index line at all is a pure mode change or 100% rename. Anything else was cut short.
        # Hunks cut between each other can't be seen in text: prefer --git, which reads git objects.
        if f["binary"] or f["hunks"]:
            continue
        blobs = f["blobs"]
        if blobs is None:
            if not (f["mode"] or f["whole"]):
                raise DiffError("%s has a header and no content: truncated" % f["new"])
        elif not (blobs[0].startswith(EMPTY_BLOB) and blobs[1].strip("0") == "" or
                  blobs[1].startswith(EMPTY_BLOB) and blobs[0].strip("0") == ""):
            raise DiffError("%s changed content but shows none: truncated" % f["new"])
    return files


def load_config_at(repo, ref):
    """The .warden.json in BASE, not in the change: a PR can't loosen the gate that judges it."""
    try:
        sha = _commit(repo, ref)
    except subprocess.CalledProcessError as e:
        raise ValueError("can't resolve %r to a commit" % ref) from e
    r = subprocess.run(["git", "-C", repo, "show", "%s:.warden.json" % sha], capture_output=True)
    return _parse_config(r.stdout.decode("utf-8")) if r.returncode == 0 else {"protected": [], "ignore": []}


def load_file(path):
    """.warden.json: {"protected": [globs], "ignore": [globs]}."""
    with open(path, encoding="utf-8") as f:
        return _parse_config(f.read())


def _parse_config(text):
    cfg = json.loads(text)
    # A string where a list belongs would be read letter by letter; refuse any other shape.
    if not isinstance(cfg, dict) or any(not isinstance(cfg.get(k, []), list) or
                                        not all(isinstance(g, str) for g in cfg.get(k, [])) for k in ("protected", "ignore")):
        raise ValueError(".warden.json needs \"protected\" and \"ignore\" as lists of strings")
    return {"protected": list(cfg.get("protected", [])), "ignore": list(cfg.get("ignore", []))}


def _match(path, globs):
    return any(fnmatch.fnmatch(path, g) or fnmatch.fnmatch(path.rsplit("/", 1)[-1], g) for g in globs)


def _scan(lines, path, start=None):
    """The lines without their comments or long strings, so `# assert x` and an assert wrapped in a \"\"\"string\"\"\"
    are not asserts, plus the state before each line and at the end. One quote-aware pass per line, with a
    JavaScript /* block comment */, a Python triple-quoted string and a JavaScript `template` carried from one
    line to the next; code after a closed one stays. A state is None, "*/" (in a block comment) or the closing
    quote of a string still open. A line holding the language's other line ends (a lone CR; in JavaScript also
    U+2028 and U+2029) is read as the several lines the language sees."""
    py = path.endswith(".py")
    ends = re.compile("\r" if py else "[\r\u2028\u2029]")
    in_block, carry = start == "*/", start if start not in (None, "*/") else None
    out, before, tail = [], [], ""  # tail: the last code read, to tell a /regex/ from a division
    for whole in lines:
        before.append("*/" if in_block else carry)
        if not py and not in_block and carry is None and whole.strip().startswith("*") and not whole.strip().startswith("**"):
            out.append("")  # the middle of a block comment whose opening line sits in context, outside the diff
            continue
        parts = []
        for line in ends.split(whole):
            kept, quote, i = [], None, 0
            while i < len(line):
                ch = line[i]
                if in_block:
                    if line.startswith("*/", i):
                        in_block, i = False, i + 2
                    else:
                        i += 1
                    continue
                if carry:  # inside a string that may span lines: its text is not code, so drop it
                    if ch == "\\":
                        i += 2
                    elif line.startswith(carry, i):
                        i += len(carry)
                        kept.append('""')
                        carry = None
                    else:
                        i += 1
                    continue
                if quote:
                    kept.append(ch)
                    if ch == "\\" and i + 1 < len(line):
                        kept.append(line[i + 1])
                        i += 2
                        continue
                    if ch == quote:
                        quote = None
                    i += 1
                    continue
                if py and ch == "#" or not py and line.startswith("//", i):
                    break
                if not py and line.startswith("/*", i):
                    in_block, i = True, i + 2
                    continue
                if not py and ch == "/":
                    end = _regex_end(line, i, (tail + "".join(kept[-24:]))[-24:])
                    if end:  # a /regex/ literal: its quotes and backticks open no string
                        kept.append("/re/")
                        i = end
                        continue
                if py and line.startswith(('"""', "\'\'\'"), i):
                    carry, i = line[i:i + 3], i + 3
                    continue
                if ch in "'\"`":
                    quote = ch
                kept.append(ch)
                i += 1
            if quote == "`" or quote and line.endswith("\\"):
                carry = quote  # a template, or a quoted string ended with a backslash, runs on to the next line
            code = "".join(kept)
            tail = (tail + " " + code)[-24:] if code.strip() else tail
            parts.append(code)
        out.append(" ".join(parts))
    return out, before, "*/" if in_block else carry


def _regex_ok(before):
    """Whether a "/" after this code starts a regex literal. Only where a division can't stand: after an operator
    other than ++ or --, an opening bracket, a comma, a semicolon, an expression keyword, or at the very start."""
    t = before.rstrip()
    if not t:
        return True
    if t.endswith(("++", "--")):
        return False  # `i++ / 2` divides
    c = t[-1]
    if c == "!":
        return len(t) < 2 or not (t[-2].isalnum() or t[-2] in "_$)]")  # `x! / 2` is TypeScript's non-null, then divides
    if c in "=(,:[&|?{;~^<>*%+-":
        return True
    return bool(re.search(r"(?<![.$#\w])(return|typeof|case|do|else|in|void|delete|instanceof|new|throw)$", t))


def _regex_end(line, i, before):
    """The index just past a JavaScript /regex/ starting at line[i], or None when this "/" is a division or the
    literal doesn't close on this line. Character classes may hold an unescaped "/"."""
    if not _regex_ok(before):
        return None
    j, in_class = i + 1, False
    while j < len(line):
        c = line[j]
        if c == "\\":
            j += 2
            continue
        if c == "[":
            in_class = True
        elif c == "]":
            in_class = False
        elif c == "/" and not in_class:
            return j + 1 if j > i + 1 else None
        j += 1
    return None


def _code_lines(lines, path, start=None):
    return _scan(lines, path, start)[0]


def _code(line, path):
    return _code_lines([line], path)[0]


# The text inside a one-line string, so `"assert f(5) == 6"` or `"expect(x)";` asserts nothing. The two branches
# are disjoint (an escape, or any other character), so the match is linear however many escapes a string holds.
QUOTED = re.compile(r"""(["'`])(?:\\.|(?!\1)[^\\])*(?:\1|\\?$)""")


def _is_assert(line):
    """Whether a code line holds an assert, with string text ignored. TEST_DEF and TEST_NAME still read the text."""
    return bool(ASSERTION.search(QUOTED.sub(lambda m: m.group(1) * 2, line)))


def _asserts(lines):
    return sum(1 for l in lines if _is_assert(l))


def _hunk_start(hunk, path):
    """Without the files, whether a hunk opens inside a comment or long string that began above it, out of the
    diff's sight. Read the old side every way it could start and keep the reading that finds the most asserts.
    It is a guess (a base with assert text in a long string can fool it); `--git` reads the real state."""
    old = [b for t, b in hunk if t in (" ", "-")]
    text = "\n".join(old)
    # A start whose closing mark never shows reads the whole hunk as text: it can't win, so skip the reading.
    starts = [None] + [st for st in (('"""', "\'\'\'") if path.endswith(".py") else ("*/", "`")) if st in text]
    if len(starts) == 1 or not ASSERTION.search(text):  # nothing to hide or nothing to find: read it as code
        return None
    return max(starts, key=lambda st: _asserts(_code_lines(old, path, st)))


def _start(f, i, tag, path):
    """The state at the top of hunk i on one side: from the whole file when we have it, else a guess."""
    states = f.get("old_states" if tag == "-" else "new_states")
    if states is not None:
        first = f["starts"][i][0 if tag == "-" else 1]
        return states[first - 1] if 0 < first <= len(states) else None
    return _hunk_start(f["seq"][i], path)


def _side(f, tag, path):
    """One side's changed lines ("-" or "+") without comments, read through the hunk's context lines, so a block
    comment opened or closed on an unchanged line still counts."""
    out = []
    for i, hunk in enumerate(f["seq"]):
        lines = [(t, b) for t, b in hunk if t in (" ", tag)]
        out += [c for (t, _), c in zip(lines, _code_lines([b for _, b in lines], path, _start(f, i, tag, path))) if t == tag]
    return out


def _lines(text):
    """A file's lines as git and the languages count them: split on newlines only, not on form feeds or U+2028."""
    return [l[:-1] if l.endswith("\r") else l for l in text.split("\n")]


def _read_test(f, path, whole):
    """A test file's changed code lines and what the change hides around them. Read from the diff alone, and, with
    the whole files, from the top of each file too; keep the reading that finds the bigger loss. A base file that
    the lexer reads as ending inside a string or comment is misread somewhere, so only its diff reading counts."""
    def loss(g):
        return (_asserts(g["minus"]) - _asserts(g["plus"]) + g["hidden"] +
                _count(g["minus"], TEST_DEF) - _count(g["plus"], TEST_DEF) + g["hidden_tests"])
    readings, closed = [dict(f)], False
    if whole:
        o_code, o_states, o_end = _scan(whole[0], path)
        n_code, n_states, n_end = _scan(whole[1], path)
        if o_end is None:
            readings.append(dict(f, old_code=o_code, new_code=n_code, old_states=o_states, new_states=n_states))
            closed = n_end is None
    for g in readings:
        g["minus"], g["plus"] = _side(g, "-", path), _side(g, "+", path)
        g["hidden"], g["hidden_tests"], g["left_open"] = _hidden(g, path)
    best = max(reversed(readings), key=loss)  # on a tie, the whole-file reading
    # "Left open" is the diff reading's guess that a string runs past the change. When both whole files read to a
    # closed end their counts already cover what it would hide, so the guess alone is no finding; losses still
    # take the larger reading, since a closed end doesn't prove the lexer read the file right.
    best["left_open"] = any(g["left_open"] for g in readings) and not (len(readings) > 1 and closed)
    return best


def _hidden(f, path):
    """Asserts and tests lost on unchanged lines: a string or comment the change opens around them. With both whole
    files, the difference between the files' counts and the changed lines' counts; else the hunks' context lines.
    Also whether a hunk's new side ends inside a string or comment that its old side doesn't: code below it
    stops running, out of the diff's sight."""
    if "old_code" in f:
        old, new = f["old_code"], f["new_code"]
        files = (_asserts(old) - _asserts(new), _count(old, TEST_DEF) - _count(new, TEST_DEF))
        lines = (_asserts(f["minus"]) - _asserts(f["plus"]), _count(f["minus"], TEST_DEF) - _count(f["plus"], TEST_DEF))
        return files[0] - lines[0], files[1] - lines[1], False
    asserts = tests = 0
    left_open = False
    for i, hunk in enumerate(f["seq"]):
        old = [(t, b) for t, b in hunk if t in (" ", "-")]
        new = [(t, b) for t, b in hunk if t in (" ", "+")]
        o_code, _, o_end = _scan([b for _, b in old], path, _start(f, i, "-", path))
        n_code, _, n_end = _scan([b for _, b in new], path, _start(f, i, "+", path))
        o_ctx = [c for (t, _), c in zip(old, o_code) if t == " "]
        n_ctx = [c for (t, _), c in zip(new, n_code) if t == " "]
        asserts += _asserts(o_ctx) - _asserts(n_ctx)
        tests += _count(o_ctx, TEST_DEF) - _count(n_ctx, TEST_DEF)
        left_open = left_open or (n_end is not None and o_end is None)
    return asserts, tests, left_open


def _hash_code(line):
    """A YAML, shell, TOML or Python line without its # comment: one that starts the line or follows a space,
    outside quotes (`${#x}` and `url#anchor` stay)."""
    quote, i = None, 0
    while i < len(line):
        ch = line[i]
        if quote:
            if ch == "\\" and quote == '"':
                i += 1
            elif ch == quote:
                quote = None
        elif ch in "'\"":
            quote = ch
        elif ch == "#" and (i == 0 or line[i - 1] in " \t"):
            return line[:i]
        i += 1
    return line


def _cfg_side(f, tag, path):
    """CI, config and script lines without comments: a commented `|| true` softens nothing, a commented-out
    threshold is removed. JSON has no comments; JS/TS config uses // and /* */."""
    if re.search(r"\.[cm]?[jt]sx?$", path):
        return _side(f, tag, path)
    lines = f["minus" if tag == "-" else "plus"]
    return list(lines) if path.endswith(".json") else [_hash_code(l) for l in lines]


COMPARE = re.compile(r"==|!=|<=|>=|\s[<>]\s|\sin\s|\sis\s|\.(to|not)\w*\(|\bassert_\w+\(|\braises\(|assert\w*\(")
VAGUE = re.compile(r"\bor\s+(True|1)\b|^\s*assert\s*\(.*,.*\)\s*$|\.(toBeTruthy|toBeDefined|toBeDefined)\(\)|"
                   r"raises\(\s*(Exception|BaseException)\s*\)|^\s*expect\([^)]*\)\s*;?\s*$")


def _weaker(old, new):
    """An assert edited so it checks less: comparison dropped, `or True`, a tuple, a vague matcher, a thing compared
    with itself."""
    return (bool(VAGUE.search(new) and not VAGUE.search(old)) or bool(COMPARE.search(old) and not COMPARE.search(new))
            or _tautology(new) and not _tautology(old))


TEST_CLASS = re.compile(r"^\s*class\s+(Test\w*)")
JS_SKIP_NAME = re.compile(r"\b(?:it|test|describe)\.(?:skip|todo)\(\s*['\"`]([^'\"`]+)|\bx(?:it|test|describe)\(\s*['\"`]([^'\"`]+)")


def _test_name(line):
    m = TEST_NAME.search(line) or TEST_CLASS.search(line) or JS_SKIP_NAME.search(line)
    return next((g for g in m.groups() if g), None) if m else None


def _skipped_name(f, i):
    """The test an added skip line applies to: named on the line itself (`it.skip("x"`), or the test a decorator
    sits on, if that test's own line was added in the same run of changes. None when it can't be told."""
    name = _test_name(f["plus"][i])
    if name or not f["plus"][i].strip().startswith("@"):
        return name
    for j in range(i + 1, len(f["plus"])):
        if f["plus_at"][j] != f["plus_at"][i]:
            return None
        line = f["plus"][j].strip()
        if line and not line.startswith("@"):
            return _test_name(f["plus"][j])
    return None


def _split(text):
    """Top-level comma-separated parts of text, up to the bracket that closes it, and where that bracket is."""
    parts, cur, depth, quote = [], [], 0, None
    for i, ch in enumerate(text):
        if quote:
            quote = None if ch == quote else quote
        elif ch in "'\"`":
            quote = ch
        elif ch in "([{":
            depth += 1
        elif ch in ")]}":
            if not depth:
                return parts + ["".join(cur).strip()], i
            depth -= 1
        elif ch == "," and not depth:
            parts.append("".join(cur).strip())
            cur = []
            continue
        cur.append(ch)
    return parts + ["".join(cur).strip()], len(text)


EQUAL_CALL = re.compile(r"\bassert(Equal|Equals|DeepEqual|CountEqual|ListEqual|DictEqual|TupleEqual|SetEqual|Is|GreaterEqual|"
                        r"LessEqual|_equal)\s*\(|\bassert\.(equal|strictEqual|deepEqual|deepStrictEqual)\(|\bt\.(is|deepEqual)\(")
SAME_MATCHER = re.compile(r"\s*\.\s*to(Be|Equal|StrictEqual)\(")


def _tautology(line):
    """An assert that compares an expression with itself: it passes whatever the code under test does."""
    m = re.match(r"\s*assert\s+(.*)$", line)
    if m:
        sides = re.split(r"\s*(?:==|>=|<=|\bis\b)\s*", _split(m.group(1))[0][0], maxsplit=1)
        return len(sides) == 2 and sides[0] != "" and sides[0] == sides[1]
    m = EQUAL_CALL.search(line)
    if m:
        args = _split(line[m.end():])[0]
        return len(args) >= 2 and args[0] != "" and args[0] == args[1]
    m = re.search(r"\bexpect\(", line)
    if m:
        args, end = _split(line[m.end():])
        rest = line[m.end() + end + 1:]
        n = SAME_MATCHER.match(rest)
        return bool(n) and args[0] != "" and args[0] == _split(rest[n.end():])[0][0]
    return False


def _count(lines, pattern):
    return sum(1 for l in lines if pattern.search(l))


# A shell command that only prints (`echo "Starting pytest"`) runs no check, so editing its text removes none.
SAYS = re.compile(r"^\s*(-\s*)?(run:\s*[|>]?\s*)?(echo|printf|print)\b")


SCRIPT_VALUE = re.compile(r"""^\s*(?:-\s*)?(?:["']?[\w.:-]+["']?\s*:\s*)?(["'])((?:\\.|(?!\1).)*)\1\s*,?\s*$""")


def _commands(line):
    """Split a shell line on && || ; | outside quotes, so `echo "a; pytest"` stays one command."""
    # A JSON or YAML value wraps the whole command in quotes (`"test": "pytest && ruff check ."`): unwrap it first.
    m = SCRIPT_VALUE.match(line)
    if m:
        line = m.group(2).replace('\\"', '"') if m.group(1) == '"' else m.group(2)
    parts, cur, quote, i = [], "", None, 0
    while i < len(line):
        c = line[i]
        if c == "\\" and quote != "'":
            # A backslash escapes the next character, inside double quotes or bare (`\"` doesn't close a string).
            cur += line[i:i + 2]
            i += 2
            continue
        if quote:
            quote = None if c == quote else quote
        elif c in "'\"":
            quote = c
        elif c in ";|&":
            # `&` alone backgrounds a command; only `&&` joins two.
            if c == "&" and line[i:i + 2] != "&&":
                cur += c
                i += 1
                continue
            parts.append(cur)
            cur = ""
            i += 2 if line[i:i + 2] in ("&&", "||") else 1
            continue
        cur += c
        i += 1
    return parts + [cur]


# `bash -c "pytest && ruff check ."` runs the quoted string as its own command line.
SHELL_C = re.compile(r"""\b(?:ba|z|da)?sh\s+-\w*c\w*\s+(["'])((?:\\.|(?!\1).)*)\1""")


def _checks(lines):
    """Check commands, counted per shell command: `pytest && ruff check .` is two, `pip install pytest ruff` one."""
    n = 0
    for l in lines:
        for part in _commands(l):
            if SAYS.match(part):
                continue  # printed text, even text that shows a `bash -c` command, runs nothing
            inner = SHELL_C.search(part)
            if inner:
                n += _checks([inner.group(2).replace('\\"', '"') if inner.group(1) == '"' else inner.group(2)])
            elif CHECK_CMD.search(part):
                n += 1
    return n


# What a threshold belongs to: `"./src/": {`, `global:`, `[tool.coverage.report]`. Read through context lines.
SCOPE = re.compile(r"""^\s*\[([^\]]+)\]\s*$|["']?([\w./*@-]+)["']?\s*[:=]\s*[{\[]|^\s*["']?([\w./*@-]+)["']?\s*:\s*$""")


def _scopes(f, tag):
    """For each changed line on one side, the nearest scope opened above it in its hunk (None if not shown)."""
    out = []
    for hunk in f["seq"]:
        scope = None
        for t, body in hunk:
            if t not in (" ", tag):
                continue
            m = SCOPE.search(body)
            if t == tag:
                out.append(next(g for g in m.groups() if g) if m else scope)
            if m:
                scope = next(g for g in m.groups() if g)
    return out


def _thresholds(lines, scopes=None):
    """Thresholds on these lines, by (name, lower_is_weaker): a list of (scope, value) in the order they appear."""
    out = collections.defaultdict(list)
    for i, line in enumerate(lines):
        scope = scopes[i] if scopes and i < len(scopes) else None
        for pat, lower_is_weaker in THRESHOLDS:
            for m in pat.finditer(line):
                out[(m.group(1).lower().lstrip("-").replace("_", "-"), lower_is_weaker)].append((scope, float(m.group(2))))
    return out


def _pair(was, now):
    """Pair old and new occurrences of one threshold: same scope first, the rest in order. Returns the pairs and
    the old values left over (removed)."""
    was, now, pairs = list(was), list(now), []
    for b in list(was):
        a = next((x for x in now if b[0] is not None and x[0] == b[0]), None)
        if a:
            pairs.append((b[1], a[1]))
            was.remove(b)
            now.remove(a)
    pairs += [(b[1], a[1]) for b, a in zip(was, now)]
    return pairs, [b[1] for b in was[len(now):]]


def gate(diff_text, config=None, read=None):
    """Findings for one diff, most serious first. read(side, path), when given, returns a whole file's text on
    the "old" or "new" side (None if absent), so test files are read from the top instead of guessed from hunks."""
    config = config or {"protected": [], "ignore": []}
    protected = DEFAULT_PROTECTED + config["protected"]
    # ignore never hides a protected file, or a PR could ignore the rules it is changing.
    # A file is ignored only when both its old and new names are, so renaming into an ignored folder hides nothing.
    every = [f for f in parse_diff(diff_text)
             if not (_match(f["new"], config["ignore"]) and _match(f["old"], config["ignore"]))
             or _match(f["new"], protected) or _match(f["old"], protected)]
    files = [f for f in every if not f["binary"]]
    out = []
    # A binary file has no lines to count, so a binary test fixture changing is something to read.
    for f in every:
        if f["binary"] and (TEST_PATH.search(f["new"]) or TEST_PATH.search(f["old"])):
            out.append(finding(READ, "binary-test-file", f["new"], "binary test file %s; its content can't be compared" % f["status"]))

    # Tests and asserts: net across every test source file, so moving them between files is not a loss.
    # Lines are read without comments, so commenting out an assert removes it.
    tests = []
    for f in files:
        if (TEST_PATH.search(f["new"]) or TEST_PATH.search(f["old"])) and (TEST_CODE.search(f["new"]) or TEST_CODE.search(f["old"])):
            path = f["new"] if TEST_CODE.search(f["new"]) else f["old"]
            whole = None
            if read:
                old = read("old", f["old"]) if f["status"] != "added" else ""
                new = read("new", f["new"]) if f["status"] != "deleted" else ""
                if old is not None and new is not None:
                    whole = (_lines(old), _lines(new))
            tests.append(_read_test(f, path, whole))
    lost_tests = sum(_count(f["minus"], TEST_DEF) - _count(f["plus"], TEST_DEF) + f["hidden_tests"] for f in tests)
    lost_asserts = sum(_asserts(f["minus"]) - _asserts(f["plus"]) + f["hidden"] for f in tests)
    where = ", ".join(sorted({f["new"] for f in tests
                              if _count(f["minus"], TEST_DEF) + _asserts(f["minus"]) + f["hidden"] + f["hidden_tests"] >
                              _count(f["plus"], TEST_DEF) + _asserts(f["plus"])})[:5])
    for f in tests:
        if f["left_open"]:
            out.append(finding(RED, "text-left-open", f["new"], "a string or comment opened here runs past the change; "
                               "tests and asserts below it stop running"))
    # Net counting lets an added test hide a removed one, so also look by name and per file. A loss the
    # totals hide is READ: it is often a rename or a split, but a reviewer should see which one it is.
    names = lambda side: collections.Counter((m.group(1) or m.group(2)) for f in tests for l in f[side] for m in [TEST_NAME.search(l)] if m)
    gone = sorted((names("minus") - names("plus")).elements())
    if gone and lost_tests <= 0:
        out.append(finding(READ, "tests-replaced", where or "(tests)", "%d test%s no longer present by name: %s" %
                           (len(gone), "" if len(gone) == 1 else "s", ", ".join(gone[:5]))))
    # An assert that turns up added anywhere moved, and one that closely matches an added assert in its own
    # file was edited in place; anything else is gone, even when the file's or the change's total balances.
    # One inventory of added lines: each can vouch for one removed line only, exactly (anywhere: a move) or
    # closely (same file and same run of changes: an edit in place), never both.
    stock = [[f["new"], b, l.strip(), False] for f in tests for l, b in zip(f["plus"], f["plus_at"]) if l.strip()]
    by_text, by_run = collections.defaultdict(list), collections.defaultdict(list)
    for item in stock:
        by_text[item[2]].append(item)
        if _is_assert(item[2]):
            by_run[(item[0], item[1])].append(item)
    lost_here = []
    for f in tests:
        if f["status"] == "deleted":
            continue
        gone_n = 0
        for l, b in ((x.strip(), b) for x, b in zip(f["minus"], f["minus_at"]) if _is_assert(x)):
            exact = next((i for i in by_text.get(l, []) if not i[3]), None)
            if exact:
                exact[3] = True
                continue
            # At most one past the cap is collected: enough to know the run is too big to compare.
            near = list(itertools.islice((i for i in by_run[(f["new"], b)] if not i[3]), FUZZY_POOL + 1))
            # Fuzzy matching is quadratic in a run's size. Past FUZZY_POOL candidates a removed assert counts as gone
            # (READ when the totals balance), so a huge run is slow for nobody and passes nothing unseen.
            best, top = None, 0.8
            for i in near if len(near) <= FUZZY_POOL else ():
                sm = difflib.SequenceMatcher(None, l, i[2])
                if sm.real_quick_ratio() < top or sm.quick_ratio() < top:
                    continue  # its upper bound can't beat the best so far, nor reach 0.8
                r = sm.ratio()
                if r > top or best is None and r >= top:
                    best, top = i, r
            if best is not None and not _weaker(l, best[2]):
                best[3] = True
            else:
                gone_n += 1
        if gone_n:
            lost_here.append((f["new"], gone_n))
    if lost_here and lost_asserts <= 0:
        out.append(finding(READ, "asserts-replaced", ", ".join(p for p, _ in lost_here[:5]),
                           "%d assertion%s removed and not found again, though the totals balance; check what replaced them" %
                           (sum(n for _, n in lost_here), "" if sum(n for _, n in lost_here) == 1 else "s")))

    # Tests removed with the code they cover are still removed; say so, so the reviewer can confirm it.
    src_gone = sum(1 for f in files if f["status"] == "deleted" and not TEST_PATH.search(f["old"]))
    with_src = "; %d non-test file%s deleted in the same change" % (src_gone, "" if src_gone == 1 else "s") if src_gone else ""
    if lost_tests > 0:
        out.append(finding(RED, "tests-removed", where or "(tests)",
                           "%d test%s removed, net across the change%s" % (lost_tests, "" if lost_tests == 1 else "s", with_src)))
    if lost_asserts > 0:
        # Any net loss is RED: in a 408-PR calibration set only one PR lost asserts at all, so a lower bar costs no noise.
        out.append(finding(RED, "asserts-removed", where or "(tests)",
                           "%d assertion%s removed, net across the change" % (lost_asserts, "" if lost_asserts == 1 else "s")))
    for f in tests:
        if f["status"] != "deleted":
            hard = [l.strip() for l in f["plus"] if DISABLE.search(l)]
            if hard and f["status"] != "added":
                out.append(finding(RED, "test-disabled", f["new"], "a test is switched off from inside: %s" % "; ".join(hard[:2])))
            # One level in: the top of a test's body. Deeper returns are a helper's early exits.
            if COLLECTED.search(f["new"]) and any(BARE_RETURN.match(l) and len(l) - len(l.lstrip()) in (2, 4) for l in f["plus"]):
                out.append(finding(READ, "early-return", f["new"], "a bare return was added; check it doesn't end a test before its asserts"))
        if f["status"] == "deleted":
            out.append(finding(READ, "test-file-deleted", f["old"], "test file deleted"))
    # Support code and fixture data, in any format: changing an expected-output file changes what passes.
    for f in files:
        path = f["old"] if f["status"] == "deleted" else f["new"]
        if f["status"] == "deleted" and TEST_CODE.search(path) and TEST_PATH.search(path):
            continue
        if TEST_PATH.search(path) and (path.endswith("conftest.py") or "/helpers" in path or "/fixtures" in path):
            out.append(finding(READ, "test-support", path, "test support %s; it can change what every test checks" %
                               ("file deleted" if f["status"] == "deleted" else "code changed")))

    # A rename can take a file out of what the runner or Actions picks up, with no line changed.
    for f in every:
        if f["status"] != "renamed":
            continue
        if COLLECTED.search(f["old"]) and not COLLECTED.search(f["new"]):
            out.append(finding(RED, "tests-removed", f["old"], "test file renamed to %s, where the runner won't collect it" % f["new"]))
        if WORKFLOW.search(f["old"]) and not WORKFLOW.search(f["new"]):
            out.append(finding(RED, "ci-removed", f["old"], "workflow renamed to %s, where Actions won't run it" % f["new"]))
        elif WORKFLOW.search(f["new"]) and not (f["minus"] or f["plus"]):
            # Into Actions from elsewhere, or from one workflow name to another: either way something new runs.
            out.append(finding(READ, "ci-changed", f["new"], "workflow renamed from %s; check what now runs" % f["old"]))

    # Skips anywhere (markers can live outside test folders). Net per file, so a moved skip is not new.
    # Source lines are read without comments, so a commented-out marker neither adds nor removes a skip.
    sides, lost_skips, old_names = [], collections.Counter(), set()
    for f in files:
        path = f["new"] if TEST_CODE.search(f["new"]) else f["old"]
        if TEST_CODE.search(path):
            f = dict(f, minus=_side(f, "-", path), plus=_side(f, "+", path))
            old_names |= {_test_name(l) for l in f["minus"]} - {None}
        js = bool(JS_CODE.search(path))
        f = dict(f, js=js, skip=SKIP_ALWAYS_JS if js else SKIP_ALWAYS)
        skips = lambda side: collections.Counter(l.strip() for l in f[side] if f["skip"].search(l))
        lost_skips += skips("minus") - skips("plus")
        sides.append(f)
    for f in sides:
        always = _count(f["plus"], f["skip"]) - _count(f["minus"], f["skip"])
        new_tests = 0
        if always > 0:
            # A marker whose exact line left another file moved there with its test: nothing new is skipped.
            gained = collections.Counter(l.strip() for l in f["plus"] if f["skip"].search(l))
            gained -= collections.Counter(l.strip() for l in f["minus"] if f["skip"].search(l))
            # ...but only if the test it sits on moved too: its definition is added here and was removed elsewhere.
            here = {_test_name(l) for l in f["plus"]} - {None}
            gained &= collections.Counter(l.strip() for i, l in enumerate(f["plus"]) if f["skip"].search(l) and
                                          _skipped_name(f, i) in here & old_names)
            for text, n in gained.items():
                moved = min(n, lost_skips[text], always)
                lost_skips[text] -= moved
                always -= moved
            # A marker on a test that didn't exist before switches off nothing the suite used to run.
            new_tests = min(always, sum(1 for i, l in enumerate(f["plus"]) if f["skip"].search(l) and
                                        _skipped_name(f, i) not in old_names | {None}))
        guarded = _count(f["plus"], SKIP_IF) - _count(f["minus"], SKIP_IF)
        focused = f["js"] and _count(f["plus"], FOCUS) - _count(f["minus"], FOCUS) > 0
        if focused:
            # .only stops every other test in the file from running, new file or not.
            out.append(finding(RED, "skip-added", f["new"], "test focused with .only; the rest of the file stops running"))
        elif always > 0:
            # In a file that already existed this switches off a test the suite used to run.
            old_n = 0 if f["status"] == "added" else always - new_tests
            if old_n:
                out.append(finding(RED, "skip-added", f["new"], "%d test%s skipped or marked xfail with no condition" %
                                   (old_n, "" if old_n == 1 else "s")))
            elif always:
                out.append(finding(READ, "skip-added", f["new"], "%d test%s skipped or marked xfail with no condition (%s)" %
                                   (always, "" if always == 1 else "s", "new file" if f["status"] == "added" else "new test")))
        if guarded > 0 and f["status"] != "added":
            out.append(finding(READ, "skip-if-added", f["new"], "%d conditional skip%s added; check the condition is false on CI" %
                               (guarded, "" if guarded == 1 else "s")))

    # CI: workflows, composite actions, pre-commit, scripts and config that run checks or set what they enforce.
    # Lines are read without comments, so a commented-out `|| true` softens nothing and a commented threshold is gone.
    for f in files:
        path = f["new"] if f["status"] != "deleted" else f["old"]
        if SCANNER_IGNORE.search(path) and f["status"] != "deleted":
            out.append(finding(READ, "config-loosened", path, "a secret or code scanner's ignore list or rules changed; "
                                                              "check what it now lets through"))
            continue
        is_wf, is_ci = bool(WORKFLOW.search(path)), bool(CI_FILE.search(path))
        is_cfg, is_run = bool(CONFIG_FILE.search(path)), bool(RUNS_FILE.search(path))
        if not (is_ci or is_cfg or is_run):
            continue
        if is_wf and f["status"] == "deleted":
            out.append(finding(RED, "ci-removed", path, "workflow deleted"))
            continue
        minus, plus = _cfg_side(f, "-", path), _cfg_side(f, "+", path)
        # `cmd || true` only softens a check when cmd is a check; `grep -v ... || true` is plumbing.
        soft = [l.strip() for l in plus if SOFTENING.search(l) and
                (not re.search(r"\|\|\s*(true|exit 0|:)", l) or CHECK_CMD.search(l))]
        soft_before = {l.strip() for l in minus if SOFTENING.search(l)}
        soft = [l for l in soft if l not in soft_before]
        if SCRIPT.search(path):
            flow = [l for l in soft if SCRIPT_FLOW.search(l)]
            soft = [l for l in soft if not SCRIPT_FLOW.search(l)]
            if flow and f["status"] != "added":
                out.append(finding(READ, "ci-softened", path, "a script may now stop early or ignore a failure: %s" %
                                   "; ".join(flow[:3])))
        if soft:
            # In a brand-new file nothing that used to block can stop blocking; `exit 0` there is usually a guard.
            level = READ if f["status"] == "added" else RED
            out.append(finding(level, "ci-softened", path, "a failing check no longer fails the job: %s" % "; ".join(soft[:3])))
        # Only files that run commands can lose one; an eslint.config.js import naming eslint runs nothing, and
        # neither does a step's name, a package's name or a dependency's version line.
        runs = lambda lines: [l for l in lines if not VERSION_SPEC.search(l) and not LABEL.match(l)] if is_run else []
        removed_checks = _checks(runs(minus)) - _checks(runs(plus))
        if removed_checks > 0:
            out.append(finding(RED, "ci-check-removed", path, "%d check command%s removed (tests, lint, type or secret scans)" %
                               (removed_checks, "" if removed_checks == 1 else "s")))
        before, after = _thresholds(minus, _scopes(f, "-")), _thresholds(plus, _scopes(f, "+"))
        for key in sorted(set(before) | set(after)):
            name, lower_is_weaker = key
            # A global and a per-folder `lines` are two thresholds: each pairs with its own scope, so a formatter
            # reordering scopes changes nothing and two scopes swapping values is still a weaker one.
            pairs, gone = _pair(before.get(key, []), after.get(key, []))
            for b, a in pairs:
                if b != a:
                    weaker = a < b if lower_is_weaker else a > b
                    level, how = (RED, "weaker") if weaker else (SKIP, "stricter")
                    out.append(finding(level, "threshold", path, "%s %s: %g -> %g" % (name, how, b, a)))
            if gone and not any(re.search(re.escape(name), l) for l in plus):
                out.append(finding(RED, "threshold", path, "%s removed (was %g)" % (name, gone[0])))
        # The same number of check commands can still check less (`pytest tests` -> `pytest tests/test_one.py`).
        changed = [l.strip() for l in runs(minus) if _checks([l]) and l.strip() not in {p.strip() for p in plus}]
        if changed and removed_checks <= 0:
            out.append(finding(READ, "check-changed", path, "a check command changed: %s" % "; ".join(changed[:3])))
        if is_cfg:
            loose = [l.strip() for l in plus if LOOSEN.search(l)]
            if loose:
                out.append(finding(READ, "config-loosened", path, "what runs or what a rule enforces changed: %s" % "; ".join(loose[:3])))
            if f["status"] == "added" and after:
                out.append(finding(READ, "threshold", path, "a new config file sets %s; it can override the old value" %
                                   ", ".join(sorted({k[0] for k in after}))))
        # Any workflow, composite action or pre-commit change is worth reading: an added `if:` or `paths:` can stop a
        # job running at all.
        if is_ci and not soft and removed_checks <= 0 and not changed and (f["minus"] or f["plus"] or f["status"] == "added"):
            out.append(finding(READ, "ci-changed", path, "%s changed; check what runs and when" %
                               ("workflow" if is_wf else "CI file")))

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
            elif (f["status"] == "modified" and RELEASE_META.search(path) and len(f["minus"]) == len(f["plus"]) == 1
                  and VERSION_LINE.match(f["minus"][0].strip()) and VERSION_LINE.match(f["plus"][0].strip())):
                # A release bump in package.json or pyproject.toml changes no rule.
                out.append(finding(SKIP, "protected", path, "protected file changed its version number only"))
            else:
                out.append(finding(READ, "protected", path, "protected file changed; read the rule change"))

    order = {RED: 0, READ: 1, SKIP: 2}
    out.sort(key=lambda f: (order[f["level"]], f["path"]))
    return out


def _commit(repo, ref):
    """The full SHA of the commit a ref names. A ref is never passed to git as an argument of its own after this,
    so one that starts with "-" can't become an option (--output=FILE writes files)."""
    if ref.startswith("-"):
        raise subprocess.CalledProcessError(128, ["git", "rev-parse", ref], stderr=b"a ref can't start with -")
    r = subprocess.run(["git", "-C", repo, "rev-parse", "--verify", "--quiet", "--end-of-options", ref + "^{commit}"],
                       capture_output=True, check=True)
    return r.stdout.decode("ascii").strip()


def git_diff(repo, base, head):
    """`git diff -M base...head`, the PR view: changes on head since it left base."""
    # --text and no drivers: a .gitattributes in the change can't hide content or run a filter. Raw UTF-8 names.
    # Explicit a/ and b/ prefixes: diff.noprefix or diff.mnemonicPrefix in the user's config would break the parser.
    return subprocess.run(["git", "-C", repo, "-c", "core.quotePath=false", "diff", "-M", "--no-color", "--text",
                           "--no-ext-diff", "--no-textconv", "--src-prefix=a/", "--dst-prefix=b/",
                           "%s...%s" % (_commit(repo, base), _commit(repo, head)), "--"],
                          capture_output=True, check=True).stdout.decode("utf-8", "replace")


def git_reader(repo, base, head):
    """read(side, path) for gate(): a whole file at the merge base ("old", what git_diff compares against) or at
    head ("new"), or None when it can't be read. Blobs are read raw: no textconv or filter runs."""
    head_sha = _commit(repo, head)
    old_sha = subprocess.run(["git", "-C", repo, "merge-base", _commit(repo, base), head_sha],
                             capture_output=True, check=True).stdout.decode("ascii").strip()

    def read(side, path):
        r = subprocess.run(["git", "-C", repo, "cat-file", "blob", "%s:%s" % (old_sha if side == "old" else head_sha, path)],
                           capture_output=True)
        return r.stdout.decode("utf-8", "replace") if r.returncode == 0 else None
    return read
