# Copyright 2026 rattle-warden contributors
# SPDX-License-Identifier: Apache-2.0
"""warden: show a reviewer exactly which part of a Rattle change needs human eyes."""

import argparse
import json
import re
import subprocess
import sys

from . import __version__, gate, review, source, verdict

TITLES = {"red": "RED: a passing build would mean less", "read": "READ: the promise changed",
          "skip": "SKIP: AnTT checks these when the build passes"}
GATE_TITLES = {"red": "RED: a passing check would mean less", "read": "READ: what gets checked changed",
               "skip": "SKIP: a check got stricter"}


def _text(s):
    """Text from the change, safe as Markdown prose: one line, no HTML, no links, no code spans."""
    s = re.sub(r"[\r\n]+", " ", str(s)).replace("`", "'")
    s = s.replace("\\", "\\\\").replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    return s.replace("[", "\\[").replace("]", "\\]")


def _code(s):
    """Text from the change inside a `code span`: literal there, so only what could end the span or the line goes."""
    return str(s).replace("`", "'").replace("\r", "\\r").replace("\n", "\\n")


def _fenced(text, indent="    "):
    """A fenced block longer than any backtick run inside it, so no line of the change can close it."""
    fence = "`" * max(3, max((len(r) for r in re.findall(r"`+", text)), default=0) + 1)
    return [indent + fence, *(indent + l for l in text.splitlines()), indent + fence]


def _markdown(result, limit_skip=8, titles=TITLES):
    # Everything from the change (paths, messages, before/after, even base and head) is escaped: this goes
    # into a job summary that a reviewer trusts, and a change must not be able to write its own verdict there.
    lines = ["# Warden %s: %s -> %s" % (result.get("kind", "review"), _text(result["base"]), _text(result["head"])), ""]
    counts = {lvl: [f for f in result["findings"] if f["level"] == lvl] for lvl in ("red", "read", "skip")}
    lines.append("%d red, %d to read, %d to skip, across %d changed files." % (
        len(counts["red"]), len(counts["read"]), len(counts["skip"]), result["changed_files"]))
    for lvl in ("red", "read", "skip"):
        items = counts[lvl]
        if not items:
            continue
        lines += ["", "## " + titles[lvl], ""]
        shown = items if lvl != "skip" else items[:limit_skip]
        for f in shown:
            at = _code("%s:%s" % (f["path"], f["line"]) if f.get("line") else f["path"])
            msg = f["message"] if len(f["message"]) <= 300 else f["message"][:297] + "..."
            lines.append("- `%s` %s" % (at, _text(msg)))
            for tag in ("before", "after"):
                if f.get(tag):
                    lines += ["  - %s:" % tag, ""] + _fenced(f[tag])
        if len(items) > len(shown):
            lines.append("- ... and %d more" % (len(items) - len(shown)))
    if not result["findings"]:
        lines += ["", result.get("clean", "No change to anything a reviewer has to trust.")]
    return "\n".join(lines) + "\n"


def _verdict_text(v):
    lines = ["verdict: %s" % v["label"], "target: %s" % v["target"], "exit code: %s" % v["exit_code"]]
    if v["axioms"]:
        lines.append("axioms: " + ", ".join(v["axioms"]))
    if v["unproved"]:
        lines.append("unproved: " + ", ".join(v["unproved"]))
    lines += ["note: " + n for n in v["notes"]]
    return "\n".join(lines) + "\n"


def main(argv=None):
    p = argparse.ArgumentParser(prog="warden", description=__doc__)
    p.add_argument("--version", action="version", version="warden " + __version__)
    sub = p.add_subparsers(dest="cmd", required=True)

    d = sub.add_parser("diff", help="review the trust surface between two trees or git refs")
    d.add_argument("base", help="folder, git ref (with --git), or - for empty")
    d.add_argument("head", help="folder, git ref (with --git), or - for empty")
    d.add_argument("--git", metavar="REPO", help="read base and head as refs of this repository")
    d.add_argument("--json", action="store_true", help="print JSON instead of Markdown")
    d.add_argument("--fail-on", choices=("red", "read", "never"), default="read",
                   help="lowest level that gives a non-zero exit (default: read)")

    s = sub.add_parser("surface", help="list everything a first review of a tree must read")
    s.add_argument("tree")
    s.add_argument("--json", action="store_true")

    g = sub.add_parser("gate", help="flag a change in any repository that weakens its tests, skips, CI or rule files")
    g.add_argument("--diff", metavar="FILE", help="read a unified diff from FILE, or - for stdin")
    g.add_argument("--git", nargs=3, metavar=("REPO", "BASE", "HEAD"), help="diff HEAD against where it left BASE")
    g.add_argument("--config", metavar="FILE", help=".warden.json with protected and ignore globs "
                                                   "(default: the .warden.json in BASE with --git)")
    g.add_argument("--expect-files", type=int, metavar="N",
                   help="exit 3 unless the diff covers exactly N files (a PR's changed_files), to catch a truncated download")
    g.add_argument("--json", action="store_true")
    g.add_argument("--fail-on", choices=("red", "read", "never"), default="never",
                   help="lowest level that gives a non-zero exit (default: never, report only)")

    v = sub.add_parser("verdict", help="run one bazel build and label it: proved, proved-with-axioms, "
                                       "library-checked, partially-proved, unproved, no-verdict or failed")
    v.add_argument("--root", default=".", help="the Bazel module's root (default: .)")
    v.add_argument("--target", help="fail unless this is the label that was built")
    v.add_argument("--bazel-bin", help="where to find NAME.verdict.axioms (default: ROOT/bazel-bin)")
    v.add_argument("--json", action="store_true")
    v.add_argument("command", nargs=argparse.REMAINDER, help="-- bazel build //pkg:name, run for you")

    a = p.parse_args(argv)
    if a.cmd in ("diff", "surface"):
        if a.cmd == "diff":
            base, head = source.open_tree(a.base, a.git), source.open_tree(a.head, a.git)
        else:
            base, head = source.Empty(), source.open_tree(a.tree)
        try:
            # Resolve both refs up front: a review that can't read a side has not passed it.
            for tree in (base, head):
                if isinstance(tree, source.GitCommit):
                    tree.sha()
            result = review.review(base, head)
        except (OSError, ValueError, subprocess.CalledProcessError) as e:
            sys.stderr.write("warden %s could not read the trees: %s\n" % (a.cmd, e))
            return 3
        sys.stdout.write(json.dumps(result, indent=2, ensure_ascii=False) + "\n" if a.json else _markdown(result))
        if a.cmd == "surface":
            return 0
        worst = review.worst(result)
        threshold = {"red": 2, "read": 1, "never": 99}[a.fail_on]
        return worst if worst >= threshold else 0

    if a.cmd == "gate":
        if bool(a.diff) == bool(a.git):
            p.error("gate needs exactly one of --diff FILE or --git REPO BASE HEAD")
        if a.git:
            repo, base, head = a.git
            try:
                text = gate.git_diff(repo, base, head)
                read = gate.git_reader(repo, base, head)
            except (OSError, subprocess.CalledProcessError) as e:
                # Say so plainly; a gate that can't read the change has not passed it.
                sys.stderr.write("warden gate could not read %s...%s in %s: %s\n" % (base, head, repo, e))
                return 3
        else:
            base, head = "diff", a.diff
            text = sys.stdin.read() if a.diff == "-" else open(a.diff, encoding="utf-8", errors="replace").read()
            repo, read = None, None
        try:
            # A config that can't be read is an error: running without the protected paths would pass too much.
            config = gate.load_file(a.config) if a.config else gate.load_config_at(repo, base) if repo else None
        except (OSError, ValueError) as e:
            sys.stderr.write("warden gate could not read its config: %s\n" % e)
            return 3
        try:
            parsed = gate.parse_diff(text)
            if a.expect_files is not None and len(parsed) != a.expect_files:
                raise gate.DiffError("%d files in the diff, %d expected" % (len(parsed), a.expect_files))
            found = gate.gate(text, config, read)
        except gate.DiffError as e:
            # A diff that can't be read whole has not passed: say so, never report it clean.
            sys.stderr.write("warden gate could not read the change: %s\n" % e)
            return 3
        result = {"kind": "gate", "base": base, "head": head, "changed_files": len(parsed),
                  "findings": found, "clean": "Nothing in this change makes a passing check mean less."}
        sys.stdout.write(json.dumps(result, indent=2, ensure_ascii=False) + "\n" if a.json
                         else _markdown(result, titles=GATE_TITLES))
        worst = review.worst(result)
        return worst if worst >= {"red": 2, "read": 1, "never": 99}[a.fail_on] else 0

    command = a.command[1:] if a.command[:1] == ["--"] else a.command
    if not command:
        p.error("verdict runs the build itself: warden verdict -- bazel build //pkg:name")
    if verdict.wrappers(a.root):
        # Don't run it at all: bazel and bazelisk would execute the checkout's wrapper in Bazel's place.
        v = verdict.label(0, command, a.root, a.bazel_bin, a.target, [])
    else:
        code, announced = verdict.run(command, a.root)
        v = verdict.label(code, command, a.root, a.bazel_bin, a.target, announced)
    sys.stdout.write(json.dumps(v, indent=2) + "\n" if a.json else _verdict_text(v))
    return 0 if v["label"] in ("proved", "proved-with-axioms", "library-checked") else 1
