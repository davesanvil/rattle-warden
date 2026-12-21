# Copyright 2026 rattle-warden contributors
# SPDX-License-Identifier: Apache-2.0
"""warden: show a reviewer exactly which part of a Rattle change needs human eyes."""

import argparse
import json
import sys

from . import __version__, review, source, verdict

TITLES = {"red": "RED: a passing build would mean less", "read": "READ: the promise changed",
          "skip": "SKIP: AnTT checks these when the build passes"}


def _markdown(result, limit_skip=8):
    lines = ["# Warden review: %s -> %s" % (result["base"], result["head"]), ""]
    counts = {lvl: [f for f in result["findings"] if f["level"] == lvl] for lvl in ("red", "read", "skip")}
    lines.append("%d red, %d to read, %d to skip, across %d changed files." % (
        len(counts["red"]), len(counts["read"]), len(counts["skip"]), result["changed_files"]))
    for lvl in ("red", "read", "skip"):
        items = counts[lvl]
        if not items:
            continue
        lines += ["", "## " + TITLES[lvl], ""]
        shown = items if lvl != "skip" else items[:limit_skip]
        for f in shown:
            at = "%s:%s" % (f["path"], f["line"]) if f.get("line") else f["path"]
            lines.append("- `%s` %s" % (at, f["message"]))
            for tag in ("before", "after"):
                if f.get(tag):
                    lines += ["  - %s:" % tag, "", "    ```", *("    " + l for l in f[tag].splitlines()), "    ```"]
        if len(items) > len(shown):
            lines.append("- ... and %d more" % (len(items) - len(shown)))
    if not result["findings"]:
        lines += ["", "No change to anything a reviewer has to trust."]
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

    v = sub.add_parser("verdict", help="label one build: proved, proved-with-axioms, partially-proved, unproved, no-verdict or failed")
    v.add_argument("--root", default=".", help="the Bazel module's root (default: .)")
    v.add_argument("--exit-code", type=int, help="exit status of a build you already ran")
    v.add_argument("--target", help="the Bazel label, if not in the command")
    v.add_argument("--bazel-bin", help="where to find NAME.verdict.axioms (default: ROOT/bazel-bin)")
    v.add_argument("--json", action="store_true")
    v.add_argument("command", nargs=argparse.REMAINDER, help="-- bazel build //pkg:name, run for you")

    a = p.parse_args(argv)
    if a.cmd in ("diff", "surface"):
        if a.cmd == "diff":
            base, head = source.open_tree(a.base, a.git), source.open_tree(a.head, a.git)
        else:
            base, head = source.Empty(), source.open_tree(a.tree)
        result = review.review(base, head)
        sys.stdout.write(json.dumps(result, indent=2, ensure_ascii=False) + "\n" if a.json else _markdown(result))
        if a.cmd == "surface":
            return 0
        worst = review.worst(result)
        threshold = {"red": 2, "read": 1, "never": 99}[a.fail_on]
        return worst if worst >= threshold else 0

    command = a.command[1:] if a.command[:1] == ["--"] else a.command
    if command:
        code = verdict.run(command, a.root)
    elif a.exit_code is not None:
        code = a.exit_code
    else:
        p.error("verdict needs --exit-code or a command after --")
    v = verdict.label(code, command, a.target, a.root, a.bazel_bin)
    sys.stdout.write(json.dumps(v, indent=2) + "\n" if a.json else _verdict_text(v))
    return 0 if v["label"] in ("proved", "proved-with-axioms") else 1
