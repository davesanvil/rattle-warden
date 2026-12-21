# Copyright 2026 rattle-warden contributors
# SPDX-License-Identifier: Apache-2.0
"""Turn one Rattle build that the warden ran itself into an honest evidence label.

A label above no-verdict needs all of: the warden ran `bazel build` on exactly one target, Bazel
exited 0, nothing on the command line or in the module's .bazelrc skips validation actions (proofs
are validation actions in rules.bzl), and the target is a rattle_library or rattle_binary whose
proof settings are plain literals. Anything else is no-verdict, because nothing showed a proof ran.

Upstream (docs/REFERENCE.md, bazel/rules.bzl): go by Bazel's exit status, not by whether NAME.verdict
exists; a `.dev` run gives no verdict; `proved = False`, `--unproved` and `--output_groups=code`
prove nothing; rattle_join and rattle_exports have no verdict; axioms are in the rule's `axioms`
and in NAME.verdict.axioms.
"""

import os
import subprocess
import sys

from . import rattle

LABELS = ("proved", "proved-with-axioms", "library-checked", "partially-proved", "unproved", "no-verdict", "failed")
PROVING_RULES = ("rattle_library", "rattle_binary")


def _split(label):
    """//pkg/sub:name -> (pkg/sub, name); //pkg/sub -> (pkg/sub, sub)."""
    label = label.split("//", 1)[-1]
    pkg, _, name = label.partition(":")
    return pkg, name or pkg.rsplit("/", 1)[-1]


def _rule(root, pkg, name):
    for build in ("BUILD.bazel", "BUILD"):
        path = os.path.join(root, pkg, build)
        if os.path.exists(path):
            with open(path, encoding="utf-8") as f:
                rules = rattle.parse_build(f.read(), path)["rules"]
            for r in rules.values():
                if r["kwargs"].get("name") == name:
                    return r
    return None


def _rc_lines(path, root, seen):
    """Lines of an rc file and the %workspace% files it imports, comments removed."""
    if path in seen or not os.path.exists(path):
        return []
    seen.add(path)
    lines = []
    with open(path, encoding="utf-8", errors="replace") as f:
        for raw in f:
            line = raw.split(" #", 1)[0].split("\t#", 1)[0].strip()
            if not line or line.startswith("#"):
                continue
            words = line.split()
            if words[0] in ("import", "try-import") and len(words) > 1:
                lines += _rc_lines(words[1].replace("%workspace%", root), root, seen)
            else:
                lines.append((os.path.basename(path), line))
    return lines


def _rc_risks(root, startup, configs):
    """A conservative static screen of the rc files Bazel reads by default, as this build would apply them.

    It reads the system, home and workspace rc files (and --bazelrc), follows %workspace% imports, keeps
    only `build`, `common` and `always` lines and those of a `--config` this build names, and flags any
    that skip validations or trust another cache or compiler. It does not run Bazel's own resolution.
    """
    files = ["/etc/bazel.bazelrc", os.path.expanduser("~/.bazelrc"), os.path.join(root, ".bazelrc")]
    files += [a.split("=", 1)[1] for a in startup if a.startswith("--bazelrc=")]
    if "--ignore_all_rc_files" in startup:
        files = [a.split("=", 1)[1] for a in startup if a.startswith("--bazelrc=")]
    risks, seen = [], set()
    for path in files:
        for name, line in _rc_lines(path, root, seen):
            command, _, rest = line.partition(" ")
            base, _, config = command.partition(":")
            if base not in ("build", "common", "always") or (config and config not in configs):
                continue
            if rattle.BAZELRC_RED.search(rest):
                risks.append("%s: %s" % (name, line))
    return risks


def _no(out, why):
    out["label"] = "no-verdict"
    out["notes"].append(why)
    return out


def label(exit_code, command, root=".", bazel_bin=None, target=None):
    """Return {"label", "target", "exit_code", "axioms", "unproved", "notes"} for a build the warden ran."""
    out = {"label": None, "target": target, "exit_code": exit_code, "axioms": [], "unproved": [], "notes": []}
    if exit_code != 0:
        out["label"] = "failed"
        out["notes"].append("the build failed, so nothing it left in bazel-bin counts")
        return out
    if not command or os.path.basename(command[0]) not in ("bazel", "bazelisk") or "build" not in command[1:]:
        return _no(out, "the warden only labels a `bazel build` that it ran itself")
    startup, args = command[1:command.index("build")], command[command.index("build") + 1:]
    configs = {a.split("=", 1)[1] for a in args if a.startswith("--config=")}
    targets = [a for a in args if not a.startswith("-")]
    skipping = [a for a in args if rattle.BAZELRC_RED.search(a)]
    if skipping:
        return _no(out, "these flags skip proofs or trust another cache or compiler: " + " ".join(skipping))
    if len(targets) != 1 or not targets[0].startswith(("//", ":")) or "..." in targets[0] or "*" in targets[0]:
        return _no(out, "build exactly one target, such as //pkg:name, to get a label")
    if target and target != targets[0]:
        return _no(out, "--target %s is not the target that was built (%s)" % (target, targets[0]))
    out["target"] = targets[0]
    risks = _rc_risks(root, startup, configs)
    if risks:
        return _no(out, "the module's rc files skip proofs or trust another cache or compiler: " + "; ".join(risks))
    pkg, name = _split(targets[0])
    if name.endswith(".dev"):
        return _no(out, "a .dev run gives no verdict")
    rule = _rule(root, pkg, name)
    if rule is None:
        return _no(out, "no rule named %s in %s, so its proof settings are unknown" % (name, pkg or "the root package"))
    if rule["func"] not in PROVING_RULES:
        return _no(out, "%s is a %s; the warden labels only rattle_library and rattle_binary" % (name, rule["func"]))
    kwargs = rule["kwargs"]
    computed = [k for k in ("proved", "proves_on_build", "unproved", "unproved_tests", "axioms", "**")
                if isinstance(kwargs.get(k), dict) and "expr" in kwargs[k]]
    if computed:
        return _no(out, "settings computed at load time can't be read: " + ", ".join(computed))
    if kwargs.get("proved", True) is False:
        out["label"] = "unproved"
        out["notes"].append("the rule says proved = False; nothing is guaranteed, even for safe code")
        return out
    if kwargs.get("proves_on_build", True) is False:
        return _no(out, "proves_on_build = False; a build alone does not check its proofs")
    for key in ("unproved", "unproved_tests"):
        v = kwargs.get(key)
        if isinstance(v, (list, tuple)):
            out["unproved"].extend(x for x in v if isinstance(x, str))
    axioms = [x for x in kwargs.get("axioms") or [] if isinstance(x, str)]
    foreign = "cc_deps" in kwargs or "rust_deps" in kwargs
    # rules.bzl declares NAME.verdict.axioms only for a binary that lists axioms or calls foreign code.
    # Only then is the file an output of this build, kept current by its exit status; any other copy is stale.
    if rule["func"] == "rattle_binary" and (axioms or foreign):
        listed = os.path.join(bazel_bin or os.path.join(root, "bazel-bin"), pkg, name + ".verdict.axioms")
        if not os.path.exists(listed):
            return _no(out, "the build declares %s but it isn't there" % os.path.relpath(listed, root))
        with open(listed, encoding="utf-8", errors="replace") as f:
            axioms.extend(l.strip() for l in f if l.strip())
        out["notes"].append("read %s" % os.path.relpath(listed, root))
    out["axioms"] = sorted(set(axioms))
    if foreign:
        out["notes"].append("calls foreign code: the verdict is conditional on the foreign contracts")
    if out["unproved"]:
        out["label"] = "partially-proved"
        out["notes"].append("unproved modules are left out of the theorem; rely on their contracts only from a verified program")
    elif rule["func"] == "rattle_library":
        # THREAT_MODEL.md: some checks run only on a whole program, so a library that builds can still have a false contract.
        out["label"] = "library-checked"
        out["notes"].append("a library's proofs checked, but some checks run only on a whole program; "
                            "rely on its contracts from a verified program")
    elif out["axioms"]:
        out["label"] = "proved-with-axioms"
    else:
        out["label"] = "proved"
    out["notes"].append("the proof ends at Rattle's x86/Linux model and trusts its front end, AnTT and the build (docs/THREAT_MODEL.md)")
    return out


def run(command, root="."):
    """Run a build command, streaming its output to stderr, and return its exit code."""
    try:
        return subprocess.run(command, cwd=root, stdout=sys.stderr, stderr=sys.stderr).returncode
    except FileNotFoundError:
        print("warden: command not found: %s" % command[0], file=sys.stderr)
        return 127
