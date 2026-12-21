# Copyright 2026 rattle-warden contributors
# SPDX-License-Identifier: Apache-2.0
"""Turn one Rattle build into an honest evidence label.

docs/REFERENCE.md: go by Bazel's exit status, not by whether NAME.verdict exists, since a failed build
leaves the last good one in place. A `.dev` run "gives no verdict". `proved = False` and
`rattle build --unproved` guarantee nothing. Axioms a verdict trusts are in the rule's `axioms`
and in NAME.verdict.axioms.
"""

import os
import subprocess
import sys

from . import rattle

LABELS = ("proved", "proved-with-axioms", "partially-proved", "unproved", "no-verdict", "failed")


def _target(args):
    for a in args:
        if a.startswith("//") or (a.startswith(":") and len(a) > 1) or a.startswith("@"):
            return a
    return None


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
                    return r["kwargs"]
    return None


def label(exit_code, command=(), target=None, root=".", bazel_bin=None):
    """Return {"label", "target", "exit_code", "axioms", "unproved", "notes"}."""
    target = target or _target(command)
    out = {"label": None, "target": target, "exit_code": exit_code, "axioms": [], "unproved": [], "notes": []}
    if exit_code != 0:
        out["label"] = "failed"
        out["notes"].append("the build failed, so nothing it left in bazel-bin counts")
        return out
    if "--unproved" in command:
        out["label"] = "no-verdict"
        out["notes"].append("`--unproved` skips every proof")
        return out
    if not target:
        out["label"] = "no-verdict"
        out["notes"].append("no Bazel target found in the command, so no rule to read")
        return out
    pkg, name = _split(target)
    if name.endswith((".dev", ".tests.dev")):
        out["label"] = "no-verdict"
        out["notes"].append("a .dev run gives no verdict")
        return out
    kwargs = _rule(root, pkg, name)
    if kwargs is None:
        out["label"] = "no-verdict"
        out["notes"].append("no rule named %s in %s, so its proof settings are unknown" % (name, pkg or "the root package"))
        return out
    if kwargs.get("proved", True) is False:
        out["label"] = "unproved"
        out["notes"].append("the rule says proved = False; nothing is guaranteed, even for safe code")
        return out
    if kwargs.get("proves_on_build", True) is False:
        out["label"] = "no-verdict"
        out["notes"].append("proves_on_build = False; a build alone does not check its proofs")
        return out
    for key in ("unproved", "unproved_tests"):
        v = kwargs.get(key)
        if isinstance(v, (list, tuple)):
            out["unproved"].extend(x for x in v if isinstance(x, str))
    axioms = [x for x in kwargs.get("axioms") or [] if isinstance(x, str)] if isinstance(kwargs.get("axioms"), (list, tuple)) else []
    listed = os.path.join(bazel_bin or os.path.join(root, "bazel-bin"), pkg, name + ".verdict.axioms")
    if os.path.exists(listed):
        with open(listed, encoding="utf-8", errors="replace") as f:
            axioms.extend(l.strip() for l in f if l.strip())
        out["notes"].append("read %s" % os.path.relpath(listed, root))
    out["axioms"] = sorted(set(axioms))
    if "cc_deps" in kwargs or "rust_deps" in kwargs:
        out["notes"].append("calls foreign code: the verdict is conditional on the foreign contracts")
    if out["unproved"]:
        out["label"] = "partially-proved"
        out["notes"].append("unproved modules are left out of the theorem; rely on their contracts only from a verified program")
    elif out["axioms"]:
        out["label"] = "proved-with-axioms"
    else:
        out["label"] = "proved"
    out["notes"].append("the proof ends at Rattle's x86/Linux model and trusts its front end (docs/THREAT_MODEL.md)")
    return out


def run(command, root="."):
    """Run a build command, streaming its output, and return its exit code."""
    proc = subprocess.run(command, cwd=root, stdout=sys.stderr, stderr=sys.stderr)
    return proc.returncode
