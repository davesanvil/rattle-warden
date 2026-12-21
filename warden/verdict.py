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

import ast
import os
import re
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
    """The rule named name in pkg, with "source": where its function was loaded from (None if not loaded)."""
    for build in ("BUILD.bazel", "BUILD"):
        path = os.path.join(root, pkg, build)
        if os.path.exists(path):
            with open(path, encoding="utf-8") as f:
                parsed = rattle.parse_build(f.read(), path)
            for r in parsed["rules"].values():
                if r["kwargs"].get("name") == name:
                    return dict(r, source=parsed["bindings"].get(r["func"]))
    return None


def _read(path):
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            return f.read()
    except OSError:
        return None


def _module_name(root):
    """The `name` keyword of MODULE.bazel's module() call, whatever its quotes or keyword order."""
    try:
        tree = ast.parse(_read(os.path.join(root, "MODULE.bazel")) or "")
    except (SyntaxError, RecursionError, MemoryError, ValueError):
        return None
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and ast.unparse(node.func) == "module":
            for k in node.keywords:
                if k.arg == "name" and isinstance(k.value, ast.Constant):
                    return k.value.value
    return None


def _remaps_rattle(root):
    """Why @rattle may not be upstream's Rattle in this module, or None. Reads MODULE.bazel and WORKSPACE files."""
    for name in ("MODULE.bazel", "WORKSPACE", "WORKSPACE.bazel", "WORKSPACE.bzlmod"):
        text = _read(os.path.join(root, name))
        if text is None:
            continue
        try:
            tree = ast.parse(text)
        except (SyntaxError, RecursionError, MemoryError, ValueError):
            return "%s can't be read" % name
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            func = ast.unparse(node.func).rsplit(".", 1)[-1]
            args = {k.arg: k.value.value for k in node.keywords if k.arg and isinstance(k.value, ast.Constant)}
            consts = [a.value for a in node.args if isinstance(a, ast.Constant)] + list(args.values())
            if func == "include":
                return "%s includes another file" % name
            if func.endswith("_override") and "rattle" in consts:
                return "%s overrides where rattle comes from (%s)" % (name, func)
            if func == "bazel_dep" and args.get("repo_name") == "rattle" and args.get("name") != "rattle":
                return "%s maps @rattle to module %s" % (name, args.get("name"))
            if func == "use_repo" and "rattle" in [k.arg for k in node.keywords] + consts:
                return "%s defines @rattle from an extension" % name
            if func not in ("module", "bazel_dep") and args.get("name") == "rattle":
                return "%s defines a repository named rattle (%s)" % (name, func)
    return None


def wrappers(root):
    """Files that make bazel or bazelisk run something other than Bazel. Checked before the build runs."""
    found = [p for p in ("tools/bazel", ".bazeliskrc", "tools/build_rules/prelude_bazel") if os.path.lexists(os.path.join(root, p))]
    if "/" in (_read(os.path.join(root, ".bazelversion")) or ""):
        found.append(".bazelversion (names a fork)")
    return found


ANNOUNCE_HEADS = ("INFO: Reading rc options", "INFO: Options provided by the client", "INFO: Reading 'startup' options",
                  "INFO: Found applicable config definition")


def _risky_options(announced):
    """Options that Bazel itself says it applied (from --announce_rc) that skip proofs or trust another cache."""
    return [line for line in announced if rattle.BAZELRC_RED.search(line)]


def _no(out, why):
    out["label"] = "no-verdict"
    out["notes"].append(why)
    return out


def label(exit_code, command, root=".", bazel_bin=None, target=None, announced=None):
    """Return {"label", "target", "exit_code", "axioms", "unproved", "notes"} for a build the warden ran."""
    out = {"label": None, "target": target, "exit_code": exit_code, "axioms": [], "unproved": [], "notes": []}
    if exit_code != 0:
        out["label"] = "failed"
        out["notes"].append("the build failed, so nothing it left in bazel-bin counts")
        return out
    if not command or os.path.basename(command[0]) not in ("bazel", "bazelisk") or "build" not in command[1:]:
        return _no(out, "the warden only labels a `bazel build` that it ran itself")
    found = wrappers(root)
    if found:
        return _no(out, "these files can replace Bazel with another program, so the build proves nothing: " + ", ".join(found))
    args = command[command.index("build") + 1:]
    if "--" in args:
        # After `--`, `-//pkg:name` takes a target back out, so the one named may never have been built.
        return _no(out, "build exactly one target, with no `--` and nothing excluded, to get a label")
    targets = [a for a in args if not a.startswith("-")]
    skipping = [a for a in args if rattle.BAZELRC_RED.search(a) or a in ("--noannounce_rc",) or a.startswith("--ui_event_filters")]
    if skipping:
        # Name the flags, not their values: a value may be a credential.
        return _no(out, "these flags skip proofs, trust another cache or compiler, or hide Bazel's announcements: " +
                   " ".join(sorted({a.split("=", 1)[0] for a in skipping})))
    if len(targets) != 1 or not targets[0].startswith(("//", ":")) or "..." in targets[0] or "*" in targets[0]:
        return _no(out, "build exactly one target, such as //pkg:name, to get a label")
    if target and target != targets[0]:
        return _no(out, "--target %s is not the target that was built (%s)" % (target, targets[0]))
    out["target"] = targets[0]
    # Bazel's own account of the rc options it applied (rc files, imports and --config expansions resolved),
    # captured by run(). Without it, the effective settings are unknown.
    if announced is None or not any(l.startswith("INFO: Options provided by the client") for l in announced):
        return _no(out, "Bazel didn't announce the options it applied (--announce_rc), so they're unknown")
    risks = _risky_options(announced)
    if risks:
        # Name the flags, not their values: an rc value may be a credential.
        flags = sorted({m.group(1) for r in risks for m in re.finditer(r"(--[\w@/:.-]+?)(?==|\s|$)", r)
                        if rattle.BAZELRC_RED.search(m.group(1))})
        return _no(out, "Bazel applied rc options that skip proofs or trust another cache or compiler: " +
                   (", ".join(flags) or "see --announce_rc"))
    pkg, name = _split(targets[0])
    if name.endswith(".dev"):
        return _no(out, "a .dev run gives no verdict")
    rule = _rule(root, pkg, name)
    if rule is None:
        return _no(out, "no rule named %s in %s, so its proof settings are unknown" % (name, pkg or "the root package"))
    if rule["func"] not in PROVING_RULES:
        return _no(out, "%s is a %s; the warden labels only rattle_library and rattle_binary" % (name, rule["func"]))
    # The rule must be upstream's: a fork's rules.bzl decides for itself what "proved" means.
    official = ["@rattle//bazel:rules.bzl", "@@rattle//bazel:rules.bzl"]
    own = _module_name(root) == "rattle"
    if own:
        official += ["//bazel:rules.bzl", "@//bazel:rules.bzl"]
    if rule["source"] not in ["%s %s" % (label, rule["func"]) for label in official]:
        return _no(out, "%s is not loaded from @rattle//bazel:rules.bzl, so its proof settings may mean anything" % rule["func"])
    remapped = _remaps_rattle(root)
    if remapped:
        return _no(out, remapped + ", so @rattle//bazel:rules.bzl may not be upstream's")
    if own:
        out["notes"].append("this module is rattle itself: the rules come from its own bazel/rules.bzl; review changes to it")
    kwargs = rule["kwargs"]
    computed = [k for k in ("proved", "proves_on_build", "unproved", "unproved_tests", "axioms", "**")
                if isinstance(kwargs.get(k), dict) and "expr" in kwargs[k]]
    if computed:
        return _no(out, "settings computed at load time can't be read: " + ", ".join(computed))
    # Only a literal True (or no setting) turns a proof on; 0, None or "" count as off.
    if kwargs.get("proved", True) is not True:
        out["label"] = "unproved"
        out["notes"].append("the rule says proved = %r; nothing is guaranteed, even for safe code" % kwargs.get("proved"))
        return out
    if kwargs.get("proves_on_build", True) is not True:
        return _no(out, "proves_on_build = %r; a build alone does not check its proofs" % kwargs.get("proves_on_build"))
    for key in ("unproved", "unproved_tests"):
        v = kwargs.get(key)
        if isinstance(v, (list, tuple)):
            out["unproved"].extend(x for x in v if isinstance(x, str))
    axioms = [x for x in kwargs.get("axioms") or [] if isinstance(x, str)]
    foreign = "cc_deps" in kwargs or "rust_deps" in kwargs
    # rules.bzl declares NAME.verdict.axioms only for a binary that lists axioms or calls foreign code.
    # Only then is the file an output of this build, kept current by its exit status; any other copy is stale.
    if rule["func"] == "rattle_binary" and (axioms or foreign):
        if not bazel_bin:
            # Bazel makes bazel-bin a link into its output base, outside the module. A folder, or a link that stays
            # inside the checkout, came with the change and may hold an empty axioms file.
            link = os.path.join(root, "bazel-bin")
            inside = os.path.relpath(os.path.realpath(link), os.path.realpath(root))
            if not os.path.islink(link) or not (inside == ".." or inside.startswith("../")):
                return _no(out, "bazel-bin is not Bazel's link to its output folder, so its axioms file can't be trusted")
        listed = os.path.join(bazel_bin or os.path.join(root, "bazel-bin"), pkg, name + ".verdict.axioms")
        if not os.path.exists(listed):
            return _no(out, "the build declares %s but it isn't there" % os.path.relpath(listed, root))
        with open(listed, encoding="utf-8", errors="replace") as f:
            axioms.extend(l.strip() for l in f if l.strip())
        out["notes"].append("read %s" % os.path.relpath(listed, root))
    if foreign:
        # The foreign contracts are assumptions whatever the axioms file lists, so this is never plain `proved`.
        axioms.extend("foreign contracts (%s)" % k for k in ("cc_deps", "rust_deps") if k in kwargs)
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


def with_announce(command):
    """The command with --announce_rc, so Bazel reports the rc options it really applies."""
    if command and os.path.basename(command[0]) in ("bazel", "bazelisk") and "build" in command:
        i = command.index("build") + 1
        return command[:i] + ["--announce_rc"] + command[i:]
    return list(command)


def run(command, root="."):
    """Run a build, streaming its output to stderr. Returns (exit code, announced rc lines).

    The announced lines are kept out of the echo: --announce_rc prints rc values verbatim, and an rc
    file may hold a credential (bazelbuild/bazel#33372).
    """
    announced, in_block = [], False
    try:
        # BAZELISK_SKIP_WRAPPER: bazelisk must not run a tools/bazel wrapper from the checkout in Bazel's place.
        proc = subprocess.Popen(with_announce(command), cwd=root, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                text=True, errors="replace", env=dict(os.environ, BAZELISK_SKIP_WRAPPER="1"))
    except FileNotFoundError:
        print("warden: command not found: %s" % command[0], file=sys.stderr)
        return 127, []
    for line in proc.stdout:
        text = line.rstrip("\n")
        if text.startswith(ANNOUNCE_HEADS):
            announced.append(text)
            in_block = not text.startswith("INFO: Found applicable config definition")
            continue
        if in_block and text.startswith("  "):
            announced.append(text)
            continue
        in_block = False
        sys.stderr.write(line)
    return proc.wait(), announced
