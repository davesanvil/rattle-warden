# Copyright 2026 rattle-warden contributors
# SPDX-License-Identifier: Apache-2.0
"""Compare the trust surface of two trees and sort every change into red, read or skip.

red:  the change can make a passing build mean less (a weaker promise, a new assumption,
      a skipped proof). A person decides whether it is right.
read: the promise changed, so a person reads the before and after. Nothing else needs reading.
skip: checked by AnTT when the build passes (proofs, code behind an unchanged contract).
"""

import difflib
import posixpath

from . import rattle, source

RED, READ, SKIP = "red", "read", "skip"
LEVELS = {RED: 2, READ: 1, SKIP: 0}

# A body that says nothing. `⊤` is AnTT's trivially true proposition.
VACUOUS = {"⊤", "Lift ⊤", "tt", "Unit", "Unit {0}"}
IMPOSSIBLE = {"⊥", "Lift ⊥"}


def finding(level, code, path, message, line=None, before=None, after=None):
    f = {"level": level, "code": code, "path": path, "message": message}
    if line:
        f["line"] = line
    if before is not None:
        f["before"] = before
    if after is not None:
        f["after"] = after
    return f


def _crate_dir(path, files):
    """The nearest folder above path with a BUILD file, or None."""
    d = posixpath.dirname(path)
    while True:
        for name in ("BUILD.bazel", "BUILD"):
            if posixpath.join(d, name).lstrip("/") in files:
                return d
        if not d:
            return None
        d = posixpath.dirname(d)


def _role(path, crate):
    """code, spec, proof or other, from the crate layout in docs/REFERENCE.md."""
    rel = path[len(crate) + 1:] if crate else path
    top = rel.split("/", 1)[0]
    return {"src": "code", "specs": "spec", "lemmas": "spec", "proofs": "proof"}.get(top, "other"), rel


def _module(rel):
    """src/mem/unproved.rt -> mem-unproved, the form `unproved = [...]` uses."""
    stem = rel[len("src/"):].rsplit(".", 1)[0]
    parts = [p for p in stem.split("/") if p not in ("mod",)]
    if parts in (["lib"], ["main"]):
        return ""
    return "-".join(parts)


class Side:
    """One tree, with cached reads and parses."""

    def __init__(self, tree):
        self.tree = tree
        self.files = tree.files()
        self._text, self._rt, self._build = {}, {}, {}

    def text(self, path):
        if path not in self.files:
            return ""
        if path not in self._text:
            self._text[path] = self.tree.read(path)
        return self._text[path]

    def rt(self, path):
        if path not in self._rt:
            self._rt[path] = rattle.parse_rt(self.text(path) if path in self.files else "", path)
        return self._rt[path]

    def build(self, crate):
        if crate not in self._build:
            rules = {}
            for name in ("BUILD.bazel", "BUILD"):
                p = posixpath.join(crate, name).lstrip("/")
                if p in self.files:
                    rules.update(rattle.parse_build(self.text(p), p)["rules"])
            self._build[crate] = rules
        return self._build[crate]

    def coverage(self, crate):
        """(covered, unproved modules) for a crate. covered is True only when a rule is known to prove it on build.

        True: every rattle_library and rattle_binary in the package proves its sources when it builds
        (every rule there takes the package's src/). False: every one says proved = False. None: no such
        rule, a computed setting, proofs deferred with proves_on_build = False (proofs.bzl then leaves
        the theorem to a theorem_test or a verdict), or targets that differ, so nothing gets SKIP.
        """
        rules = [r for r in self.build(crate).values() if r["func"] in CRATE_RULES and isinstance(r["kwargs"].get("name"), str)]
        if not rules:
            return None, set()
        unproved = set()
        for r in rules:
            kw = r["kwargs"]
            if "**" in kw or any(_computed(kw.get(k)) for k in ("proved", "proves_on_build", "unproved", "unproved_tests")):
                return None, set()
            for key in ("unproved", "unproved_tests"):
                v = kw.get(key)
                if isinstance(v, (list, tuple)):
                    unproved.update(x for x in v if isinstance(x, str))
        on_build = [r for r in rules if not _off(r["kwargs"], "proved") and not _off(r["kwargs"], "proves_on_build")]
        if not on_build and all(_off(r["kwargs"], "proved") for r in rules):
            return False, unproved
        # Targets that differ (one proved, a sibling unproved or deferred) leave a file's coverage unknown.
        return (True if len(on_build) == len(rules) else None), unproved


CRATE_RULES = ("rattle_library", "rattle_binary")


def _computed(v):
    return isinstance(v, dict) and "expr" in v


def _off(kwargs, key):
    """A proof switch is on only when unset or literally True; 0, None, "" or a string all count as off."""
    v = kwargs.get(key, True)
    return v is not True and not _computed(v)


def _by_coverage(covered, path, where, line, skip_code, skip_msg):
    """The one rule for everything that would be SKIP: only when a proof is known to cover it."""
    if covered is True:
        return finding(SKIP, skip_code, path, "%s: %s" % (where, skip_msg), line)
    if covered is None:
        return finding(READ, "unknown-coverage", path,
                       "%s: changed, and no rule here is known to prove it on build; check the BUILD file" % where, line)
    return finding(RED, "uncovered-code", path,
                   "%s: changed in code that no proof covers (proved = False or an unproved module)" % where, line)


def _clause_key(c):
    return (c["kind"], c["label"])


def _review_fn(path, before, after, covered):
    """Findings for one function. before or after may be None (added or removed)."""
    out = []
    fn = after or before
    where = "%s %s" % ("foreign fn" if fn["foreign"] else "fn", fn["id"])
    line = (after or before)["line"]

    if fn["foreign"]:
        # docs/THREAT_MODEL.md: each foreign function's contract becomes an axiom.
        if before is None or after is None or any(before[k] != after[k] for k in ("clauses", "signature", "attrs")):
            out.append(finding(RED, "foreign-contract", path,
                               "%s: a foreign function's contract is an axiom of every program that calls it" % where,
                               line, _show(before), _show(after)))
        return out

    # Either side counts, so making a function private or dropping #[test] still shows.
    # Either side counts, so making a function private or dropping #[test] still shows. A trait impl's
    # method adds "when it ends and what it does", and whoever names the impl inherits that.
    surface = any(x and (x["public"] or x["test"] or x["trait_impl"]) for x in (before, after))
    if not surface:
        if before and after and _same(before, after):
            return out
        effects = _effects(before) != _effects(after)
        if covered is not True:
            out.append(_by_coverage(covered, path, where, line, "internal", ""))
        elif effects:
            # Callers' proofs still check the contract, but termination and effect marks can travel to them.
            out.append(finding(READ, "internal-effects", path, "%s: internal, but when it ends or what it does changed" % where,
                               line, _show(before), _show(after)))
        else:
            out.append(finding(SKIP, "internal", path, "%s: internal; its callers' proofs check its contract" % where, line))
        return out

    if before is None:
        if after["clauses"]:
            out.append(finding(READ, "new-promise", path, "%s: new public function; read its contract" % where,
                               line, None, _show(after)))
        else:
            out.append(_by_coverage(covered, path, where, line, "new-promise", "new public function with no contract"))
            out[-1]["code"] = "new-promise" if out[-1]["level"] == SKIP else out[-1]["code"]
        out[-1]["_fn"] = after
        return out
    if after is None:
        out.append(finding(READ, "removed", path, "%s: public function removed" % where, line, _show(before), None))
        out[-1]["_fn"] = before
        return out

    # Attributes: losing #[total] or gaining #[partial] lets the function run forever or panic.
    bn, an = rattle.attr_names(before["attrs"]), rattle.attr_names(after["attrs"])
    lost, gained = bn - an, an - bn
    for a in sorted(lost & rattle.STRENGTH_ATTRS):
        out.append(finding(RED, "attr-lost", path, "%s: lost #[%s]" % (where, a), line))
    for a in sorted(gained & rattle.WEAKENING_ATTRS):
        out.append(finding(RED, "attr-gained", path, "%s: gained #[%s]" % (where, a), line))
    quiet = {"inline", "cold", "doc", "allow", "track_caller"}
    ba = {a for a in before["attrs"] if rattle.attr_names([a]) - quiet - rattle.STRENGTH_ATTRS - rattle.WEAKENING_ATTRS}
    aa = {a for a in after["attrs"] if rattle.attr_names([a]) - quiet - rattle.STRENGTH_ATTRS - rattle.WEAKENING_ATTRS}
    if ba != aa:
        out.append(finding(READ, "attrs", path, "%s: attributes changed: %s" % (where, ", ".join(
            ["-#[%s]" % a for a in sorted(ba - aa)] + ["+#[%s]" % a for a in sorted(aa - ba)])), line))

    if before["signature"] != after["signature"]:
        out.append(finding(READ, "signature", path, "%s: signature changed" % where, line, before["signature"], after["signature"]))

    b = {}
    for c in before["clauses"]:
        b.setdefault(_clause_key(c), []).append(c["body"])
    a = {}
    for c in after["clauses"]:
        a.setdefault(_clause_key(c), []).append(c["body"])
    for key in sorted(set(b) | set(a)):
        kind, label = key
        name = kind + (" " + label if label else "")
        olds, news = b.get(key, []), a.get(key, [])
        if olds == news:
            continue
        if not olds:
            if kind.startswith("requires"):
                out.append(finding(RED, "requires-added", path, "%s: new precondition `%s`; callers now owe more" % (where, name),
                                   line, None, " ".join(news)))
            else:
                out.append(finding(READ, "clause-added", path, "%s: new clause `%s`" % (where, name), line, None, " ".join(news)))
            continue
        if not news:
            if kind.startswith("requires"):
                out.append(finding(READ, "requires-removed", path, "%s: precondition `%s` removed (a stronger promise)" % (where, name),
                                   line, " ".join(olds), None))
            else:
                out.append(finding(RED, "clause-removed", path, "%s: clause `%s` removed; the function promises less" % (where, name),
                                   line, " ".join(olds), None))
            continue
        old, new = " ".join(olds), " ".join(news)
        # Each clause has its own direction (REFERENCE.md "Each clause"): `total_if { ⊤ }` is the
        # strongest, it always ends, while `ensures { ⊤ }` and `panics_only_if { ⊤ }` promise nothing.
        if kind.startswith("requires") and new in IMPOSSIBLE:
            msg, level = "precondition is now impossible, so the proof holds vacuously", RED
        elif kind == "total_if" and new in IMPOSSIBLE:
            msg, level = "no longer promises to end", RED
        elif kind == "total_if" and old in VACUOUS:
            msg, level = "always ended before, and now only sometimes", RED
        elif kind == "panics_only_if" and old in IMPOSSIBLE:
            msg, level = "could not panic before, and now may", RED
        elif kind not in ("total_if", "ghost", "spec") and not kind.startswith("requires") and new in VACUOUS:
            msg, level = "clause now says nothing", RED
        else:
            msg, level = "clause changed; compare before and after", READ
        out.append(finding(level, "clause-changed", path, "%s: `%s` %s" % (where, name, msg), line, old, new))

    if not out and before["body"] != after["body"]:
        out.append(_by_coverage(covered, path, where, line, "code", "code changed under the same contract; the proof checks it"))
    return out


EFFECT_ATTRS = {"total", "partial", "never_panics", "unconfined"}
EFFECT_CLAUSES = {"total_if", "panics_only_if", "spec", "always", "canceled"}


def _effects(fn):
    if not fn:
        return None
    return (sorted(rattle.attr_names(fn["attrs"]) & EFFECT_ATTRS),
            sorted((c["kind"], c["label"], c["body"]) for c in fn["clauses"] if c["kind"] in EFFECT_CLAUSES))


def _same(a, b):
    """Equal apart from where the function sits in the file."""
    return {k: v for k, v in a.items() if k != "line"} == {k: v for k, v in b.items() if k != "line"}


def _show(fn):
    if not fn:
        return None
    parts = ["#[%s]" % a for a in fn["attrs"]] + [fn["signature"]]
    parts += ["%s%s { %s }" % (c["kind"], " " + c["label"] if c["label"] else "", c["body"]) for c in fn["clauses"]]
    return "\n".join(parts)


def _review_rt(path, base, head, covered):
    out = []
    old, new = base.rt(path), head.rt(path)
    for w in new["warnings"]:
        out.append(finding(READ, "unread", path, w + "; review that part by hand"))
    for e in new["errors"]:
        # Fail closed: an unread block can hold any contract.
        out.append(finding(RED, "unread", path, e + "; it may hide a weaker contract"))
    if old["crate_attrs"] != new["crate_attrs"]:
        lost = set(old["crate_attrs"]) - set(new["crate_attrs"])
        gained = set(new["crate_attrs"]) - set(old["crate_attrs"])
        level = RED if "total" in lost or any(a.startswith("dialect") for a in gained) else READ
        out.append(finding(level, "crate-attrs", path, "crate attributes changed: %s" % ", ".join(
            ["-" + a for a in sorted(lost)] + ["+" + a for a in sorted(gained)]), None,
            ", ".join(old["crate_attrs"]), ", ".join(new["crate_attrs"])))
    if old["ghosts"] != new["ghosts"]:
        out.append(finding(READ, "ghost", path, "module-level ghost block changed; contracts read these names",
                           None, "\n".join(g["body"] for g in old["ghosts"]), "\n".join(g["body"] for g in new["ghosts"])))
    oi, ni = {x["id"]: x for x in old["items"]}, {x["id"]: x for x in new["items"]}
    for key in sorted(set(oi) | set(ni)):
        a, b = oi.get(key), ni.get(key)
        if a and b and (a["text"], a["attrs"]) == (b["text"], b["attrs"]):
            continue
        item = b or a
        if item["public"] or (a and a["public"]):
            what = "added" if not a else "removed" if not b else "changed"
            out.append(finding(READ, "item", path, "public %s %s; contracts may name it" % (key, what), item["line"],
                               a and a["text"], b and b["text"]))
        else:
            out.append(_by_coverage(covered, path, "internal " + key, item["line"], "item", "changed; code that uses it is proved"))
    olds = {f["id"]: f for f in old["functions"]}
    news = {f["id"]: f for f in new["functions"]}
    for fid in sorted(set(olds) | set(news), key=lambda k: (news.get(k) or olds.get(k))["line"]):
        out.extend(_review_fn(path, olds.get(fid), news.get(fid), covered))
    oo, no = _texts(old["other"]), _texts(new["other"])
    if oo != no:
        # use, mod declarations, macro_rules! and attributes on blocks can change what a contract names or means.
        out.append(finding(READ, "outside", path, "use, mod, macro or block attributes changed; contracts may now mean "
                           "something else", None, "\n".join(sorted(oo - no)) or None, "\n".join(sorted(no - oo)) or None))
    elif not out and old.get("lines") != new.get("lines"):
        out.append(finding(READ, "outside", path, "changed outside what the warden reads; review the file by hand"))
    return out


def _texts(other):
    return {"%s: %s" % (o["context"], o["text"]) if o["context"] else o["text"] for o in other}


def _text_diff(old, new, limit=60):
    lines = list(difflib.unified_diff(old.splitlines(), new.splitlines(), "before", "after", lineterm="", n=1))[2:]
    if len(lines) > limit:
        lines = lines[:limit] + ["... %d more lines" % (len(lines) - limit)]
    return "\n".join(lines)


def _review_antt(path, role, base, head, covered):
    out = []
    old, new = base.text(path), head.text(path)
    added = sorted(set(rattle.antt_axioms(new)) - set(rattle.antt_axioms(old)))
    if added:
        out.append(finding(RED, "axiom-declared", path, "declares axiom%s %s; a proof may now assume %s" %
                           ("s" if len(added) > 1 else "", ", ".join(added), "them" if len(added) > 1 else "it")))
    if role == "proof":
        out.append(_by_coverage(covered, path, "proof", None, "proof", "changed; AnTT checks it when the build passes"))
    else:
        what = "spec" if role == "spec" else "AnTT library"
        out.append(finding(READ, "spec", path, "%s changed; contracts mean what this file says" % what, None, None,
                           _text_diff(old, new)))
    return out


def _value(kwargs, key):
    v = kwargs.get(key)
    return v["expr"] if isinstance(v, dict) and "expr" in v else v


def _review_build(path, base, head):
    out = []
    crate = posixpath.dirname(path)
    empty = {"rules": {}, "bindings": {}, "warnings": []}
    try:
        old_parsed = rattle.parse_build(base.text(path), path) if path in base.files else empty
        new_parsed = rattle.parse_build(head.text(path), path) if path in head.files else empty
    except Exception as e:  # a reader bug must not hide a build change; fail closed
        return [finding(RED, "unread", path, "could not read this BUILD file (%s: %s); it may turn proofs off" %
                        (type(e).__name__, e))]
    old, new = old_parsed["rules"], new_parsed["rules"]
    if new_parsed["warnings"]:
        # Fail closed: a rule we can't read may be the one that turns proofs off.
        return [finding(RED, "unread", path, w + "; it may turn proofs off") for w in new_parsed["warnings"]]
    out.extend(_review_bindings(path, old_parsed, new_parsed))
    for key in sorted(set(old) | set(new)):
        o, n = old.get(key), new.get(key)
        ok, nk = (o or {}).get("kwargs", {}), (n or {}).get("kwargs", {})
        line = (n or o)["line"]
        if n and n["func"] in ("rattle_join", "rattle_exports") and not o:
            out.append(finding(READ, "no-verdict-rule", path, "%s: new %s; no verdict covers what it builds" % (key, n["func"]), line))
        if o and not n:
            out.append(finding(READ, "rule-removed", path, "%s removed" % key, line))
            continue
        if _off(nk, "proved") and not _off(ok, "proved"):
            out.append(finding(RED, "proved-false", path, "%s: proved = %r; its proofs and those below it are skipped" %
                               (key, nk.get("proved")), line))
        if _off(nk, "proves_on_build") and not _off(ok, "proves_on_build"):
            out.append(finding(RED, "proves-on-build", path, "%s: proves_on_build = %r; a build no longer checks its proofs" %
                               (key, nk.get("proves_on_build")), line))
        for kw, why in (("unproved", "modules left out of its theorem"), ("unproved_tests", "test modules left unproved"),
                        ("axioms", "axioms its proofs may use")):
            ov, nv = _value(ok, kw) or [], _value(nk, kw) or []
            if isinstance(ov, str) or isinstance(nv, str):
                if ov != nv:
                    out.append(finding(READ, kw, path, "%s: %s changed (computed, read it)" % (key, kw), line, str(ov), str(nv)))
                continue
            grew = sorted(set(nv) - set(ov))
            if grew:
                out.append(finding(RED, kw, path, "%s: new %s: %s" % (key, why, ", ".join(grew)), line, None, ", ".join(grew)))
        for kw in ("cc_deps", "rust_deps"):
            if kw in nk and kw not in ok:
                out.append(finding(RED, "foreign-code", path, "%s: %s added; foreign code runs and its contracts are assumed" % (key, kw), line))
        for kw in ("logic", "processor"):
            if _value(ok, kw) != _value(nk, kw):
                out.append(finding(READ, kw, path, "%s: %s changed" % (key, kw), line, str(_value(ok, kw)), str(_value(nk, kw))))
        if o and n and _value(ok, "deps") != _value(nk, "deps"):
            out.append(finding(READ, "deps", path, "%s: deps changed; it now relies on other crates' contracts" % key, line,
                               str(_value(ok, "deps")), str(_value(nk, "deps"))))
        for kw in ("proved", "proves_on_build", "**"):
            ov, nv = ok.get(kw), nk.get(kw)
            if isinstance(nv, dict) and "expr" in nv and ov != nv:
                # Fail closed: a switch that can't be read statically may evaluate to False (`not True`, `bool()`).
                out.append(finding(RED, "computed", path, "%s: %s is computed (%s); it may turn proofs off" %
                                   (key, "**" if kw == "**" else kw, nv["expr"]), line))
    return out


OFFICIAL_RULES = ("@rattle//bazel:rules.bzl", "@@rattle//bazel:rules.bzl")


def _review_bindings(path, old, new):
    """Where each loaded or assigned name comes from. A rule that now comes from somewhere else is RED."""
    out = []
    called = {r["func"] for p in (old, new) for r in p["rules"].values()}
    ob, nb = old["bindings"], new["bindings"]
    for name in sorted(set(ob) | set(nb)):
        o, n = ob.get(name), nb.get(name)
        if o == n:
            continue
        rule = name.startswith("rattle_") or name in called
        official = n in ["%s %s" % (label, name) for label in OFFICIAL_RULES]
        # An official rule loaded under another name hides a Rattle rule behind an ordinary-looking call.
        renamed = n is not None and any(n.startswith(label + " ") for label in OFFICIAL_RULES) and not official
        if renamed:
            out.append(finding(RED, "load", path, "%s is %s loaded under another name; calls to %s are Rattle rules" %
                               (name, n.split(" ", 1)[1], name), None, o, n))
        elif n is not None and rule and not (o is None and official):
            out.append(finding(RED, "load", path, "%s now comes from %s; that code defines what the rule proves" % (name, n),
                               None, o, n))
        else:
            out.append(finding(READ, "load", path, "%s: load() or assignment changed" % name, None, o, n))
    return out


def _review_control(path, base, head):
    """Files that decide which Bazel runs, which sources it sees, or what native code links in."""
    name = path.rsplit("/", 1)[-1]
    new = head.text(path)
    diff = _text_diff(base.text(path), new)
    if name == ".bazeliskrc" or path == "tools/bazel" or path.endswith("/tools/bazel"):
        return [finding(RED, "build-control", path, "decides which program runs as Bazel (bazelisk and bazel run "
                        "tools/bazel; .bazeliskrc picks the binary); nothing it builds can be trusted", None, None, diff)]
    if path == "tools/build_rules/prelude_bazel" or path.endswith("/tools/build_rules/prelude_bazel"):
        return [finding(RED, "build-control", path, "Bazel prepends this prelude to every BUILD file, so it can "
                        "redefine or reload any rule they call", None, None, diff)]
    if name == ".bazelversion" and "/" in new:
        return [finding(RED, "build-control", path, "names a Bazel fork for bazelisk to download and run", None, None, diff)]
    if name.endswith(source.NATIVE):
        why = "native source changed; foreign code is assumed by the proofs, not proved"
    elif name.endswith(".patch"):
        why = "patch changed; it rewrites a dependency before it builds"
    else:
        why = "Bazel control file changed; it decides which Bazel, sources or dependencies a build uses"
    return [finding(READ, "build-control", path, why, None, None, diff)]


def _review_config(path, base, head):
    old, new = base.text(path), head.text(path)
    check = rattle.bzl_risks if path.endswith(".bzl") else rattle.bazelrc_risks
    risky = sorted(set(check(new)) - set(check(old)))
    if risky:
        why = "turns proofs off or adds assumptions for every rule that uses it" if path.endswith(".bzl") \
            else "changes which compiler or cache a build trusts"
        return [finding(RED, "build-config", path, "%s: %s" % (why, "; ".join(risky)))]
    return [finding(READ, "build-config", path, "build configuration changed; proofs may run differently", None, None,
                    _text_diff(old, new))]


def review(base_tree, head_tree):
    """All findings for the change from base_tree to head_tree, most serious first."""
    base, head = Side(base_tree), Side(head_tree)
    changed = sorted(p for p in set(base.files) | set(head.files) if base.files.get(p) != head.files.get(p))
    # A file that a crate links to is reviewed at the link, where its crate is known.
    linked = set(getattr(base_tree, "links", {}).values()) | set(getattr(head_tree, "links", {}).values())
    findings = []
    for path in changed:
        if path in linked and _crate_dir(path, (head if path in head.files else base).files) is None:
            continue
        name = path.rsplit("/", 1)[-1]
        try:
            if name in ("BUILD.bazel", "BUILD"):
                findings.extend(_review_build(path, base, head))
            elif name == "MODULE.bazel" or "bazelrc" in name or name.endswith(".bzl"):
                findings.extend(_review_config(path, base, head))
            elif source.control(path):
                findings.extend(_review_control(path, base, head))
            elif not path.endswith((".antt", ".rt", ".rs")):
                findings.append(finding(READ, "changed", path, "changed; review it by hand"))
            else:
                side = head if path in head.files else base
                crate = _crate_dir(path, side.files)
                role, rel = _role(path, crate) if crate is not None else ("other", path)
                if path.endswith(".antt"):
                    covered = head.coverage(crate)[0] if crate is not None else None
                    findings.extend(_review_antt(path, role, base, head, covered))
                elif path.endswith((".rt", ".rs")):
                    covered = _covered(head, crate, role, rel)
                    if path.endswith(".rt"):
                        findings.extend(_review_rt(path, base, head, covered))
                    else:
                        findings.append(_by_coverage(covered, path, "Rust-dialect file", None, "rust-dialect",
                                                     "changed; proved memory safe only"))
        except Exception as e:  # never let one bad file hide the rest, and never pass what wasn't read
            findings.append(finding(RED, "unread", path, "could not review this file (%s: %s); review it by hand" % (type(e).__name__, e)))
    findings = _match_moves(findings, head)
    for f in findings:
        f.pop("_fn", None)
    findings.sort(key=lambda f: (-LEVELS[f["level"]], f["path"], f.get("line") or 0))
    return {"base": base_tree.label, "head": head_tree.label, "changed_files": len(changed), "findings": findings}


def _covered(head, crate, role, rel):
    """True, False or None (unknown) for one source file."""
    if crate is None or role != "code":
        return None
    proved, unproved = head.coverage(crate)
    if proved is None:
        return None
    return proved and _module(rel) not in unproved


def _match_moves(findings, head):
    """A public function that left one file of a crate and arrived in another is a move, not a loss."""
    def crate_of(f):
        return _crate_dir(f["path"], head.files)
    gone = {}
    for f in findings:
        if f["code"] == "removed":
            gone.setdefault((crate_of(f), f["_fn"]["name"]), []).append(f)
    arrived = {}
    for f in findings:
        if f["code"] == "new-promise":
            arrived.setdefault((crate_of(f), f["_fn"]["name"]), []).append(f)
    drop, extra = set(), []
    for key, olds in gone.items():
        news = arrived.get(key, [])
        if len(olds) != 1 or len(news) != 1:
            continue  # ambiguous: leave both for a person
        old, new = olds[0], news[0]
        crate = key[0]
        role, rel = _role(new["path"], crate) if crate is not None else ("other", new["path"])
        moved = _review_fn(new["path"], old["_fn"], new["_fn"], _covered(head, crate, role, rel))
        moved = [f for f in moved if f["code"] != "code"]
        for f in moved:
            f["message"] += " (moved from %s)" % old["path"]
        if not moved:
            moved = [_by_coverage(_covered(head, crate, role, rel), new["path"], "fn " + new["_fn"]["id"], new.get("line"),
                                  "moved", "moved from %s with the same contract" % old["path"])]
        drop.update((id(old), id(new)))
        extra.extend(moved)
    return [f for f in findings if id(f) not in drop] + extra


def worst(result):
    levels = [LEVELS[f["level"]] for f in result["findings"]]
    return max(levels) if levels else 0
