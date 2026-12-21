# Copyright 2026 rattle-warden contributors
# SPDX-License-Identifier: Apache-2.0
"""Readers for the parts of a Rattle tree that a reviewer has to trust.

Rattle's threat model says a crate's promise is its contracts, its specs/ and the lemmas they cite,
and its build rules; proofs/ are checked by AnTT and need no reading. These readers pull out exactly
that surface. They are deliberately lexical: no Rattle or AnTT parser is needed, and anything they
can't place is reported rather than guessed.
"""

import ast
import collections
import hashlib
import re

# Clause keywords from rattle/docs/REFERENCE.md "Each clause". A `*` may follow requires/ensures.
CLAUSES = ("requires", "ensures", "panics_only_if", "total_if", "canceled", "always", "spec", "ghost")

# Attributes whose loss or gain changes what a function promises.
WEAKENING_ATTRS = {"partial", "unconfined"}          # gaining these weakens
STRENGTH_ATTRS = {"total", "never_panics"}           # losing these weakens

IDENT = re.compile(r"[^\W\d]\w*")  # Unicode-aware: AnTT names use letters like ℕ
FOREIGN_ABIS = {"C", "Rust", "system", "C-unwind"}  # "Rattle" externs are defined in Rattle


def _mask(text):
    """Return (no_comments, structural): same length as text, newlines kept.

    no_comments blanks comments only, so a contract keeps its string literals.
    structural also blanks string and char literal contents, so braces inside them can't confuse scans.
    """
    nc, st = list(text), list(text)
    i, n = 0, len(text)

    def blank(buf, a, b):
        for k in range(a, b):
            if buf[k] != "\n":
                buf[k] = " "

    while i < n:
        c = text[i]
        if text.startswith("//", i):
            j = text.find("\n", i)
            j = n if j < 0 else j
            blank(nc, i, j)
            blank(st, i, j)
            i = j
        elif text.startswith("/*", i):
            depth, j = 1, i + 2  # Rust block comments nest
            while j < n and depth:
                if text.startswith("/*", j):
                    depth, j = depth + 1, j + 2
                elif text.startswith("*/", j):
                    depth, j = depth - 1, j + 2
                else:
                    j += 1
            blank(nc, i, j)
            blank(st, i, j)
            i = j
        elif c in "rb" and (i == 0 or not (text[i - 1].isalnum() or text[i - 1] == "_")):
            m = re.match(r'(?:br|r)(#*)"', text[i:])  # raw strings: r"..", r#".."#, br".."
            if m:
                close = '"' + m.group(1)
                j = text.find(close, i + len(m.group(0)))
                j = n if j < 0 else j + len(close)
                blank(st, i + len(m.group(0)), j - len(close))
                i = j
            else:
                i += 1
        elif c == '"':
            j = i + 1
            while j < n and text[j] != '"':
                j += 2 if text[j] == "\\" else 1
            blank(st, i + 1, min(j, n))
            i = j + 1
        elif c == "'":
            # A char literal is 'x' or '\..'; anything else is a lifetime or a prime in AnTT.
            m = re.match(r"'(?:\\(?:x[0-9a-fA-F]{2}|u\{[0-9a-fA-F]+\}|.)|[^\\'\n])'", text[i:])
            if m:
                blank(st, i + 1, i + len(m.group(0)) - 1)
                i += len(m.group(0))
            else:
                i += 1
        else:
            i += 1
    return "".join(nc), "".join(st)


def attr_names(attrs):
    """{"total", "link_name", ...} from attribute texts like `link_name = "htons"`."""
    return {re.split(r"[(=\s]", a, maxsplit=1)[0] for a in attrs}


def _norm(s):
    return " ".join(s.split())


def _balanced(s, i, open_ch, close_ch):
    """Index just past the bracket that closes s[i] (which must be open_ch)."""
    depth, n = 0, len(s)
    while i < n:
        ch = s[i]
        if ch == open_ch:
            depth += 1
        elif ch == close_ch:
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    return n


def _skip_ws(s, i):
    while i < len(s) and s[i].isspace():
        i += 1
    return i


def _word_at(s, i):
    m = IDENT.match(s, i)
    return m.group(0) if m else None


def _scan_until(s, i, stop_words=(), stop_chars="{;"):
    """Advance over a type or where-clause until a stop char or stop word at bracket depth 0."""
    depth, n = 0, len(s)
    while i < n:
        ch = s[i]
        if depth <= 0 and ch in stop_chars:
            return i
        if ch in "([<":
            depth += 1
        elif ch in ")]":
            depth -= 1
        elif ch == ">" and not (i > 0 and s[i - 1] == "-"):  # `->` is not a closing angle
            depth -= 1
        elif depth <= 0 and (ch.isalpha() or ch == "_") and (i == 0 or not (s[i - 1].isalnum() or s[i - 1] == "_")):
            w = _word_at(s, i)
            if w in stop_words:
                return i
            i += len(w)
            continue
        i += 1
    return n


FN_HEAD = re.compile(
    r'(?P<vis>pub(?:\s*\([^)]*\))?\s+)?(?P<quals>(?:(?:unsafe|safe|const|async|default|asm|extern\s*"[^"]*")\s+)*)fn\s+(?P<name>[A-Za-z_][A-Za-z0-9_]*)'
)
EXTERN_BLOCK = re.compile(r'(?:pub(?:\s*\([^)]*\))?\s+)?(?:unsafe\s+)?extern\s*"(?P<abi>[^"]*)"\s*\{')
IMPL_HEAD = re.compile(r"(?:pub(?:\s*\([^)]*\))?\s+)?(?:unsafe\s+)?impl\b")
TRAIT_HEAD = re.compile(r"(?P<vis>pub(?:\s*\([^)]*\))?\s+)?(?:unsafe\s+)?trait\s+(?P<name>[A-Za-z_][A-Za-z0-9_]*)")
MOD_HEAD = re.compile(r"(?P<vis>pub(?:\s*\([^)]*\))?\s+)?mod\s+(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s*(?P<end>[{;])")
GHOST_BLOCK = re.compile(r"ghost\s*\{")
ITEM_HEAD = re.compile(r"(?P<vis>pub(?:\s*\([^)]*\))?\s+)?(?P<kind>struct|enum|union|const|static|type)\s+(?:mut\s+)?(?P<name>[^\W\d]\w*)")
MACRO_RULES = re.compile(r"macro_rules!\s*[A-Za-z_][A-Za-z0-9_]*\s*")
# Deeper nesting than any real crate; past it a block is reported (as an error, so RED) and skipped, not recursed into.
MAX_DEPTH = 64


def parse_rt(text, path=""):
    """Return {"crate_attrs", "functions", "ghosts", "items", "other", "lines", "warnings", "errors"} for one .rt file.

    other keeps what the reader doesn't model (use, mod declarations, macro_rules!, macro calls, attributes on
    mod/impl/trait/extern), so a change there still shows. lines fingerprints the comment-free text as a sorted
    multiset of lines, a last net for anything else: reordering is quiet, any edited line is not.
    """
    nc, st = _mask(text)
    out = {"crate_attrs": [], "functions": [], "ghosts": [], "items": [], "other": [], "warnings": [], "errors": []}
    out["lines"] = hashlib.sha256("\n".join(sorted(filter(None, (_norm(l) for l in nc.splitlines())))).encode()).hexdigest()
    seen = {}

    def line_of(i):
        return text.count("\n", 0, i) + 1

    def parse_fn(i, m, ctx, attrs):
        name = m.group("name")
        quals = _norm(m.group("quals"))
        j = m.end()
        j = _skip_ws(st, j)
        if j < len(st) and st[j] == "<":
            j = _scan_until(st, j, stop_chars="(")  # from the `<`, so a `(` inside the generics stays nested
        j = _skip_ws(st, j)
        if j >= len(st) or st[j] != "(":
            out["warnings"].append("%s:%d: fn %s has no parameter list" % (path, line_of(i), name))
            return m.end()
        j = _balanced(st, j, "(", ")")
        sig_end, clauses, has_body, body = j, [], False, None
        while True:
            j = _skip_ws(st, j)
            if j >= len(st):
                break
            if st.startswith("->", j) or _word_at(st, j) == "where":
                j = _scan_until(st, j + 2, stop_words=CLAUSES)
                sig_end = j
                continue
            w = _word_at(st, j)
            if w in CLAUSES:
                k = j + len(w)
                star = st.startswith("*", k)
                k += 1 if star else 0
                brace = _scan_until(st, k, stop_chars="{;")
                if brace >= len(st) or st[brace] != "{":
                    out["warnings"].append("%s:%d: clause %s of %s has no body" % (path, line_of(j), w, name))
                    j = brace
                    continue
                end = _balanced(st, brace, "{", "}")
                clauses.append({
                    "kind": w + ("*" if star else ""),
                    "label": _norm(nc[k:brace]).rstrip(":").strip(),
                    "body": _norm(nc[brace + 1:end - 1]),
                })
                j = end
                continue
            if st[j] == "{":
                body_start = j
                j, has_body = _balanced(st, j, "{", "}"), True
                body = hashlib.sha256(_norm(nc[body_start:j]).encode()).hexdigest()[:16]
                break
            if st[j] == ";":
                j += 1
                break
            if w:
                # A clause keyword this reader doesn't know (such as `logic l`): keep its text so a change shows.
                k = _scan_until(st, j + len(w), stop_words=CLAUSES)
                clauses.append({"kind": w, "label": _norm(nc[j + len(w):k]), "body": ""})
                j = k
                continue
            out["warnings"].append("%s:%d: unexpected text after fn %s; stopped reading it" % (path, line_of(j), name))
            break
        vis = (m.group("vis") or "").strip()
        public = vis == "pub" or ctx.get("pub_trait") or (name == "main" and not ctx["path"])
        abi = ctx.get("abi")
        qual_name = "::".join(ctx["path"] + [name])
        n = seen.get(qual_name, 0)
        seen[qual_name] = n + 1
        out["functions"].append({
            "id": qual_name + ("#%d" % n if n else ""),
            "name": name,
            "context": " / ".join(ctx["labels"]),
            "public": bool(public),
            "trait_impl": bool(ctx.get("trait_impl")),
            "test": "test" in attr_names(attrs),
            "foreign": abi in FOREIGN_ABIS,
            "abi": abi,
            "asm": "asm" in quals.split(),
            "attrs": sorted(set(attrs)),
            "signature": _norm(nc[m.start():sig_end]),
            "clauses": clauses,
            "has_body": has_body,
            "body": body,
            "line": line_of(m.start()),
        })
        return j

    def other(ctx, attrs, text):
        out["other"].append({"context": " / ".join(ctx["labels"]),
                             "text": " ".join(["#[%s]" % a for a in attrs] + [_norm(text)])})

    def nest(i, close, start, ctx, sub, attrs, head):
        """Read a block's items one level down, unless that is deeper than MAX_DEPTH."""
        depth = ctx.get("depth", 0) + 1
        if depth > MAX_DEPTH:
            out["errors"].append("%s:%d: nested more than %d levels deep; not read" % (path, line_of(i), MAX_DEPTH))
            return
        if attrs:
            other(ctx, attrs, head)
        items(start, close - 1, dict(sub, depth=depth))

    def items(i, end, ctx):
        attrs = []
        while True:
            i = _skip_ws(st, i)
            if i >= end:
                return
            if st.startswith("#![", i):
                j = _balanced(st, i + 2, "[", "]")
                if not ctx["path"]:
                    out["crate_attrs"].append(_norm(nc[i + 3:j - 1]))
                i = j
                continue
            if st.startswith("#[", i):
                j = _balanced(st, i + 1, "[", "]")
                attrs.append(_norm(nc[i + 2:j - 1]))  # whole text: #[link_name = ".."] says which C function
                i = j
                continue
            m = FN_HEAD.match(st, i)
            if m:
                i = parse_fn(i, m, ctx, attrs)
                attrs = []
                continue
            m = EXTERN_BLOCK.match(st, i)
            if m:
                abi = _norm(nc[m.start("abi") - 1:m.end("abi") + 1]).strip('"') or m.group("abi").strip()
                close = _balanced(st, m.end() - 1, "{", "}")
                sub = dict(ctx, abi=abi, labels=ctx["labels"] + ['extern "%s"' % abi])
                nest(i, close, m.end(), ctx, sub, attrs, nc[m.start():m.end() - 1])
                i, attrs = close, []
                continue
            m = TRAIT_HEAD.match(st, i)
            if m:
                j = _scan_until(st, m.end(), stop_chars="{;")
                if j < end and st[j] == "{":
                    close = _balanced(st, j, "{", "}")
                    pub = (m.group("vis") or "").strip() == "pub"
                    sub = dict(ctx, path=ctx["path"] + [m.group("name")], labels=ctx["labels"] + ["trait " + m.group("name")], pub_trait=pub)
                    nest(i, close, j + 1, ctx, sub, attrs, nc[m.start():j])
                    i = close
                else:
                    other(ctx, attrs, nc[m.start():j + 1])
                    i = j + 1
                attrs = []
                continue
            m = IMPL_HEAD.match(st, i)
            if m:
                j = _scan_until(st, m.end(), stop_chars="{;")
                head = _norm(nc[m.start():j])
                if j < end and st[j] == "{":
                    close = _balanced(st, j, "{", "}")
                    sub = dict(ctx, path=ctx["path"] + ["<" + head + ">"], labels=ctx["labels"] + [head],
                               trait_impl=" for " in head, pub_trait=False)
                    nest(i, close, j + 1, ctx, sub, attrs, head)
                    i = close
                else:
                    other(ctx, attrs, nc[m.start():j + 1])
                    i = j + 1
                attrs = []
                continue
            m = MOD_HEAD.match(st, i)
            if m:
                # A module declaration says what is in the crate at all, so it is kept whatever its attributes.
                other(ctx, attrs, nc[m.start():m.end()])
                if m.group("end") == "{":
                    close = _balanced(st, m.end() - 1, "{", "}")
                    sub = dict(ctx, path=ctx["path"] + [m.group("name")], labels=ctx["labels"] + ["mod " + m.group("name")])
                    nest(i, close, m.end(), ctx, sub, [], "")
                    i = close
                else:
                    i = m.end()
                attrs = []
                continue
            m = GHOST_BLOCK.match(st, i)
            if m:
                close = _balanced(st, m.end() - 1, "{", "}")
                out["ghosts"].append({"context": " / ".join(ctx["labels"]), "body": _norm(nc[m.end():close - 1]),
                                      "line": line_of(i)})
                j = _skip_ws(st, close)
                i = j + 1 if j < end and st[j] == ";" else close
                attrs = []
                continue
            m = MACRO_RULES.match(st, i)
            if m:
                j = m.end()
                pair = {"{": "}", "(": ")", "[": "]"}.get(st[j:j + 1])
                k = _balanced(st, j, st[j], pair) if pair else j + 1
                other(ctx, attrs, nc[m.start():k])  # a macro body can expand to contracts
                i, attrs = k, []
                continue
            # Any other item: a use, struct, enum, const, type or macro call. Skip to its end.
            j = _scan_until(st, i, stop_chars="{;")
            if j < end and st[j] == "{":
                j = _balanced(st, j, "{", "}")
                # A struct with a brace body may still end in `;` only for tuple forms; nothing else to take.
            else:
                j += 1
            m = ITEM_HEAD.match(st, i)
            if m:
                # Contracts name types and constants (`types.A`), so their definitions are part of the promise.
                key = "::".join(ctx["path"] + ["%s %s" % (m.group("kind"), m.group("name"))])
                out["items"].append({"id": key, "public": (m.group("vis") or "").strip() == "pub",
                                     "text": _norm(nc[i:j]), "attrs": sorted(attrs), "line": line_of(i)})
            else:
                other(ctx, attrs, nc[i:j])  # use, a macro call, or anything this reader doesn't know
            i, attrs = max(j, i + 1), []

    items(0, len(st), {"path": [], "labels": []})
    return out


AXIOM_LINE = re.compile(r"^\s*(?:pub\s+)?axiom\b")


def antt_axioms(text):
    """Names of axiom declarations in an AnTT file (`axiom pub digit : ...` -> digit)."""
    names = []
    for line in text.splitlines():
        if AXIOM_LINE.match(line):
            rest = re.sub(r"^\s*(?:pub\s+)?axiom\s+(?:pub\s+)?", "", line)
            names.append(rest.split(":")[0].strip() or line.strip())
    return names


# Rule attributes that change what a verdict covers (rattle/bazel/rules.bzl, docs/REFERENCE.md).
TRUST_KWARGS = ("proved", "unproved", "unproved_tests", "axioms", "cc_deps", "rust_deps", "proves_on_build",
                "logic", "processor")


def _literal(node):
    try:
        return ast.literal_eval(node)
    except Exception:
        return {"expr": ast.unparse(node)}


# Starlark dict and list methods that read without changing; any other method call may change its object.
READ_ONLY = ("get", "items", "keys", "values", "index", "count", "copy")

# The keywords that decide what a Rattle rule proves or assumes. No Bazel helper takes any of them.
PROOF_KEYS = ("proved", "proves_on_build", "unproved", "unproved_tests", "axioms", "cc_deps", "rust_deps")


def parse_build(text, path=""):
    """Return {"rules": {key: {...}}, "bindings": {name: source}, "warnings": [...]} for a BUILD.bazel file.

    Every call with keyword arguments is kept, not just rattle_* ones, since macros such as a
    test helper can pass `proved`, `axioms` or `cc_deps` straight through. bindings says where each
    name a load() or an assignment brings in comes from, so `rattle_library` from a fork shows.
    """
    try:
        return _parse_build(text, path)
    except (RecursionError, MemoryError) as e:
        # Deeply nested input: say so, so the caller fails closed instead of treating it as readable.
        return {"rules": {}, "bindings": {}, "warnings": ["%s: too deeply nested to read (%s)" % (path, type(e).__name__)]}


def _parse_build(text, path):
    out = {"rules": {}, "bindings": {}, "warnings": []}
    try:
        tree = ast.parse(text)
    except SyntaxError as e:
        out["warnings"].append("%s: could not parse BUILD file (%s); review it by hand" % (path, e.msg))
        return out
    for stmt in tree.body:
        call = stmt.value if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Call) else None
        if call and ast.unparse(call.func) == "load" and call.args and isinstance(call.args[0], ast.Constant):
            label = str(call.args[0].value)
            for a in call.args[1:]:
                if isinstance(a, ast.Constant):
                    out["bindings"][str(a.value)] = "%s %s" % (label, a.value)
            for k in call.keywords:
                if k.arg and isinstance(k.value, ast.Constant):
                    out["bindings"][k.arg] = "%s %s" % (label, k.value.value)
        elif isinstance(stmt, ast.Assign):
            for t in stmt.targets:
                if isinstance(t, ast.Name):
                    out["bindings"][t.id] = "= " + ast.unparse(stmt.value)
    # Module-level constants, so `NO = False` then `proved = NO` reads as False, not as a name. Only a name bound
    # once and never changed after: `K["proved"] = False`, `K |= ...` or `K.update(...)` leaves K computed.
    bound, changed = collections.Counter(), set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Assign, ast.AugAssign, ast.AnnAssign)):
            for t in node.targets if isinstance(node, ast.Assign) else [node.target]:
                for n in ast.walk(t):
                    if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store):
                        bound[n.id] += 1
                    elif isinstance(n, (ast.Subscript, ast.Attribute)) and isinstance(n.value, ast.Name):
                        changed.add(n.value.id)
            if isinstance(node, ast.AugAssign) and isinstance(node.target, ast.Name):
                changed.add(node.target.id)
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name) \
                and node.func.attr not in READ_ONLY:
            changed.add(node.func.value.id)  # K.update(...), K.setdefault(...), L.append(...); not K.get(...)
        if isinstance(node, (ast.Attribute, ast.Subscript)):
            # What a read returns can be changed in place: `K.get("axioms").append(...)`, `K.items()[0]...`.
            inner = node.value
            while isinstance(inner, (ast.Call, ast.Attribute, ast.Subscript)):
                inner = inner.func if isinstance(inner, ast.Call) else inner.value
                if isinstance(inner, ast.Name) and inner is not node.value:
                    changed.add(inner.id)
        elif isinstance(node, (ast.For, ast.comprehension, ast.With, ast.NamedExpr)):
            for n in ast.walk(node.target if not isinstance(node, ast.With) else ast.Tuple(
                    [i.optional_vars for i in node.items if i.optional_vars], ast.Load())):
                if isinstance(n, ast.Name):
                    changed.add(n.id)
    env = {}
    for stmt in tree.body:
        if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
            name = stmt.targets[0].id
            v = _literal(stmt.value)
            if bound[name] == 1 and name not in changed and not (isinstance(v, dict) and "expr" in v and len(v) == 1):
                env[name] = v

    def value(node):
        if isinstance(node, ast.Name) and node.id in env:
            return env[node.id]
        return _literal(node)

    count = 0
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call) or not node.keywords:
            continue
        func = ast.unparse(node.func)
        # Bazel's own helpers carry no proof switches. One that does was rebound to a Rattle rule, by a load(), an
        # assignment, an unpacking or a comprehension (`alias, _ = rattle_library, 0`): read it as a rule.
        if func in ("load", "glob", "select", "package", "exports_files", "filegroup", "alias") and func not in out["bindings"] \
                and not any(k.arg is None or k.arg in PROOF_KEYS for k in node.keywords):
            continue
        kw = {}
        for k in node.keywords:
            if k.arg:
                kw[k.arg] = value(k.value)
            else:  # **OPTIONS: merge a known dict, otherwise keep it visible as an expression
                v = value(k.value)
                if isinstance(v, dict) and not ("expr" in v and len(v) == 1):
                    kw.update(v)
                else:
                    kw["**"] = {"expr": ast.unparse(k.value)}
        name = kw.get("name")
        key = "%s(%s)" % (func, name if isinstance(name, str) else "#%d" % count)
        count += 1
        out["rules"][key] = {"func": func, "kwargs": kw, "line": node.lineno}
    return out


# Caches and executors that could hand back forged results, a swapped compiler, and flags that skip the
# validation actions that carry proofs (rules.bzl: "nor does building a library with --output_groups=code").
# Also: options that build nothing yet exit 0 (--build=false, --check_up_to_date, --build_tests_only), options that
# swap where Rattle, its toolchain or a package comes from (override_module/repository, registry, extra_toolchains,
# package_path, MODULE.bazel overrides), and an output base that a checkout could supply.
BAZELRC_RED = re.compile(r"(disk_cache|remote_cache|remote_executor|remote_downloader|//bazel:rattle\b|@rattle//bazel:rattle\b"
                         r"|checked=off|norun_validations|run_validations(=|\s+)(false|0|no)\b"
                         r"|noexperimental_run_validations|output_groups|\bnobuild\b|--build(=|\s+)(false|0|no)\b"
                         r"|check_up_to_date|build_tests_only|target_pattern_file|deleted_packages|package_path"
                         r"|override_(module|repository)|\bregistry\b|extra_toolchains|register_toolchains"
                         r"|output_(base|user_root)|\b(local_path|git|archive|single_version|multiple_version)_override\b)")


# A macro that sets a proof switch to anything but True (False, 0, None, ""), in `k = v`, `"k": v` or `kw["k"] = v` form.
BZL_RED = re.compile(r"\b(proved|proves_on_build)\b[\"']?\]?\s*[=:]\s*(False|None|0\b|\"\"|''|\[\s*\])"
                     r"|\b(unproved|unproved_tests|axioms|cc_deps|rust_deps)\b[\"']?\]?\s*[=:]")


def bzl_risks(text):
    """Lines in a .bzl macro that turn proofs off or add assumptions for every rule that uses it."""
    return [_norm(l) for l in text.splitlines() if BZL_RED.search(l) and not l.strip().startswith("#")]


def bazelrc_risks(text):
    """Lines in a .bazelrc or MODULE.bazel that change which compiler runs or which cache is trusted."""
    return [_norm(l) for l in text.splitlines() if BAZELRC_RED.search(l) and not l.strip().startswith("#")]
