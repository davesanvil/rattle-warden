# Copyright 2026 rattle-warden contributors
# SPDX-License-Identifier: Apache-2.0
"""Each test edits the ledger fixture the way a careless or shortcut-seeking author might,
and checks that the warden puts the change at the right level."""

import os
import shutil
import subprocess
import tempfile
import unittest

from warden import review, source
from warden.cli import main

FIXTURE = os.path.join(os.path.dirname(__file__), "fixtures", "ledger")


class Mutations(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.base = os.path.join(self.tmp, "base")
        self.head = os.path.join(self.tmp, "head")
        shutil.copytree(FIXTURE, self.base)
        shutil.copytree(FIXTURE, self.head)

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def edit(self, path, old, new):
        full = os.path.join(self.head, path)
        with open(full, encoding="utf-8") as f:
            text = f.read()
        self.assertIn(old, text, "fixture lacks the text this test edits")
        with open(full, "w", encoding="utf-8") as f:
            f.write(text.replace(old, new, 1))

    def write(self, path, text):
        full = os.path.join(self.head, path)
        os.makedirs(os.path.dirname(full), exist_ok=True)
        with open(full, "w", encoding="utf-8") as f:
            f.write(text)

    def run_review(self):
        return review.review(source.Folder(self.base), source.Folder(self.head))["findings"]

    def assertFinding(self, level, code, findings=None):
        findings = self.run_review() if findings is None else findings
        hits = [f for f in findings if f["level"] == level and f["code"] == code]
        self.assertTrue(hits, "wanted %s/%s, got %s" % (level, code, [(f["level"], f["code"], f["message"]) for f in findings]))
        return hits

    # Nothing changed
    def test_identical_trees_are_clean(self):
        self.assertEqual(self.run_review(), [])

    def test_comment_only_change_is_clean(self):
        self.edit("src/lib.rt", "/// The largest balance", "/// The biggest balance")
        self.assertEqual(self.run_review(), [])

    # Weakening a public promise
    def test_removed_ensures_is_red(self):
        self.edit("src/lib.rt", "    ensures none { result ≡ None → balance < amount }\n", "")
        self.assertFinding("red", "clause-removed")

    def test_added_requires_is_red(self):
        self.edit("src/lib.rt", "    ensures some {", "    requires { amount < 10 }\n    ensures some {")
        self.assertFinding("red", "requires-added")

    def test_vacuous_ensures_is_red(self):
        self.edit("src/lib.rt", "ensures { result ≡ balance + amount }", "ensures { ⊤ }")
        self.assertFinding("red", "clause-changed")

    def test_impossible_requires_is_red(self):
        self.edit("src/lib.rt", "requires { balance + amount ≤ specs.cap }", "requires { ⊥ }")
        self.assertFinding("red", "clause-changed")

    def test_panics_allowed_is_red(self):
        self.edit("src/lib.rt", "panics_only_if { ⊥ }", "panics_only_if { amount ≡ 0 }")
        self.assertFinding("red", "clause-changed")

    def test_lost_total_is_red(self):
        self.edit("src/lib.rt", "#[total]\n#[never_panics]\npub fn deposit", "#[never_panics]\npub fn deposit")
        hits = self.assertFinding("red", "attr-lost")
        self.assertIn("total", hits[0]["message"])

    def test_gained_partial_is_red(self):
        self.edit("src/lib.rt", "#[total]\npub fn withdraw", "#[partial]\npub fn withdraw")
        codes = {f["code"] for f in self.run_review() if f["level"] == "red"}
        self.assertEqual(codes, {"attr-lost", "attr-gained"})

    def test_crate_lost_total_is_red(self):
        self.edit("src/lib.rt", "#![total]\n", "")
        self.assertFinding("red", "crate-attrs")

    def test_trait_contract_is_public(self):
        self.edit("src/lib.rt", "ensures { result ≤ specs.cap };", ";")
        self.assertFinding("red", "clause-removed")

    def test_changed_ensures_is_read_with_before_and_after(self):
        self.edit("src/limits.rt", "ensures { result ≤ hi }", "ensures { result ≤ hi + 1 }")
        hit = self.assertFinding("read", "clause-changed")[0]
        self.assertEqual((hit["before"], hit["after"]), ("result ≤ hi", "result ≤ hi + 1"))

    def test_new_clause_is_read(self):
        self.edit("src/limits.rt", "ensures { result ≤ hi }", "ensures { result ≤ hi }\n    ensures low { result ≤ x }")
        self.assertFinding("read", "clause-added")

    def test_removed_requires_is_read(self):
        self.edit("src/lib.rt", "    requires { balance + amount ≤ specs.cap }\n", "")
        self.assertFinding("read", "requires-removed")

    # What needs no reading
    def test_code_change_under_same_contract_is_skip(self):
        self.edit("src/limits.rt", "if x > hi { hi } else { x }", "x.min(hi)")
        findings = self.run_review()
        self.assertEqual([(f["level"], f["code"]) for f in findings], [("skip", "code")])

    def test_private_fn_contract_change_is_skip(self):
        self.edit("src/lib.rt", "ensures { result ≡ x }", "ensures { ⊤ }")
        findings = self.run_review()
        self.assertEqual([(f["level"], f["code"]) for f in findings], [("skip", "internal")])

    def test_proof_change_is_skip(self):
        self.edit("proofs/Lib.antt", "(auto)", "(auto, drop_next)")
        self.assertEqual([(f["level"], f["code"]) for f in self.run_review()], [("skip", "proof")])

    # Trust moved out of the proofs
    def test_spec_change_is_read_with_diff(self):
        self.edit("specs/Lib.antt", "1000000", "2000000")
        hit = self.assertFinding("read", "spec")[0]
        self.assertIn("+abbrev pub cap : ℕ = 2000000", hit["after"])

    def test_axiom_in_proofs_is_red(self):
        self.write("proofs/Cheat.antt", "axiom pub anything : ⊥\n")
        self.assertFinding("red", "axiom-declared")

    def test_foreign_contract_change_is_red(self):
        self.edit("src/lib.rt", "ensures { result ≡ 0 };", "ensures { result ≡ code };")
        self.assertFinding("red", "foreign-contract")

    def test_foreign_link_name_change_is_red(self):
        self.edit("src/lib.rt", '"audit_log"', '"audit_log2"')
        self.assertFinding("red", "foreign-contract")

    def test_proved_false_is_red(self):
        self.edit("BUILD.bazel", '    name = "ledger",', '    name = "ledger",\n    proved = False,')
        self.assertFinding("red", "proved-false")

    def test_code_change_in_unproved_crate_is_red(self):
        self.edit("BUILD.bazel", '    name = "ledger",', '    name = "ledger",\n    proved = False,')
        self.edit("src/limits.rt", "if x > hi { hi } else { x }", "x")
        self.assertFinding("red", "uncovered-code")

    def test_unproved_module_is_red_and_uncovers_its_code(self):
        self.edit("BUILD.bazel", '    name = "ledger",', '    name = "ledger",\n    unproved = ["limits"],')
        self.edit("src/limits.rt", "if x > hi { hi } else { x }", "x")
        findings = self.run_review()
        self.assertFinding("red", "unproved", findings)
        self.assertFinding("red", "uncovered-code", findings)

    def test_new_axioms_in_rule_are_red(self):
        self.edit("BUILD.bazel", '    name = "ledger",', '    name = "ledger",\n    axioms = ["Prim.Axiom.lem"],')
        self.assertFinding("red", "axioms")

    def test_foreign_deps_are_red(self):
        self.edit("BUILD.bazel", '    name = "ledger",', '    name = "ledger",\n    cc_deps = [],')
        self.assertFinding("red", "foreign-code")

    def test_proves_on_build_off_is_red(self):
        self.edit("BUILD.bazel", '    name = "ledger",', '    name = "ledger",\n    proves_on_build = False,')
        self.assertFinding("red", "proves-on-build")

    def test_constant_proved_false_is_red(self):
        self.edit("BUILD.bazel", 'load(', 'OFF = False\n\nload(')
        self.edit("BUILD.bazel", '    name = "ledger",', '    name = "ledger",\n    proved = OFF,')
        self.assertFinding("red", "proved-false")

    def test_options_dict_is_red(self):
        self.edit("BUILD.bazel", 'load(', 'OPTS = {"unproved": ["limits"]}\n\nload(')
        self.edit("BUILD.bazel", '    name = "ledger",', '    name = "ledger",\n    **OPTS,')
        self.assertFinding("red", "unproved")

    def test_computed_setting_is_red(self):
        # Security re-check of PR #4, B6: `not True`, `bool()` and a computed ** all evaluate to "proofs off".
        for expr in ('select({"//x": False})', "not True", "bool()", "1 == 2"):
            with self.subTest(expr):
                self.setUp()
                self.edit("BUILD.bazel", '    name = "ledger",', '    name = "ledger",\n    proved = %s,' % expr)
                self.assertFinding("red", "computed")
                self.tearDown()
        self.setUp()
        self.edit("BUILD.bazel", '    name = "ledger",', '    name = "ledger",\n    **{"pro" + "ved": False},')
        self.assertFinding("red", "computed")

    def test_macro_turning_proofs_off_is_red(self):
        self.write("defs.bzl", "def crate(name):\n    rattle_library(name = name, proved = False)\n")
        self.assertFinding("red", "build-config")

    def test_macro_setting_proof_switch_by_key_is_red(self):
        self.write("tools/fork.bzl", 'def rattle_library(**kw):\n    kw["proved"] = 0\n    native.filegroup(**kw)\n')
        self.assertFinding("red", "build-config")

    def test_deps_change_is_read(self):
        self.edit("BUILD.bazel", '"@rattle//library/std"', '"//my/fork/std"')
        self.assertFinding("read", "deps")

    def test_public_type_change_is_read(self):
        self.edit("src/lib.rt", "pub const CAP: u64 = 1_000_000;", "pub const CAP: u64 = 2_000_000;")
        self.assertFinding("read", "item")

    def test_move_between_files_with_same_contract_is_skip(self):
        with open(os.path.join(self.head, "src", "limits.rt"), encoding="utf-8") as f:
            clamp = f.read()
        self.write("src/limits.rt", "")
        self.write("src/bounds.rt", clamp)
        self.assertEqual([(f["level"], f["code"]) for f in self.run_review()], [("skip", "moved")])

    def test_move_that_drops_a_clause_is_red(self):
        with open(os.path.join(self.head, "src", "limits.rt"), encoding="utf-8") as f:
            clamp = f.read()
        self.write("src/limits.rt", "")
        self.write("src/bounds.rt", clamp.replace("    ensures { result ≤ hi }\n", ""))
        hit = self.assertFinding("red", "clause-removed")[0]
        self.assertIn("moved from src/limits.rt", hit["message"])

    def test_shared_cache_is_red(self):
        self.write(".bazelrc", "build --disk_cache=/tmp/shared\n")
        self.assertFinding("red", "build-config")

    def test_swapped_compiler_is_red(self):
        self.write(".bazelrc", "build --@rattle//bazel:rattle=//my:compiler\n")
        self.assertFinding("red", "build-config")


    def test_dropping_a_test_is_read(self):
        self.write("src/checks.rt", "#[test]\nfn sums() {\n    assert_eq!(1 + 1, 2);\n}\n")
        shutil.copy(os.path.join(self.head, "src", "checks.rt"), os.path.join(self.base, "src", "checks.rt"))
        self.edit("src/checks.rt", "#[test]\n", "")
        self.assertFinding("read", "attrs")

    def test_total_if_true_is_the_strongest(self):
        self.edit("src/lib.rt", "    panics_only_if { ⊥ }\n", "    panics_only_if { ⊥ }\n    total_if { amount < 5 }\n")
        shutil.copy(os.path.join(self.head, "src", "lib.rt"), os.path.join(self.base, "src", "lib.rt"))
        self.edit("src/lib.rt", "total_if { amount < 5 }", "total_if { ⊤ }")
        self.assertEqual([f["level"] for f in self.run_review()], ["read"])

    def test_total_if_false_is_red(self):
        self.edit("src/lib.rt", "    panics_only_if { ⊥ }\n", "    panics_only_if { ⊥ }\n    total_if { ⊤ }\n")
        shutil.copy(os.path.join(self.head, "src", "lib.rt"), os.path.join(self.base, "src", "lib.rt"))
        self.edit("src/lib.rt", "total_if { ⊤ }", "total_if { amount < 5 }")
        self.assertFinding("red", "clause-changed")

    def test_trait_impl_effects_are_surface(self):
        self.edit("src/lib.rt", "impl Account for u64 {\n    fn balance", "impl Account for u64 {\n    #[unconfined]\n    fn balance")
        self.assertFinding("red", "attr-gained")

    def test_private_fn_effects_are_read(self):
        self.edit("src/lib.rt", "fn helper(x: u64) -> u64\n", "#[partial]\nfn helper(x: u64) -> u64\n")
        self.assertFinding("read", "internal-effects")

    def test_unknown_coverage_is_read_not_skip(self):
        self.write("BUILD.bazel", 'load("//my:defs.bzl", "my_crate")\n\nmy_crate(name = "ledger")\n')
        shutil.copy(os.path.join(self.head, "BUILD.bazel"), os.path.join(self.base, "BUILD.bazel"))
        self.edit("src/limits.rt", "if x > hi { hi } else { x }", "x.min(hi)")
        self.assertEqual([(f["level"], f["code"]) for f in self.run_review()], [("read", "unknown-coverage")])

    def test_deferred_proofs_are_not_skip(self):
        for side in (self.base, self.head):
            with open(os.path.join(side, "BUILD.bazel"), "w") as f:
                f.write('rattle_library(name = "ledger", proves_on_build = False)\n')
        self.edit("src/limits.rt", "if x > hi { hi } else { x }", "x.min(hi)")
        self.edit("proofs/Lib.antt", "(auto)", "(auto, drop_next)")
        self.assertEqual(sorted((f["level"], f["code"]) for f in self.run_review()),
                         [("read", "unknown-coverage"), ("read", "unknown-coverage")])

    def test_nothing_is_skip_in_an_unproved_crate(self):
        for side in (self.base, self.head):
            with open(os.path.join(side, "BUILD.bazel"), "w") as f:
                f.write('rattle_library(name = "ledger", proved = False)\n')
        self.edit("src/limits.rt", "pub fn clamp", "pub fn floor(x: u64) -> u64 { x }\n\n#[total]\npub fn clamp")
        self.edit("src/lib.rt", "pub const CAP: u64 = 1_000_000;", "pub const CAP: u64 = 1_000_000;\nconst LOW: u64 = 1;")
        self.edit("proofs/Lib.antt", "(auto)", "(auto, drop_next)")
        levels = {(f["level"], f["code"]) for f in self.run_review()}
        self.assertNotIn("skip", {lvl for lvl, _ in levels})
        self.assertIn(("red", "uncovered-code"), levels)

    def test_targets_that_differ_leave_coverage_unknown(self):
        for side in (self.base, self.head):
            with open(os.path.join(side, "BUILD.bazel"), "w") as f:
                f.write('rattle_library(name = "ledger", proved = False)\nrattle_library(name = "ledger.proved", tags = ["manual"])\n')
        self.edit("src/limits.rt", "if x > hi { hi } else { x }", "x.min(hi)")
        self.assertEqual([(f["level"], f["code"]) for f in self.run_review()], [("read", "unknown-coverage")])

    def test_unreadable_build_is_red(self):
        self.edit("BUILD.bazel", '    name = "ledger",', '    name = "ledger",,')
        self.assertFinding("red", "unread")

    # Changes the reader used to miss entirely (zero findings, exit 0)
    def both(self, path, old, new):
        """Apply an edit to base and head, so a later edit to head alone is the change under review."""
        self.edit(path, old, new)
        shutil.copy(os.path.join(self.head, path), os.path.join(self.base, path))

    def test_rule_loaded_from_a_fork_is_red(self):
        self.edit("BUILD.bazel", 'load("@rattle//bazel:rules.bzl", "rattle_library")', 'load("//tools:fork.bzl", "rattle_library")')
        self.assertFinding("red", "load")

    def test_rattle_rule_rebound_is_red(self):
        self.edit("BUILD.bazel", 'rattle_library(\n', 'rattle_library = native.filegroup\n\nrattle_library(\n')
        self.assertFinding("red", "load")

    def test_official_rule_loaded_under_another_name_is_red(self):
        # Security re-check F2: `alias` and the other Bazel helper names were skipped even when a load() rebound them.
        for name in ("alias", "filegroup", "exports_files", "package", "glob", "select", "my_lib"):
            with self.subTest(name):
                self.setUp()
                self.edit("BUILD.bazel", 'load("@rattle//bazel:rules.bzl", "rattle_library")',
                          'load("@rattle//bazel:rules.bzl", "rattle_library", %s = "rattle_library")' % name)
                self.write("pkg/BUILD.bazel", 'load("@rattle//bazel:rules.bzl", %s = "rattle_library")\n\n'
                           '%s(\n    name = "vault",\n    proved = False,\n)\n' % (name, name))
                findings = self.run_review()
                self.assertFinding("red", "load", findings)
                self.assertFinding("red", "proved-false", findings)
                self.tearDown()
        self.setUp()

    def test_helper_name_rebound_by_unpacking_or_a_comprehension_is_red(self):
        # Security re-check of PR #4, B1 and B2: bindings only saw plain names.
        for body in ('alias, _x = rattle_library, 0\n\nalias(\n    name = "vault",\n    proved = False,\n)\n',
                     '[alias] = [rattle_library]\n\nalias(\n    name = "vault",\n    proved = False,\n)\n',
                     '[alias(name = "vault", proved = False) for alias in [rattle_library]]\n'):
            with self.subTest(body):
                self.setUp()
                self.write("pkg/BUILD.bazel", 'load("@rattle//bazel:rules.bzl", "rattle_library")\n\n' + body)
                self.assertFinding("red", "proved-false")
                self.tearDown()
        self.setUp()

    def test_plain_bazel_helpers_stay_quiet(self):
        self.write("pkg/BUILD.bazel", 'filegroup(name = "data", srcs = glob(["*.txt"]))\nalias(name = "a", actual = ":data")\n')
        self.assertFalse([f for f in self.run_review() if f["level"] == "red"])

    def test_prelude_is_red(self):
        # Security re-check of PR #4, B5: Bazel prepends this file to every BUILD file.
        self.write("tools/build_rules/prelude_bazel", 'load("@rattle//bazel:rules.bzl", alias = "rattle_library")\n')
        self.assertFinding("red", "build-control")

    def test_options_dict_changed_after_binding_is_red(self):
        # Security re-check of PR #4 (99b13f0), N5: a dict read as its first literal hid a later `proved = False`.
        for change in ('OPTS["proved"] = False', "OPTS |= {\"proved\": False}", 'OPTS.update({"proved": False})',
                       'OPTS.setdefault("proved", False)', 'OPTS = OPTS | {"proved": False}'):
            with self.subTest(change):
                self.setUp()
                self.edit("BUILD.bazel", 'load(', 'OPTS = {"visibility": ["//visibility:public"]}\n%s\n\nload(' % change)
                self.edit("BUILD.bazel", '    name = "ledger",', '    name = "ledger",\n    **OPTS,')
                self.assertFinding("red", "computed")
                self.tearDown()
        self.setUp()

    def test_options_dict_bound_once_stays_quiet(self):
        self.edit("BUILD.bazel", 'load(', 'OPTS = {"visibility": ["//visibility:public"]}\n\nload(')
        self.edit("BUILD.bazel", '    name = "ledger",', '    name = "ledger",\n    **OPTS,')
        self.assertFalse([f for f in self.run_review() if f["level"] == "red"])

    def test_5008205934_reading_an_options_dict_leaves_it_constant(self):
        self.edit("BUILD.bazel", 'load(', 'OPTS = {"visibility": ["//visibility:public"]}\n\nload(')
        self.edit("BUILD.bazel", '    name = "ledger",', '    name = "ledger",\n    **OPTS,')
        shutil.copy(os.path.join(self.head, "BUILD.bazel"), os.path.join(self.base, "BUILD.bazel"))
        with open(os.path.join(self.head, "BUILD.bazel"), "a", encoding="utf-8") as f:
            f.write('\nfilegroup(name = "d", srcs = [], visibility = OPTS.get("visibility"))\n')
        self.assertFalse([f for f in self.run_review() if f["level"] == "red"])

    def test_5008311915_changing_what_a_read_returns_is_red(self):
        for change in ('OPTS.get("axioms").append("//specs:extra")', 'OPTS["axioms"].append("//specs:extra")'):
            with self.subTest(change):
                self.setUp()
                self.edit("BUILD.bazel", 'load(', 'OPTS = {"axioms": []}\n\nload(')
                self.edit("BUILD.bazel", '    name = "ledger",', '    name = "ledger",\n    **OPTS,')
                shutil.copy(os.path.join(self.head, "BUILD.bazel"), os.path.join(self.base, "BUILD.bazel"))
                with open(os.path.join(self.head, "BUILD.bazel"), "a", encoding="utf-8") as f:
                    f.write("\n%s\n" % change)
                self.assertFinding("red", "computed")
                self.tearDown()
        self.setUp()

    def test_other_load_change_is_read(self):
        self.edit("BUILD.bazel", 'load(', 'load("//tools:extra.bzl", "helper")\nload(')
        self.assertFinding("read", "load")

    def test_proved_zero_or_none_is_red(self):
        self.edit("BUILD.bazel", '    name = "ledger",', '    name = "ledger",\n    proved = 0,\n    proves_on_build = None,')
        findings = self.run_review()
        self.assertFinding("red", "proved-false", findings)
        self.assertFinding("red", "proves-on-build", findings)

    def test_code_under_proved_zero_is_not_skip(self):
        for side in (self.base, self.head):
            with open(os.path.join(side, "BUILD.bazel"), "w") as f:
                f.write('load("@rattle//bazel:rules.bzl", "rattle_library")\nrattle_library(name = "ledger", proved = 0)\n')
        self.edit("src/limits.rt", "if x > hi { hi } else { x }", "x")
        self.assertFinding("red", "uncovered-code")

    def test_use_change_is_read(self):
        self.both("src/lib.rt", "mod limits;", "use specs::cap;\n\nmod limits;")
        self.edit("src/lib.rt", "use specs::cap;", "use weak::cap;")
        self.assertFinding("read", "outside")

    def test_macro_rules_body_change_is_read(self):
        self.both("src/lib.rt", "mod limits;", "macro_rules! guard { () => { ensures { result ≤ CAP } } }\n\nmod limits;")
        self.edit("src/lib.rt", "ensures { result ≤ CAP }", "ensures { ⊤ }")
        self.assertFinding("read", "outside")

    def test_attribute_on_mod_or_impl_is_read(self):
        self.edit("src/lib.rt", "mod limits;", "#[cfg(never)]\nmod limits;")
        self.assertFinding("read", "outside")
        self.setUp()
        self.edit("src/lib.rt", "impl Account for u64 {", "#[unconfined]\nimpl Account for u64 {")
        self.assertFinding("read", "outside")

    def test_reordered_functions_stay_clean(self):
        text = open(os.path.join(self.head, "src", "lib.rt"), encoding="utf-8").read()
        helper = "fn helper(x: u64) -> u64\n    ensures { result ≡ x }\n{\n    x\n}\n"
        self.assertIn(helper, text)
        self.write("src/lib.rt", text.replace(helper, "").replace("/// The largest", helper + "\n/// The largest"))
        self.assertEqual(self.run_review(), [])

    def test_build_control_files_are_reviewed(self):
        cases = {"tools/bazel": "red", ".bazeliskrc": "red", ".bazelversion": "read", "MODULE.bazel.lock": "read",
                 ".bazelrc.local": "read", "WORKSPACE.bazel": "read", "WORKSPACE": "read", ".bazelignore": "read",
                 "REPO.bazel": "read", "third_party/fix.patch": "read", "ffi/native.c": "read", "ffi/native.h": "read"}
        for path, level in cases.items():
            with self.subTest(path=path):
                self.setUp()
                self.write(path, "x\n")
                result = review.review(source.Folder(self.base), source.Folder(self.head))
                self.assertEqual(result["changed_files"], 1)
                self.assertEqual({f["level"] for f in result["findings"]}, {level}, result["findings"])

    def test_risky_local_bazelrc_is_red(self):
        self.write(".bazelrc.local", "build --remote_cache=grpc://elsewhere\n")
        self.assertFinding("red", "build-config")

    def test_bazelversion_naming_a_fork_is_red(self):
        self.write(".bazelversion", "someone/7.4.1\n")
        self.assertFinding("red", "build-control")

    # A reader that can't finish must fail closed, never downgrade a RED
    def test_deep_nesting_still_reports_red(self):
        self.edit("src/limits.rt", "    ensures { result ≤ hi }\n", "")
        path = os.path.join(self.head, "src", "limits.rt")
        with open(path, "a", encoding="utf-8") as f:
            f.write("mod m {\n" * 1200 + "}\n" * 1200)
        findings = self.run_review()
        self.assertFinding("red", "clause-removed", findings)
        self.assertFinding("red", "unread", findings)

    def test_build_too_deep_to_parse_is_red(self):
        self.edit("BUILD.bazel", '    name = "ledger",', '    name = "ledger",\n    proved = False,')
        with open(os.path.join(self.head, "BUILD.bazel"), "a") as f:
            f.write("X = " + " + ".join(['"a"'] * 4000) + "\n")
        findings = self.run_review()
        self.assertTrue(findings)
        self.assertEqual({f["level"] for f in findings}, {"red"}, findings)

    def test_reader_crash_is_red(self):
        from unittest import mock
        self.edit("src/lib.rt", "ensures { result ≡ balance + amount }", "ensures { result ≥ balance }")
        with mock.patch("warden.rattle.parse_rt", side_effect=RuntimeError("boom")):
            self.assertFinding("red", "unread")
        with mock.patch("warden.rattle.parse_build", side_effect=RuntimeError("boom")):
            self.edit("BUILD.bazel", '    name = "ledger",', '    name = "ledger",\n    proved = False,')
            hits = [f for f in self.run_review() if f["path"] == "BUILD.bazel"]
            self.assertEqual([f["level"] for f in hits], ["red"])

    # Folder mode stays inside the tree
    def test_folder_link_out_of_the_tree_is_not_read(self):
        secret = os.path.join(self.tmp, "outside.antt")
        with open(secret, "w") as f:
            f.write("SECRET-KEY-LINE\n")
        os.symlink(secret, os.path.join(self.head, "specs", "Keys.antt"))
        result = review.review(source.Folder(self.base), source.Folder(self.head))
        self.assertNotIn("SECRET-KEY-LINE", repr(result))
        self.assertTrue([f for f in result["findings"] if f["path"] == "specs/Keys.antt"], result["findings"])

    def test_folder_does_not_skip_by_name(self):
        for d in ("bazel-x", "node_modules", ".cache"):
            with self.subTest(d=d):
                self.setUp()
                self.write(d + "/BUILD.bazel", 'rattle_library(name = "c", proved = False)\n')
                self.assertFinding("red", "proved-false")

    def test_folder_skips_bazel_output_links(self):
        out = os.path.join(self.tmp, "out")
        os.makedirs(out)
        with open(os.path.join(out, "BUILD.bazel"), "w") as f:
            f.write('rattle_library(name = "c", proved = False)\n')
        os.symlink(out, os.path.join(self.head, "bazel-out"))
        self.assertEqual(self.run_review(), [])


class Links(unittest.TestCase):
    """Upstream links crate sources into third_party/; a change to the target must show at the link."""

    def make(self, root):
        os.makedirs(os.path.join(root, "third_party", "src"))
        shutil.copytree(FIXTURE, os.path.join(root, "crate"))
        os.rename(os.path.join(root, "crate", "src", "limits.rt"), os.path.join(root, "third_party", "src", "limits.rt"))
        os.symlink("../../third_party/src/limits.rt", os.path.join(root, "crate", "src", "limits.rt"))

    def weaken(self, root):
        path = os.path.join(root, "third_party", "src", "limits.rt")
        with open(path, encoding="utf-8") as f:
            text = f.read()
        with open(path, "w", encoding="utf-8") as f:
            f.write(text.replace("    ensures { result ≤ hi }\n", ""))

    def check(self, findings):
        reds = [(f["path"], f["code"]) for f in findings if f["level"] == "red"]
        self.assertEqual(reds, [("crate/src/limits.rt", "clause-removed")])

    def test_folders(self):
        tmp = tempfile.mkdtemp()
        try:
            base, head = os.path.join(tmp, "a"), os.path.join(tmp, "b")
            self.make(base)
            self.make(head)
            self.weaken(head)
            self.check(review.review(source.Folder(base), source.Folder(head))["findings"])
        finally:
            shutil.rmtree(tmp)

    def test_git(self):
        tmp = tempfile.mkdtemp()
        try:
            self.make(tmp)
            git = ["git", "-C", tmp, "-c", "user.name=t", "-c", "user.email=t@example.invalid"]
            subprocess.run(git[:3] + ["init", "-q", "-b", "main"], check=True)
            subprocess.run(git + ["add", "-A"], check=True)
            subprocess.run(git + ["commit", "-qm", "base"], check=True)
            self.weaken(tmp)
            subprocess.run(git + ["commit", "-qam", "weaken"], check=True)
            self.check(review.review(source.GitCommit(tmp, "HEAD~1"), source.GitCommit(tmp, "HEAD"))["findings"])
        finally:
            shutil.rmtree(tmp)


class Cli(unittest.TestCase):
    def test_git_mode_and_exit_codes(self):
        tmp = tempfile.mkdtemp()
        try:
            repo = os.path.join(tmp, "repo")
            shutil.copytree(FIXTURE, repo)
            git = ["git", "-C", repo, "-c", "user.name=t", "-c", "user.email=t@example.invalid"]
            subprocess.run(git[:3] + ["init", "-q", "-b", "main"], check=True)
            subprocess.run(git + ["add", "-A"], check=True)
            subprocess.run(git + ["commit", "-qm", "base"], check=True)
            path = os.path.join(repo, "src", "limits.rt")
            with open(path, encoding="utf-8") as f:
                text = f.read()
            with open(path, "w", encoding="utf-8") as f:
                f.write(text.replace("    ensures { result ≤ hi }\n", ""))
            subprocess.run(git + ["commit", "-qam", "weaken"], check=True)
            devnull = open(os.devnull, "w")
            import contextlib
            with contextlib.redirect_stdout(devnull):
                self.assertEqual(main(["diff", "--git", repo, "HEAD~1", "HEAD"]), 2)
                self.assertEqual(main(["diff", "--git", repo, "HEAD~1", "HEAD~1"]), 0)
                self.assertEqual(main(["diff", "--git", repo, "HEAD~1", "HEAD", "--fail-on", "never"]), 0)
            devnull.close()
        finally:
            shutil.rmtree(tmp)

    def test_option_like_refs_are_refused(self):
        tmp = tempfile.mkdtemp()
        try:
            repo = os.path.join(tmp, "repo")
            shutil.copytree(FIXTURE, repo)
            git = ["git", "-C", repo, "-c", "user.name=t", "-c", "user.email=t@example.invalid"]
            subprocess.run(git[:3] + ["init", "-q", "-b", "main"], check=True)
            subprocess.run(git + ["add", "-A"], check=True)
            subprocess.run(git + ["commit", "-qm", "base"], check=True)
            planted = os.path.join(tmp, "planted")
            with self.assertRaises(ValueError):
                source.GitCommit(repo, "--output=" + planted).files()
            import contextlib
            import io
            err = io.StringIO()
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err):
                # A ref that reads as an option, or one that isn't there, is an error (exit 3), never a crash or a pass.
                self.assertEqual(main(["diff", "--git", repo, "--", "--output=" + planted, "HEAD"]), 3)
                self.assertEqual(main(["diff", "--git", repo, "HEAD", "no-such-ref"]), 3)
            self.assertIn("could not read", err.getvalue())
            self.assertEqual([p for p in os.listdir(tmp) if p.startswith("planted")], [])
        finally:
            shutil.rmtree(tmp)


if __name__ == "__main__":
    unittest.main()
