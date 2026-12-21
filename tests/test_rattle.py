# Copyright 2026 rattle-warden contributors
# SPDX-License-Identifier: Apache-2.0
import unittest

from warden.rattle import antt_axioms, bazelrc_risks, parse_build, parse_rt


def fns(text):
    return {f["id"]: f for f in parse_rt(text)["functions"]}


class ParseRt(unittest.TestCase):
    def test_clauses_kinds_and_labels(self):
        f = fns("""
pub fn f(a: u8) -> u8
    requires { a < 9 }
    ensures sum { result ≡ a + 1 }
    requires* { specs.bytes_at p 4 }
    always io { ⊤ }
    ghost limit: { ℕ }
{ a + 1 }
""")["f"]
        self.assertEqual([(c["kind"], c["label"], c["body"]) for c in f["clauses"]], [
            ("requires", "", "a < 9"), ("ensures", "sum", "result ≡ a + 1"), ("requires*", "", "specs.bytes_at p 4"),
            ("always", "io", "⊤"), ("ghost", "limit", "ℕ")])
        self.assertTrue(f["public"] and f["has_body"])

    def test_generics_with_parentheses_and_lifetimes(self):
        f = fns("fn keep<'a, F: FnOnce(&mut u8) -> u8 + 'a>(x: u8, f: F) -> &'a u8 ensures { ⊤ } { x }")["keep"]
        self.assertEqual(len(f["clauses"]), 1)

    def test_braces_in_strings_chars_and_nested_comments(self):
        f = fns('fn g() ensures { result ≡ 1 } { let s = "}{"; let c = \'}\'; /* { /* } */ */ 1 }\nfn h() {}')
        self.assertEqual(set(f), {"g", "h"})

    def test_raw_string(self):
        self.assertEqual(set(fns('fn g() { let s = r#"}"#; }\nfn h() {}')), {"g", "h"})

    def test_contexts_and_visibility(self):
        f = fns("""
mod inner { pub fn a() {} }
pub trait T { fn b(&self) ensures { ⊤ }; }
impl T for u8 { fn b(&self) {} }
impl Wrap { pub(crate) fn c() {} }
fn main() {}
""")
        self.assertTrue(f["inner::a"]["public"])
        self.assertTrue(f["T::b"]["public"])
        self.assertTrue(f["<impl T for u8>::b"]["trait_impl"])
        self.assertFalse(f["<impl Wrap>::c"]["public"])
        self.assertTrue(f["main"]["public"])

    def test_foreign_and_rattle_externs(self):
        f = fns('unsafe extern "C" { safe fn x() -> u8 ensures { ⊤ }; }\nunsafe extern "Rattle" { safe fn y(); }')
        self.assertTrue(f["x"]["foreign"])
        self.assertFalse(f["y"]["foreign"])

    def test_unknown_clause_is_kept(self):
        f = fns("fn r() logic l total_if { ⊤ } { }")["r"]
        self.assertEqual([c["kind"] for c in f["clauses"]], ["logic", "total_if"])

    def test_asm_processor_clause(self):
        f = fns('pub asm fn adv(x: u8) for "x86-64-v3" ensures { ⊤ } { }')["adv"]
        self.assertTrue(f["asm"])
        self.assertEqual(f["clauses"][0]["kind"], "for")

    def test_duplicate_names_get_suffixes(self):
        self.assertEqual(set(fns("#[cfg(a)] fn d() {}\n#[cfg(b)] fn d() {}")), {"d", "d#1"})

    def test_crate_attrs(self):
        self.assertEqual(parse_rt("#![total]\n#![dialect(Rust)]\nfn f() {}")["crate_attrs"], ["total", "dialect(Rust)"])


class Others(unittest.TestCase):
    def test_antt_axioms(self):
        self.assertEqual(antt_axioms("axiom pub digit : ℕ\n  axiom p : ⊥\n-- axiom in a comment"), ["digit", "p"])

    def test_build_rules(self):
        r = parse_build('load("x", "y")\nrattle_library(name = "a", proved = False, unproved = ["m"])\n'
                        '[t(name = n, axioms = ["q"]) for n in ["x"]]')["rules"]
        self.assertEqual(r["rattle_library(a)"]["kwargs"]["unproved"], ["m"])
        self.assertIs(r["rattle_library(a)"]["kwargs"]["proved"], False)
        self.assertEqual([k for k in r if k.startswith("t(")], ["t(#1)"])

    def test_build_parse_error_is_reported(self):
        self.assertTrue(parse_build("rattle_library(name = ")["warnings"])

    def test_bazelrc(self):
        self.assertEqual(bazelrc_risks("# build --disk_cache=x\nbuild --remote_cache=y\nbuild -c opt"), ["build --remote_cache=y"])


if __name__ == "__main__":
    unittest.main()
