# Copyright 2026 rattle-warden contributors
# SPDX-License-Identifier: Apache-2.0
import os
import shutil
import sys
import tempfile
import unittest

from warden.verdict import label


class Verdict(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp()
        self.rule("app", 'rattle_binary(name = "app", deps = [])\n'
                         'rattle_binary(name = "loose", proved = False)\n'
                         'rattle_binary(name = "classic", axioms = ["Prim.Axiom.lem"])\n'
                         'rattle_library(name = "partial", unproved = ["mem-unproved"])\n'
                         'rattle_library(name = "lazy", proves_on_build = False)\n')

    def tearDown(self):
        shutil.rmtree(self.root)

    def rule(self, pkg, text):
        os.makedirs(os.path.join(self.root, pkg), exist_ok=True)
        with open(os.path.join(self.root, pkg, "BUILD.bazel"), "w") as f:
            f.write(text)

    def label_of(self, target, code=0, command=None):
        return label(code, command or ["bazel", "build", target], root=self.root)

    def test_failed_build_is_failed_even_with_old_outputs(self):
        self.assertEqual(self.label_of("//app:app", code=1)["label"], "failed")

    def test_plain_proved(self):
        self.assertEqual(self.label_of("//app:app")["label"], "proved")

    def test_proved_false(self):
        self.assertEqual(self.label_of("//app:loose")["label"], "unproved")

    def test_axioms_from_rule_and_file(self):
        out = os.path.join(self.root, "bazel-bin", "app")
        os.makedirs(out)
        with open(os.path.join(out, "classic.verdict.axioms"), "w") as f:
            f.write("Prim.Axiom.lem\napp::ffi::*\n")
        v = self.label_of("//app:classic")
        self.assertEqual((v["label"], v["axioms"]), ("proved-with-axioms", ["Prim.Axiom.lem", "app::ffi::*"]))

    def test_partially_proved(self):
        v = self.label_of("//app:partial")
        self.assertEqual((v["label"], v["unproved"]), ("partially-proved", ["mem-unproved"]))

    def test_no_verdict_cases(self):
        self.assertEqual(self.label_of("//app:app.dev", command=["bazel", "run", "//app:app.dev"])["label"], "no-verdict")
        self.assertEqual(self.label_of("//app:lazy")["label"], "no-verdict")
        self.assertEqual(self.label_of("//app:missing")["label"], "no-verdict")
        self.assertEqual(label(0, ["rattle", "build", "--unproved", "x"], root=self.root)["label"], "no-verdict")

    def test_cli_runs_the_command(self):
        from warden.cli import main
        import contextlib
        import io
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = main(["verdict", "--root", self.root, "--target", "//app:app", "--", sys.executable, "-c", "pass"])
        self.assertEqual(code, 0)
        self.assertIn("verdict: proved", buf.getvalue())
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(main(["verdict", "--root", self.root, "--target", "//app:app", "--",
                                   sys.executable, "-c", "raise SystemExit(3)"]), 1)


if __name__ == "__main__":
    unittest.main()
