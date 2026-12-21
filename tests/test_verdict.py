# Copyright 2026 rattle-warden contributors
# SPDX-License-Identifier: Apache-2.0
import contextlib
import io
import os
import shutil
import stat
import sys
import tempfile
import unittest

from warden.cli import main
from warden.verdict import label

# What `bazel build --announce_rc` prints when no rc file applies anything.
CLEAN = ["INFO: Options provided by the client:", "  Inherited 'common' options: --isatty=0 --terminal_columns=80"]


class Verdict(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp()
        self.rule("app", 'rattle_binary(name = "app", deps = [])\n'
                         'rattle_binary(name = "loose", proved = False)\n'
                         'rattle_binary(name = "classic", axioms = ["Prim.Axiom.lem"])\n'
                         'rattle_library(name = "partial", unproved = ["mem-unproved"])\n'
                         'rattle_library(name = "lib")\n'
                         'rattle_library(name = "lazy", proves_on_build = False)\n'
                         'rattle_library(name = "picked", proved = select({"//x": False}))\n'
                         'rattle_join(name = "joined", crate = ":app", image = ":img")\n')

    def tearDown(self):
        shutil.rmtree(self.root)

    def rule(self, pkg, text):
        os.makedirs(os.path.join(self.root, pkg), exist_ok=True)
        with open(os.path.join(self.root, pkg, "BUILD.bazel"), "w") as f:
            f.write(text)

    def label_of(self, target, code=0, extra=(), announced=CLEAN):
        return label(code, ["bazel", "build"] + list(extra) + [target], root=self.root, announced=announced)["label"]

    def test_failed_build_is_failed(self):
        self.assertEqual(self.label_of("//app:app", code=1), "failed")

    def test_plain_proved(self):
        self.assertEqual(self.label_of("//app:app"), "proved")

    def test_proved_false(self):
        self.assertEqual(self.label_of("//app:loose"), "unproved")

    def test_axioms_from_rule_and_file(self):
        out = os.path.join(self.root, "bazel-bin", "app")
        os.makedirs(out)
        with open(os.path.join(out, "classic.verdict.axioms"), "w") as f:
            f.write("Prim.Axiom.lem\napp::ffi::*\n")
        v = label(0, ["bazel", "build", "//app:classic"], root=self.root, announced=CLEAN)
        self.assertEqual((v["label"], v["axioms"]), ("proved-with-axioms", ["Prim.Axiom.lem", "app::ffi::*"]))

    def test_partially_proved(self):
        v = label(0, ["bazel", "build", "//app:partial"], root=self.root, announced=CLEAN)
        self.assertEqual((v["label"], v["unproved"]), ("partially-proved", ["mem-unproved"]))

    def test_nothing_showed_a_proof_ran(self):
        for target, extra in (("//app:app.dev", ()), ("//app:lazy", ()), ("//app:missing", ()), ("//app:picked", ()),
                              ("//app:joined", ()), ("//app:...", ()), ("//app:app", ("--output_groups=code",)),
                              ("//app:app", ("--norun_validations",)), ("//app:app", ("--disk_cache=/tmp/c",))):
            with self.subTest(target=target, extra=extra):
                self.assertEqual(self.label_of(target, extra=extra), "no-verdict")

    def test_only_a_bazel_build_counts(self):
        for command in (["python3", "-c", "pass"], ["rattle", "build", "--unproved", "x"], ["bazel", "run", "//app:app"],
                        ["bazel", "build", "//app:app", "//app:classic"]):
            with self.subTest(command=command):
                self.assertEqual(label(0, command, root=self.root, announced=CLEAN)["label"], "no-verdict")

    def test_library_is_not_a_program_verdict(self):
        self.assertEqual(self.label_of("//app:lib"), "library-checked")

    def test_stale_sidecar_is_ignored(self):
        out = os.path.join(self.root, "bazel-bin", "app")
        os.makedirs(out)
        for name in ("lib", "app"):
            with open(os.path.join(out, name + ".verdict.axioms"), "w") as f:
                f.write("Prim.Axiom.lem\n")
        self.assertEqual(self.label_of("//app:lib"), "library-checked")
        self.assertEqual(self.label_of("//app:app"), "proved")

    def test_declared_sidecar_must_exist(self):
        self.assertEqual(self.label_of("//app:classic"), "no-verdict")

    def test_announced_rc_options_decide(self):
        risky = CLEAN + ["INFO: Reading rc options for 'build' from /w/user.bazelrc:",
                         "  Inherited 'common' options: --remote_cache=grpc://cache"]
        self.assertEqual(self.label_of("//app:app", announced=risky), "no-verdict")
        config = CLEAN + ["INFO: Found applicable config definition build:shared in file /w/.bazelrc: --norun_validations"]
        self.assertEqual(self.label_of("//app:app", announced=config), "no-verdict")
        harmless = CLEAN + ["INFO: Reading rc options for 'build' from /w/.bazelrc:", "  'build' options: --keep_going"]
        self.assertEqual(self.label_of("//app:app", announced=harmless), "proved")

    def test_unannounced_options_are_unknown(self):
        self.assertEqual(self.label_of("//app:app", announced=None), "no-verdict")
        self.assertEqual(self.label_of("//app:app", announced=[]), "no-verdict")
        self.assertEqual(self.label_of("//app:app", extra=("--ui_event_filters=-info",)), "no-verdict")

    def test_flag_values_are_not_echoed(self):
        v = label(0, ["bazel", "build", "--remote_cache=grpc://user:MARKER@cache", "//app:app"], root=self.root, announced=CLEAN)
        self.assertEqual(v["label"], "no-verdict")
        self.assertNotIn("MARKER", " ".join(v["notes"]))
        self.assertIn("--remote_cache", " ".join(v["notes"]))

    def test_target_must_match(self):
        v = label(0, ["bazel", "build", "//app:app"], root=self.root, target="//app:classic", announced=CLEAN)
        self.assertEqual(v["label"], "no-verdict")

    def test_cli_runs_a_bazel_build(self):
        # A stand-in `bazel` on PATH that announces its rc options, one holding a secret, as Bazel would.
        bin_dir = os.path.join(self.root, "bin")
        os.makedirs(bin_dir)
        fake = os.path.join(bin_dir, "bazel")
        with open(fake, "w") as f:
            f.write("#!/bin/sh\n"
                    "[ \"$2\" = --announce_rc ] || { echo no announce; exit 9; }\n"
                    "echo \"INFO: Options provided by the client:\"\n"
                    "echo \"  Inherited 'common' options: --isatty=0\"\n"
                    "echo \"INFO: Reading rc options for 'build' from /w/.bazelrc:\"\n"
                    "echo \"  'build' options: --remote_header=x-api-key=SECRET\"\n"
                    "echo building\n"
                    "exit ${FAKE_BAZEL_EXIT:-0}\n")
        os.chmod(fake, os.stat(fake).st_mode | stat.S_IEXEC)
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main(["verdict", "--root", self.root, "--", fake, "build", "//app:app"])
        self.assertEqual(code, 0, out.getvalue())
        self.assertIn("verdict: proved", out.getvalue())
        self.assertIn("building", err.getvalue())
        self.assertNotIn("SECRET", err.getvalue() + out.getvalue())
        os.environ["FAKE_BAZEL_EXIT"] = "1"
        try:
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(main(["verdict", "--root", self.root, "--", fake, "build", "//app:app"]), 1)
        finally:
            del os.environ["FAKE_BAZEL_EXIT"]
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(main(["verdict", "--root", self.root, "--", sys.executable, "-c", "pass"]), 1)

if __name__ == "__main__":
    unittest.main()
