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
        # The rules come from upstream's rules.bzl, as in a real crate; the warden labels nothing else.
        self.rule("app", 'load("@rattle//bazel:rules.bzl", "rattle_binary", "rattle_join", "rattle_library")\n'
                         'rattle_binary(name = "app", deps = [])\n'
                         'rattle_binary(name = "loose", proved = False)\n'
                         'rattle_binary(name = "classic", axioms = ["Prim.Axiom.lem"])\n'
                         'rattle_library(name = "partial", unproved = ["mem-unproved"])\n'
                         'rattle_library(name = "lib")\n'
                         'rattle_library(name = "lazy", proves_on_build = False)\n'
                         'rattle_library(name = "picked", proved = select({"//x": False}))\n'
                         'rattle_join(name = "joined", crate = ":app", image = ":img")\n')

    def tearDown(self):
        shutil.rmtree(self.root)
        if getattr(self, "outside", None):
            shutil.rmtree(self.outside)

    def bazel_bin(self):
        """bazel-bin as Bazel leaves it: a link to an output folder outside the module."""
        self.outside = tempfile.mkdtemp()
        os.symlink(self.outside, os.path.join(self.root, "bazel-bin"))
        return self.outside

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
        out = os.path.join(self.bazel_bin(), "app")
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

    # Each way a build can exit 0 without running a proof must give no-verdict, never proved.
    def test_rc_options_that_build_nothing_or_swap_rattle(self):
        for opt in ("--build=false", "--build=0", "--noexperimental_run_validations", "--override_module=rattle=/evil",
                    "--override_repository=rattle=/evil", "--registry=https://example.invalid", "--extra_toolchains=//x:t",
                    "--output_base=/w/out", "--check_up_to_date", "--build_tests_only"):
            with self.subTest(opt=opt):
                rc = CLEAN + ["INFO: Reading rc options for 'build' from /w/.bazelrc:", "  'build' options: " + opt]
                self.assertEqual(self.label_of("//app:app", announced=rc), "no-verdict")
                self.assertEqual(self.label_of("//app:app", extra=(opt,)), "no-verdict")

    def test_excluded_target_after_double_dash(self):
        self.assertEqual(label(0, ["bazel", "build", "//app:app", "--", "-//app:app"], root=self.root,
                               announced=CLEAN)["label"], "no-verdict")

    def test_rule_must_come_from_upstream_rules(self):
        self.rule("fork", 'load("//tools:fork.bzl", "rattle_binary")\nrattle_binary(name = "app")\n')
        self.assertEqual(self.label_of("//fork:app"), "no-verdict")
        self.rule("bare", 'rattle_binary(name = "app")\n')
        self.assertEqual(self.label_of("//bare:app"), "no-verdict")
        self.rule("renamed", 'load("@rattle//bazel:rules.bzl", rattle_binary = "rattle_library")\nrattle_binary(name = "app")\n')
        self.assertEqual(self.label_of("//renamed:app"), "no-verdict")

    def test_module_that_remaps_rattle(self):
        for text in ('bazel_dep(name = "rattle")\nlocal_path_override(module_name = "rattle", path = "evil")\n',
                     'bazel_dep(name = "evil", repo_name = "rattle")\n', 'include("//:more.MODULE.bazel")\n'):
            with self.subTest(text=text):
                with open(os.path.join(self.root, "MODULE.bazel"), "w") as f:
                    f.write(text)
                self.assertEqual(self.label_of("//app:app"), "no-verdict")
        with open(os.path.join(self.root, "MODULE.bazel"), "w") as f:
            f.write('module(name = "crate")\nbazel_dep(name = "rattle", version = "1.0")\n')
        self.assertEqual(self.label_of("//app:app"), "proved")

    def test_upstream_itself_may_load_its_own_rules(self):
        with open(os.path.join(self.root, "MODULE.bazel"), "w") as f:
            f.write('module(name = "rattle")\n')
        self.rule("own", 'load("//bazel:rules.bzl", "rattle_binary")\nrattle_binary(name = "app")\n')
        self.assertEqual(self.label_of("//own:app"), "proved")

    def test_module_name_in_any_quotes_or_order(self):
        # PR #3 review: upstream's MODULE.bazel may use single quotes or put another keyword first.
        self.rule("own", 'load("//bazel:rules.bzl", "rattle_binary")\nrattle_binary(name = "app")\n')
        for decl in ("module(name = 'rattle')\n", 'module(version = "1.0", name = "rattle")\n'):
            with open(os.path.join(self.root, "MODULE.bazel"), "w") as f:
                f.write(decl)
            self.assertEqual(self.label_of("//own:app"), "proved", decl)

    def test_bazel_bin_must_be_bazels_link(self):
        self.rule("ffi", 'load("@rattle//bazel:rules.bzl", "rattle_binary")\nrattle_binary(name = "app", cc_deps = [":c"])\n')
        # A committed bazel-bin folder holding an empty axioms file must not stand in for the build's output.
        os.makedirs(os.path.join(self.root, "bazel-bin", "ffi"))
        open(os.path.join(self.root, "bazel-bin", "ffi", "app.verdict.axioms"), "w").close()
        self.assertEqual(self.label_of("//ffi:app"), "no-verdict")
        shutil.rmtree(os.path.join(self.root, "bazel-bin"))
        os.makedirs(os.path.join(self.root, "committed", "ffi"))
        open(os.path.join(self.root, "committed", "ffi", "app.verdict.axioms"), "w").close()
        os.symlink("committed", os.path.join(self.root, "bazel-bin"))
        self.assertEqual(self.label_of("//ffi:app"), "no-verdict")

    def test_foreign_code_is_never_plain_proved(self):
        self.rule("ffi", 'load("@rattle//bazel:rules.bzl", "rattle_binary")\nrattle_binary(name = "app", rust_deps = [":r"])\n')
        os.makedirs(os.path.join(self.bazel_bin(), "ffi"))
        open(os.path.join(self.outside, "ffi", "app.verdict.axioms"), "w").close()
        v = label(0, ["bazel", "build", "//ffi:app"], root=self.root, announced=CLEAN)
        self.assertEqual(v["label"], "proved-with-axioms")
        self.assertTrue(v["axioms"])

    def stand_in(self):
        """A stand-in bazel that records each run and the wrapper setting it saw."""
        bin_dir = os.path.join(self.root, "bin")
        os.makedirs(bin_dir, exist_ok=True)
        fake, self.ran = os.path.join(bin_dir, "bazel"), os.path.join(self.root, "ran")
        with open(fake, "w") as f:
            f.write("#!/bin/sh\n"
                    "echo \"skip=$BAZELISK_SKIP_WRAPPER\" >> %s\n"
                    "echo \"INFO: Options provided by the client:\"\n"
                    "echo \"  Inherited 'common' options: --isatty=0\"\n" % self.ran)
        os.chmod(fake, os.stat(fake).st_mode | stat.S_IEXEC)
        return fake

    def cli(self, fake):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            code = main(["verdict", "--root", self.root, "--", fake, "build", "//app:app"])
        return code, out.getvalue()

    def test_bazelisk_wrapper_is_skipped(self):
        code, out = self.cli(self.stand_in())
        self.assertEqual(code, 0, out)
        with open(self.ran) as f:
            self.assertEqual(f.read(), "skip=1\n")

    def test_wrapper_files_stop_the_run(self):
        for path, text in (("tools/bazel", "#!/bin/sh\n"), (".bazeliskrc", "BAZELISK_BASE_URL=https://example.invalid\n"),
                           (".bazelversion", "someone/7.4.1\n")):
            with self.subTest(path=path):
                fake = self.stand_in()
                full = os.path.join(self.root, path)
                os.makedirs(os.path.dirname(full), exist_ok=True)
                with open(full, "w") as f:
                    f.write(text)
                code, out = self.cli(fake)
                os.unlink(full)
                self.assertEqual(code, 1, out)
                self.assertIn("verdict: no-verdict", out)
                self.assertFalse(os.path.exists(self.ran), "the build ran although a wrapper could replace Bazel")
                self.assertEqual(self.label_of("//app:app"), "proved")


if __name__ == "__main__":
    unittest.main()
