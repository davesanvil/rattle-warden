# Copyright 2026 rattle-warden contributors
# SPDX-License-Identifier: Apache-2.0
"""contrib/warden-shadow.py without the network: policy refusal, frozen and bounded digests, ack, cleaning, lock."""

import contextlib
import fcntl
import hashlib
import importlib.util
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
spec = importlib.util.spec_from_file_location("shadow", os.path.join(HERE, "contrib", "warden-shadow.py"))
shadow = importlib.util.module_from_spec(spec)
spec.loader.exec_module(shadow)


class Shadow(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        t = self.tmp.name
        os.makedirs(os.path.join(t, "configs"))
        with open(os.path.join(t, "configs", "app.json"), "w") as f:
            f.write('{"protected": ["rules/*"], "ignore": []}\n')
        digest = hashlib.sha256(open(os.path.join(t, "configs", "app.json"), "rb").read()).hexdigest()
        with open(os.path.join(t, "SHA256SUMS"), "w") as f:
            f.write("%s  configs/app.json\n" % digest)
        self.quiet = shadow.quiet
        shadow.quiet = lambda: False

    def tearDown(self):
        shadow.quiet = self.quiet
        self.tmp.cleanup()

    def call(self, *args, rev="0" * 40):
        t = self.tmp.name
        argv = ["warden-shadow", "--warden", HERE, "--warden-rev", rev, "--configs", os.path.join(t, "configs"),
                "--manifest", os.path.join(t, "SHA256SUMS"), "--state-dir", os.path.join(t, "state"),
                "--cache", os.path.join(t, "cache"), "--owner", "example", "--repos", "app", *args]
        out, old = io.StringIO(), sys.argv
        sys.argv = argv
        try:
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
                code = shadow.main()
        finally:
            sys.argv = old
        return code, out.getvalue()

    def state(self, data=None):
        path = os.path.join(self.tmp.name, "state", "state.json")
        if data is not None:
            os.makedirs(os.path.dirname(path), exist_ok=True)
            json.dump(data, open(path, "w"))
        return json.load(open(path))

    def test_a_wrong_warden_commit_judges_nothing_and_says_so(self):
        code, out = self.call("run")
        self.assertEqual(code, 2)
        self.assertIn("ERROR policy-mismatch", out)
        self.assertEqual(self.state()["seen"], {})

    def test_a_config_that_drifted_from_the_manifest_is_refused(self):
        with open(os.path.join(self.tmp.name, "configs", "app.json"), "a") as f:
            f.write(" ")
        class A:
            manifest, configs, repos, warden, warden_rev = (os.path.join(self.tmp.name, "SHA256SUMS"),
                                                            os.path.join(self.tmp.name, "configs"), ["app"], HERE, "x")
        with self.assertRaisesRegex(RuntimeError, "does not match"):
            shadow.policy(A)

    def test_a_digest_is_bounded_frozen_and_acked_exactly(self):
        lines = ["READ app#%d abc1234 ci-changed .github/workflows/x%d.yml" % (i, i) for i in range(55)]
        self.state({"queue": lines})
        out = self.call("show")[1]
        self.assertLessEqual(len(out.splitlines()), shadow.DIGEST_LINES)
        self.assertLessEqual(len(out.rstrip("\n")), shadow.DIGEST_CHARS)
        did = out.split()[3].rstrip(":")
        # New findings queue behind the outstanding digest; it prints again unchanged.
        data = self.state()
        data["queue"].append("RED app#99 abc1234 tests-removed tests/test_x.py")
        self.state(data)
        self.assertEqual(self.call("show")[1], out)
        self.assertEqual(self.call("ack", "not-it", "m1")[0], 1)
        self.assertEqual(self.call("ack", did, "m1")[0], 0)
        n = len(out.splitlines()) - 1
        self.assertEqual(self.state()["queue"], (lines + ["RED app#99 abc1234 tests-removed tests/test_x.py"])[n:])

    def test_text_from_the_change_loses_control_and_separator_characters(self):
        self.assertEqual(shadow.clean("tests/a\nRED\u2028fake\x1b[31m\u202e.py"), "tests/a?RED?fake?[31m?.py")

    def test_a_held_lock_is_reported_as_busy(self):
        os.makedirs(os.path.join(self.tmp.name, "state"))
        with open(os.path.join(self.tmp.name, "state", "lock"), "w") as held:
            fcntl.flock(held, fcntl.LOCK_EX)
            self.assertEqual(self.call("ack", "x", "y"), (shadow.BUSY, ""))

    def test_an_unseeded_repository_is_reported_not_scanned_from_the_start(self):
        st = shadow.State(type("A", (), {"state_dir": os.path.join(self.tmp.name, "state")}))
        self.assertEqual(st.data["watermark"], {})


if __name__ == "__main__":
    unittest.main()
