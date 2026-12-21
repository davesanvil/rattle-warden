# Copyright 2026 rattle-warden contributors
# SPDX-License-Identifier: Apache-2.0
"""contrib/warden-shadow.py without the network: policy refusal, digest bounds, ack, path cleaning, the lock."""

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
        self.rev = subprocess.run(["git", "-C", HERE, "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
        self.quiet = shadow.quiet
        shadow.quiet = lambda: False

    def tearDown(self):
        shadow.quiet = self.quiet
        self.tmp.cleanup()

    def call(self, *args, rev=None):
        t = self.tmp.name
        argv = ["warden-shadow", "--warden", HERE, "--warden-rev", rev or self.rev, "--configs", os.path.join(t, "configs"),
                "--manifest", os.path.join(t, "SHA256SUMS"), "--state-dir", os.path.join(t, "state"),
                "--cache", os.path.join(t, "cache"), "--owner", "example", "--repos", "app",
                "--since", "2026-01-01T00:00:00Z", *args]
        out, old = io.StringIO(), sys.argv
        sys.argv = argv
        try:
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
                code = shadow.main()
        finally:
            sys.argv = old
        return code, out.getvalue()

    def test_a_wrong_warden_commit_judges_nothing_and_says_so(self):
        code, out = self.call("run", rev="0" * 40)
        self.assertEqual(code, 2)
        self.assertIn("ERROR policy-mismatch", out)
        self.assertFalse(os.path.exists(os.path.join(self.tmp.name, "state", "cursor.json")))

    def test_a_config_that_drifted_from_the_manifest_judges_nothing(self):
        with open(os.path.join(self.tmp.name, "configs", "app.json"), "a") as f:
            f.write(" ")
        self.assertEqual(self.call("run")[0], 2)

    def test_digest_is_bounded_and_ack_drops_exactly_it(self):
        state = os.path.join(self.tmp.name, "state")
        os.makedirs(state)
        entries = [{"line": "READ app#%d abc1234 ci-changed .github/workflows/x%d.yml" % (i, i), "at": "t"} for i in range(55)]
        shadow.save(os.path.join(state, "pending.json"), {"entries": entries, "digest": None})
        code, out = self.call("show")
        first = out.splitlines()[0]
        self.assertIn("40 items; 15 more next time", first)
        did = first.split()[3].rstrip(":")
        self.assertEqual(self.call("ack", "not-it", "m1")[0], 1)
        self.assertEqual(self.call("ack", did, "m1")[0], 0)
        left = json.load(open(os.path.join(state, "pending.json")))["entries"]
        self.assertEqual([e["line"] for e in left], [e["line"] for e in entries[40:]])

    def test_paths_lose_control_characters(self):
        self.assertEqual(shadow.clean("tests/a\nRED fake\x1b[31m.py"), "tests/a?RED fake?[31m.py")

    def test_a_second_run_while_one_holds_the_lock_exits_quietly(self):
        state = os.path.join(self.tmp.name, "state")
        os.makedirs(state)
        with open(os.path.join(state, "lock"), "w") as held:
            fcntl.flock(held, fcntl.LOCK_EX)
            self.assertEqual(self.call("run"), (0, ""))


if __name__ == "__main__":
    unittest.main()
