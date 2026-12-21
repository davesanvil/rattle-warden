# Copyright 2026 rattle-warden contributors
# SPDX-License-Identifier: Apache-2.0
"""contrib/warden-shadow.py without the network: policy refusal, frozen and bounded digests, ack, cleaning, lock."""

import contextlib
import datetime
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
            shadow.policy(A, shadow.Clock(30))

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

    def test_text_from_the_change_cannot_mention_anyone(self):
        # Security re-check N2: a filename such as `<!channel>` or `@here` reached the posted digest as is.
        self.assertEqual(shadow.clean("tests/<!channel> @here &amp;.py"), "tests/?!channel? ?here ?amp;.py")

    def test_a_held_lock_is_reported_as_busy(self):
        os.makedirs(os.path.join(self.tmp.name, "state"))
        with open(os.path.join(self.tmp.name, "state", "lock"), "w") as held:
            fcntl.flock(held, fcntl.LOCK_EX)
            self.assertEqual(self.call("ack", "x", "y"), (shadow.BUSY, ""))


class Run(unittest.TestCase):
    """cmd_run with GitHub, git and warden replaced: discovery windows, retries and the watermark."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.saved = {k: getattr(shadow, k) for k in ("quiet", "policy", "mirror_for", "search_page", "detail", "judge", "now")}
        shadow.quiet = lambda: False
        shadow.policy = lambda a, clock: "p" * 64
        shadow.mirror_for = lambda a, repo, clock: "/nonexistent"
        self.searches, self.details, self.judged = [], [], []
        self.items, self.limit, self.broken = [], None, set()
        self.incomplete, self.on_search, self.page_hook = False, None, None

        def search_page(a, repo, lo, hi, page, clock):
            self.searches.append((lo, hi, page))
            if self.items is None:
                raise RuntimeError("search down")
            hits = sorted((i for i in self.items if shadow.iso(lo) <= i[1] <= shadow.iso(hi)), key=lambda i: i[1])
            if self.on_search:
                self.on_search()
            if self.incomplete:
                hits = hits[len(hits) // 2:]
            rows = hits[(page - 1) * 100:page * 100]
            if self.page_hook:
                rows = self.page_hook(page, rows)
            return rows, len(hits), self.incomplete

        def detail(a, repo, n, clock):
            self.details.append(n)
            if self.limit is not None and len(self.details) > self.limit:
                raise TimeoutError("budget")
            if n in self.broken:
                raise RuntimeError("detail down")
            return {"number": n, "head": {"sha": "%040d" % n}, "base": {"sha": "b" * 40}, "changed_files": 1}

        def judge(a, repo, mirror, pr, clock):
            self.judged.append(pr["number"])
            return [{"level": "red", "code": "tests-removed", "path": "t.py"}]

        shadow.search_page, shadow.detail, shadow.judge = search_page, detail, judge

    def tearDown(self):
        for k, v in self.saved.items():
            setattr(shadow, k, v)
        self.tmp.cleanup()

    def args(self):
        a = type("A", (), {})()
        a.state_dir, a.cache, a.repos, a.budget = os.path.join(self.tmp.name, "s"), self.tmp.name, ["app"], 240
        os.makedirs(a.state_dir, exist_ok=True)
        return a

    def run_once(self, seeded=True):
        a = self.args()
        st = shadow.State(a)
        if seeded:
            st.data["watermark"].setdefault("app", "2026-12-01T00:00:00Z")
        st.save()
        with contextlib.redirect_stdout(io.StringIO()):
            shadow.cmd_run(a)
        return shadow.State(a).data

    def test_an_unseeded_repository_is_refused_without_searching(self):
        data = self.run_once(seeded=False)
        self.assertEqual(self.searches, [])
        self.assertTrue(any(l.startswith("ERROR not-seeded app") for l in data["queue"]), data["queue"])

    def test_101_ties_all_get_judged_across_runs(self):
        self.items = [(n, "2026-12-20T10:00:00Z") for n in range(1, 102)]
        self.limit = 100  # the first run runs out of time after 100
        self.run_once()
        self.limit = None
        self.run_once()
        self.assertEqual(sorted(set(self.judged)), list(range(1, 102)))

    def test_an_update_during_a_scan_cannot_shift_a_pr_past_it(self):
        self.items = [(n, "2026-12-20T%02d:%02d:00Z" % (n // 60, n % 60)) for n in range(1, 103)]
        moved = []

        def move_first():
            if not moved:  # after the first list is read, #1 is updated and jumps to the end
                moved.append(1)
                self.items[0] = (1, "2026-12-21T00:00:00Z")
        self.on_search = move_first
        self.run_once()
        self.assertEqual(sorted(set(self.judged)), list(range(1, 103)))

    def test_an_incomplete_list_holds_the_watermark_and_warns_once(self):
        self.items = [(1, "2026-12-20T10:00:00Z"), (2, "2026-12-20T11:00:00Z")]
        self.incomplete = True
        self.run_once()
        data = self.run_once()
        self.assertEqual(data["watermark"]["app"], "2026-12-01T00:00:00Z")
        self.assertEqual(sum(l.startswith("ERROR search-incomplete app: GitHub") for l in data["queue"]), 1)
        self.assertEqual(sum(l.startswith("ERROR search-incomplete app: a look-back") for l in data["queue"]), 1)
        self.incomplete = False
        data = self.run_once()
        self.assertEqual(sorted(set(self.judged)), [1, 2])
        self.assertNotIn("app:incomplete", data["flags"])

    def test_a_due_retry_runs_even_when_search_is_down(self):
        self.items, self.broken = [(7, "2026-12-20T10:00:00Z")], {7}
        self.run_once()
        st = shadow.State(self.args())
        st.data["retry"]["app#7"]["next_at"] = "2000-01-01T00:00:00Z"
        st.save()
        self.items, self.broken, self.details = None, set(), []
        data = self.run_once()
        self.assertEqual(self.details, [7])
        self.assertNotIn("app#7", data["retry"])

    def test_a_pull_request_is_tried_once_a_run_even_when_due_and_listed(self):
        self.items, self.broken = [(7, "2026-12-20T10:00:00Z")], {7}
        self.run_once()
        st = shadow.State(self.args())
        st.data["retry"]["app#7"]["next_at"] = "2000-01-01T00:00:00Z"
        st.data["processed"], st.data["watermark"]["app"] = {}, "2026-12-01T00:00:00Z"
        st.save()
        data = self.run_once()
        self.assertEqual(data["retry"]["app#7"]["tries"], 2)


    def fixed_now(self, t):
        shadow.now = lambda: self.clock[0]
        self.clock = [shadow.parse(t)]

    def test_ties_that_swap_across_pages_hold_the_watermark(self):
        # Page 2 repeats a page-1 row in place of #101: 101 rows for 101 PRs, but only 100 distinct.
        self.items = [(n, "2026-12-20T10:00:00Z") for n in range(1, 102)]
        self.page_hook = lambda page, rows: [(100, "2026-12-20T10:00:00Z")] if page == 2 else rows
        data = self.run_once()
        self.assertLess(data["watermark"]["app"], "2026-12-20T10:00:00Z")  # waits before the tied second
        self.assertNotIn(101, self.judged)
        self.assertEqual(sum(l.startswith("ERROR search-incomplete app: GitHub") for l in data["queue"]), 1)
        self.page_hook = None
        data = self.run_once()
        self.assertIn(101, self.judged)
        self.assertNotIn("app:incomplete", data["flags"])

    def test_dense_ties_inside_the_look_back_do_not_stall_discovery(self):
        self.fixed_now("2026-12-20T11:00:00Z")
        self.items = [(n, "2026-12-20T10:50:00Z") for n in range(1, 102)]
        self.run_once()
        self.assertEqual(sorted(set(self.judged)), list(range(1, 102)))
        self.searches, self.judged = [], []
        self.clock[0] = shadow.parse("2026-12-20T12:00:00Z")
        self.items.append((102, "2026-12-20T11:30:00Z"))
        self.run_once()
        self.assertEqual(self.judged, [102])
        self.assertLessEqual(len(self.searches), 6, self.searches)

    def test_the_run_end_is_fixed_while_searches_take_time(self):
        self.fixed_now("2026-12-20T11:00:00Z")

        def tick():
            self.clock[0] += datetime.timedelta(seconds=1.1)
        self.on_search = tick
        data = self.run_once()
        self.assertLessEqual(len(self.searches), 2, self.searches)
        self.assertEqual(data["watermark"]["app"], "2026-12-20T10:55:00Z")

    def test_windows_start_after_the_watermark_and_reach_a_single_second(self):
        self.fixed_now("2026-12-20T11:00:00Z")
        self.items = [(n, "2026-12-20T10:00:00Z") for n in range(1, 102)] + [(500, "2026-12-20T10:00:01Z")]
        self.run_once()
        self.assertEqual(sorted(set(self.judged)), list(range(1, 102)) + [500])
        forward = [s for s in self.searches if s[0] > shadow.parse("2026-12-01T00:00:00Z")]
        self.assertTrue(any(lo == hi for lo, hi, _ in forward), forward)


    def test_a_partial_look_back_is_retried_until_whole(self):
        # Run 1 judges #1-100. #101 is then indexed late, inside the look-back, and a duplicate row hides it.
        self.fixed_now("2026-12-20T11:00:00Z")
        self.items = [(n, "2026-12-20T10:50:00Z") for n in range(1, 101)]
        self.run_once()
        self.items.append((101, "2026-12-20T10:50:00Z"))
        self.page_hook = lambda page, rows: [(100, "2026-12-20T10:50:00Z")] if page == 2 else rows
        self.clock[0] = shadow.parse("2026-12-20T12:00:00Z")
        self.items.append((102, "2026-12-20T11:30:00Z"))
        data = self.run_once()
        self.assertIn(102, self.judged)
        self.assertNotIn(101, self.judged)
        self.assertEqual(data["watermark"]["app"], "2026-12-20T11:55:00Z")  # forward discovery moved on
        self.assertEqual(data["lookback"]["app"], [["2026-12-20T10:45:00Z", "2026-12-20T10:55:00Z"]])
        # Run 3: the current look-back is a later span and comes back whole; the owed span is retried and #101 judged.
        self.page_hook = None
        self.clock[0] = shadow.parse("2026-12-20T13:00:00Z")
        data = self.run_once()
        self.assertEqual(self.judged.count(101), 1)
        self.assertEqual(sorted(self.judged).count(50), 1)  # earlier verdicts kept, nothing judged twice
        self.assertNotIn("app", data["lookback"])
        self.assertNotIn("app:overlap-incomplete", data["flags"])
        self.assertEqual(sum(l.startswith("ERROR search-incomplete app: a look-back") for l in data["queue"]), 1)


if __name__ == "__main__":
    unittest.main()
