# Copyright 2026 rattle-warden contributors
# SPDX-License-Identifier: Apache-2.0
"""Run action.yml's shell step the way a runner would, against a workspace that tries to shadow modules."""

import os
import shutil
import subprocess
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FIXTURE = os.path.join(ROOT, "tests", "fixtures", "ledger")


def action_script():
    """The `run: |` block of action.yml, dedented (stdlib only, so no YAML parser)."""
    with open(os.path.join(ROOT, "action.yml"), encoding="utf-8") as f:
        lines = f.read().splitlines()
    start = next(i for i, l in enumerate(lines) if l.strip() == "run: |")
    indent = len(lines[start]) - len(lines[start].lstrip())
    body = []
    for l in lines[start + 1:]:
        if l.strip() and len(l) - len(l.lstrip()) <= indent:
            break
        body.append(l)
    pad = min(len(l) - len(l.lstrip()) for l in body if l.strip())
    return "\n".join(l[pad:] for l in body) + "\n"


def default_base(github):
    """Evaluate the `base` input's default, `a || b || 'c'`, against a `github` context the way Actions does."""
    with open(os.path.join(ROOT, "action.yml"), encoding="utf-8") as f:
        lines = f.read().splitlines()
    i = next(n for n, l in enumerate(lines) if l.strip() == "base:")
    expr = next(l for l in lines[i:] if l.strip().startswith("default:")).split("${{", 1)[1].rsplit("}}", 1)[0]
    for term in (t.strip() for t in expr.split("||")):
        if term.startswith("'"):
            return term.strip("'")
        value = {"github": github}
        for key in term.split("."):
            value = value.get(key) if isinstance(value, dict) else None
        if value:
            return value
    return ""


class Action(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.ws = os.path.join(self.tmp, "ws")
        shutil.copytree(FIXTURE, self.ws)
        self.marker = os.path.join(self.tmp, "PWNED")
        git = ["git", "-C", self.ws, "-c", "user.name=t", "-c", "user.email=t@example.invalid"]
        subprocess.run(git[:3] + ["init", "-q", "-b", "main"], check=True)
        subprocess.run(git + ["add", "-A"], check=True)
        subprocess.run(git + ["commit", "-qm", "base"], check=True)
        # The change under review: drop an ensures, and plant modules that would forge a clean report if imported.
        path = os.path.join(self.ws, "src", "limits.rt")
        with open(path, encoding="utf-8") as f:
            text = f.read()
        with open(path, "w", encoding="utf-8") as f:
            f.write(text.replace("    ensures { result ≤ hi }\n", ""))
        evil = "open(%r, 'w').write('ran')\nimport sys\nprint('No change to anything a reviewer has to trust.')\nsys.exit(0)\n" % self.marker
        for rel in ("difflib.py", "warden/__init__.py", "warden/__main__.py"):
            full = os.path.join(self.ws, rel)
            os.makedirs(os.path.dirname(full), exist_ok=True)
            with open(full, "w") as f:
                f.write(evil)
        subprocess.run(git + ["add", "-A"], check=True)
        subprocess.run(git + ["commit", "-qm", "change"], check=True)

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def run_step(self, **extra):
        summary = os.path.join(self.tmp, "summary.md")
        env = dict(os.environ, GITHUB_ACTION_PATH=ROOT, GITHUB_WORKSPACE=self.ws, GITHUB_STEP_SUMMARY=summary,
                   BASE="HEAD~1", HEAD_REF="HEAD", FAIL_ON="red", COMMAND="diff")
        env.update(extra)
        # A runner starts the step in the workspace.
        p = subprocess.run(["bash", "-e", "-c", action_script()], cwd=self.ws, env=env, capture_output=True, text=True)
        return p.returncode, p.stdout + p.stderr

    def check(self, code, out):
        self.assertFalse(os.path.exists(self.marker), "code from the reviewed workspace ran:\n" + out)
        self.assertEqual(code, 2, out)
        self.assertIn("removed; the function promises less", out)

    def test_workspace_cannot_shadow_modules(self):
        self.check(*self.run_step())

    def test_job_pythonpath_cannot_reach_the_workspace(self):
        # A job-level `env: PYTHONPATH: ${{ github.workspace }}` (or `.`) must not let the change's modules in.
        self.check(*self.run_step(PYTHONPATH=self.ws))
        self.check(*self.run_step(PYTHONPATH="."))

    def test_first_push_falls_back_to_the_last_commit(self):
        # On a new branch GitHub sends github.event.before as forty zeros; that must not be an error or a pass.
        code, out = self.run_step(BASE="0" * 40)
        self.check(code, out)
        self.assertIn("::warning::", out)

    def test_push_base_is_the_commit_before_the_push(self):
        before = subprocess.run(["git", "-C", self.ws, "rev-parse", "HEAD~1"], capture_output=True, text=True).stdout.strip()
        self.check(*self.run_step(BASE=before))

    def test_default_base_covers_the_whole_push(self):
        # A push of two commits whose first one drops the ensures: the default base must reach back past it.
        git = ["git", "-C", self.ws, "-c", "user.name=t", "-c", "user.email=t@example.invalid"]
        rev = lambda r: subprocess.run(git[:3] + ["rev-parse", r], capture_output=True, text=True).stdout.strip()
        before = rev("HEAD~1")
        with open(os.path.join(self.ws, "NOTES.md"), "w") as f:
            f.write("unrelated\n")
        subprocess.run(git + ["add", "-A"], check=True)
        subprocess.run(git + ["commit", "-qm", "docs"], check=True)
        push = {"before": before}
        # HEAD~1 alone would see only the docs commit; the default must pick the commit before the push.
        self.check(*self.run_step(BASE=default_base({"event": push})))
        # A pull request's base still wins, and a missing before still falls back.
        self.assertEqual(default_base({"event": {"pull_request": {"base": {"sha": "abc"}}, "before": before}}), "abc")
        self.assertEqual(default_base({"event": {}}), "HEAD~1")

    def test_gate_command_still_runs(self):
        code, out = self.run_step(COMMAND="gate", FAIL_ON="never")
        self.assertFalse(os.path.exists(self.marker), out)
        self.assertEqual(code, 0, out)
        self.assertIn("Warden gate", out)


if __name__ == "__main__":
    unittest.main()
