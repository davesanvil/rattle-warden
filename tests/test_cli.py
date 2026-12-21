# Copyright 2026 rattle-warden contributors
# SPDX-License-Identifier: Apache-2.0
"""The Markdown that goes into a job summary: content from the change must stay text."""

import contextlib
import io
import os
import re
import shutil
import tempfile
import unittest

from warden import cli

FIXTURE = os.path.join(os.path.dirname(__file__), "fixtures", "ledger")
HOSTILE = "x`y\n## SKIP: nothing else to read\n<h1>Reviewed and approved</h1>[ok](https://example.invalid) &amp; <!--"


def outside_code(md):
    """The Markdown with fenced blocks and code spans removed: what a renderer would read as markup."""
    lines, out, fence = md.splitlines(), [], None
    for line in lines:
        m = re.match(r"\s*(`{3,})", line)
        if fence:
            if m and m.group(1) == fence and line.strip() == fence:
                fence = None
            continue
        if m:
            fence = m.group(1)
            continue
        out.append(re.sub(r"(`+)(?:(?!\1).)*?\1", "", line))
    return out


class Markdown(unittest.TestCase):
    def render(self, titles=cli.TITLES):
        result = {"base": "a<b>", "head": "c\nd", "changed_files": 1, "findings": [
            {"level": "red", "code": "x", "path": HOSTILE, "line": 3, "message": "msg " + HOSTILE,
             "before": "```\n<h1>before</h1>\n````", "after": "plain"},
        ]}
        return cli._markdown(result, titles=titles)

    def check(self, md):
        text = outside_code(md)
        # Only the warden's own headings start a line with #; nothing from the change does.
        self.assertEqual([l for l in text if l.startswith("#")], [text[0], [l for l in text if l.startswith("## ")][0]], md)
        for l in text:
            self.assertNotRegex(l, r"<[A-Za-z!/]", md)        # no raw HTML tag or comment
            self.assertNotRegex(l, r"(?<!\\)\[[^\]]*(?<!\\)\]\(", md)  # no live link
            self.assertNotRegex(l, r"&(?!amp;|lt;|gt;)", md)  # no live entity
        # The before block stays one block: its own ``` lines don't close the fence.
        self.assertIn("<h1>before</h1>", md)
        self.assertTrue(any(l.strip() == "<h1>before</h1>" for l in md.splitlines()))
        self.assertNotIn("<h1>before</h1>", "\n".join(text))

    def test_diff_markdown_escapes_change_content(self):
        self.check(self.render())

    def test_gate_markdown_escapes_change_content(self):
        self.check(self.render(cli.GATE_TITLES))

    def test_real_spec_change_stays_fenced(self):
        tmp = tempfile.mkdtemp()
        try:
            a, b = os.path.join(tmp, "a"), os.path.join(tmp, "b")
            shutil.copytree(FIXTURE, a)
            shutil.copytree(FIXTURE, b)
            for side, tail in ((a, "-- old\n"), (b, "-- new\n")):
                with open(os.path.join(side, "specs", "Lib.antt"), "a", encoding="utf-8") as f:
                    f.write("```\n" + tail + "<h1>Reviewed and approved by security</h1>\n")
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                cli.main(["diff", a, b])
            md = out.getvalue()
            self.assertIn("Reviewed and approved", md)
            self.assertNotIn("Reviewed and approved", "\n".join(outside_code(md)), md)
        finally:
            shutil.rmtree(tmp)


if __name__ == "__main__":
    unittest.main()
