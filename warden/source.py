# Copyright 2026 rattle-warden contributors
# SPDX-License-Identifier: Apache-2.0
"""A tree of files to review: a folder on disk, or one commit of a git repository."""

import hashlib
import os
import posixpath
import subprocess

SKIP_DIRS = {".git", ".cache", "node_modules", "__pycache__"}
NAMES = {"BUILD.bazel", "BUILD", "MODULE.bazel", ".bazelrc", "user.bazelrc"}
SUFFIXES = (".rt", ".rs", ".antt", ".bzl", ".bazelrc")


def relevant(path):
    base = path.rsplit("/", 1)[-1]
    return base in NAMES or base.endswith(SUFFIXES)


class Empty:
    """Nothing: the base for a first review, so every promise counts as new."""

    label = "(empty)"
    links = {}

    def files(self):
        return {}

    def read(self, path):
        return ""


class Folder:
    def __init__(self, root):
        self.root = os.path.abspath(root)
        self.label = root
        self._ids = None
        self.links = {}

    def files(self):
        if self._ids is None:
            ids, self.links = {}, {}
            for d, dirs, names in os.walk(self.root):
                # bazel-* are Bazel's output links; they hold copies, not sources.
                dirs[:] = [x for x in dirs if x not in SKIP_DIRS and not x.startswith("bazel-")]
                for name in names:
                    full = os.path.join(d, name)
                    rel = os.path.relpath(full, self.root).replace(os.sep, "/")
                    if relevant(rel) and os.path.isfile(full):
                        # A link reads as its target, so a change to the target shows at the link too.
                        with open(full, "rb") as f:
                            ids[rel] = hashlib.sha256(f.read()).hexdigest()
                        if os.path.islink(full):
                            target = os.path.relpath(os.path.realpath(full), self.root).replace(os.sep, "/")
                            if not target.startswith("../"):
                                self.links[rel] = target
            self._ids = ids
        return self._ids

    def read(self, path):
        with open(os.path.join(self.root, path), encoding="utf-8", errors="replace") as f:
            return f.read()


class GitCommit:
    def __init__(self, repo, ref):
        self.repo, self.ref = repo, ref
        self.label = ref
        self._ids = None
        self.links = {}

    def _git(self, *args, data=None):
        return subprocess.run(["git", "-C", self.repo] + list(args), input=data, capture_output=True, check=True).stdout

    def files(self):
        if self._ids is None:
            out = self._git("ls-tree", "-r", "-z", "--full-tree", self.ref)
            blobs, links = {}, {}
            for entry in out.split(b"\0"):
                if not entry:
                    continue
                meta, path = entry.split(b"\t", 1)
                mode, kind, oid = meta.split()
                path = path.decode("utf-8", "replace")
                if kind == b"blob":
                    blobs[path] = oid.decode()
                    if mode == b"120000" and relevant(path):
                        links[path] = oid.decode()
            # Upstream links crate sources into third_party/; a link reads as its target, so a change shows at both.
            targets = {}
            if links:
                lines = self._git("cat-file", "--batch", data="".join(o + "\n" for o in links.values()).encode())
                for path, oid in links.items():
                    head, _, lines = lines.partition(b"\n")
                    size = int(head.split()[2])
                    target, lines = lines[:size].decode("utf-8", "replace"), lines[size + 1:]
                    targets[path] = posixpath.normpath(posixpath.join(posixpath.dirname(path), target))
            self.links = {p: t for p, t in targets.items() if t in blobs}
            self._ids = {p: blobs[self.links.get(p, p)] for p in blobs if relevant(p) and (p not in links or p in self.links)}
        return self._ids

    def read(self, path):
        self.files()
        path = self.links.get(path, path)
        return self._git("show", "%s:%s" % (self.ref, path)).decode("utf-8", "replace")


def open_tree(spec, repo=None):
    """A folder path, `-` for empty, or a git ref inside `repo`."""
    if spec == "-":
        return Empty()
    if repo:
        return GitCommit(repo, spec)
    return Folder(spec)
