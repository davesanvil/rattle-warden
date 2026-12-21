# Copyright 2026 rattle-warden contributors
# SPDX-License-Identifier: Apache-2.0
"""A tree of files to review: a folder on disk, or one commit of a git repository."""

import hashlib
import os
import posixpath
import subprocess

# Only git's own data is skipped by name. Bazel's bazel-* output folders are symlinks, which os.walk doesn't follow.
SKIP_DIRS = {".git", "__pycache__"}
NAMES = {"BUILD.bazel", "BUILD", "MODULE.bazel", ".bazelrc", "user.bazelrc"}
SUFFIXES = (".rt", ".rs", ".antt", ".bzl", ".bazelrc")
# Files that decide which Bazel runs (tools/bazel, .bazeliskrc, .bazelversion), which sources and dependencies it
# sees, and native code that cc_deps links in. None holds a contract, but each can change what a build proves.
CONTROL_NAMES = {".bazeliskrc", ".bazelversion", "MODULE.bazel.lock", "WORKSPACE", "WORKSPACE.bazel", "WORKSPACE.bzlmod",
                 ".bazelignore", "REPO.bazel"}
NATIVE = (".c", ".h", ".cc", ".cpp", ".cxx", ".hh", ".hpp", ".hxx", ".s", ".S", ".asm")
CONTROL_SUFFIXES = (".patch",) + NATIVE


def control(path):
    base = path.rsplit("/", 1)[-1]
    return base in CONTROL_NAMES or base.endswith(CONTROL_SUFFIXES) or path in WRAPPERS or path.endswith(tuple("/" + w for w in WRAPPERS))


# tools/bazel runs in Bazel's place; Bazel prepends tools/build_rules/prelude_bazel to every BUILD file it reads.
WRAPPERS = ("tools/bazel", "tools/build_rules/prelude_bazel")


def relevant(path):
    base = path.rsplit("/", 1)[-1]
    return base in NAMES or base.endswith(SUFFIXES) or "bazelrc" in base or control(path)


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
        self.links, self.broken = {}, {}

    def files(self):
        if self._ids is None:
            ids, self.links, self.broken = {}, {}, {}
            real_root = os.path.realpath(self.root)
            # os.walk doesn't follow folder links, so Bazel's bazel-* output links (copies, not sources) stay out.
            for d, dirs, names in os.walk(self.root):
                dirs[:] = [x for x in dirs if x not in SKIP_DIRS]
                for name in names:
                    full = os.path.join(d, name)
                    rel = os.path.relpath(full, self.root).replace(os.sep, "/")
                    if not relevant(rel):
                        continue
                    if os.path.islink(full):
                        target = os.path.relpath(os.path.realpath(full), real_root).replace(os.sep, "/")
                        # As in git mode: a link out of the tree, or to nothing, is never read, only reported.
                        if target == ".." or target.startswith("../") or not os.path.isfile(full):
                            self.broken[rel] = "points outside the tree" if os.path.exists(full) else "points to a missing file"
                            ids[rel] = "link:" + os.readlink(full)
                            continue
                        self.links[rel] = target
                    if os.path.isfile(full):
                        # A link reads as its target, so a change to the target shows at the link too.
                        with open(full, "rb") as f:
                            ids[rel] = hashlib.sha256(f.read()).hexdigest()
            self._ids = ids
        return self._ids

    def read(self, path):
        self.files()
        if path in self.broken:
            raise ValueError("this link %s" % self.broken[path])
        with open(os.path.join(self.root, path), encoding="utf-8", errors="replace") as f:
            return f.read()


class GitCommit:
    def __init__(self, repo, ref):
        self.repo, self.ref = repo, ref
        self.label = ref
        self._ids = self._sha = None
        self.links, self.broken = {}, {}

    def _git(self, *args, data=None):
        return subprocess.run(["git", "-C", self.repo] + list(args), input=data, capture_output=True, check=True).stdout

    def sha(self):
        """The commit the ref names, resolved once. A ref that git would read as an option is refused."""
        if self._sha is None:
            if self.ref.startswith("-"):
                raise ValueError("refusing a ref that starts with '-': %r" % self.ref)
            try:
                self._sha = self._git("rev-parse", "--verify", "--quiet", "--end-of-options",
                                      self.ref + "^{commit}").decode().strip()
            except subprocess.CalledProcessError:
                raise ValueError("not a commit in %s: %r" % (self.repo, self.ref)) from None
        return self._sha

    def files(self):
        if self._ids is None:
            out = self._git("ls-tree", "-r", "-z", "--full-tree", self.sha())
            blobs, linkoids = {}, {}
            for entry in out.split(b"\0"):
                if not entry:
                    continue
                meta, path = entry.split(b"\t", 1)
                mode, kind, oid = meta.split()
                path = path.decode("utf-8", "replace")
                if kind == b"blob":
                    if mode == b"120000":
                        linkoids[path] = oid.decode()
                    else:
                        blobs[path] = oid.decode()
            # Read every link's target in one batch; upstream links crate sources into third_party/, in chains.
            raw = {}
            if linkoids:
                data = self._git("cat-file", "--batch", data="".join(o + "\n" for o in linkoids.values()).encode())
                for path, oid in linkoids.items():
                    head, _, data = data.partition(b"\n")
                    size = int(head.split()[2])
                    raw[path], data = data[:size].decode("utf-8", "replace"), data[size + 1:]
            self.links, self.broken = {}, {}
            for path in linkoids:
                if not relevant(path):
                    continue
                target, why = self._resolve(path, raw, blobs)
                if target:
                    self.links[path] = target
                else:
                    self.broken[path] = why
            self._ids = {p: o for p, o in blobs.items() if relevant(p)}
            self._ids.update({p: blobs[t] for p, t in self.links.items()})
            # A link we can't follow still counts as a file, so a change to it is never silent.
            self._ids.update({p: "link:" + linkoids[p] for p in self.broken})
        return self._ids

    @staticmethod
    def _resolve(path, raw, blobs, limit=40):
        """Follow file and folder links inside the tree, as the filesystem would. (target, None) or (None, why)."""
        for _ in range(limit):
            if path in blobs:
                return path, None
            parts = path.split("/")
            for i in range(len(parts), 0, -1):
                prefix = "/".join(parts[:i])
                if prefix in raw:
                    rest = "/".join(parts[i:])
                    target = posixpath.normpath(posixpath.join(posixpath.dirname(prefix), raw[prefix]))
                    if target.startswith("../") or target == ".." or raw[prefix].startswith("/"):
                        return None, "points outside the repository"
                    path = posixpath.join(target, rest) if rest else target
                    break
            else:
                return None, "points to a missing file"
        return None, "is a link cycle"

    def read(self, path):
        self.files()
        if path in self.broken:
            raise ValueError("this link %s" % self.broken[path])
        path = self.links.get(path, path)
        return self._git("show", "%s:%s" % (self.sha(), path)).decode("utf-8", "replace")


def open_tree(spec, repo=None):
    """A folder path, `-` for empty, or a git ref inside `repo`."""
    if spec == "-":
        return Empty()
    if repo:
        return GitCommit(repo, spec)
    return Folder(spec)
