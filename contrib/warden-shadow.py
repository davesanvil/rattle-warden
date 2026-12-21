#!/usr/bin/env python3
# Copyright 2026 rattle-warden contributors
# SPDX-License-Identifier: Apache-2.0
#
# Shadow run of `warden gate` over new pull request heads in a set of GitHub repositories: report-only,
# outside the repositories, so nothing in them changes and nothing in them runs.
#
# Read-only on GitHub: it lists PRs with `gh api` and fetches PR commits into a bare, blobless mirror per repo.
# Git objects arrive whole or not at all, unlike a downloaded text diff. Nothing is checked out and no PR code runs.
#
#   run                      judge new heads, keep findings in pending.json, print the pending digest
#   ack DIGEST_ID BOARD_ID   after the Board post succeeds: drop exactly that digest from pending
#   show                     print the pending digest again, judging nothing
#
# The job that runs it posts what `run` prints wherever the team reads it (chat, issue, board), then calls `ack`
# with the posted message's id. A digest that was never acked prints again on the next run, so a failed post
# loses nothing. Quiet hours (22:00-08:00 US Eastern by default) judge and print nothing.
import argparse, datetime, fcntl, hashlib, json, os, re, subprocess, sys, tempfile, time, zoneinfo

TZ = zoneinfo.ZoneInfo("America/New_York")
MAX_TRIES = 3             # failures before a head is reported as unresolved (it is still retried, with backoff)
PAGE, MAX_PAGES = 50, 10  # newest-updated first, back to the watermark, at most 500 PRs per repo per run
DIGEST_LINES, DIGEST_CHARS = 40, 3500
CACHE_LIMIT = 2 * 1024 ** 3
ERRORS = ("list-failed", "fetch-failed", "head-moved", "unreadable-diff", "detector-error")


def now():
    return datetime.datetime.now(datetime.timezone.utc)


def quiet():
    return not 8 <= datetime.datetime.now(TZ).hour < 22


def log(state_dir, msg):
    # Raw stderr from git, gh and warden stays in this local log; the digest only ever carries fixed categories.
    with open(os.path.join(state_dir, "local.log"), "a") as f:
        f.write("%s %s\n" % (now().isoformat(timespec="seconds"), msg))


def clean(text, limit=120):
    # Paths come from the change: no control characters or newlines reach the digest.
    text = re.sub(r"[\x00-\x1f\x7f]", "?", str(text)).strip()
    return text if len(text) <= limit else text[:limit - 3] + "..."


def run(cmd, timeout, cwd=None):
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=max(1, timeout), cwd=cwd)
    if r.returncode:
        raise RuntimeError("%s exit %d: %s" % (cmd[0], r.returncode, r.stderr.strip()[:400]))
    return r.stdout


def load(path, default):
    return json.load(open(path)) if os.path.exists(path) else default


def save(path, data):
    # Write then rename, so a crash never leaves half a file.
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path))
    with os.fdopen(fd, "w") as f:
        json.dump(data, f, indent=1, sort_keys=True)
    os.replace(tmp, path)


def policy(a):
    """Refuse to judge unless every config matches the reviewed manifest and warden is the reviewed commit."""
    want = {}
    for line in open(a.manifest):
        if line.strip():
            digest, name = line.split(None, 1)
            want[name.strip()] = digest
    parts = []
    for repo in a.repos:
        name = "configs/%s.json" % repo
        path = os.path.join(a.configs, repo + ".json")
        if name not in want or not os.path.exists(path):
            raise RuntimeError("no reviewed config for %s" % repo)
        got = hashlib.sha256(open(path, "rb").read()).hexdigest()
        if got != want[name]:
            raise RuntimeError("config for %s does not match the manifest" % repo)
        parts.append(got)
    head = run(["git", "-C", a.warden, "rev-parse", "HEAD"], 30).strip()
    dirty = run(["git", "-C", a.warden, "status", "--porcelain", "--untracked-files=no"], 30).strip()
    if head != a.warden_rev or dirty:
        raise RuntimeError("warden checkout is %s%s, reviewed is %s" % (head[:12], " (modified)" if dirty else "", a.warden_rev[:12]))
    return hashlib.sha256((a.warden_rev + "".join(parts)).encode()).hexdigest()


def mirror_for(a, repo, deadline):
    path = os.path.join(a.cache, repo + ".git")
    if not os.path.isdir(path):
        # Made once at install time; a run only creates a missing one, within its budget.
        run(["git", "-c", "credential.helper=!gh auth git-credential", "clone", "-q", "--bare", "--filter=blob:none",
             "https://github.com/%s/%s.git" % (a.owner, repo), path], deadline - time.time())
        run(["git", "-C", path, "config", "credential.helper", "!gh auth git-credential"], 30)
    return path


def judge(a, repo, mirror, pr, deadline):
    n, base, head = pr["number"], pr["base"]["sha"], pr["head"]["sha"]
    left = lambda: min(120, deadline - time.time())
    try:
        run(["git", "-C", mirror, "fetch", "-q", "origin", base, "+refs/pull/%d/head:refs/pull/%d/head" % (n, n)], left())
    except Exception as e:
        raise LookupError("fetch-failed", str(e))
    if run(["git", "-C", mirror, "rev-parse", "refs/pull/%d/head" % n], 30).strip() != head:
        raise LookupError("head-moved", "")
    # cwd is warden's own reviewed checkout, so `-m warden` loads it.
    cmd = [sys.executable, "-m", "warden", "gate", "--git", mirror, base, head, "--expect-files", str(pr["changed_files"]),
           "--config", os.path.join(a.configs, repo + ".json"), "--json"]
    r = subprocess.run(cmd, capture_output=True, text=True, cwd=a.warden, timeout=max(1, left()))
    if r.returncode == 3:
        raise LookupError("unreadable-diff", r.stderr.strip()[:400])
    if r.returncode:
        raise LookupError("detector-error", r.stderr.strip()[:400])
    return json.loads(r.stdout)["findings"]


def digest(pending):
    """The first entries that fit one Board post; its id names exactly those entries."""
    lines = []
    for e in pending["entries"]:
        if len(lines) >= DIGEST_LINES or sum(len(l) + 1 for l in lines) + len(e["line"]) > DIGEST_CHARS:
            break
        lines.append(e["line"])
    if not lines:
        return None
    did = hashlib.sha256("\n".join(lines).encode()).hexdigest()[:16]
    rest = len(pending["entries"]) - len(lines)
    head = "warden shadow digest %s: %d item%s%s" % (did, len(lines), "" if len(lines) == 1 else "s",
                                                     "; %d more next time" % rest if rest else "")
    return did, len(lines), head + "\n" + "\n".join(lines)


def show(a, pending=None):
    path = os.path.join(a.state_dir, "pending.json")
    pending = pending if pending is not None else load(path, {"entries": [], "digest": None})
    if quiet():
        return 0
    d = digest(pending)
    if d:
        pending["digest"] = {"id": d[0], "count": d[1]}
        save(path, pending)
        print(d[2])
    return 0


def cmd_run(a):
    if quiet():
        return 0
    deadline = time.time() + a.budget
    cursor_path, pending_path = os.path.join(a.state_dir, "cursor.json"), os.path.join(a.state_dir, "pending.json")
    cursor = load(cursor_path, {"seen": {}, "retry": {}, "watermark": {}})
    pending = load(pending_path, {"entries": [], "digest": None})

    def add(line):
        pending["entries"].append({"line": clean(line, 200), "at": now().isoformat(timespec="seconds")})

    try:
        pol = policy(a)
    except Exception as e:
        log(a.state_dir, "policy: %s" % e)
        add("ERROR policy-mismatch: nothing judged until the reviewed configs and warden commit are in place")
        save(pending_path, pending)
        show(a, pending)
        return 2
    size = sum(os.path.getsize(os.path.join(d, f)) for d, _, fs in os.walk(a.cache) for f in fs) if os.path.isdir(a.cache) else 0
    if size > CACHE_LIMIT:
        add("ERROR cache-too-large: %d MiB in the mirror cache; nothing judged" % (size >> 20))
        save(pending_path, pending)
        show(a, pending)
        return 2

    for repo in a.repos:
        # A repo seen for the first time starts at --since, so an install doesn't replay the whole history.
        mark = cursor["watermark"].get(repo, a.since)
        try:
            mirror = mirror_for(a, repo, deadline)
            listed, complete = [], False
            for page in range(1, MAX_PAGES + 1):
                batch = json.loads(run(["gh", "api", "repos/%s/%s/pulls?state=all&sort=updated&direction=desc&per_page=%d&page=%d"
                                        % (a.owner, repo, PAGE, page)], min(60, deadline - time.time())))
                listed += [p for p in batch if p["updated_at"] >= mark]
                if len(batch) < PAGE or batch[-1]["updated_at"] < mark:
                    complete = True
                    break
        except Exception as e:
            log(a.state_dir, "%s list or mirror: %s" % (repo, e))
            add("ERROR list-failed %s" % repo)
            continue
        finished = True
        for item in listed:
            if time.time() > deadline - 10 or quiet():
                finished = False  # the rest waits for the next run; the watermark doesn't move past it
                break
            try:
                pr = json.loads(run(["gh", "api", "repos/%s/%s/pulls/%d" % (a.owner, repo, item["number"])], 60))
            except Exception as e:
                log(a.state_dir, "%s#%d detail: %s" % (repo, item["number"], e))
                finished = False
                continue
            # The key names what was judged: head and base from the same detail read, under this policy.
            key = "%s#%d@%s@%s@%s" % (repo, pr["number"], pr["head"]["sha"], pr["base"]["sha"], pol[:16])
            if key in cursor["seen"]:
                continue
            retry = cursor["retry"].get(key)
            if retry and retry["next_at"] > now().isoformat():
                finished = False
                continue
            try:
                found = judge(a, repo, mirror, pr, deadline)
            except Exception as e:
                category = e.args[0] if isinstance(e, LookupError) and e.args and e.args[0] in ERRORS else "detector-error"
                log(a.state_dir, "%s: %s: %s" % (key, category, e))
                tries = (retry or {}).get("tries", 0) + 1
                cursor["retry"][key] = {"tries": tries, "category": category,
                                        "next_at": (now() + datetime.timedelta(hours=min(24, 2 ** tries))).isoformat()}
                if tries == MAX_TRIES:
                    add("ERROR %s %s#%d %s: unresolved after %d tries, still retrying" %
                        (category, repo, pr["number"], pr["head"]["sha"][:7], tries))
                finished = False
                continue
            worst = "red" if any(f["level"] == "red" for f in found) else "read" if any(f["level"] == "read" for f in found) else "clean"
            cursor["seen"][key] = {"level": worst, "codes": sorted({f["code"] for f in found}), "at": now().isoformat(timespec="seconds")}
            cursor["retry"].pop(key, None)
            for f in found:
                if f["level"] in ("red", "read"):
                    add("%s %s#%d %s %s %s" % (f["level"].upper(), repo, pr["number"], pr["head"]["sha"][:7], f["code"], clean(f["path"])))
        if complete and finished and listed:
            cursor["watermark"][repo] = max(p["updated_at"] for p in listed)
    save(cursor_path, cursor)
    save(pending_path, pending)
    return show(a, pending)


def cmd_ack(a):
    path = os.path.join(a.state_dir, "pending.json")
    pending = load(path, {"entries": [], "digest": None})
    if not pending.get("digest") or pending["digest"]["id"] != a.digest_id:
        sys.stderr.write("no pending digest %s; nothing dropped\n" % clean(a.digest_id, 40))
        return 1
    n = pending["digest"]["count"]
    with open(os.path.join(a.state_dir, "delivered.log"), "a") as f:
        f.write("%s digest %s board %s items %d\n" % (now().isoformat(timespec="seconds"), a.digest_id, clean(a.board_id, 80), n))
    pending["entries"], pending["digest"] = pending["entries"][n:], None
    save(path, pending)
    return 0


def main():
    p = argparse.ArgumentParser(description="Report-only warden gate over new pull request heads, outside the repos.")
    p.add_argument("--warden", required=True, help="rattle-warden checkout at the reviewed commit")
    p.add_argument("--warden-rev", required=True, help="the reviewed commit, full sha")
    p.add_argument("--configs", required=True, help="folder of <repo>.json gate configs")
    p.add_argument("--manifest", required=True, help="SHA256SUMS listing configs/<repo>.json")
    p.add_argument("--state-dir", required=True)
    p.add_argument("--cache", required=True, help="folder of bare mirrors")
    p.add_argument("--owner", required=True, help="GitHub user or organization that owns the repositories")
    p.add_argument("--repos", nargs="+", required=True)
    p.add_argument("--budget", type=int, default=240, help="seconds a run may spend (default 240)")
    p.add_argument("--since", required=True, help="ISO time, e.g. 2026-12-21T12:00:00Z: PRs updated before it are skipped "
                                                  "for a repo with no watermark yet")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("run")
    sub.add_parser("show")
    ack = sub.add_parser("ack")
    ack.add_argument("digest_id")
    ack.add_argument("board_id")
    a = p.parse_args()
    for k in ("warden", "configs", "manifest", "state_dir", "cache"):
        setattr(a, k, os.path.abspath(getattr(a, k)))
    os.makedirs(a.state_dir, exist_ok=True)
    # One run at a time: a second start while one runs exits at once.
    lock = open(os.path.join(a.state_dir, "lock"), "w")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        return 0
    return {"run": cmd_run, "show": show, "ack": cmd_ack}[a.cmd](a)


if __name__ == "__main__":
    sys.exit(main())
