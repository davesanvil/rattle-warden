# Copyright 2026 rattle-warden contributors
# SPDX-License-Identifier: Apache-2.0
#
# Shadow run of `warden gate` over new pull request heads in a set of GitHub repositories: report-only, outside
# the repositories, so nothing in them changes and none of their code runs.
#
# It finds pull requests with GitHub search (updated since a watermark, oldest first), fetches each head and base
# into a bare, blobless mirror and judges them with `warden gate --git`. Git objects arrive whole or not at all.
#
#   seed                     start every repository's watermark now (or at --since); judge and print nothing
#   run                      judge what changed since the watermark; print the outstanding digest, if any
#   show                     print the outstanding digest again
#   ack DIGEST_ID POST_ID    the digest was posted: drop exactly it
#
# All state is one JSON file written atomically, so a crash can't record a verdict without its finding. A digest
# is frozen once printed and prints again, unchanged, until it is acked; new findings queue behind it.
# Exit codes: 0 done, 1 bad ack, 2 refused to judge (the digest says why), 75 another run holds the lock.
import argparse, datetime, fcntl, hashlib, json, os, re, subprocess, sys, tempfile, time, unicodedata, zoneinfo

TZ = zoneinfo.ZoneInfo("America/New_York")
MAX_TRIES = 3             # failures before a pull request is reported as unresolved; it is still retried
OVERLAP = datetime.timedelta(minutes=10)  # each run looks back this far for late-indexed updates
LOOKBACK_KEEP = 24                        # partial look-back spans kept for retry, about a day of runs
LAG = datetime.timedelta(minutes=5)       # search indexes trail updates, so a window ends this far in the past
DIGEST_LINES, DIGEST_CHARS = 40, 3500     # the whole post, header included
PER_PAGE, MAX_PAGE = 100, 10              # GitHub search: 100 a page, 1,000 results at most
CACHE_LIMIT = 2 * 1024 ** 3
BUSY = 75


def now():
    return datetime.datetime.now(datetime.timezone.utc)


def iso(t):
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")


def quiet():
    return not 8 <= datetime.datetime.now(TZ).hour < 22


def clean(text, limit=120):
    # Text from the change reaches the digest only without control, format or line-separator characters, and
    # without the marks a chat reads as markup or a mention (`<!channel>`, `@here`), so a filename can't ping anyone.
    text = "".join("?" if unicodedata.category(c)[0] in "CZ" and c != " " or c in "<>&@" else c for c in str(text)).strip()
    return text if len(text) <= limit else text[:limit - 3] + "..."


class Clock:
    """One deadline for the whole run; every call gets only what is left of it."""

    def __init__(self, budget):
        self.end = time.monotonic() + budget

    def left(self, cap=120):
        return min(cap, self.end - time.monotonic())

    def out(self, margin=10):
        return self.left(10 ** 9) < margin


def run(cmd, timeout, cwd=None):
    if timeout <= 1:
        raise TimeoutError("no time left in this run")
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, cwd=cwd)
    if r.returncode:
        raise RuntimeError("%s exit %d: %s" % (cmd[0], r.returncode, r.stderr.strip()[:400]))
    return r.stdout


class State:
    def __init__(self, a):
        self.dir = a.state_dir
        self.path = os.path.join(a.state_dir, "state.json")
        self.data = json.load(open(self.path)) if os.path.exists(self.path) else {}
        for k, v in (("seen", {}), ("retry", {}), ("watermark", {}), ("processed", {}), ("flags", {}), ("lookback", {}), ("queue", []),
                     ("digest", None)):
            self.data.setdefault(k, v)

    def save(self):
        # Verdicts, findings and the outstanding digest change together or not at all.
        fd, tmp = tempfile.mkstemp(dir=self.dir)
        with os.fdopen(fd, "w") as f:
            json.dump(self.data, f, indent=1, sort_keys=True)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, self.path)

    def add(self, line):
        self.data["queue"].append(clean(line, 200))

    def log(self, msg):
        # Raw stderr from git, gh and warden stays in this local log; the digest carries fixed categories only.
        with open(os.path.join(self.dir, "local.log"), "a") as f:
            f.write("%s %s\n" % (iso(now()), msg))


def policy(a, clock):
    """The fingerprint of what judges: the warden commit and each repository's config. Refuse on any mismatch."""
    want = {}
    for line in open(a.manifest):
        if line.strip():
            digest, name = line.split(None, 1)
            want[name.strip()] = digest
    pinned = {}
    for repo in a.repos:
        name, path = "configs/%s.json" % repo, os.path.join(a.configs, repo + ".json")
        if name not in want or not os.path.exists(path):
            raise RuntimeError("no reviewed config for %s" % repo)
        got = hashlib.sha256(open(path, "rb").read()).hexdigest()
        if got != want[name]:
            raise RuntimeError("config for %s does not match the manifest" % repo)
        pinned[repo] = got
    head = run(["git", "-C", a.warden, "rev-parse", "HEAD"], clock.left(30)).strip()
    # Untracked and ignored files count too: an extra module or .pyc in the checkout could be imported as warden.
    extra = run(["git", "-C", a.warden, "status", "--porcelain", "--untracked-files=all", "--ignored"], clock.left(30)).strip()
    if head != a.warden_rev or extra:
        raise RuntimeError("warden checkout is %s%s, reviewed is %s" % (head[:12], " plus changes" if extra else "", a.warden_rev[:12]))
    return hashlib.sha256(json.dumps({"warden": a.warden_rev, "configs": pinned}, sort_keys=True).encode()).hexdigest()


def mirror_for(a, repo, clock):
    path = os.path.join(a.cache, repo + ".git")
    if not os.path.isdir(path):
        run(["git", "-c", "credential.helper=!gh auth git-credential", "clone", "-q", "--bare", "--filter=blob:none",
             "https://github.com/%s/%s.git" % (a.owner, repo), path], clock.left(cap=10 ** 9))
        run(["git", "-C", path, "config", "credential.helper", "!gh auth git-credential"], clock.left(30))
    return path


def search_page(a, repo, lo, hi, page, clock):
    """One page of pull requests updated in [lo, hi], oldest first: (number, updated_at) pairs, the total, and
    whether GitHub says the results are incomplete. Search returns at most 1,000 results in all."""
    q = "repo:%s/%s is:pr updated:%s..%s" % (a.owner, repo, iso(lo), iso(hi))
    out = json.loads(run(["gh", "api", "-X", "GET", "search/issues", "-f", "q=" + q, "-f", "sort=updated", "-f", "order=asc",
                          "-f", "per_page=%d" % PER_PAGE, "-f", "page=%d" % page], clock.left(60)))
    return [(i["number"], i["updated_at"]) for i in out["items"]], out.get("total_count", 0), out.get("incomplete_results", False)


def detail(a, repo, n, clock):
    return json.loads(run(["gh", "api", "repos/%s/%s/pulls/%d" % (a.owner, repo, n)], clock.left(60)))


def judge(a, repo, mirror, pr, clock):
    n, base, head = pr["number"], pr["base"]["sha"], pr["head"]["sha"]
    try:
        run(["git", "-C", mirror, "fetch", "-q", "origin", base, "+refs/pull/%d/head:refs/pull/%d/head" % (n, n)], clock.left())
    except Exception as e:
        raise LookupError("fetch-failed", str(e))
    if run(["git", "-C", mirror, "rev-parse", "refs/pull/%d/head" % n], clock.left(30)).strip() != head:
        raise LookupError("head-moved", "")
    # cwd is warden's own reviewed checkout, so `-m warden` loads it.
    cmd = [sys.executable, "-m", "warden", "gate", "--git", mirror, base, head, "--expect-files", str(pr["changed_files"]),
           "--config", os.path.join(a.configs, repo + ".json"), "--json"]
    if clock.left() <= 1:
        raise TimeoutError("no time left in this run")
    # No .pyc files: the checkout must stay byte-for-byte the reviewed commit, untracked files included.
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
    r = subprocess.run(cmd, capture_output=True, text=True, cwd=a.warden, timeout=clock.left(), env=env)
    if r.returncode == 3:
        raise LookupError("unreadable-diff", r.stderr.strip()[:400])
    if r.returncode:
        raise LookupError("detector-error", r.stderr.strip()[:400])
    return json.loads(r.stdout)["findings"]


def fail(st, repo, n, category, detail):
    """Count a failure against the pull request, not the head, so it is retried even when nothing new lists it."""
    key = "%s#%d" % (repo, n)
    st.log("%s %s: %s" % (key, category, detail))
    r = st.data["retry"].get(key, {"tries": 0})
    r["tries"] += 1
    r["category"] = category
    r["next_at"] = iso(now() + datetime.timedelta(hours=min(24, 2 ** r["tries"])))
    st.data["retry"][key] = r
    if r["tries"] == MAX_TRIES:
        st.add("ERROR %s %s#%d: unresolved after %d tries, still retrying" % (category, repo, n, MAX_TRIES))


def freeze(st):
    """Fix the next digest: exact text and id, kept until acked, whatever is queued after it."""
    if st.data["digest"] or not st.data["queue"]:
        return
    lines, total = [], 0
    header = "warden shadow digest %s: %d item%s%s"
    for line in st.data["queue"]:
        # Reserve room for the header (at most 80 characters) so the whole post stays inside the bounds.
        if len(lines) + 1 >= DIGEST_LINES or total + len(line) + 1 + 80 > DIGEST_CHARS:
            break
        lines.append(line)
        total += len(line) + 1
    did = hashlib.sha256(("\n".join(lines) + iso(now())).encode()).hexdigest()[:16]
    rest = len(st.data["queue"]) - len(lines)
    text = header % (did, len(lines), "" if len(lines) == 1 else "s", "; %d more next time" % rest if rest else "")
    st.data["digest"] = {"id": did, "count": len(lines), "text": text + "\n" + "\n".join(lines)}


def show(a, st=None):
    st = st or State(a)
    if not quiet():
        freeze(st)
    st.save()  # queued errors are kept even when quiet hours hold the digest back
    if st.data["digest"] and not quiet():
        print(st.data["digest"]["text"])
    return 0


def cmd_seed(a):
    clock, st = Clock(a.budget), State(a)
    since = a.since and (a.since + "T00:00:00Z" if len(a.since) == 10 else a.since)  # a bare date means its midnight UTC
    start = datetime.datetime.strptime(since, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=datetime.timezone.utc) if since else now()
    for repo in a.repos:
        mirror_for(a, repo, clock)
        st.data["watermark"].setdefault(repo, iso(start))
    st.save()
    return 0


def process(a, st, repo, n, mirror, pol, clock):
    """Judge pull request n as it is now. False means stop this run: out of time or into quiet hours."""
    if clock.out() or quiet():
        return False
    try:
        pr = detail(a, repo, n, clock)
    except TimeoutError:
        return False
    except Exception as e:
        fail(st, repo, n, "detail-failed", e)
        return True
    key = "%s#%d@%s@%s@%s" % (repo, n, pr["head"]["sha"], pr["base"]["sha"], pol[:16])
    if key in st.data["seen"]:
        st.data["retry"].pop("%s#%d" % (repo, n), None)
        return True
    if clock.out() or quiet():
        return False
    try:
        found = judge(a, repo, mirror, pr, clock)
    except TimeoutError:
        return False
    except LookupError as e:
        fail(st, repo, n, e.args[0], e.args[1] if len(e.args) > 1 else "")
        return True
    except Exception as e:
        fail(st, repo, n, "detector-error", e)
        return True
    worst = "red" if any(f["level"] == "red" for f in found) else "read" if any(f["level"] == "read" for f in found) else "clean"
    st.data["seen"][key] = {"level": worst, "codes": sorted({f["code"] for f in found}), "at": iso(now())}
    st.data["retry"].pop("%s#%d" % (repo, n), None)
    for f in found:
        if f["level"] in ("red", "read"):
            st.add("%s %s#%d %s %s %s" % (f["level"].upper(), repo, n, pr["head"]["sha"][:7], f["code"], clean(f["path"])))
    return True


def parse(t):
    return datetime.datetime.strptime(t, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=datetime.timezone.utc)


def listing(a, repo, lo, hi, clock, first=None):
    """Every pull request updated in [lo, hi] as {number: updated_at}, and whether that list is whole: GitHub
    called every page complete, every page reported the same total, and the distinct pull requests number
    exactly that total. Rows are counted by pull request, not by row, because two ties that swap places
    between pages show one twice and the other never."""
    items, totals, incomplete, page = {}, set(), False, 0
    while page < MAX_PAGE:
        page += 1
        rows, total, inc = first if page == 1 and first else search_page(a, repo, lo, hi, page, clock)
        totals.add(total)
        incomplete = incomplete or inc
        for n, updated in rows:
            items[n] = max(updated, items.get(n, updated))
        if not rows or page * PER_PAGE >= total:
            break
    whole = not incomplete and len(totals) == 1 and len(items) == totals.pop()
    return items, whole


def judge_all(a, st, repo, mirror, pol, clock, done, items):
    """Judge each listed pull request not yet judged at that update. False: stop the run."""
    processed = st.data["processed"].setdefault(repo, {})
    for n, updated in sorted(items.items(), key=lambda i: (i[1], i[0])):
        if processed.get(str(n)) == updated or n in done:
            continue
        if not st.data["retry"].get("%s#%d" % (repo, n)):  # a waiting retry brings it back when due
            done.add(n)
            if not process(a, st, repo, n, mirror, pol, clock):
                return False
        processed[str(n)] = updated
        st.save()  # verdict, finding and progress together
    return True


def warn(st, flag, line, whole):
    """One digest line when a list first comes back partial; the flag clears once one comes back whole."""
    if whole:
        st.data["flags"].pop(flag, None)
    elif not st.data["flags"].get(flag):
        st.add(line)
        st.data["flags"][flag] = True


def reconcile(a, st, repo, mirror, pol, clock, done):
    """Once a run: look back over the OVERLAP before the watermark for pull requests the search index listed
    late, and again over every earlier look-back that came back partial, each the exact same span, until it
    comes back whole. Never moves the watermark. False: search failed. None: stop the run."""
    wm = parse(st.data["watermark"][repo])
    spans = []
    for span in st.data["lookback"].get(repo, []) + [[iso(wm - OVERLAP), iso(wm)]]:
        if span not in spans:
            spans.append(span)
    owed, result = [], True
    for i, (lo, hi) in enumerate(spans):
        try:
            items, whole = listing(a, repo, parse(lo), parse(hi), clock)
        except TimeoutError:
            owed, result = owed + spans[i:], None
            break
        except Exception as e:
            st.log("%s look-back search: %s" % (repo, e))
            st.add("ERROR list-failed %s" % repo)
            owed, result = owed + spans[i:], False
            break
        if not judge_all(a, st, repo, mirror, pol, clock, done, items):
            owed, result = owed + spans[i:], None
            break
        if not whole:
            owed.append([lo, hi])
    # A backstop: a search that stays partial for a day stops costing searches, and says so.
    for lo, hi in owed[:-LOOKBACK_KEEP] if len(owed) > LOOKBACK_KEEP else []:
        st.add("ERROR look-back-dropped %s %s..%s: never came back whole" % (repo, lo, hi))
    owed = owed[-LOOKBACK_KEEP:]
    if owed:
        st.data["lookback"][repo] = owed
    else:
        st.data["lookback"].pop(repo, None)
    if result is True:  # a stopped run settles nothing about the spans it did not reach
        warn(st, repo + ":overlap-incomplete", "ERROR search-incomplete %s: a look-back list was partial; it is retried" % repo,
             not owed)
    st.save()
    return result


def scan(a, st, repo, mirror, pol, clock, done, cutoff):
    """Judge one window of updates after the watermark, up to `cutoff`, which is fixed for the whole run so
    the end does not chase the clock. True: the window is done and the watermark moved, so look again.
    False: caught up, or search failed. None: stop the run (time or quiet hours).

    The window starts one second after the watermark (everything up to it is done) and halves until one
    search page holds it, down to a single second; only more than a page inside one second is paged. The
    watermark moves to the window's end only once every pull request in it is done and the list is whole."""
    # Whole seconds throughout: search and the watermark both work to the second.
    lo = parse(st.data["watermark"][repo]) + datetime.timedelta(seconds=1)
    hi = cutoff
    if hi < lo:
        return False
    try:
        while True:
            first = search_page(a, repo, lo, hi, 1, clock)
            if first[1] <= PER_PAGE or hi <= lo:
                break
            hi = lo + datetime.timedelta(seconds=int((hi - lo).total_seconds()) // 2)
        items, whole = listing(a, repo, lo, hi, clock, first)
    except TimeoutError:
        return None
    except Exception as e:
        st.log("%s search: %s" % (repo, e))
        st.add("ERROR list-failed %s" % repo)
        return False
    warn(st, repo + ":incomplete", "ERROR search-incomplete %s: GitHub returned a partial list; the watermark waits" % repo, whole)
    if not judge_all(a, st, repo, mirror, pol, clock, done, items):
        return None
    if not whole:
        st.save()
        return False
    st.data["watermark"][repo] = iso(hi)
    keep = min([iso(hi - OVERLAP)] + [lo for lo, _ in st.data["lookback"].get(repo, [])])
    st.data["processed"][repo] = {k: v for k, v in st.data["processed"][repo].items() if v >= keep}
    st.save()
    return True


def cmd_run(a):
    if quiet():
        return 0
    clock, st = Clock(a.budget), State(a)
    cutoff = (now() - LAG).replace(microsecond=0)  # one end for every repository and window this run
    try:
        pol = policy(a, clock)
    except Exception as e:
        st.log("policy: %s" % e)
        st.add("ERROR policy-mismatch: nothing judged until the reviewed configs and warden commit are in place")
        show(a, st)
        return 2
    size = sum(os.path.getsize(os.path.join(d, f)) for d, _, fs in os.walk(a.cache) for f in fs) if os.path.isdir(a.cache) else 0
    if size > CACHE_LIMIT:
        st.add("ERROR cache-too-large: %d MiB in the mirror cache; nothing judged" % (size >> 20))
        show(a, st)
        return 2
    for repo in a.repos:
        if repo not in st.data["watermark"]:
            st.add("ERROR not-seeded %s: run seed first; nothing judged there" % repo)
            continue
        if clock.out() or quiet():
            break
        try:
            mirror = mirror_for(a, repo, clock)
        except Exception as e:
            st.log("%s mirror: %s" % (repo, e))
            st.add("ERROR mirror-failed %s" % repo)
            continue
        done, stop = set(), False  # each pull request is attempted at most once a run
        # Retries due now, before and whatever discovery does.
        for key, r in sorted(st.data["retry"].items()):
            if key.startswith(repo + "#") and r["next_at"] <= iso(now()):
                n = int(key.split("#")[1])
                done.add(n)
                if not process(a, st, repo, n, mirror, pol, clock):
                    stop = True
                    break
                st.save()
        if stop:
            break
        # Then the look-back once, and what changed since the watermark, one window at a time, until caught up
        # or out of time. Every window moves the watermark at least a second; the cap is a backstop.
        more = reconcile(a, st, repo, mirror, pol, clock, done)
        for _ in range(200):
            if more is None:
                stop = True
            if stop or not more:
                break
            more = scan(a, st, repo, mirror, pol, clock, done, cutoff)
        else:
            st.log("%s: 200 windows this run; the rest waits for the next" % repo)
        if stop:
            break
    return show(a, st)


def cmd_ack(a):
    st = State(a)
    d = st.data["digest"]
    if not d or d["id"] != a.digest_id:
        sys.stderr.write("no outstanding digest %s; nothing dropped\n" % clean(a.digest_id, 40))
        return 1
    with open(os.path.join(a.state_dir, "delivered.log"), "a") as f:
        f.write("%s digest %s post %s items %d\n" % (iso(now()), d["id"], clean(a.post_id, 80), d["count"]))
    st.data["queue"], st.data["digest"] = st.data["queue"][d["count"]:], None
    st.save()
    return 0


def main():
    p = argparse.ArgumentParser(description="Report-only warden gate over new pull request heads, outside the repos.")
    p.add_argument("--warden", required=True, help="rattle-warden checkout at the reviewed commit, used for nothing else")
    p.add_argument("--warden-rev", required=True, help="the reviewed commit, full sha")
    p.add_argument("--configs", required=True, help="folder of <repo>.json gate configs")
    p.add_argument("--manifest", required=True, help="SHA256SUMS listing configs/<repo>.json")
    p.add_argument("--state-dir", required=True)
    p.add_argument("--cache", required=True, help="folder of bare mirrors")
    p.add_argument("--owner", required=True, help="GitHub user or organization that owns the repositories")
    p.add_argument("--repos", required=True, help="comma-separated repository names, like app,api")
    p.add_argument("--budget", type=int, default=240, help="seconds a run may spend, all calls included (default 240)")
    sub = p.add_subparsers(dest="cmd", required=True)
    seed = sub.add_parser("seed")
    seed.add_argument("--since", help="UTC time like 2026-12-21T12:00:00Z, or a date like 2026-12-21 (default: now)")
    sub.add_parser("run")
    sub.add_parser("show")
    ack = sub.add_parser("ack")
    ack.add_argument("digest_id")
    ack.add_argument("post_id")
    a = p.parse_args()
    a.repos = [r for r in a.repos.split(",") if r]
    for k in ("warden", "configs", "manifest", "state_dir", "cache"):
        setattr(a, k, os.path.abspath(getattr(a, k)))
    os.makedirs(a.state_dir, exist_ok=True)
    os.makedirs(a.cache, exist_ok=True)
    lock = open(os.path.join(a.state_dir, "lock"), "w")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        sys.stderr.write("another run holds the lock\n")
        return BUSY
    return {"seed": cmd_seed, "run": cmd_run, "show": show, "ack": cmd_ack}[a.cmd](a)


if __name__ == "__main__":
    sys.exit(main())
