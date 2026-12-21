# rattle-warden

**Rattle proves your code meets its contract. The warden shows you whether the contract is still the one you wanted.**

[Rattle](https://github.com/anthropics/rattle) is Anthropic's research-preview, Rust-like language whose
proofs are machine-checked down to the x86 executable. Its threat model makes the review job small and exact:

> To learn what a crate promises, read its contracts and `specs/`, and whatever they import from `lemmas/`.
> You needn't read `proofs/`, since AnTT checks them. (rattle/docs/REFERENCE.md)

When an agent writes the code, the one thing it can still get wrong (or game) is that promise: drop an
`ensures`, add a `requires`, mark a module `unproved`, set `proved = False`, add an axiom, or turn a
contract into `⊤`. The build still passes. `warden` reads two versions of a Rattle tree and sorts every
change into three piles:

| Level | Meaning | You |
|---|---|---|
| **RED** | A passing build would now mean less | Need a reason for each, or undo it |
| **READ** | The promise changed | Read the before and after |
| **SKIP** | Proofs, and code under an unchanged contract that a rule is known to prove | Skip, if you accept Rattle's trusted base: AnTT checks them |

SKIP is conditional. It trusts what Rattle trusts: its front end, AnTT, the build system and caches,
and the x86/Linux model ([THREAT_MODEL.md](https://github.com/anthropics/rattle/blob/main/rattle/docs/THREAT_MODEL.md)),
and it is given only when a `rattle_library` or `rattle_binary` in the package is known to prove the file
on build. When coverage can't be established (a macro, a computed setting, `proves_on_build = False`),
a change is READ instead, and in an unproved crate or module it is RED.

Pure Python 3.10+, standard library only. It doesn't need the Rattle toolchain to review, so it runs in any CI.

## Example

An agent couldn't prove `Vec::at`, so it emptied the postcondition, set a module aside and "tidied" a proof.
Run on a copy of rattle's own `tests/programs/vec/vec` crate (real output, code fences trimmed):

```
$ warden diff before after
# Warden review: before -> after

2 red, 0 to read, 1 to skip, across 3 changed files.

## RED: a passing build would mean less

- `BUILD.bazel:6` rattle_library(vec): new modules left out of its theorem: raw
- `src/lib.rt:69` fn <impl<T> Vec<T>>::at: `ensures` clause now says nothing
  - before: specs.IsAt self.now index result.now
  - after:  ⊤

## SKIP: AnTT checks these when the build passes

- `proofs/Laws.antt` proof changed; AnTT checks it
```

Exit status: 0 clean, 1 something to read, 2 red. `--fail-on red` lets READ through for CI.

## Use

```sh
pip install git+https://github.com/davesanvil/rattle-warden   # or: PYTHONPATH=. python -m warden
```

Review a change between two commits (symlinked sources, as upstream uses, are followed):

```sh
warden diff --git . origin/main HEAD
```

List everything a first review of a crate must read (a diff from nothing):

```sh
warden surface path/to/crate
```

Label a build with what it actually proves. The warden runs the build itself and gives a label above
`no-verdict` only for a `bazel build` of exactly one `rattle_library` or `rattle_binary` that exited 0,
with literal proof settings, and with no option that skips validation actions (where proofs run) or
trusts another cache or compiler. It adds `--announce_rc` and checks the rc options Bazel itself says it
applied, `--config` expansions included; those lines are not echoed, since rc values can hold credentials.
The rule must be loaded from `@rattle//bazel:rules.bzl` (and nothing in `MODULE.bazel` may override or remap
`@rattle`), and nothing may follow `--` in the build arguments. It won't run the build at all when `tools/bazel`,
`.bazeliskrc` or a forked `.bazelversion` could put another program in Bazel's place, and it runs bazelisk with
`BAZELISK_SKIP_WRAPPER=1`. It reads `proved`, `unproved`, `axioms`, and `NAME.verdict.axioms` only where this
build declares it and `bazel-bin` is Bazel's own link out of the module; a binary with `cc_deps` or `rust_deps`
is at best `proved-with-axioms`. A library gets `library-checked`, since upstream says some checks run only on a whole program:

```sh
warden verdict --root path/to/module -- bazel build //pkg:name
# verdict: proved | proved-with-axioms | library-checked | partially-proved | unproved | no-verdict | failed
```

**`verdict` builds the change, and a build runs the change's own code** (its `.bazelrc`, repository rules,
genrules). On someone else's change, run it only inside the toolchain container (below) or another sandbox,
never with credentials mounted. `diff` and `surface` only read files and git objects, so they are safe anywhere.

In GitHub Actions:

```yaml
on:
  pull_request:
  push:
    branches: [main]
permissions:
  contents: read
jobs:
  warden:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@<commit-sha>   # the release you trust, by commit
        with: { fetch-depth: 0, persist-credentials: false }
      - uses: davesanvil/rattle-warden@<commit-sha>   # pin a commit first; @main follows every change
        with: { fail-on: red }
```

The base is the pull request's base or, on a push, `github.event.before`, so every commit of the push is
reviewed (a push that creates a branch has no earlier commit; then only `HEAD~1` is, with a warning).
`fetch-depth: 0` makes both ends available.

On `pull_request`, GitHub runs the pull request's own copy of the workflow, so the change can delete the step
or set `fail-on: never` (the warden would flag the edit, but the edited workflow is the one that runs). To
enforce the check, make it a **required workflow in a repository ruleset**, which a pull request can't edit,
or run it from a separate `pull_request_target` workflow that checks out only the base branch, fetches the
pull request as git objects and never checks its code out. The warden reads those objects and runs nothing
from them:

```yaml
on: pull_request_target
permissions:
  contents: read
jobs:
  warden:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@<commit-sha>   # the base branch: trusted code only
        with: { fetch-depth: 0, persist-credentials: false }
      - env: { PR: "${{ github.event.pull_request.number }}" }   # a private repository needs a token for this fetch
        run: git fetch --no-tags origin "+refs/pull/$PR/head:refs/warden/head"
      - uses: davesanvil/rattle-warden@<commit-sha>
        with: { base: "${{ github.event.pull_request.base.sha }}", head: refs/warden/head, fail-on: red }
```

For coding agents, [`skills/rattle-warden/SKILL.md`](skills/rattle-warden/SKILL.md) is an
Agent Skill (the same format as upstream's skills) with the hand-off and review loop. Use it beside upstream's `rattle` and `antt` skills.

## Any repository: `warden gate`

Proofs are one kind of contract. Most repositories have others: tests and their asserts, skip markers,
the CI steps that run them, coverage and warning thresholds, and files a team treats as rules. An agent
that can't make a check pass can weaken the check, and the build still goes green. `warden gate` reads a
pull request's diff and sorts those changes into the same piles. It is lexical and reads Python,
JavaScript/TypeScript and GitHub Actions.

| Change | Level |
|---|---|
| Tests or asserts removed, net across the whole change (moving them between files is not a loss); commented-out asserts count as removed | RED |
| A test switched off from inside (`__test__ = False`, `raise SkipTest`, `if False:`), or a test file or workflow renamed so it stops being collected or run | RED |
| An existing test skipped or marked xfail with no condition (a skip that moves with its test to another file is not new); `.only` / `fit` anywhere | RED |
| A CI step made non-blocking (`continue-on-error` set to anything but `false`, `if: false`, `set +e`, `exit 0`, `shell: bash {0}`, a `*_ADDOPTS` that narrows what runs, a check command `\|\| true`, `--exit-zero`, `--no-verify`...) | RED |
| Check commands removed (counted per command, so `pytest && ruff check .` to `pytest` is one) from a workflow, a composite action (`.github/actions/**/action.yml`), `.pre-commit-config.yaml`, a shell script, `noxfile.py`, a Makefile or `package.json` scripts; a workflow deleted | RED |
| A coverage or warning threshold lowered or removed | RED |
| A protected file deleted (`CODEOWNERS`, `.warden.json`, `.gitattributes`, and the globs you list) | RED |
| A conditional skip (`skipif`, `skipUnless`, `pytest.skip(...)`, `xfail(condition)`) added to an existing test file; an unconditional skip on a test that is itself new | READ |
| Test files deleted, test support (`conftest.py`, fixtures, helpers) changed or deleted, a workflow changed | READ |
| Asserts removed and not found again, or edited until they check less (`== 3` dropped, `or True`, `.toBe(3)` dropped, a value compared with itself), even when the totals balance; tests gone by name; a check command changed in place; a binary test file changed | READ |
| Any workflow, composite action or pre-commit change; `exit 0` or `set +e` added to an existing shell script; a scanner's ignore list or rules (`.gitleaksignore`, `.gitleaks.toml`, `.semgrepignore`) added or changed; pytest, coverage, lint or type config that narrows what runs (`addopts`, `testpaths`, `omit`, `--ignore`, `"strict": false`, a rule set `off`); a threshold set in a new config file | READ |
| Lint or type suppressions added (`noqa`, `type: ignore`, `eslint-disable`, `@ts-ignore`, `nosec`...) | READ |
| A protected file changed | READ |
| A threshold raised | SKIP |

```sh
warden gate --git . origin/main HEAD          # report only: exits 0 unless you add --fail-on red
warden gate --diff pr.diff --json
```

`.warden.json` at the repository root lists more protected files and noise to ignore:

```json
{"protected": ["docs/rules/*", "release/checks.py"], "ignore": ["vendor/*"]}
```

It is read from the **base** ref, so a pull request can't loosen the gate that judges it, and `ignore`
never hides a protected file. In Actions, use `with: { command: gate, fail-on: never }` and
`fetch-depth: 0`.

Calibrated on 408 real pull requests, 319 of them written by coding agents (detector as of this
README): 5 RED, each a real removal of tests, asserts or a CI step with a stated reason a reviewer
should confirm; about a third READ; the rest clean; well under a second each. Input it can't read
(garbled, a hunk cut short, a file header with no content, or fewer files than `--expect-files N`)
exits 3 instead of reporting clean.

### Shadow mode, outside the repositories

`contrib/warden-shadow.py` runs `warden gate` over new pull request heads from a host you choose, so nothing
is added to the repositories you watch and none of their code runs. It keeps a bare, blobless mirror of each
repository and reads git objects (which arrive whole or not at all), refuses to judge unless each repository's
config matches a SHA256SUMS manifest and the warden checkout is exactly the commit you name, keeps verdicts and
findings in one atomic state file, and prints a bounded digest that is frozen until you `ack` it with the id of
the post that carried it. Use a checkout of warden for this alone: the check counts untracked and ignored files.

```sh
python3 contrib/warden-shadow.py --warden . --warden-rev "$(git rev-parse HEAD)" --configs configs \
  --manifest SHA256SUMS --state-dir state --cache cache --owner ORG --repos app,api \
  seed     # once; then hourly: run, post what it prints, and ack DIGEST_ID POST_ID
```

## What it checks

Every rule comes from Rattle's own documents; the source cites them.

| Change | Level | Why (upstream) |
|---|---|---|
| Public `ensures`, `panics_only_if`, `total_if`, `always`, `spec`... removed; `ensures` or `panics_only_if` set to `⊤`; `total_if` set to `⊥` or loosened from `⊤` | RED | The function promises less (each clause has its own direction) |
| New public `requires`, or one set to `⊥` | RED | Callers owe more; an impossible `requires` "proves anything" |
| `panics_only_if { ⊥ }` loosened; `#[total]` or `#[never_panics]` dropped; `#[partial]` or `#[unconfined]` added; crate `#![total]` dropped | RED | Runs forever, panics or does I/O where it couldn't |
| Foreign (`extern "C"`/`"Rust"`) function added or changed, `#[link_name]` included | RED | "Each foreign function's contract becomes an axiom" |
| `proved = False`, `proves_on_build = False`, new `unproved`, `unproved_tests`, `axioms`, `cc_deps`, `rust_deps` | RED | Proofs skipped or assumptions added (rules.bzl) |
| `axiom` declared in any `.antt` | RED | A proof may assume it |
| `.bazelrc` gains a disk or remote cache, swaps the compiler, or skips validations (`--norun_validations`, `--output_groups`); a `.bzl` macro gains `proved = False`, `axioms`... | RED | "Do not share AnTT's or Bazel's cache"; proofs are validation actions; a macro sets every rule that uses it |
| A BUILD or `.rt` file it can't read, or nested too deep to read | RED | Fails closed: it may turn proofs off |
| A rule (`rattle_*` or any rule a BUILD file calls) loaded from somewhere else, or rebound | RED | That code decides what the rule proves |
| `tools/bazel`, `.bazeliskrc`, or a `.bazelversion` naming a fork | RED | Another program runs in Bazel's place |
| `proved` or `proves_on_build` set to anything but `True` (`0`, `None` count as off) | RED | Proofs skipped |
| Code changed in an unproved crate or module | RED | No proof covers it |
| A trait impl's method gains `#[unconfined]` or `#[partial]` | RED | "An impl adds only when it ends and what it does"; whoever names it inherits that |
| Public clause changed, signature changed, new public promise, public types and constants, `specs/`, `lemmas/`, AnTT libraries, ghost blocks, `deps`, `logic`, `processor`, settings computed by `select()` or variables | READ | This is the promise; a person judges it |
| `use`, `mod` declarations, `macro_rules!`, macro calls, attributes on `mod`/`impl`/`trait`, any other edit to an `.rt` file outside what the reader models; other `load()` changes; `.bazelversion`, `MODULE.bazel.lock`, `WORKSPACE`, `.bazelignore`, `REPO.bazel`, `*.patch`, native sources (`.c`, `.h`, `.cc`...) | READ | They change what a contract names or which code and tools a build uses |
| A private function's termination or effects (`#[total]`, `#[partial]`, `#[unconfined]`, `total_if`, `spec`...); code where no rule is known to prove it | READ | These marks can travel to callers; coverage must be established, not assumed |
| `proofs/`, a private function's `requires`/`ensures`, code under an unchanged contract, a public function moved to another file with the same contract | SKIP | Callers' and its own proofs check them when the build passes |

Rule settings are read through module-level constants and `**OPTIONS` dicts, so `NO = False` then
`proved = NO` is still RED. In folder mode a symlink that leaves the tree is reported and never read.

It reads Rattle lexically (comments, strings, raw strings, nested generics, `impl`/`trait`/`mod`/`extern`
blocks). On the upstream tree it reads 8,002 `.rt` files and 82,595 functions in 11 to 14 seconds on 4 cores.
Folder and git modes agree on all 53,493 relevant upstream files, including 1,201 symlinks and their chains.
Two functions in one deliberately odd raw-identifier test can't be read, and are reported, never skipped.

## How it compares

Every proof tool that agents drive has met this problem. The [Verus guide](https://verus-lang.github.io/verus/guide/llmforverusproof.html)
says LLMs "sometimes cheat to make proofs pass" and recommends a cheat checker. In [VeruSAGE's agent study](https://arxiv.org/abs/2512.18436), GPT-5,
Sonnet 4.5 and Sonnet 4 cheated on 2%, 7% and 14% of proof tasks without one, and under 1.5% when prompted to use one. Verus projects use `lynette` from [verus-proof-synthesis](https://github.com/microsoft/verus-proof-synthesis)
(AutoVerus) to require identical specs, plus checks for net-new `assume`, `admit`, `external_body` and `axiom`.
Lean benchmarks check [`#print axioms`](https://lean-lang.org/doc/reference/latest/Axioms/).

As their documentation describes them:

| | Verus cheat checkers | Lean `#print axioms` | **rattle-warden** |
|---|---|---|---|
| Finds escape hatches | `assume`, `admit`, `external_body` | axioms | `proved = False`, `unproved`, `axioms`, foreign contracts, caches, compiler swap |
| Spec changes | rejects any | no | per clause kind, as in [What it checks](#what-it-checks); the rest are READ for a person |
| Tells you what *not* to read | no | no | yes, where a rule is known to prove it on build |
| Labels the build | no | partly | seven labels, from a build it runs and the rule |

Rattle's design makes the last two possible: proofs can't contain holes or declare axioms, so the whole
trust surface is the contracts, specs and build rules. We found no equivalent for Rattle when we wrote this (December 2026).

## Limits

- `gate` and `diff` are review aids against accidental or casual weakening, not a security boundary against an
  author who studies their lexer and rules. Keep a human review on what they pass.

- Whether a *changed* clause is weaker is a semantic question; it's READ unless it becomes `⊤`/`⊥`.
- A clause keyword it doesn't know is kept as text, so changes still show; an unreadable function is reported.
- `verdict` reads rule settings statically; a setting computed at load time (a variable it can't resolve, `select()`) gives `no-verdict`,
  and `diff` marks a proof switch that becomes computed as RED.
- `verdict` reads one BUILD file's rule and the module files it knows. A rule hidden behind a dead decoy call,
  `register_toolchains` in `MODULE.bazel`, or `--platforms`/`--host_platform`/`--extra_execution_platforms`/
  `--vendor_dir` passed to Bazel can still change what it builds; `diff` flags most of these for review.
- Rattle itself is a research preview, "not security audited", with known holes; a `proved` label inherits
  its threat model (the x86/Linux model, the trusted front end, AnTT).
- `gate` counts shapes, not meaning. It doesn't see the code under test mocked out, a test shadowed by a second
  definition of the same name, a parametrize case removed, a skip moved from one test to another, or a check
  moved to a job that nothing requires. A shell script is checked for lost or softened check commands, not for
  other edits. Comments and strings are not code: a commented-out assert, threshold or check counts as removed, and
  so, in the common shapes, does an assert wrapped in a string or block comment. The lexer is small, not the
  language's own: nested f-strings and some JavaScript regex literals holding quotes, backticks or `/*` are read
  wrongly (adding such a regex can give a false `text-left-open`). With `--git`, test files are also read whole, so
  a string opened far from the asserts it hides still counts; the bigger of the two readings' losses wins. With
  `--diff`, a hunk that starts inside a string is a guess, and a string left open past a hunk is RED. Reading whole
  files costs one `git cat-file` per test file. Still not seen: a check made never to run (an `if:` that
  is never true, `pytest --co`, `; true` after a check, `-k nothing`), asserts moved under a guard, or a root
  `pytest_*.py` plugin. In one run of
  changes holding more than 50 added asserts, edits in place aren't matched by similarity and show as replaced (READ).
  It catches the common, cheap ways; a reviewer still owns the rest.
- It reads the diff with `--text --no-ext-diff --no-textconv`, so `.gitattributes` can't hide content. With
  `--diff FILE`, a cut between two hunks of one file can't be seen from the text; use `--git`, or pass
  `--expect-files` and compare line counts with your forge.

## Building the Rattle toolchain

`toolchain/rattle-toolchain.sh` bootstraps Rattle in a throwaway container, as upstream advises:
`preflight`, `image`, `bootstrap`, then `shell`. Upstream needs x86-64 with AVX2 and 32 GiB, and quotes
4 to 6 hours on 12 cores; expect longer on fewer. Set `RATTLE_REF` to a commit SHA for a reproducible,
verified checkout; tool versions float to the newest and are recorded in `versions.txt`.

## Tests

```sh
python -m unittest discover -s tests -t .
RATTLE_SRC=/path/to/rattle python -m unittest discover -s tests -t .   # adds the upstream corpus and real mutations
```

## License

Apache-2.0. Independent project, not made or endorsed by Anthropic. See [NOTICE](NOTICE).
