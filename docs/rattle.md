# Reviewing Rattle changes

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

## Commands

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

## What `diff` checks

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
| Spec changes | rejects any | no | per clause kind, as in [What it checks](#what-diff-checks); the rest are READ for a person |
| Tells you what *not* to read | no | no | yes, where a rule is known to prove it on build |
| Labels the build | no | partly | seven labels, from a build it runs and the rule |

Rattle's design makes the last two possible: proofs can't contain holes or declare axioms, so the whole
trust surface is the contracts, specs and build rules. We found no equivalent for Rattle when we wrote this (December 2026).

## Building the Rattle toolchain

`toolchain/rattle-toolchain.sh` bootstraps Rattle in a throwaway container, as upstream advises:
`preflight`, `image`, `bootstrap`, then `shell`. Upstream needs x86-64 with AVX2 and 32 GiB, and quotes
4 to 6 hours on 12 cores; expect longer on fewer. Set `RATTLE_REF` to a commit SHA for a reproducible,
verified checkout; tool versions float to the newest and are recorded in `versions.txt`.
