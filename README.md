<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/banner-dark.svg">
  <img src="assets/banner-light.svg" width="100%" alt="rattle-warden. The build is green. Does green still mean what it did?">
</picture>

[![CI](https://github.com/davesanvil/rattle-warden/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/davesanvil/rattle-warden/actions/workflows/ci.yml)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-DC9E01)](pyproject.toml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-DC9E01)](LICENSE)

A coding agent that can't make a check pass can weaken the check instead. `warden` reads the change and points
to the lines that make a passing build mean less, so you know where to look first.

- **Python, JavaScript, TypeScript and GitHub Actions:** `warden gate` finds weakened tests, CI steps, thresholds and rule files.
- **[Rattle](https://github.com/anthropics/rattle) code:** `warden diff` finds weakened contracts, specs and proof settings.

It is pure Python with no dependencies, and neither command runs any of the code it reviews.

## See it work

In this example, an agent skipped a failing test, dropped an assert, lowered the coverage bar and added `|| true`
to CI. The build went green. `warden gate` prints:

> **4 red, 1 to read, 0 to skip, across 3 changed files.**
>
> **RED: a passing check would mean less**
>
> - `.github/workflows/ci.yml` a failing check no longer fails the job: - run: python -m pytest --cov --cov-fail-under=60 || true
> - `.github/workflows/ci.yml` cov-fail-under weaker: 90 -&gt; 60
> - `tests/test_cart.py` 1 assertion removed, net across the change
> - `tests/test_cart.py` 1 test skipped or marked xfail with no condition
>
> **READ: what gets checked changed**
>
> - `.github/workflows/ci.yml` a check command changed: - run: python -m pytest --cov --cov-fail-under=90

## Quick start

```sh
pip install git+https://github.com/davesanvil/rattle-warden

warden gate --git . origin/main HEAD    # tests, CI and rule files
warden diff --git . origin/main HEAD    # a Rattle crate
```

`gate` only reports unless you add `--fail-on red`. `diff` exits 0 when clean, 1 when there is something to
read and 2 on red.

As steps in a GitHub Actions job:

```yaml
- uses: actions/checkout@<commit-sha>
  with: { fetch-depth: 0, persist-credentials: false }
- uses: davesanvil/rattle-warden@<commit-sha>
  with: { command: gate, fail-on: red }
```

A pull request can edit its own workflow, so [enforce the check](docs/ci.md) if it has to hold.

## How much is left to read

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/corpus-dark.svg">
  <img src="assets/corpus-light.svg" width="100%" alt="Of 408 real pull requests, 5 were red, 143 had something to read and 260 were clean.">
</picture>

These are the 408 real pull requests `gate` was tuned on, 319 of them from coding agents, so this shows how
noisy it is and is not an independent score. All 5 reds were real removals of tests, asserts or a CI step.

## Commands

| Command | What it answers | Runs the change's code |
|---|---|---|
| `warden gate` | Did this change weaken the tests, CI or rules? | No |
| `warden diff` | Did this change weaken what the Rattle proofs promise? | No |
| `warden surface` | What must a first review of this Rattle crate read? | No |
| `warden verdict` | What did this Rattle build actually prove? | **Yes** |

> [!WARNING]
> `verdict` builds the change, and a build runs the change's own code. On someone else's change, run it only
> in a sandbox, never with credentials mounted.

## Limits

Warden is a review aid against casual or accidental weakening. It is not a security boundary against an author
who studies its rules, so keep a person on what it passes. It reads text, not meaning: it won't see the code
under test mocked out, a check moved to a job that nothing requires, or tests in other languages. [All known limits](docs/limits.md).

## Read more

- [`warden gate`](docs/gate.md): every rule, `.warden.json`, and watching repositories from outside
- [Rattle](docs/rattle.md): every rule, build verdicts, the toolchain, and how it compares with Verus and Lean checkers
- [GitHub Actions](docs/ci.md): pull requests, pushes and enforcement
- [Agent skill](skills/rattle-warden/SKILL.md): the hand-off and review loop for coding agents
- [Contributing](CONTRIBUTING.md) and [reporting a security problem](SECURITY.md)

## License

[Apache-2.0](LICENSE). This is an independent project, not made or endorsed by Anthropic. See [NOTICE](NOTICE).
