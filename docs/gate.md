# `warden gate`, for tests, CI and rule files

Proofs are one kind of contract. Most repositories have others: tests and their asserts, skip markers,
the CI steps that run them, coverage and warning thresholds, and files a team treats as rules. An agent
that can't make a check pass can weaken the check, and the build still goes green. `warden gate` reads a
pull request's diff and sorts those changes into RED (a passing check would mean less), READ (what gets checked
changed) and SKIP (nothing to review). It is lexical and reads Python,
JavaScript/TypeScript and GitHub Actions. Tests in other languages are not read, so a clean result says nothing about them.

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

Tuned on 408 real pull requests, 319 of them written by coding agents (detector as of this
README): 5 RED, each a real removal of tests, asserts or a CI step with a stated reason a reviewer
should confirm; about a third READ; the rest clean; well under a second each. Input it can't read
(garbled, a hunk cut short, a file header with no content, or fewer files than `--expect-files N`)
exits 3 instead of reporting clean.

## Shadow mode, outside the repositories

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
