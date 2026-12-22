# Running the warden in GitHub Actions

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
