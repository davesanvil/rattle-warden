# Security

rattle-warden is a review aid: a report that is clean when it shouldn't be, an Action that runs code from
the change it reviews, or output that a change can forge are all security bugs here.

## Reporting

Please report privately through GitHub's private vulnerability reporting: the **Security** tab of this
repository, then **Report a vulnerability**. Don't open a public issue or pull request for it. Include the
commit you tested, the command or workflow, and the smallest change that shows the problem.

## Scope

- `warden diff` / `surface`: a change that weakens a Rattle crate's promise and is reported as clean or
  below its real level.
- `warden gate`: a change that weakens a repository's checks and is reported as clean.
- `warden verdict`: a label above `no-verdict` for a build in which no proof ran.
- `action.yml`: anything in the reviewed change that runs, or that changes the step's result or summary.

`verdict` builds the change, and building runs its code by design; run it only in a sandbox (see the warning in the README).
Rattle's own threat model (its front end, AnTT, the build and caches) is upstream's.
