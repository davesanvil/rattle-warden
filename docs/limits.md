# Limits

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
