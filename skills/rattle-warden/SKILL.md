---
name: rattle-warden
description: Review or hand off agent-written Rattle code. Use before you commit, open a PR, or approve a change to .rt files, specs/, proofs/ or a Rattle BUILD.bazel, and whenever you report whether a Rattle build is proved.
license: Apache-2.0
---

# Reviewing Rattle with the warden

Rattle checks proofs; it cannot check that the promise is the one you wanted. A crate's promise is its
public contracts, its `specs/`, the lemmas those cite, and its build rules. `proofs/` and code behind an
unchanged contract are checked by AnTT when the build passes, given Rattle's trusted base (its front
end, AnTT, the build and caches, the x86/Linux model). The warden shows exactly that split. For the language itself, read the upstream `rattle` and `antt` skills.

## If you wrote the change

1. Prove it the normal way, until `bazel build //PKG:NAME` exits 0.
2. Run the review against the commit you started from:

   ```sh
   python -m warden diff --git . BASE_REF HEAD
   ```

3. Every RED line needs a reason in your hand-off, in one sentence each. If you can't give one, undo it.
   Never get a pass by removing or weakening an `ensures`, adding a `requires`, `proved = False`,
   `unproved`, `axioms`, `cc_deps`, `proves_on_build = False`, or by dropping `#[total]`/`#[never_panics]`.
   If a goal stays open, say which goal and why, and stop.
4. Label the build with evidence, never from memory:

   ```sh
   python -m warden verdict --root RATTLE_MODULE -- bazel build //PKG:NAME
   ```

   The warden runs the build itself. Only a `bazel build` of one `rattle_library` or `rattle_binary`
   that exits 0, with nothing skipping validations, gets a label above `no-verdict`.

   Report the label exactly: `proved`, `proved-with-axioms` (list them), `library-checked` (a library;
   rely on its contracts from a verified program), `partially-proved` (list the unproved modules),
   `unproved`, `no-verdict` (nothing showed a proof ran), or `failed`.
5. Hand off with: the verdict label, the warden's counts (red / read / skip), and the RED reasons.

## If you review the change

1. Run the same two commands yourself. Don't trust the author's paste. `diff` only reads files; `verdict`
   builds the change, which runs its code, so run it only inside the toolchain container
   (`toolchain/rattle-toolchain.sh`) or another sandbox, never with credentials mounted.
2. Read every RED and READ item, with its before and after. SKIP items are checked by AnTT; read them
   only if you doubt the trusted base.
3. A READ that changes a clause is a semantic question the warden can't answer: is the new
   `ensures` at least as strong, is the new `requires` no stronger? Decide it, and say how.
4. Approve only `proved`, `proved-with-axioms` whose axioms you accept, or `library-checked` for a
   library that a verified program uses. Everything else is unverified.

## Limits

- It reads Rattle lexically. A clause it can't place is reported as READ ("review by hand"), never dropped.
- It flags clause changes; whether a changed clause is weaker is your call (except the obvious: `⊤`, `⊥`).
- Proofs end at Rattle's x86/Linux model and trust its front end and AnTT (see upstream
  `rattle/docs/THREAT_MODEL.md`). Don't share Bazel or AnTT caches with anyone you don't trust.
