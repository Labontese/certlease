---
phase: 03-linux-agent-and-revocation
plan: 13c
subsystem: trust
tags: [ops-key-rotation, key-rotation, builder, audit]
status: in-progress
requires: [03-13b, 03-13r]
provides: [SuccessorOptions.OpsRotate in BuildSuccessor, ops_key_not_newer in audit verify]
affects: [03-13d]
requirements-completed: []
actuals:
  tasks: 2         # O1 and O2 of 10
  commits: 4       # git rev-list --count 845a90a..HEAD with this record: O1 squashed into db14171 (#163), then O2's RED, GREEN and this record
plan_head_before: 845a90a9e765f80e1f82b78dc829196e41b5523d
---

# Phase 03 Plan 13c: the ops-key rotation Summary

The plan runs in ten slices, one pull request each, merged in the order O1 to O10 (see the
plan). 03-13c stays open until O10.

## O1: the builder's ops field

Base: `845a90a9e765f80e1f82b78dc829196e41b5523d` (origin/main, PR #161). Branch
`p03/13c-ops-key-rotation`.

**What changed.** `SuccessorOptions.OpsRotate` (`*KeyEntry`) sets the successor's ops entry
in `BuildSuccessor` to the new key, its algorithm and custody, before `Validate` and the
chain rule run (internal/trust/successor.go). The builder refuses the ops key in force
(`rotatedOpsEntry`, `ErrVersionChain`, "the new ops key is the ops key in force"), because
the chain rule reads an identical entry as unchanged. Every other refusal stays with
`Validate` (a key the successor holds twice) and with 03-13b's chain rule (a key the
previous bundle holds anywhere). No chain rule was added or changed. The doc comments of
`SuccessorOptions`, `LogRotate` and `BuildSuccessor` no longer hand the ops field to a later
plan, and `BuildSuccessor`'s comment states that the generation rule belongs to the signer
and audit. Nothing outside internal/trust changed.

**Tests.** TestBuildSuccessorOpsRotate (internal/trust/successor_test.go), 8 leaves:
- `sets_ops_entry`: an Ed25519 key in custody software, so the algorithm and the custody
  both differ from the golden ops key's (P-256, vtpm). Every other field equals the same
  successor built without the rotation, the caller's entry is not edited, and the output
  passes `VerifySuccessor`.
- `same_as_prev_refused`: the exact entry in force, with the builder's own message.
- `key_of_prev_ca_refused`: `ErrDuplicateKey` from `Validate`.
- `key_of_prev_log_refused`: `ErrDuplicateKey` while the log key stays; with the log key
  rotated away in the same successor, the chain rule's `ErrVersionChain` ("ops key: the new
  key equals a key of the previous bundle"), not `ErrDuplicateKey`.
- `key_not_parsed_refused`: `ErrInvalid`.
- `with_log_rotate_ok`: both entries changed to distinct new keys; verifies as a successor.
- `ops_equal_to_new_log_key_refused`: `Validate` wins with `ErrDuplicateKey`, and the error
  is not `ErrVersionChain`.
- `with_ca_next_ok`: beside a CA next entry, verifies as a successor; the new ops key equal
  to the added CA key is `ErrDuplicateKey`.

TestBuildSuccessorLogRotate, TestOnlineKeyTransitions and TestCATransitions are unedited.
fuzz_test.go is unchanged: `FuzzCATransitions` never calls `BuildSuccessor`, so the
conditional seed does not apply.

**RED** (ac5f8f6; `SuccessorOptions.OpsRotate` declared and unused so the tests compile):
`go test -race -v -run '^(TestBuildSuccessorOpsRotate|TestBuildSuccessorLogRotate|TestOnlineKeyTransitions|TestCATransitions)$' ./internal/trust/`
exited 1, every failure an assertion, no panic and no build failure. All eight
TestBuildSuccessorOpsRotate leaves failed (the ops entry unchanged, or a successor built
where a refusal was wanted). TestBuildSuccessorLogRotate, TestOnlineKeyTransitions and
TestCATransitions passed.

**GREEN** (7b30326, no test changed): the same run exited 0, all eight leaves passing.

**Verify** (the plan's command, 60 s fuzz included, on the committed tree at 7b30326): exit 0.
The fuzz ran 549,922 execs in 60 s with no failure and left no corpus file. All 36 packages
with tests passed under `-race`; the slowest was internal/agent/apply at 862.8 s.

**Mutants** (single lines on 7b30326, never committed; `-race -timeout 5m`; the sha256 of
successor.go, 2f743d0ae8fe5f5f9a812e6468fdf507dc8b86b5e8484d590644a3a06cf848ff, equal
before each mutant and after each restore):
1. The field ignored, `next.OpsKey = entry` → `_ = entry`:
   `--- FAIL: TestBuildSuccessorOpsRotate/sets_ops_entry`.
2. The field applied after `checkSuccessorChain`, `next.OpsKey = entry` →
   `defer func() { next.OpsKey = entry }()` (`Validate` and the chain rule see prev's ops
   key, the caller gets the new one): `--- FAIL: TestBuildSuccessorOpsRotate/key_of_prev_ca_refused`
   (also `key_of_prev_log_refused`, `ops_equal_to_new_log_key_refused`, `with_ca_next_ok`).
   `same_as_prev_refused` passes under it, because the builder's own refusal runs first.
3. The refusal of the ops key in force skipped, `if rotate.Key == prev.OpsKey.Key {` →
   `if false {`: `--- FAIL: TestBuildSuccessorOpsRotate/same_as_prev_refused`.
4. The custody dropped, `return rotate, nil` →
   `return KeyEntry{Key: rotate.Key, Alg: rotate.Alg, Custody: prev.OpsKey.Custody}, nil`:
   `--- FAIL: TestBuildSuccessorOpsRotate/sets_ops_entry` (the entry comparison).
5. The algorithm dropped, `return rotate, nil` →
   `return KeyEntry{Key: rotate.Key, Alg: prev.OpsKey.Alg, Custody: rotate.Custody}, nil`:
   `--- FAIL: TestBuildSuccessorOpsRotate/sets_ops_entry` (`Validate` refuses the P-256
   algorithm for the Ed25519 key).

None survived, so no test was added after GREEN.

**Lint.** golangci-lint v2.14.0 with the repository's configuration, `./...` for linux,
`GOOS=windows` and `GOOS=darwin`: 0 issues each.

**Deviations.**
1. The RED commit adds the `OpsRotate` field declaration to successor.go (no behaviour),
   because TestBuildSuccessorOpsRotate does not compile without it; the GREEN commit wires
   it and changes the comments.
2. Beyond the plan's list: `key_not_parsed_refused`, the chain-rule twin in
   `key_of_prev_log_refused` and the duplicate-key twin in `with_ca_next_ok`.

Changed lines (committed, against the base, before this record): 3 files, 715 insertions,
20 deletions; without the plan file 2 files, 187 insertions, 8 deletions. go.mod and go.sum
are unchanged.

## O2: audit verify across an ops-key change

Base: `db141715f57829283b0e9da739d5280e22da9d8f` (origin/main, PR #163). Branch
`p03/13c-o2-audit-ops-key`.

**What changed.** `installAt` (internal/audit/verify.go) checks an ops-key change as it
checks a log-key change, in its own block after the log rule, so it also runs when the same
bundle changes the log key: the new ops key must be a generation of role ops that a
ca_generation entry before the bundle_install records, with the bundle's algorithm and
custody, above the ops generation in force, else `ops_key_not_newer` (owner decision Q1),
naming the bundle version, both fingerprints and the generations. The anchor keeps the ops
key in force and its generation beside `logKey` and `logGen`. The first bundle's ops key
counts as generation 1 of ops among the logged keys, with or without a ca_init entry, so no
ca_generation entry may name it again and no change can return to it. The two log helpers
became shared ones taking the role: `logChange` is `keyChange` and `addFirstLogKey` is
`addFirstKey`; for role log every message is byte for byte the old one. The doc comments of
`install`, `installAt`, `keyChange`, `addFirstKey` and `Verify` name the ops rule. The
krl_publish, recovery and revoke checks are unchanged: each KRL and import is verified under
the ops key of the bundle in force at its place, and `krl.UnrevocableKeys` already refuses
every logged generation of every role.

**Tests.** TestVerifyOpsKeyRotation (internal/audit/opskey_test.go, new), 18 leaves, its
successors built by `trust.BuildSuccessor` with O1's `OpsRotate` (with `LogRotate` and
`CANext` where a leaf needs them); verify_test.go is unchanged. Accepted:
- `ops_change_verifies`: KRLs and serial revocations on both sides; the last KRL verifies
  under the new ops key and is `krl.ErrSigner` under the first.
- `ops_change_without_ca_init_to_logged_generation_ok`, `two_ops_changes_ok` (generations
  logged one at a time and both up front).
- `ops_and_log_change_in_one_bundle_ok`: with the log change's seal and handover; without
  the seal it is `log_key_change_unsealed`.
- `ops_change_beside_ca_next_ok`, with a refused twin whose ops key is unlogged.
- `recovery_manifest_under_later_ops_generation_ok`, with a refused twin whose import the
  replaced ops key signed (`recovery_import_invalid`).

Refused, each beside a twin that verifies: `ops_change_to_unlogged_key_refused`,
`ops_change_to_earlier_generation_refused` (back to 2 after 3), `ops_change_back_to_generation_1_refused`
(with and without ca_init, each with its reason), `first_ops_key_relogged_without_ca_init_refused`
(refused at the ca_generation entry: "ca_generation 3 of ops is generation 1 of ops"),
`ops_change_alg_or_custody_differs_refused` (custody through Verify; algorithm through a
ca_init entry and through the rule itself), `ops_generation_logged_after_its_bundle_refused`
(`ops_key_not_newer` at the bundle_install, trust bundle v2), `ops_change_to_log_generation_refused`,
`ops_and_log_change_ops_unlogged_refused`, `krl_under_old_ops_key_after_change_refused`,
`krl_under_new_ops_key_before_change_refused`, `revoke_replaced_ops_key_refused` (the
replaced and the current key, with and without ca_init) and
`revoke_prepared_ops_generation_refused` (generation 2, and generation 3 after a change).
`FuzzVerifyExport` gains a seed of an export across an ops change, checked to verify under
the pins. Every existing test of internal/audit is unedited.

**RED** (85e66e9, tests only, no stub needed):
`go test -race -v -run '^(TestVerifyOpsKeyRotation|TestVerifyLogKeyRotation)$' ./internal/audit/`
exited 1, every failure an assertion, no panic and no build failure. Failing: 10 leaves:
`ops_and_log_change_ops_unlogged_refused`, `ops_change_beside_ca_next_ok` (its unlogged
twin), `ops_change_to_unlogged_key_refused`, `ops_change_to_earlier_generation_refused`,
`ops_change_back_to_generation_1_refused`, `first_ops_key_relogged_without_ca_init_refused`,
`ops_change_alg_or_custody_differs_refused`, `ops_change_to_log_generation_refused` and
`revoke_replaced_ops_key_refused` (its row without ca_init: the replaced key was revocable),
each because Verify accepted the export, and `ops_generation_logged_after_its_bundle_refused`,
refused for another reason at the later ca_generation entry ("the ops or log key of trust
bundle v2"). Passing already: `ops_change_verifies`,
`ops_change_without_ca_init_to_logged_generation_ok`, `two_ops_changes_ok`,
`ops_and_log_change_in_one_bundle_ok`, `recovery_manifest_under_later_ops_generation_ok`,
both krl leaves and `revoke_prepared_ops_generation_refused`; TestVerifyLogKeyRotation
passed.

**GREEN** (958991f, no test changed): the same run exited 0, all 18 leaves passing.

**Verify** (the plan's command, run twice). The second run, on 431cda0 (the record's first
form, whose Go tree is 958991f's), exited 0: the fuzz ran 134,626 execs in 60 s with no
failure and left no corpus file, and all 36 packages with tests passed under `-race` (the
slowest internal/agent/apply at 852.0 s, internal/signer 696.8 s, internal/audit 144.3 s).
The first run, on 958991f, exited 1. vet, gofmt, the
`-v` run and the fuzz run passed: 65,101 execs in 60 s with no failure, and no corpus file
left in internal/audit/testdata. In the `./...` run 35 of the 36 packages with tests passed
under `-race` (the slowest internal/agent/apply at 820.6 s, internal/audit 159.6 s);
internal/signer failed in four leaves of TestProfiles, each refused `clock_regression`, the
serial allocator's refusal when the wall clock steps back, which the loaded machine did
during the run. internal/signer's code imports nothing this slice changed (three of its
test files import internal/audit), and TestProfiles never reads an export. Rerun alone
with the same flags (`go test -race -count=1 -timeout 15m ./internal/signer/`): ok in
492.5 s. Before the GREEN commit, internal/audit, internal/signer, cmd/certlease and
cmd/certlease-signer had passed under `-race` on the same code (a comment differs).

**Mutants** (single lines on 958991f, never committed; `-race -timeout 5m`; the sha256 of
verify.go, c737ceb41ebf1ff26a66451c9a0292ab979b9bdc917201e1bdaefe27fd2dcd5c, equal before
each mutant and after each restore):
1. The ops rule not called,
   `if opsGen, err = a.gens.keyChange("ops", b, b.OpsKey.Alg, b.OpsKey.Custody, opsKey, a.opsKey, a.opsGen); err != nil {`
   → `if false {`: `--- FAIL: TestVerifyOpsKeyRotation/ops_change_to_unlogged_key_refused`
   (and seven more leaves).
2. Compared with 1 instead of the one in force,
   `b.OpsKey.Custody, opsKey, a.opsKey, a.opsGen); err != nil {` →
   `b.OpsKey.Custody, opsKey, a.opsKey, 1); err != nil {`:
   `--- FAIL: TestVerifyOpsKeyRotation/ops_change_to_earlier_generation_refused`
   (also `ops_change_back_to_generation_1_refused`, on the generation its message names).
3. Algorithm and custody not compared for ops, `case g.Alg != alg || g.Custody != custody:` →
   `case role == "log" && (g.Alg != alg || g.Custody != custody):`:
   `--- FAIL: TestVerifyOpsKeyRotation/ops_change_alg_or_custody_differs_refused`.
4. The first bundle's ops key not counted, `a.gens.addFirstKey("ops", opsKey)` → `_ = opsKey`:
   `--- FAIL: TestVerifyOpsKeyRotation/first_ops_key_relogged_without_ca_init_refused` (also
   `revoke_replaced_ops_key_refused` and the reason of `ops_change_back_to_generation_1_refused`
   without ca_init; the plain return is refused either way).
5. Generations looked up among every role, `for _, g := range r.byRole[role] {` →
   `for _, g := range slices.Concat(slices.Collect(maps.Values(r.byRole))...) {`:
   `--- FAIL: TestVerifyOpsKeyRotation/ops_change_to_log_generation_refused` (and, the helper
   being shared, `TestVerifyLogKeyRotation/change_to_unlogged_key_refused`).
6. (own) The ops rule skipped when the log key changes too, as if it were a case of the log
   switch, `case !bytes.Equal(a.opsKey.Marshal(), opsKey.Marshal()):` →
   `case !bytes.Equal(a.opsKey.Marshal(), opsKey.Marshal()) && bytes.Equal(a.logKey.Marshal(), logKey.Marshal()):`:
   `--- FAIL: TestVerifyOpsKeyRotation/ops_and_log_change_ops_unlogged_refused`.
7. (own) The ops key in force never recorded, `a.opsKey, a.opsGen = opsKey, opsGen` →
   `a.opsGen = opsGen`: `--- FAIL: TestVerifyOpsKeyRotation/ops_change_to_unlogged_key_refused`
   (and seven more leaves). A first form, `opsKey, 1`, did not compile (`opsGen` unused) and
   is not counted.

None survived, so no test was added after GREEN.

**Lint.** golangci-lint v2.14.0 with the repository's configuration, `./...` for linux,
`GOOS=windows` and `GOOS=darwin`: 0 issues each.

**Deviations.**
1. Beyond the plan's list: `ops_and_log_change_ops_unlogged_refused`, the killer of mutant 6,
   and refused twins inside two accepted leaves (`ops_change_beside_ca_next_ok`, which made
   that leaf red, and `recovery_manifest_under_later_ops_generation_ok`).
2. `revoke_replaced_ops_key_refused` needs the code change in its row without ca_init: the
   replaced first ops key is a logged key only through the new first-key registration. The
   plan's "no code change" holds for the ca_init rows and for
   `revoke_prepared_ops_generation_refused`.
3. The first verify run's only failure was a clock step in a package outside
   internal/audit, not a timeout. That package was rerun alone once, and then the whole
   verify command was rerun and exited 0; all three readings are above.

Changed lines (committed, against the base, before this record): 3 files, 710 insertions,
33 deletions. go.mod and go.sum are unchanged.
