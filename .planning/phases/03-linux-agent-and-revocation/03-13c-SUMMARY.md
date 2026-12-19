---
phase: 03-linux-agent-and-revocation
plan: 13c
subsystem: trust
tags: [ops-key-rotation, key-rotation, builder, audit, krl, signer, server, e2e, runbooks]
status: complete
requires: [03-13b, 03-13r]
provides: [SuccessorOptions.OpsRotate in BuildSuccessor, ops_key_not_newer in audit verify, the start publish under the ops key in force and ops_krl_not_published, certlease-server's KRL floor across an ops-key change and the KRL cache's ops-key rule, ops_key_not_newer in every signer walk, install-bundle's install of an ops-key change (ops_key_not_newer, and rotated_key_unavailable for a new ops key that does not open or sign), ca-rotate prepare --role ops, root sign --ops-rotate and ops_rotate_fingerprint_mismatch, TestOpsKeyRotation in the e2e-keyrotation lane, the ops-key runbook procedure (ca-rotation.md "Rotating the ops key") and TestOpsKeyRotationRunbook]
affects: [03-13d]
requirements-completed: [KEY-08]
actuals:
  tasks: 10        # O1 to O10 of 10
  commits: 15      # git rev-list --count 845a90a..HEAD with this record: O1 to O8 and the O4 follow-up squashed into db14171 (#163), 3f8d7d5 (#164), 7fd309d (#165), 79e16e4 (#166), 3d50872 (#167), 9eb554f (#168), b3d26eb (#169), cb8d750 (#170) and 8f6e048 (#171), then O9's test commit and record, O10's runbook commit and record, the fix round's runbook commit and this addendum
plan_head_before: 845a90a9e765f80e1f82b78dc829196e41b5523d
---

# Phase 03 Plan 13c: the ops-key rotation Summary

The plan runs in ten slices, one pull request each, merged in the order O1 to O10 (see the
plan), except that O8 merged before O7, and O9 and O10 share one pull request (the owner's
choice for the two light slices). The sections below follow the merge order. With O10 the
plan and KEY-08 are complete.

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

## O3: the start publish under the ops key in force

Base: `3f8d7d55b2904dfccc4fcb9521292f570806b064` (origin/main, PR #164). Branch
`p03/13c-o3-start-publish`.

**What changed.** `Serve` (internal/signer/server.go) now runs `publishAtStart`
(internal/signer/krl.go) where it ran `republishIfDue` before accepting a connection.
`opsKRLOwed` decides whether the start publish is owed. It applies only when the bundle in
force has an installation ID, and then in one of two cases:
- the stored KRL's SSHSIG over its manifest is not a valid signature by `s.opsKey`;
- no KRL is stored and the ops key in force is a later generation than 1.

The trigger is the signing key, not the bundle version. The ops generation comes from the
stored generations through `keyInForce`, and they are read only when the stored KRL is not
under the ops key in force.

When the publish is owed, it runs at once, whatever the last publish's age:
- It goes through `publishNowLocked`, the trust check, `publishKRLLocked` and
  `publishedLocked`. This is `republishIfDue`'s former body, which `republishIfDue` now calls
  as well.
- On success it writes the next version with every live entry and one krl_publish entry, and
  logs "KRL published under the ops key in force before serving" with `ops_generation`,
  `ops_key`, `bundle_version`, `krl_version` and `publish_leaf`.
- If the publish fails, `Serve` returns before it starts its loops or accepts a connection.
  The error is `ErrOpsKRLNotPublished` (`ops_krl_not_published`). It names the generation,
  its fingerprint and the bundle version, wraps the publish's error with `%w`, and appends
  the refusal's cause (a refusal's own text is only its code and reason), so
  `errors.Is(err, keystore.ErrCredentialRefused)` still holds.

When nothing is owed, the start is `republishIfDue` as before, with no new log line.
`republishIfDue` itself is unchanged apart from that call, and so is `krlLoop`. The listener
stays open on a refused start; the caller closes it. The doc comments of
`ErrOpsKRLNotPublished`, `Serve`, `republishIfDue`, `krlLoop`, `publishAtStart` and
`opsKRLOwed` describe the trigger and the refusal.

**Tests.** TestStartPublishUnderOpsKey (internal/signer/opskey_test.go, new) has 9 leaves, one
of them in two rows.

The test environment `opsEnv` is a `revokeEnv` (an issued certificate, a settable clock) with
a `genEnv` view of the same database and key map. Its ops change is built as 03-13b S4 built
one: `logGeneration` of role ops, then `putInForce(setOps(...))`, without the install.

Each start is a real `Serve` on its own socket, and the test allows its own uid. The
backend's sign hook blocks, fails or refuses the credential for one fingerprint. A
`newKRLTicker` hook marks the point where Serve passed its start check. Every wait has a
deadline of at most 10 s (the blocked signature 60 s), and cleanup releases the signature,
then stops Serve.

The leaves:
- `ops_change_publishes_before_first_request`: two revocations publish a KRL under generation
  1; then generation 2 is put in force and the clock moves 5 minutes. The signature by
  generation 2 is blocked, and a GetKRL sent meanwhile runs into its 1 s read deadline. After
  the release, the same connection's answer:
  - verifies under generation 2 above the old version, and is `krl.ErrSigner` under
    generation 1;
  - names bundle v2;
  - lists the same serial and key sections as the old KRL.

  One krl_publish entry was appended, and the log line names `ops_generation=2` and
  `bundle_version=2`.
- `ops_change_publish_fails_start_refused`: a connection waits while the signature is blocked,
  then the signature fails. The result is `ops_krl_not_published` wrapping
  `ops_key_unavailable` and naming generation 2, its fingerprint and "bundle v2". The waiting
  connection is never answered, and no krl_publish entry is added. The stored KRL is unchanged.
- `credential_refused_stays_wrapped`: the same refusal, still
  `errors.Is(err, keystore.ErrCredentialRefused)`.
- `krl_too_large_refuses_start`: 4,300 key-ID rows of about 1000 bytes are written by raw SQL
  after `New` and before `Serve`, so they reach neither the start-up checks nor the log. The
  refusal is `ops_krl_not_published` wrapping `krl_too_large`.
- `unchanged_ops_key_after_ca_install_publishes_nothing`: a prepared user CA generation 2
  becomes a next entry of bundle v2, with the ops key unchanged. With a young KRL, the start
  publishes nothing and serves the old KRL byte for byte.
- `no_krl_start_unchanged`:
  - `publishes`: the first KRL is published under generation 1, with no start-publish log
    line.
  - `failure_logged_not_returned`: generation 1's signature fails; the signer serves, the
    failure is logged with the old text, and nothing is published.
- `no_krl_after_ops_change_publish_fails_start_refused`: generation 2 is in force and no KRL
  is stored. A failing publish refuses the start, and no KRL is stored.
- `no_installation_id_ops_change_start_unchanged`: a bundle without an installation ID,
  generation 2 in force and no KRL. The signer serves an empty answer and publishes nothing.
- `recovery_publishes_under_later_ops_generation`: a signer in the recovery configuration,
  with generation 2 in force, recovers one import signed by generation 2. Its KRL verifies
  under generation 2 and is `krl.ErrSigner` under generation 1.

TestKRLStartupAndRepublish, TestOnlineKeyInForce, TestStartBundleKeyUnavailable and every
other existing test are unedited.

**RED** (2074f81; `ErrOpsKRLNotPublished` declared and unused so the tests compile). The run
`go test -race -v -run '^(TestStartPublishUnderOpsKey|TestKRLStartupAndRepublish|TestOnlineKeyInForce|TestStartBundleKeyUnavailable)$' ./internal/signer/`
exited 1. Every failure was an assertion, with no panic and no build failure. Five leaves
failed:
- `ops_change_publishes_before_first_request` and `ops_change_publish_fails_start_refused`:
  "the signer passed its start check without a signature by ops generation 2";
- `credential_refused_stays_wrapped`, `krl_too_large_refuses_start` and
  `no_krl_after_ops_change_publish_fails_start_refused`: "Serve passed its start check; want
  the start refused".

Passing already: `unchanged_ops_key_after_ca_install_publishes_nothing`, both rows of
`no_krl_start_unchanged`, `no_installation_id_ops_change_start_unchanged` and
`recovery_publishes_under_later_ops_generation`. TestKRLStartupAndRepublish,
TestOnlineKeyInForce and TestStartBundleKeyUnavailable passed.

**GREEN** (05773f5, no test changed): the same run exited 0, with all nine leaves passing.

**Verify** (the plan's command): run twice, exit 0 each time.
- On 05773f5: all 36 packages with tests passed under `-race`. The slowest were
  internal/agent/apply at 669.3 s, internal/signer at 587.6 s and cmd/certlease at 370.6 s.
- On 3f72f2f (the lint fix below): exit 0 again. internal/agent/apply took 729.3 s,
  internal/signer 656.1 s and cmd/certlease 381.1 s.

**Mutants.** Each was a replacement on 05773f5, never committed, run with
`-race -timeout 5m -run '^TestStartPublishUnderOpsKey$'`. The sha256 of krl.go
(aea6e2bab1d572fcaa957b1d4e7b3795cbb677392f6311bbb22879a8975870e3) and of server.go
(c412b367536ed6a28c6beaf10d776d77b4be9d27cabf33bf0c3e13092f5be8ba) was equal before each
mutant and after each restore.
1. The trigger removed. `return st != nil || g.Generation > 1, g, nil` →
   `return false, g, nil`.
   Killed by `--- FAIL: TestStartPublishUnderOpsKey/ops_change_publishes_before_first_request`,
   and by the four refusal leaves.
2. The trigger keyed on the manifest's bundle version.
   `if st != nil && manifestSignedBy(st.Sig, st.Manifest, s.opsKey.PublicKey()) {` →
   `if st != nil && func() bool { m, err := krl.ParseManifest(st.Manifest); return err == nil && m.BundleVersion == s.bundleVersion }() {`.
   Killed by `--- FAIL: TestStartPublishUnderOpsKey/unchanged_ops_key_after_ca_install_publishes_nothing`.
3. The failure logged and Serve continuing (server.go). `return err` after
   `if err := s.publishAtStart(ctx); err != nil {` →
   `s.log.Error("start publish failed", "error", err.Error())`.
   Killed by `--- FAIL: TestStartPublishUnderOpsKey/ops_change_publish_fails_start_refused`,
   and by `credential_refused_stays_wrapped`, `krl_too_large_refuses_start` and
   `no_krl_after_ops_change_publish_fails_start_refused`.
4. The publish error wrapped with `%v`. `and publishing it failed: %w%s",` →
   `and publishing it failed: %v%s",`.
   Killed by `--- FAIL: TestStartPublishUnderOpsKey/credential_refused_stays_wrapped`, at the
   shared check that the refusal wraps `ops_key_unavailable`. The other three refusal leaves
   fail too.
5. The start publish moved into the `krlLoop` goroutine. This is two sites, not one line:
   - in Serve, the three lines `if err := s.publishAtStart(ctx); err != nil {`,
     `return err` and `}` are removed;
   - `_ = s.publishAtStart(ctx)` is inserted as the first statement of `krlLoop`'s body.

   Killed by `--- FAIL: TestStartPublishUnderOpsKey/ops_change_publishes_before_first_request`:
   the GetKRL sent while the signature was blocked was answered with the KRL under
   generation 1. The four refusal leaves fail too.
6. The installation-ID gate of the trigger skipped. In `opsKRLOwed`,
   `if s.installationID == "" {` → `if false {`.
   Killed by `--- FAIL: TestStartPublishUnderOpsKey/no_installation_id_ops_change_start_unchanged`.
7. (own) Generation 1 counted as a change when no KRL is stored. `g.Generation > 1` →
   `g.Generation > 0`.
   Killed by `--- FAIL: TestStartPublishUnderOpsKey/no_krl_start_unchanged/publishes` and
   `.../failure_logged_not_returned`.
8. (own) The stored KRL checked against the log key. `s.opsKey.PublicKey()) {` →
   `s.logKey.PublicKey()) {` in the trigger line.
   Killed by `--- FAIL: TestStartPublishUnderOpsKey/unchanged_ops_key_after_ca_install_publishes_nothing`.

None survived. The test commit after GREEN (3f72f2f) is a lint fix, not a missing test.

**Lint.** golangci-lint v2.14.0 with the repository's configuration, on `./...`, for linux,
`GOOS=windows` and `GOOS=darwin`. The linux pass on 05773f5 found one errorlint issue in the
new test helper `readKRL`: it formatted the parsed error response (an `error`) with `%+v`.
3f72f2f wraps it with `%w` and changes no assertion. After that fix: 0 issues for each of the
three. The `-v` run passed again on 3f72f2f.

**Deviations.**
1. The RED commit declares `ErrOpsKRLNotPublished` in krl.go, with no behaviour, because the
   tests do not compile without it. The GREEN commit wires it and extends its comment.
2. Beyond the plan's list:
   - `no_krl_start_unchanged` has two rows, the publish and the failure that is only logged;
   - `ops_change_publish_fails_start_refused` checks a connection made before the failure;
   - the refusal's text carries the cause of the wrapped refusal.
3. Mutant 5 is two sites, as listed above. The plan describes it as one change.
4. If the stored generations cannot be read while the trigger needs them, the start is
   refused with that read error, not `ops_krl_not_published`. The trigger needs them when no
   KRL is stored, or when the KRL is not under the ops key in force.
5. A further `test(03-13c)` commit (3f72f2f) after GREEN fixes the lint issue in a test
   helper; no assertion changed.

Changed lines (committed, against the base, before this record): 3 files, 697 insertions,
11 deletions. go.mod and go.sum are unchanged.

## O4: certlease-server across an ops-key change

Base: `7fd309d9031e817bdd30fb5ca5cf30eba13513cd` (origin/main, PR #165). Branch
`p03/13c-o4-server-floor`.

**What changed.** All of it is in internal/server/revoke.go; agent.go is unchanged, because
the state route reads the KRL only through `currentKRL`.

- `servedFloor` now takes the refresh's context. A kept copy that verifies under the status
  bundle is the floor exactly as before, with the same log lines. When the check fails with
  `krl.ErrSigner`, and only then, `previousOpsFloor` runs. Its checks, in order:
  - the copy's manifest names a bundle version V below the status bundle's; otherwise
    the refusal is the same error as before, so the text logged for `wrong_ops_key` is
    unchanged;
  - the signer's `GetBundle(V)` answer is version V, both in the answer and in the bundle,
    and the bundle has the status bundle's installation ID;
  - the copy verifies under V's ops key with the status bundle's installation ID.

  A copy that passes becomes the floor. The log says once, at Info: "KRL copy kept as the
  version floor across an ops-key change: the copy ... (version N) is signed by the ops key
  of the earlier trust bundle vV, not by that of the signer's trust bundle vS; it stays the
  floor until the signer's KRL under the new ops key replaces it". Every refusal is the
  refusal from before (503, not cached, the copy kept and unchanged), and adds the reason:
  the bundle could not be read, did not parse, had another version or installation, or did
  not verify. No chain of `prev` hashes is checked, as the planner decision says.
- `keepKRL` appends the window to its refusal when another key signed the signer's KRL
  (`krl.ErrSigner`) and its manifest names another bundle version (`opsWindow`):
  - "...; it names the later trust bundle vM: an ops-key change this server's status at vN
    has not caught up with; waiting for the status, read again within 5s";
  - "...; it names the earlier trust bundle vM: an ops-key change the signer has not yet
    published a KRL for; waiting for its KRL under the ops key of vN".
  The prefix "KRL not served: it does not verify against the signer's trust bundle vN: ..."
  is unchanged. A KRL naming the status's own version gets no addition.
- `keepKRL` returns the ops key of the bundle it verified under, and `krlView` records it.
  On a server with a KRL file, `currentKRL` reads the status bundle (`signerBundle`) before it
  looks at the cache, and treats an entry recorded under another ops key as expired. An
  entry with no key (an answer without a KRL) is served as before. Without a KRL file
  (test servers only; `New` requires one) nothing changes. The rule is the ops key, not the
  bundle version: a CA-only change keeps the cache.
- Doc comments: `krlView`, `currentKRL`, `refreshKRL`, `servedFloor`, `previousOpsFloor`,
  `keepKRL` and `opsWindow`.
- docs/runbooks/server-install.md: the kept-copy paragraph now covers three cases:
  - the old-key copy, which is the floor after a restart across an ops-key change;
  - the window, with its log lines, which ends without action and is no reason to move the
    copy;
  - a copy that verifies under no bundle's ops key, which is still refused, with moving the
    file the UNVERIFIED remedy for that case only.

  It says the behaviour is UNVERIFIED with a real signer across an ops-key change. No
  sentence there is pinned, so cmd/certlease/runbook_test.go is unchanged.

**The floor's `GetBundle`: budget and timeout.** The call goes through `budgetSigner`, so it
takes the agent share first and then a total token (`budgetSigner.GetBundle`,
internal/server/signer.go), although it runs in `refreshKRL` and not for an agent.
`refreshKRL` itself holds no token, because `GetKRL` is exempt. The call adds no timeout of
its own. Its deadline is the refresh's context: one `signerCallTimeout` (10 s), shared with
the `GetKRL` before it. The refresh is detached from the request, and only one runs at a
time. While a copy naming an earlier bundle stays refused, every KRL refresh makes one such
call, and an anonymous GET can start a refresh. The refusal is not cached, so the copy is
checked again against the signer's bundle of that time. The capacity tests set no KRL
file (only `copyEnv` and the two new state-route leaves do), so the floor path never runs
there, and the agent-call budget test is unchanged.

**Tests.** The new leaves of TestKRLServedCopy (internal/server/revoke_test.go):
- `copy_under_previous_ops_key_is_floor`: a K1 copy at version 5 naming bundle 1, with the
  status at bundle 2 (K2). A K2 KRL at version 3 is 503 "below version 5"; at version 6 it is
  200 and replaces the copy. The floor line is logged once over the two refreshes.
- `copy_naming_bundle_above_status_refused`: a copy by bundle 3's ops key naming bundle 3,
  which the fake serves, with the status at 2 and a K2 KRL at version 6. The answer is 503,
  the copy is kept, and `GetBundle` is never called.
- `copy_wrong_ops_key_naming_earlier_bundle_refused`: a copy by a random key naming bundle 1.
  503 on two GETs, with a signer call each (not cached).
- `copy_named_bundle_unavailable_not_cached`: the signer does not serve bundle 1. 503 twice,
  with one `GetBundle` call per GET; once bundle 1 is served again, the K2 KRL at version 6
  is 200.
- `copy_named_bundle_other_installation_refused`: the fake's bundle 1 is of another
  installation, and its ops key signed a copy that names the status's installation. 503, the
  copy kept, one `GetBundle` call.
- `copy_named_bundle_other_version_refused` (beyond the plan's list): the fake answers
  bundle 3 for version 1, and bundle 3's ops key signed the copy. 503, the copy kept.
- `copy_status_key_other_failure_no_fetch`, in two rows, `installation` and `digest`: the
  status v2 is a CA-only successor of v1 with the same ops key. The copy fails with
  `krl.ErrInstallation` or `krl.ErrDigest`. 503, and `GetBundle` is never called.
- `new_key_krl_waits_for_status`: the status is cached at bundle 1 and the signer's KRL is
  under K2 naming bundle 2. 503 with the window line naming both versions, and after
  `statusTTL` 200.
- `cached_krl_not_paired_with_new_ops_key`: a K1 KRL is cached under status 1, then the
  status is bundle 2 (K2), within `krlTTL`. The next GET asks the signer. The signer still
  answers the K1 KRL, which gives 503 with the "earlier trust bundle v1" window line; then
  the K2 KRL is 200.
- `cached_krl_kept_under_same_ops_key` (added after the mutants, see below): after a CA-only
  change to bundle 2, the K1 KRL cached within `krlTTL` is served without a second `GetKRL`.

In TestAgentState (internal/server/agent_test.go), added after its last leaf:
- `state_route_after_restart_across_ops_change`: a server restarted with a K1 copy at
  version 100, the status at bundle 2 and a K2 KRL at version 101. The state route answers
  bundle 2 and KRL 101, which verifies under bundle 2's ops key.
- `state_route_503_while_krl_unservable`: the status is cached at bundle 1 and the signer's
  KRL is under bundle 2's key. 503, no bundle, the window line; after `statusTTL`, bundle 2
  and the KRL.

The restarted state-route server is built on the same database, so its agent stays
approved, with `AgentPort` and a KRL file. New test helpers:
- `krlDocAt`, `bundleAt`, `copyEnv.opsChange` and `copyEnv.getNow`;
- `agentEnv.opsChange`, `restartWithKRLFile` and `writeKRLCopy`;
- the fake's `serveBundle`, `dropBundle` and `setStatusBundle`.

`krlDoc`, `copyBundle`, `copy_unverified_not_floor/*`, `copy_verified_is_floor`, the
capacity test and every other existing test of internal/server are unedited.

**RED** (941bddd). The run
`go test -race -count=1 -timeout 15m -v -run '^(TestKRLServedCopy|TestAgentState)$' ./internal/server/`
exited 1. Every failure was an assertion, with no panic, no build failure and no production
stub. Eight leaves failed:
- `copy_under_previous_ops_key_is_floor`: 503 with the old refusal instead of "below
  version 5";
- `copy_named_bundle_unavailable_not_cached`, `copy_named_bundle_other_installation_refused`
  and `copy_named_bundle_other_version_refused`: 503 after 0 `GetBundle` calls, want 1;
- `new_key_krl_waits_for_status`: 503 without the window named;
- `cached_krl_not_paired_with_new_ops_key`: 200 from the cache after 1 `GetKRL` call;
- `state_route_after_restart_across_ops_change`: 503 "signer unavailable";
- `state_route_503_while_krl_unservable`: 503, but without the window named.

Passing already: `copy_naming_bundle_above_status_refused`, both rows of
`copy_status_key_other_failure_no_fetch` (the two the plan names), and
`copy_wrong_ops_key_naming_earlier_bundle_refused`. Every existing leaf passed.

**GREEN** (bd9a05f, no test changed): the same run exited 0.

**Verify** (the plan's command, on bd9a05f): exit 0. All 36 packages with tests passed under
`-race`. The slowest were internal/agent/apply at 705.7 s, internal/signer at 623.0 s and
cmd/certlease at 406.0 s; internal/server took 178.8 s. On 58caabb (the further test) the
`-v` run and internal/server under `-race` passed again (130.0 s).

**Mutants.** Each was a replacement on bd9a05f, never committed, run with
`-race -count=1 -timeout 5m -run '^(TestKRLServedCopy|TestAgentState)$' ./internal/server/`.
The sha256 of revoke.go (ce95bab32c2b17a30ccbb976d89e5c77fa46edfb853c11550be0c495b9004096) was
equal before each mutant and after each restore.
1. The fallback removed. `if errors.Is(err, krl.ErrSigner) {` → `if false {`. Killed by
   `--- FAIL: TestKRLServedCopy/copy_under_previous_ops_key_is_floor`; also by
   `state_route_after_restart_across_ops_change`, `copy_named_bundle_unavailable_not_cached`,
   `copy_named_bundle_other_installation_refused` and `copy_named_bundle_other_version_refused`.
2. The version bound removed. `if v >= b.Version {` → `if false {`. Killed by
   `--- FAIL: TestKRLServedCopy/copy_naming_bundle_above_status_refused`.
3. The fallback on any verify error. `if errors.Is(err, krl.ErrSigner) {` →
   `if err != nil {`. Killed by
   `--- FAIL: TestKRLServedCopy/copy_status_key_other_failure_no_fetch/installation` and
   `.../digest`.
4. The installation check of the fetched bundle removed.
   `if eb.InstallationID != b.InstallationID {` → `if false {`. Killed by
   `--- FAIL: TestKRLServedCopy/copy_named_bundle_other_installation_refused`.
5. The cache's ops-key check removed. `(k.opsKey == "" || k.opsKey == ops) {` →
   `(k.opsKey == "" || ops != "") {`. Killed by
   `--- FAIL: TestKRLServedCopy/cached_krl_not_paired_with_new_ops_key`.
6. (own) The version check of the fetched bundle removed.
   `if r.Version != v || eb.Version != v {` → `if false {`. Killed by
   `--- FAIL: TestKRLServedCopy/copy_named_bundle_other_version_refused`.
7. (own) The cache entry records no ops key. In `keepKRL`, the last return
   `return b.OpsKey.Key, nil` → `return "", nil`. This is one multi-line exact replacement,
   because the same return also ends the equal-and-durable case. Killed by
   `--- FAIL: TestKRLServedCopy/cached_krl_not_paired_with_new_ops_key`.
8. (own) The current ops key never matches. `ops = b.OpsKey.Key` → `ops = b.OpsKey.Alg`.
   It survived the first run: no test pinned a cache hit on a server with a KRL file. The
   further test commit 58caabb adds `cached_krl_kept_under_same_ops_key`. Rerun on 58caabb,
   the mutant is killed by
   `--- FAIL: TestKRLServedCopy/cached_krl_kept_under_same_ops_key`.

Dropped as equivalent, as the plan says: passing the fetched bundle's installation ID to
`krl.VerifyManifest` instead of the status's.

**Lint.** golangci-lint v2.14.0 with the repository's configuration, on `./...` on 58caabb,
for linux, `GOOS=windows` and `GOOS=darwin`: 0 issues each.

**Deviations.**
1. agent.go is unchanged: the cache rule sits in `currentKRL`, which both routes use. The
   two state-route leaves sit inside TestAgentState, as the plan's verify command needs.
   They are insertions only: against the base, neither test file has a removed line.
2. Beyond the plan's list:
   - `copy_named_bundle_other_version_refused`, which tests the version check the
     behaviour lists;
   - `cached_krl_kept_under_same_ops_key`, the killer of mutant 8;
   - `copy_named_bundle_unavailable_not_cached` also serves bundle 1 again and expects 200;
   - `cached_krl_not_paired_with_new_ops_key` also checks the "earlier bundle" window line,
     which no leaf of the plan names.
3. Mutants 5, 7 and 8 were first written as replacements that did not compile (a variable
   left unused). They were rewritten as the compiling replacements above before they
   counted.
4. The doc comment of `budgetSigner` (internal/server/signer.go) still says that `GetBundle`
   has one caller, the state route. The floor is a second caller. signer.go is outside O4's
   files, so the comment is left for a later slice; `previousOpsFloor`'s comment states
   the budget it takes.
5. With a KRL file, every `currentKRL` call parses the status bundle, so that the current
   ops key is known before the cache is used. If it does not parse, the KRL route and
   `krlItem` answer 503 even while the cache is fresh. Before, a fresh cache entry was
   still served, and the next refresh failed on the same parse.

Changed lines (committed, against the base, before this record): 4 files, 562 insertions,
28 deletions. go.mod and go.sum are unchanged.

## O5: every signer walk's ops-key rule

Base: `79e16e446f12925f46acbdc2cbdefa0e51aec2b5` (origin/main, PR #166). Branch
`p03/13c-o5-ops-walk`.

**What changed.** All of it is in internal/signer/logstate.go.

- The chain rule (`loggedInstalls.chain`) now reads the ops key as it reads the log key.
  It holds the ops key and ops generation in force (`opsKey`, `opsGen`) beside `logGen`:
  - the first logged bundle must name ops generation 1, on key, algorithm and custody.
    Otherwise the walk refuses `logged_bundles_not_chained`: "the first logged trust bundle
    names the ops key SHA256:..., which is not ops generation 1";
  - a later bundle that names another ops key than the one before it must name an ops
    generation that the ca_init and ca_generation entries before it record, with its
    algorithm and custody, above the one in force. This holds whether or not the same
    bundle changes the log key. Otherwise the walk refuses `ops_key_not_newer`
    (`errOpsKeyNotNewer`, unexported, wrapping `errLogMismatch`). The message names the
    entry, the bundle version, both keys and the generation in force, plus one of: the
    generation found and that it is not above the one in force; the algorithm and custody
    on both sides; or that no entry before the bundle records the key as an ops generation.
- The log rule and the ops rule share one check, `onlineKey.change`, and the first-bundle
  test `onlineKey.isGeneration1`. The log rule's refusal texts are unchanged byte for byte.
  The state of the walk changes only after both rules pass.
- Every walk reaches the rule through `installs.add`, so every walk applies it: start
  (serve and recovery), install-bundle, prepare, retire-key, doctor's `CheckLog` and
  `LogDrain`, and `CheckTrust`.
- Doc comments: `loggedInstalls`' chain fields, the refusal block, `chain`, `onlineKey`,
  `isGeneration1` and `change`.

**Tests.** TestOpsWalkRules (internal/signer/opswalk_test.go, new, linux only, like the
helpers it uses). Every row runs through every walk (start, start_recovery, install_bundle,
prepare, retire_key, check_log, log_drain and check_trust). In each run the honest twin
passes (retire-key reaching its own `no_draining_entry`). A refused log fails with
`errLogMismatch`, the refusal's name and a phrase of its message, and leaves the leaves,
checkpoints, bundles, generations and backend keys as they were (`written`). The logs are
built by hand, since no signer installs an ops change before O6. An ops-only change is a
ca_generation entry of role ops and a successor naming it, with no seal and no handover.
- `return_to_earlier_ops_key/2_to_1` and `/3_to_2`: `ops_key_not_newer`, "generation 1 (2)
  of ops, which is not above the generation in force"; twins 1 to 2 and 1 to 2 to 3.
- `ops_change_to_unlogged_key`: the new key is a stored ops row with no ca_generation entry.
  `ops_key_not_newer`.
- `ops_change_to_generation_logged_after_its_bundle`: the bundle comes first, then the
  generation's entry and row. `ops_key_not_newer`.
- `ops_change_alg_or_custody_differs/alg` and `/custody`: the bundle and the stored row name
  the key with its own algorithm and custody, and the entry records ECDSA P-256 or custody
  agent. `ops_key_not_newer`, "named with algorithm ...".
- `first_logged_bundle_ops_not_generation_1`: an initialised CA with ops generation 2 logged
  before a genesis bundle naming it. `logged_bundles_not_chained`.
- `ops_and_log_change_in_one_bundle_honest` (accepted): one successor names ops generation 2
  and log generation 2, sealed by log generation 1, followed by its log_key_handover entry
  under log generation 2. Every walk accepts it.

Helpers in the same file: `newOpsGen`, `opsChange`, `opsGenEntry`, `genRow` and
`signerWalks`, the walk list of TestLogWalkRules, which stays as it is.

One existing leaf changed, in its fixture only, as the plan says:
`TestOnlineKeyInForce/bundle_log_key_with_no_row_refused`. Its ops half now stores the bundle
as a trust_bundle row with no bundle_install entry, as the log half already did, because
CheckTrust's walk would refuse the logged change by the new rule before the stored-trust
check that the leaf pins. Its assertions are unchanged. The change is in the RED commit,
where the leaf passes. TestLogWalkRules, TestStartBundleKeyUnavailable, the S4 leaves,
O3's TestStartPublishUnderOpsKey and every other existing test are unedited.

**RED** (4f0d5b3, with logstate.go at the base). The run
`go test -race -count=1 -timeout 15m -v -run '^(TestOpsWalkRules|TestOnlineKeyInForce)$' ./internal/signer/`
exited 1. Every failure was the refused log's assertion. There was no panic, no build
failure and no stub, and no twin failed. 56 leaves failed: the 7 refused rows times the 8
walks. Most walks returned nil. The walks of `ops_change_to_unlogged_key` and the two
`ops_change_alg_or_custody_differs` rows returned `generations_not_logged`, the check that
runs after the walk. retire_key returned its own `no_draining_entry` wherever nothing else
refused. Passing already: the 8 leaves of `ops_and_log_change_in_one_bundle_honest`, and
TestOnlineKeyInForce with the new fixture.

**GREEN** (a4d4ebb, no test changed): the plan's verify command, whose first part runs
TestOpsWalkRules, TestLogWalkRules, TestLogKeyRotationRead, TestOnlineKeyInForce and
TestStartBundleKeyUnavailable with `-race -v`, passed that part.

**Verify** (the plan's command, on a4d4ebb): exit 0. All 36 packages with tests passed under
`-race`. The slowest were internal/agent/apply at 677.8 s, internal/signer at 640.5 s and
cmd/certlease at 387.5 s. An earlier run of the same command, on the same code before a
doc comment's wording changed, also exited 0.

**Mutants.** Each was a replacement on a4d4ebb, never committed. Each run was
`go test -race -count=1 -timeout 5m -v -run '^(TestOpsWalkRules|TestLogWalkRules)$' ./internal/signer/`.
The sha256 of logstate.go (77f931756511445cba27a4ae53b086a38f1a0da8511260bea85f3c4b381a9b3a)
was equal before each mutant and after each restore. None survived, and every kill was an
assertion.
1. The ops rule dropped. `opsGen, err := opsEntry.change(idx, b.Version, li.opsKey, li.opsGen, gens)`
   → `opsGen, err := li.opsGen, error(nil)`. Killed by
   `--- FAIL: TestOpsWalkRules/ops_change_to_unlogged_key/check_log`, and by every walk of
   every `ops_key_not_newer` row.
2. Compared with generation 1 instead of the one in force. The same call with `li.opsGen` →
   `1`. Killed by `--- FAIL: TestOpsWalkRules/return_to_earlier_ops_key/3_to_2/check_log` and
   that row's other seven walks.
3. Looked up among the stored rows, read before the walk, instead of the entries logged
   before the bundle. This is one replacement in two places in `rebuildLogFromWith`: the
   stored rows are read into a `loggedGenerations` before `ReadLogWithHashes`, and
   `installs.add(idx, l.Body, gens)` → `installs.add(idx, l.Body, stored)`. Killed by
   `--- FAIL: TestOpsWalkRules/ops_change_to_generation_logged_after_its_bundle/check_log`,
   and also by `ops_change_to_unlogged_key` and both `ops_change_alg_or_custody_differs`
   rows, in the seven walks through `rebuildLogFromWith`. The mutant leaves CheckTrust's own
   walk as it is, as 03-13b's mutant 6 did. It also kills
   `TestLogWalkRules/change_to_generation_logged_after_its_bundle`.
4. The first-bundle ops check dropped. `for _, k := range []onlineKey{logEntry, opsEntry} {`
   → `for _, k := range []onlineKey{logEntry} {`. Killed by
   `--- FAIL: TestOpsWalkRules/first_logged_bundle_ops_not_generation_1/check_log`, every walk.
5. (own) The ops generation in force not advanced after a change.
   `li.logGen, li.opsGen, li.opsKey = logGen, opsGen, opsKey` →
   `li.logGen, li.opsGen, li.opsKey = logGen, li.opsGen+0*opsGen, opsKey`. Killed by
   `--- FAIL: TestOpsWalkRules/return_to_earlier_ops_key/3_to_2/check_log`, every walk.
6. (own) Custody not compared. `case g.Alg != k.alg || g.Custody != k.custody:` →
   `case g.Alg != k.alg:`. Killed by
   `--- FAIL: TestOpsWalkRules/ops_change_alg_or_custody_differs/custody/check_log`, every walk.
7. (own) The ops key in force not advanced after a change. The same assignment with
   `opsKey` → `li.opsKey` at its end. Killed by
   `--- FAIL: TestOpsWalkRules/return_to_earlier_ops_key/2_to_1/check_log`, every walk.
8. (added with the rows `log_change_hides_ops_return`, `log_change_hides_unlogged_ops_key` and `both_changes_bad_log_wins`, a later test commit; the last one expects `log_key_not_newer`, since the log rule runs first) A return right after a successful log-key change, which skips the ops rule: `if logGen != li.logGen { li.logGen = logGen; return nil }` inserted after the log rule's `if err != nil { return err }`. Killed by `--- FAIL: TestOpsWalkRules/log_change_hides_ops_return/check_log` and `--- FAIL: TestOpsWalkRules/log_change_hides_unlogged_ops_key/check_log`, every walk of both; the plan's verify command with these rows exited 0 and lint reported 0 issues on linux, windows and darwin.

**Lint.** golangci-lint v2.14.0 with the repository's configuration, on `./...` on a4d4ebb,
for linux, `GOOS=windows` and `GOOS=darwin`: 0 issues each.

**UNVERIFIED.**
- No signer writes an ops change yet (O6), so every log with an ops change here is built by
  the tests.
- The refusal of a logged bundle whose ops key does not parse is not exercised:
  `trust.ParseBundle` refuses such a bundle first.

**Deviations.**
1. The RED commit was amended before the push. In its first form, three rows put a key in
   force that start, the recovery start and retire-key refuse through the stored-trust check
   (`ErrBundleKeys`) before they walk the log. Those walks resolve the ops key in force from
   the stored rows first. The three rows were an ops change to a key with no stored row, a
   stored row that differs from the bundle in algorithm or custody, and a key logged as a
   log generation. The other five walks reach the chain rule first. The rows were rebuilt so
   that the stored rows match the bundle and only the log disagrees, and the RED reading
   above was taken again on the amended commit. In these rows the ops rule is the first
   refusal; `generations_not_logged` would refuse after the walk. The sub-row with a key
   logged as a log generation was dropped: `ca_key_generations.pubkey` is unique across
   roles, so no ops row can hold that key.
2. The plan says that for the old fixture of `bundle_log_key_with_no_row_refused` every walk
   refuses `ops_key_not_newer` before the stored-trust check. That holds for CheckTrust's
   walk, which is why the fixture changed. Start, the leaf's other check, refuses through
   the stored-trust check first with either fixture.
3. Beyond the plan's list: `ops_change_alg_or_custody_differs` is split into `/alg` and
   `/custody`, and every refused run also asserts a phrase of the message.
4. Mutant 3 is one replacement in two places (a read before the walk, then its use), as
   03-13b's form of the same mutant. A first form that reads the rows inside the walk's read
   transaction would deadlock on the database's one connection, as 03-13b recorded.

Changed lines (committed, against the base, before this record): 3 files, 390 insertions,
43 deletions. go.mod and go.sum are unchanged.

## O4 follow-up: a joined KRL refresh and the caller's ops key

Base: `3d508722e4d00ab3e5df3633f2c830aa03b9ea5d` (origin/main, PR #167). Branch
`p03/13c-o4f-join-ops`. Not a slice of the table: the owner asked for it as its own pull
request after O5 and before O6.

**What changed.** The code change is in internal/server/revoke.go.
- O4 made `currentKRL` treat a cache entry kept under another ops key than the status
  bundle's as expired. A caller that joined a refresh in flight still took that refresh's
  answer unchecked. The refresh reads the status itself (`keepKRL`), so an ops-key change
  between the caller's read and the refresh's could pair the new bundle with a KRL kept under
  the old key. Hosts refuse that pairing, so the gap failed closed, but it broke O4's promise.
- `krlRefresh` now carries `opsKey`, the ops key the refresh kept its KRL under (empty when it
  kept none). `refreshKRL` sets it with the result.
- After the wait, `currentKRL` compares it with the ops key the caller read before it joined
  or started the refresh. On a mismatch the caller gets `errKRLOtherOpsKey`, so both routes
  answer 503, and one Warn line is logged: "KRL not served: the KRL refresh this request
  waited for kept the KRL under another ops key than that of the signer's trust bundle vN,
  which the request read before it: an ops-key change during the refresh; the next read
  asks the signer again".
- The refresh's cache entry is stored as before, under its own key, so the next caller under
  the new key asks the signer. A refresh that failed or kept no KRL is handed on as before.
  Without a KRL file nothing changes.
- Doc comments: `krlRefresh`, `errKRLOtherOpsKey`, `currentKRL` and `refreshKRL`.
- docs/runbooks/server-install.md: the kept-copy refusal is now split by the text after
  "version floor:" (rewritten in the fix round below).
  - Texts about the signer's answer for the earlier bundle vN: keep the copy, check the
    signer, escalate if it persists.
  - The text "nor under the ops key of the earlier trust bundle vN it names", or no
    earlier bundle named: the UNVERIFIED move-and-restart remedy.

  The log texts are unchanged.

**Tests.**
- The new helper `joinRefresh` (revoke_test.go) holds the refresh at the floor's
  `GetBundle`, after the refresh has read the status:
  - a kept copy under bundle 1's ops key, with the status at bundle 2, makes the refresh
    read bundle 1;
  - the status then moves to bundle 3, and a second request reads it and joins;
  - every blocking wait has a 5 s deadline.
- Each leaf of the race asserts one `GetKRL` call, which shows the second request joined
  rather than starting its own refresh.
- In TestKRLServedCopy:
  - `joined_refresh_not_paired_with_new_ops_key`:
    - bundle 3 has a new ops key;
    - the request that started the refresh gets the KRL v6 under bundle 2's key;
    - the request that joined gets 503 and the line is logged;
    - once the signer publishes under bundle 3's key, the next GET is 200 with a second
      `GetKRL` call.
  - Its twin `joined_refresh_under_same_ops_key_served`: bundle 3 is a CA-only change under
    bundle 2's key, and both requests get v6.
  - `no_krl_404_with_krl_file`: before the first publish the route is 404 `no_krl` with a
    KRL file too.
- In TestAgentState, the same race through the state route, with the refresh started by the
  KRL route:
  - `state_route_joined_refresh_not_paired_with_new_ops_key`: 503, no bundle;
  - its twin `state_route_joined_refresh_under_same_ops_key`: bundle 3 and KRL 101.
- No existing test changed.

**RED** (aec949d). The run
`go test -race -count=1 -timeout 15m -v -run '^(TestKRLServedCopy|TestAgentState)$' ./internal/server/`
exited 1 on assertions, with no panic and no build failure. Two leaves failed:
- `TestKRLServedCopy/joined_refresh_not_paired_with_new_ops_key`: 200 with the KRL v6
  instead of 503;
- `TestAgentState/state_route_joined_refresh_not_paired_with_new_ops_key`: 200 with bundle 3
  and the KRL under bundle 2's key.

Already passing: both twins, `no_krl_404_with_krl_file` and every existing leaf.

**GREEN** (dcad303, no test changed): the same run, with `go vet` and gofmt first, exited 0.
- `go test -race -count=1 ./internal/server/...`: exit 0 (107.9 s).
- `go test -race -count=1 -timeout 15m ./...`: exit 0. All 36 packages with tests passed.
  The slowest were internal/agent/apply at 742.9 s, internal/signer at 675.0 s and
  cmd/certlease at 416.6 s; internal/server took 189.5 s.

**Mutants.** Each was a replacement on dcad303, never committed. Each run was
`go test -race -count=1 -timeout 5m -v -run '^(TestKRLServedCopy|TestAgentState)$' ./internal/server/`.
The sha256 of revoke.go (79cb8c70148284af38664c21ed28e41c138f6f91d8e9dc46ea7ebc86e137d2b7)
was equal before each mutant and after each restore. None survived, and every kill was an
assertion.
1. The comparison after the wait dropped.
   `if r.err == nil && r.opsKey != "" && r.opsKey != ops {` → `if false {`. Killed by
   `--- FAIL: TestKRLServedCopy/joined_refresh_not_paired_with_new_ops_key` and
   `--- FAIL: TestAgentState/state_route_joined_refresh_not_paired_with_new_ops_key`.
2. Compared with the wrong key, from a status read after the wait instead of before the join.
   The same line →
   `if nb, nerr := s.signerBundle(ctx, ""); nerr == nil && r.err == nil && r.opsKey != "" && r.opsKey != nb.OpsKey.Key {`.
   Killed by the same two leaves, on the request that started the refresh under bundle 2:
   503 instead of 200.
3. The rule skipped when the refresh kept a KRL, because the refresh hands on no ops key.
   `r.resp, r.err, r.opsKey = resp, err, ops` → `r.resp, r.err = resp, err`. Killed by the
   same two leaves.
4. (own) The guard for a refresh that kept no KRL dropped.
   `if r.err == nil && r.opsKey != "" && r.opsKey != ops {` →
   `if r.err == nil && r.opsKey != ops {`. Killed by
   `--- FAIL: TestKRLServedCopy/no_krl_404_with_krl_file` and
   `--- FAIL: TestKRLServedCopy/empty_after_served_not_served`.

**Lint.** golangci-lint v2.14.0 with the repository's configuration, on `./...` on dcad303,
for linux, `GOOS=windows` and `GOOS=darwin`: 0 issues each.

**UNVERIFIED.** Run only against the test double of the signer. The race was not run with a
real signer across an ops-key change, and neither was the runbook's case of an earlier
bundle the signer does not answer for.

**Deviations.**
1. `no_krl_404_with_krl_file` is beyond the leaf and twin the follow-up asks for. It was
   added with them in the RED commit, before mutant 4 ran, because no leaf pinned a 404 with
   a KRL file. `empty_after_served_not_served` turned out to kill mutant 4 as well.
2. On the state route a refused request logs two lines: the new one from `currentKRL`, and
   the route's existing "agent state: KRL" line, which carries `errKRLOtherOpsKey`. The KRL
   route logs only the new one.

Changed lines (committed, against the base, before this record): 3 files, 188 insertions,
12 deletions. go.mod and go.sum are unchanged.

**Fix round** (8c9106a, 58908e0, and this record):
- **Join hook.** `joinRefresh` now waits for `krlJoinedHook` instead of a 100 ms sleep. The
  hook is an unexported package variable, nil in production, that `currentKRL` calls after
  a caller joins. `joinRefresh` fails unless exactly one request joined.
- **New leaf.** `started_refresh_not_paired_with_new_ops_key` covers the request that
  starts the refresh. It read bundle 1, while the refresh keeps the KRL under bundle 2's new
  key. It gets 503 and no request joins.
  - Mutant 5 checks only callers that joined:
    `if r.err == nil && r.opsKey != "" && r.opsKey != ops {` →
    `if joined && r.err == nil && r.opsKey != "" && r.opsKey != ops {`.
  - It is killed by `--- FAIL: TestKRLServedCopy/started_refresh_not_paired_with_new_ops_key`,
    with sha256 f5753f34676ba71dab01281928897c8801ba5c0879be08318d9d7fafc7470a03 before and
    after.
- **Runbook.** The runbook paragraph is rewritten so that it no longer claims that the
  "cannot be read" copy is never foreign, or that it recovers.
- **Runs.** The two test functions passed 5 times in a row under `-race`, and
  internal/server under `-race` passed once.

## O6: install-bundle installs an ops-key change

Base: `9eb554fb4e4e9fcef165c442e94a10b9c5ecaa34` (origin/main, PR #168). Branch
`p03/13c-o6-ops-install`.

**What changed.**
- internal/signer/trust.go:
  - `checkLogKeyChange` became `checkKeyChange(b, installed, gens, role)`, one rule for the
    log and the ops key. A bundle that names another ops key than the one in force must
    name a stored ops generation above it, with the same algorithm and custody (owner
    decision Q1). Otherwise install-bundle refuses `ops_key_not_newer` (`ErrOpsKeyNotNewer`,
    new, wrapping `ErrBundleInstall`). The message names the generation in force, the new
    key, and one of: that no stored ops generation holds the key; the stored generation and
    that it is not above the one in force; or the algorithm and custody on both sides. The
    log rule's texts are unchanged byte for byte.
  - `proveOpsKey`, new. The new ops key opens through the keystore (`openRotatedKey`), signs
    a fresh 32-byte random challenge, and the signature must verify under the bundle's ops
    key. A key that does not open, a sign error or a signature that does not verify refuses
    `rotated_key_unavailable`, naming role ops: "the new ops key, generation N (SHA256:...),
    does not sign a challenge that verifies under the bundle's ops key". The challenge and
    the signature are discarded, never logged or stored.
  - `checkOnlineKeysUnchanged` keeps only the genesis rule (ops and log at generation 1).
    The refusal of every ops change after the genesis is gone.
  - `openRotatedKey`'s message names the role of the key.
- internal/signer/drain.go: `InstallBundleWithPrevious` runs the ops rule after the log rule
  and before `checkBundleKeys`. It proves the new ops key after the log key's checks and
  before anything is written. The old ops key is never opened.
  - An ops-only change needs no `--previous`, writes one bundle_install leaf, and has no seal
    and no handover.
  - With a log-key change in the same bundle, 03-13b's log rules apply unchanged
    (`--previous`, seal, handover), as does `checkSwitchInstall` beside a CA switch.
  - The next start publishes the KRL under the new key (O3's `publishAtStart`).
  - Doc comments: `ErrOpsKeyNotNewer` and `InstallBundleWithPrevious`, and in trust.go
    `ErrRotatedKeyUnavailable`.
- internal/signer/recovery.go: a comment. An import under another ops key than the restored
  bundle's, as after an ops-key change, is 03-13d's.
- docs/runbooks/signer-install.md:
  - The restore warning now says that a restore from before an ops-key change makes the old
    ops key the key in force again. That restore is not covered in this version: stop and
    escalate (03-13d). UNVERIFIED.
  - The `recovery_import_invalid` line names an import under another ops key as 03-13d's.
- cmd/certlease-signer/doctor.go: no change. `generationFacts` already marks ops generations
  replaced, active or prepared.

**Tests.** TestOpsKeyRotationInstall (internal/signer/opskey_test.go, beside O3's tests), with
the helpers `opsDocs`, `installOps`, `opsInForce` and `refusedOpsInstall`. The ops
generations come from the existing `logGeneration` with role ops, since prepare is O7's. A
refused leaf asserts the refusal, a phrase of its message and its names, that no leaf,
checkpoint, bundle or generation was written, and that a start still reports the old ops key.
- `install_and_restart_publishes_under_new_key`: with ops generation 1 dropped from the
  backend, the next start publishes a KRL that verifies under the new bundle's ops key, above
  the version before, and not under the old key. One krl_publish entry sits before the
  bundle_install and one after it.
- `install_needs_no_previous`, `install_appends_one_leaf` (the bundle_install leaf, under a
  checkpoint signed by the log key), `two_ops_rotations_ok` and
  `status_reports_ops_key_in_force`.
- `ops_and_log_change_in_one_bundle_ok`: without `--previous` the install refuses
  `install_previous_required` and writes nothing. With it, two leaves are written, and with
  ops and log generation 1 dropped the signer starts under both new keys and its export
  verifies.
- `ops_change_beside_ca_switch_ok`: one successor with a CA switch and a new ops key.
- `old_ops_key_never_opened`: every ops open, at install and at the next start, is of the
  new generation.
- `revoke_replaced_and_new_ops_key_refused`: both ops keys refuse revocation
  (`key_is_ca_of_this_installation`), with no new code.
- Refused with `ops_key_not_newer`: `new_ops_key_not_a_stored_generation_refused`,
  `new_ops_key_earlier_generation_refused` (generation 3 installed, then 2),
  `return_to_generation_1_refused`, `new_ops_key_alg_or_custody_differs_refused/custody` and
  `/alg`.
- Refused with `rotated_key_unavailable`: `new_ops_key_unopenable_refused`,
  `new_ops_key_signature_fails_refused/signs_with_another_key`, `/signs_other_data` and
  `/reports_another_key_after_open`, and `new_ops_key_sign_error_refused`.

TestDoctorOpsKeyRotation (cmd/certlease-signer/doctor_test.go), with the helper
`recordOpsGeneration`, which writes ops generation 2 with its row and ca_generation leaf:
- `doctor_after_ops_rotation_ok`: install-bundle of the change exits 0. With ops generation 1
  gone from the agent, doctor exits 0 with no FAIL line and reports "ops replaced g1 ...,
  active g2 ...". The signer then starts and its export verifies.
- `doctor_replaced_ops_generation_not_prepared`: `generationFacts` on its own.

TestInstallStillRefusesKeyChange (logkey_test.go) is removed with its comment, and the pin of
the restore warning in TestLogKeyRotationRunbook follows the new text, as the plan says. No
other existing test changed.

**RED** (dc85e6d, with `ErrOpsKeyNotNewer` declared and nothing else). The run
`go test -race -count=1 -timeout 15m -v -run '^(TestOpsKeyRotationInstall|TestInstallStillRefusesKeyChange)$' ./internal/signer/`
exited 1 on assertions, with no panic and no build failure. All 16 subtests of
TestOpsKeyRotationInstall failed (19 leaves with the sub-rows):
- the accepted leaves at their setup install, on "this signer installs no ops key change";
- the refused leaves with `ErrBundleKeys` instead of `ops_key_not_newer`,
  `install_previous_required` or `rotated_key_unavailable`.

TestInstallStillRefusesKeyChange passed. In cmd/certlease-signer,
`-run '^(TestDoctorOpsKeyRotation|TestDoctorReplacedLogGeneration)$'` exited 1:
`doctor_after_ops_rotation_ok` failed because install-bundle exited 1 with the same text.
`doctor_replaced_ops_generation_not_prepared` and TestDoctorReplacedLogGeneration passed.

**GREEN** (1b84d64). The plan's command, whose first part runs `go vet`, gofmt and
TestOpsKeyRotationInstall, TestOpsWalkRules, TestStartPublishUnderOpsKey and
TestLogKeyRotationInstall with `-race -v`, passed that part. TestDoctorOpsKeyRotation and
TestLogKeyRotationRunbook passed.

**Verify** (the plan's command, on 1b84d64): exit 0. All 36 packages with tests passed under
`-race`. The slowest were internal/agent/apply at 723.8 s, internal/signer at 681.5 s and
cmd/certlease at 361.9 s.

**Mutants.** Each was a replacement on 1b84d64, never committed. Each run was
`go test -race -count=1 -timeout 5m -v -run '^TestOpsKeyRotationInstall$' ./internal/signer/`.
The sha256 of trust.go (86946f9bf06677cf47415b5d75a37a4bdf367e2c140373e0d1905d2bc43cea80)
and drain.go (c29977735f66b45e14544ba1beee6375a6f72e06721cbeb7bda45b323b4240c3) was equal
before each mutant and after each restore. None survived, and every kill was an assertion.
1. The generation rule dropped. `case g.Generation <= old.Generation:` → `case false:`.
   Killed by `--- FAIL: TestOpsKeyRotationInstall/new_ops_key_earlier_generation_refused`
   and `return_to_generation_1_refused`.
2. Algorithm and custody not compared. `case g.Alg != alg || g.Custody != custody:` →
   `case false:`. Killed by
   `--- FAIL: TestOpsKeyRotationInstall/new_ops_key_alg_or_custody_differs_refused/custody`
   and `/alg`, which got `ErrBundleKeys` from `checkBundleKeys`.
3. The new key not opened. `if opsChanges {` → `if false && opsChanges {`. Killed by
   `--- FAIL: TestOpsKeyRotationInstall/new_ops_key_unopenable_refused` (install nil), the
   signature and sign-error leaves, and `old_ops_key_never_opened`.
4. The signature not verified. `err = pub.Verify(challenge, sig)` →
   `_, _, err = pub, sig, nil`. Killed by
   `--- FAIL: TestOpsKeyRotationInstall/new_ops_key_signature_fails_refused/signs_with_another_key`,
   `/signs_other_data` and `/reports_another_key_after_open`.
5. The old ops key opened at install: `if _, _, err := openKeyInForce(be, installed, gens, "ops"); err != nil { return nil, nil, err }`
   inserted before `proveOpsKey`. Killed by
   `--- FAIL: TestOpsKeyRotationInstall/old_ops_key_never_opened` (`bundle_key_unavailable`,
   the ops key in force does not open).
6. `--previous` demanded for an ops change:
   `if opsChanges && previous == nil { return nil, nil, ErrInstallPreviousRequired }`
   inserted before the proof. Killed by
   `--- FAIL: TestOpsKeyRotationInstall/install_needs_no_previous` and every leaf that
   installs an ops change without it.
7. (own) Verified under the opened key's own public key instead of the bundle's.
   `err = pub.Verify(challenge, sig)` → `_, err = pub, key.PublicKey().Verify(challenge, sig)`.
   Killed by
   `--- FAIL: TestOpsKeyRotationInstall/new_ops_key_signature_fails_refused/reports_another_key_after_open`.
8. (own) The ops refusal named as the log refusal. In `checkKeyChange`, `ErrOpsKeyNotNewer` →
   `ErrLogKeyNotNewer` on the ops branch. Killed by
   `--- FAIL: TestOpsKeyRotationInstall/new_ops_key_not_a_stored_generation_refused`, the
   earlier-generation, generation-1 and both alg-or-custody leaves.

**Lint.** golangci-lint v2.14.0 with the repository's configuration, on `./...` on 1b84d64,
for linux, `GOOS=windows` and `GOOS=darwin`: 0 issues each.

**UNVERIFIED.**
- No test starts a signer on a database restored from before an ops-key change (the runbook
  says stop and escalate).
- The ops generations in these tests are created by the test helpers, not by
  `ca-rotate prepare --role ops`, which is O7's. No end-to-end run covers the change (O9).

**Deviations.**
1. The RED commit declares `ErrOpsKeyNotNewer` so that the tests build. It holds no logic.
2. The genesis refusal of `checkOnlineKeysUnchanged` is rewritten. Its old text, "this signer
   installs no ops key change", would be false for every bundle after the genesis. The new
   text says that a genesis bundle names generation 1 of the ops and the log key. No test
   pinned the old text.
3. Beyond the plan's list:
   - `new_ops_key_alg_or_custody_differs_refused` is split into `/alg` and `/custody`;
   - `new_ops_key_signature_fails_refused` has three rows, `reports_another_key_after_open`
     among them;
   - `ops_and_log_change_in_one_bundle_ok` also asserts the refusal without `--previous`;
   - `doctor_after_ops_rotation_ok` also starts the signer and verifies its export.
4. `recordOpsGeneration` is new in cmd/certlease-signer's tests, since `prepare --role ops` is
   O7's.
5. `doctor_replaced_ops_generation_not_prepared` passed at RED: doctor.go needed no change.
6. The texts on prepare's refusal of role ops ("the ops key rotates in 03-13c") in
   cli-reference.md and signer-install.md are unchanged. Prepare opens to ops in O7, and the
   runbooks follow in O10.

Changed lines (committed, against the base, before this record): 8 files, 670 insertions,
121 deletions. go.mod and go.sum are unchanged.

## O8: root sign --ops-rotate

Base: `b3d26eb117fe5789ccf7c69f9ef9d8fe91f34346` (origin/main, PR #169). Branch
`p03/13c-o8-ops-root-sign`. Light class. Written in parallel with O7, so this section
was not committed with the slice. O9's record adds it.

**What changed.** `certlease root sign` takes `--ops-rotate FILE` and
`--ops-rotate-fingerprint SHA256:...` (cmd/certlease/root.go). FILE is the ops prepare
file that `certlease-signer ca-rotate prepare --role ops` writes. Its key, algorithm and
custody become the successor's ops key through O1's `SuccessorOptions.OpsRotate`, so the
builder's own refusal of the ops key in force and 03-13b's chain rule decide as for any
successor. The ops flags have the same usage rules as the log flags: each flag needs
`--prev`, the file needs the fingerprint, and the fingerprint needs the file. Each of
these refusals exits 2.

A fingerprint that is not the file's key is refused as `ops_rotate_fingerprint_mismatch`,
exit 1. The check runs before `successorBuilder` and `prepareBundle`, so nothing is
written or signed. The ops flags work beside `--log-rotate` and every CA flag. They are
inputs of the bundle like every other successor flag: a co-signer who leaves them out is
refused, and nothing is signed. The refusal's input list keeps its earlier text, as it
did for the log flags in 03-13b, because `successorInputs` pins it.

The log and ops prepare files now share one parser (`parseRotateFile` in
cmd/certlease/canext.go, behind `parseLogRotateFile` and the new `parseOpsRotateFile`
and `readOpsRotateFile`). A file of another role is refused, exit 1, naming the flag that
takes it: a CA role's file names `--ca-next or --ca-emergency`, and the other online
key's file names `--log-rotate` or `--ops-rotate`. Every refusal text of `--log-rotate`
is unchanged except one: its refusal of an ops file now says
`give it to --ops-rotate, not --log-rotate` and no longer names 03-13c. Root sign and
`trust verify --prev` print the change through the existing `OpsKeyLine`. `--log-rotate`,
the CA flags, `OpsKeyLine` and the key-line format are unchanged, and no existing golden
changed.

docs/cli-reference.md changes in its `root sign` section only: the synopsis, a prose
paragraph on the ops rotation and its refusal name, and the two flag rows, whose text is
the flag help word for word.

**Tests.**
- TestRootSignOpsRotate (cmd/certlease/root_test.go), 9 leaves, on the golden fixture.
  The new ops key is seed 60 at generation 2.
  - `ops_rotate_fingerprint_mismatch`, exit 1. The out-dir does not exist after the
    refusal.
  - `ops_rotate_needs_fingerprint` and `ops_rotate_fingerprint_without_file`, each exit
    2 with no out-dir.
  - `ops_rotate_needs_prev`, exit 2, on a genesis argument set that is otherwise
    complete, for each flag alone and both together.
  - `ops_rotate_file_of_ca_role_refused` (user, host and machine) and
    `ops_rotate_file_of_log_role_refused`, each exit 1 with no out-dir. Each is given the
    right fingerprint, so the role is what refuses the file.
  - `log_rotate_file_of_ops_role_names_ops_rotate`: the refusal names `--ops-rotate`,
    and `--ops-rotate` then takes the same file and fingerprint and prints the `CHANGED`
    line.
  - `ops_rotate_with_log_rotate_ok`: both key lines are `CHANGED`, with the new origin
    on the log line. The successor's ops and log entries are the two prepare files'
    keys.
  - `ops_rotate_with_ca_next_ok`: the CA line, `Log key change: unchanged` and the ops
    `CHANGED` line appear in root sign's display and in `trust verify --prev`. A
    co-signer without the ops flags is refused with nothing signed. The successor's log
    entry is the one in force.
- TestParseOpsRotateFile (cmd/certlease/canext_test.go), 6 leaves:
  - `ops_file_parses`;
  - `log_file_refused_names_log_rotate`;
  - `ca_file_refused_names_ca_flags`;
  - `unknown_role_refused`;
  - `prepare_file_rules_apply`: the rows of `prepareFileRefusals`, on an ops file. Its
    comment says "every rule", which is more than it tests. The ops copy of the
    `oversize_refused` row is 4,096 bytes, because "ops" is one byte shorter than
    "user", so the strict decoder refuses it for its trailing spaces and the size bound
    never runs. The size bound sits in the shared `parsePrepareFile` and is pinned by
    `TestParseCANextFile/oversize_refused` and `TestReadCANextFile`. The comment is
    left for a later slice to correct, because the slice was pushed once;
  - `log_rotate_file_of_ops_role_names_ops_rotate`: the parser-level twin of the CLI
    leaf.
- TestCeremonyGolden/successor_ops_rotate with two new goldens,
  `successor_ops_rotate.root_sign.golden` and `successor_ops_rotate.trust_verify.golden`.
  They were written by the repository's `-update-golden` flag, with `-run` restricted to
  that group, so no other golden was rewritten. Beside the goldens, the leaves assert
  `Log key change: unchanged`, `Ops key change: CHANGED ... -> <the file's fingerprint>`
  and `CA entries: unchanged`.
- The one existing assertion changed is the pin at root_test.go:2586,
  `TestRootSignLogRotate/log_rotate_file_of_ops_role_refused`. It changed in the feat
  commit, with its text. No other existing test or golden changed.

**RED** (507689b). The commit carried a `parseOpsRotateFile` stub that refused every
file, so canext_test.go compiled. The run was
`go test -race -count=1 -timeout 15m -v -run '^(TestRootSignOpsRotate|TestParseOpsRotateFile|TestCeremonyGolden|TestRootSignLogRotate)$' ./cmd/certlease/`.
It exited 1. Every failure was an assertion, with no panic and no build failure.
- All 9 TestRootSignOpsRotate leaves failed. The flag was undefined, so root sign exited
  2 with `flag provided but not defined`, and `log_rotate_file_of_ops_role_names_ops_rotate`
  met the old refusal text.
- 5 of the 6 TestParseOpsRotateFile leaves failed: the stub's error was not the wanted
  entry or refusal. `prepare_file_rules_apply` passed, because the stub refuses
  everything.
- `TestCeremonyGolden/successor_ops_rotate` failed in the `display` helper (exit 2), so
  its two leaves did not run. Every other TestCeremonyGolden group passed, and so did
  TestRootSignLogRotate, whose pin was still the old text in that commit.

**GREEN** (634109e). The same run exited 0 with 60 subtests passing.

**Verify.** The plan's command was run on the committed tree at 634109e with
`B=b3d26eb117fe5789ccf7c69f9ef9d8fe91f34346` and exited 0. `./cmd/certlease/` passed
under `-race` in 355.5 s. The slice adds exactly two files under
cmd/certlease/testdata/ceremony/ and changes no existing golden.

**Before the push**, `go test -race -count=1 -timeout 15m ./cmd/certlease/ ./internal/trust/`
exited 0: cmd/certlease took 383.9 s and internal/trust 3.4 s. The full `./...` suite
was not run locally, because O7's executor was running it on the same machine. CI runs
it.

**Mutants.** Each mutant is one exact replacement on 634109e and was never committed.
Each ran
`go test -race -count=1 -timeout 5m -v -run '^(TestRootSignOpsRotate|TestParseOpsRotateFile|TestCeremonyGolden|TestRootSignLogRotate)$' ./cmd/certlease/`.
The sha256 of root.go, 9250cc4d5cac7e78ca43f9fa3a7f20fb4c3b165f6e3b1c5488d6612588a9729d,
and of canext.go, 9ae63b8c92bfb478f31378b76996979bb44df1f07a9c79dcc0a528082b6d1d2a, were
equal before each mutant and after each restore.
1. The fingerprint was compared with the wrong flag's value:
   `ssh.FingerprintSHA256(pub), *opsRotateFP; got != want {` →
   `ssh.FingerprintSHA256(pub), *logRotateFP; got != want {`. Killed by
   `--- FAIL: TestRootSignOpsRotate/ops_rotate_fingerprint_mismatch`. It also failed
   `log_rotate_file_of_ops_role_names_ops_rotate`, `ops_rotate_with_log_rotate_ok`,
   `ops_rotate_with_ca_next_ok` and `TestCeremonyGolden/successor_ops_rotate`.
2. The check ran after a write: `got != want {` →
   `got != want && os.MkdirAll(*outDir, 0o750) == nil {`. The out-dir was written before
   the refusal. Killed by `--- FAIL: TestRootSignOpsRotate/ops_rotate_fingerprint_mismatch`
   ("out-refused exists after a refusal").
3. `--prev` was no longer required:
   `if !successor && (*opsRotate != "" || *opsRotateFP != "") {` →
   `if false && !successor && (*opsRotate != "" || *opsRotateFP != "") {`. Killed by
   `--- FAIL: TestRootSignOpsRotate/ops_rotate_needs_prev`.
4. An ops file was accepted by `--log-rotate` (canext.go): `case role == want:` →
   `case role == want || role == opsRole:`. Killed by
   `--- FAIL: TestRootSignOpsRotate/log_rotate_file_of_ops_role_names_ops_rotate`. It
   also failed `TestParseOpsRotateFile/log_rotate_file_of_ops_role_names_ops_rotate` and
   the changed pin `TestRootSignLogRotate/log_rotate_file_of_ops_role_refused`.
5. The entry was never handed to the builder: `base.OpsRotate = &opsEntry` →
   `_ = opsEntry`. Killed by
   `--- FAIL: TestCeremonyGolden/successor_ops_rotate/root_sign`. It also failed
   `TestCeremonyGolden/successor_ops_rotate/trust_verify`,
   `log_rotate_file_of_ops_role_names_ops_rotate`, `ops_rotate_with_log_rotate_ok` and
   `ops_rotate_with_ca_next_ok`.
6. The fingerprint became optional:
   `if *opsRotate != "" && *opsRotateFP == "" {` → `if false {`. Killed by
   `--- FAIL: TestRootSignOpsRotate/ops_rotate_needs_fingerprint`.
7. A log file was accepted by `--ops-rotate` (canext.go): `case role == want:` →
   `case role == want || role == logRole:`. Killed by
   `--- FAIL: TestRootSignOpsRotate/ops_rotate_file_of_log_role_refused`. It also failed
   `TestParseOpsRotateFile/log_file_refused_names_log_rotate`.

No mutant survived, so no test was added after GREEN.

**Lint.** golangci-lint v2.14.0 ran with the repository's configuration on `./...`, once
each for linux, `GOOS=windows` and `GOOS=darwin`. Each run reported 0 issues.

**Deviations.**
1. The RED commit adds a `parseOpsRotateFile` stub to canext.go that refuses every file,
   because canext_test.go does not compile without it. The feat commit replaces the stub.
2. The plan's file list for O8 names "the two flag rows" of docs/cli-reference.md. The
   slice also changes the `root sign` synopsis and adds a prose paragraph in the same
   section, as the brief allows.
3. Beyond the plan's list of leaves:
   - `ops_rotate_file_of_log_role_refused`;
   - TestParseOpsRotateFile;
   - in `log_rotate_file_of_ops_role_names_ops_rotate`, the check that `--ops-rotate`
     takes the refused file.
4. The plan's `log_rotate_file_of_ops_role_names_ops_rotate` exists twice, as a CLI leaf
   in TestRootSignOpsRotate and as a parser leaf in TestParseOpsRotateFile. The existing
   leaf `TestRootSignLogRotate/log_rotate_file_of_ops_role_refused` keeps its name; only
   its pinned text changed.
5. This SUMMARY section and the ROADMAP and STATE updates were left out of the slice so
   that it shares no file with O7. O9's record adds them.

6. The comment on `TestParseOpsRotateFile/prepare_file_rules_apply` claims more than the
   leaf tests: see Tests above.

**Pull request.** #170 shows 33 checks, all passing, including both e2e-keyrotation
lanes and fuzz. GitHub verified the signatures of both commits.

Changed lines (committed, against the base): 8 files, 425 insertions, 17 deletions. The
two goldens account for 71 of the insertions. go.mod and go.sum are unchanged.

## O7: ca-rotate prepare --role ops

Base: `b3d26eb117fe5789ccf7c69f9ef9d8fe91f34346` (origin/main, PR #169). Branch
`p03/13c-o7-ops-prepare`.

**What changed.**
- internal/signer/rotate.go:
  - `checkGenerationRole` accepts role ops. `ca-rotate prepare --role ops` records the next
    ops generation through the same path as the other roles: the custody of ops generation
    1 (`rotation_custody_mismatch`), the next free PIV slot of the shared pool, the
    distinctness checks, and `rotation_key_revoked`. Its ca_generation leaf is signed by the
    log key in force. Prepare opens only the log key in force and, with `--key`, the
    selected new key; the ops key in force is never opened, so a lost or compromised ops key
    can still be replaced.
  - `errOpsGenerations` is removed. retire-key of ops stays `rotation_role_not_supported`,
    and its text now names 03-13d as role log's does: "role ops: retire-key removes
    draining CA keys; removing an earlier ops key is 03-13d's". Role log's text is unchanged
    byte for byte. An unknown role's text names ops among the roles prepare takes.
  - The doc comments of `ErrRotationRole`, `PrepareGeneration`, `checkRotationRole` and
    `checkGenerationRole` say what holds now.
- cmd/certlease-signer/rotate.go: the command's summary, the `--role` help ("... or log (the
  log key) or ops (the ops key)", which keeps the substring TestCARotatePrepareLog pins) and
  `runCARotatePrepare`'s comment name the ops key.
- docs/cli-reference.md, in the ca-rotate section only: the prepare paragraph no longer says
  that prepare refuses ops, says that it never opens the ops key in force, and the
  retire-key sentence names an earlier ops key as 03-13d's; the `--role` row follows the
  help.
- docs/runbooks/signer-install.md: the `rotation_role_not_supported` line says that prepare
  takes user, host, machine, log and ops and that removing an earlier ops key is 03-13d's;
  the PIV slot sentence no longer names plans. docs/runbooks/ca-rotation.md's slot sentence
  likewise.
- cmd/certlease/runbook_test.go: TestSignerInstallSwitchFences pins the new refusal
  sentence instead of the old one.

**Tests.** TestPrepareOpsGeneration (internal/signer/rotate_test.go), 7 leaves:
- `prepare_ops_records_generation_2`: ops generation 2, software, at the genBackend's
  location; one row and one ca_generation leaf, whose checkpoint opens under log generation
  1. A start still reports ops generation 1, and the prepared generation then installs
  (O6's `installOps`) and is in force.
- `prepare_ops_after_rotation_records_generation_3`: generation 2 prepared and installed,
  generation 1 dropped from the backend; prepare records generation 3, and generation 2
  stays in force.
- `prepare_ops_custody_mismatch_refused`, `prepare_ops_revoked_key_refused`: as the log
  role's leaves, naming ops; nothing written.
- `prepare_ops_piv_takes_next_free_slot`: with the `slotCard` test backend in the package's
  ordinary test build, user takes slot 87 and ops generation 2 slot 88, and the row records
  88.
- `prepare_ops_does_not_open_ops_key_in_force/created` and `/selected`: ops generation 1 is
  dropped from the backend and a `routeBackend` records every open. Prepare succeeds, opens
  the log key, and opens no ops key when the backend creates the new one; with `--key` it
  opens only the new generation 2 by generation.
- `retire_key_ops_refused_names_03_13d`: after an ops rotation, retire-key of ops refuses
  `rotation_role_not_supported`, naming the ops key and 03-13d and not 03-13c, writes
  nothing and removes no key.

TestCARotatePrepareOps/`ca_rotate_prepare_role_ops` (cmd/certlease-signer/rotate_test.go),
modelled on TestCARotatePrepareLog: on the agent backend the command prints
`role ops generation 2 <fp> ssh-ed25519 agent` and the prepare file, writes a prepare file
of role ops, generation 2 and custody agent, and leaves two ops rows. Doctor exits 0, the
signer starts, the export passes audit verify with one ca_generation entry, and the help
names the ops role.

Changed existing tests (all in the GREEN commit): `TestPrepareLogGeneration`'s leaves
`prepare_ops_still_refused` and `retire_key_ops_refused`, the two assertions naming 03-13c,
are removed and replaced by `retire_key_ops_refused_names_03_13d`, with the function's doc
comment; the `keystore.RoleOps` row of TestPrepareGeneration's role loop is removed
(deviation 1); the runbook pin above. No other existing test changed.

**RED** (99ffe0b, tests only; nothing else was needed to build).
`go test -race -count=1 -timeout 15m -v -run '^(TestPrepareOpsGeneration|TestPrepareLogGeneration|TestPrepareGeneration)$' ./internal/signer/`
exited 1 on assertions, with no panic and no build failure. All 7 leaves of
TestPrepareOpsGeneration failed (8 with the two sub-rows): the accepted leaves and the
custody, revoked and slot leaves on "rotation_role_not_supported: role ops: ops key
generations arrive in 03-13c", and `retire_key_ops_refused_names_03_13d` because that text
names 03-13c. TestPrepareGeneration and TestPrepareLogGeneration passed, their ops leaves
included. In cmd/certlease-signer,
`-run '^(TestCARotatePrepareOps|TestCARotatePrepareLog)$'` exited 1:
`ca_rotate_prepare_role_ops` failed because the command exited 1 with the same refusal;
TestCARotatePrepareLog passed.

**GREEN** (9954eb7). The same runs, with TestRetireKey in internal/signer and
TestSignerInstallSwitchFences in cmd/certlease, passed: TestPrepareOpsGeneration (all 9
results), TestPrepareGeneration, TestPrepareLogGeneration, TestRetireKey,
TestCARotatePrepareOps, TestCARotatePrepareLog and TestSignerInstallSwitchFences.

**Verify** (the plan's command, on the content of 9954eb7): exit 0. `go vet` and gofmt clean;
internal/signer passed in 557.1 s, cmd/certlease-signer in 50.6 s and cmd/certlease in
368.6 s, all under `-race`.

**Full run** (`go test -race -count=1 -timeout 15m ./...` on 9954eb7, after the mutants):
exit 0. All 36 packages with tests passed. The slowest were internal/agent/apply at
834.1 s, internal/signer at 734.1 s and cmd/certlease at 377.6 s.

**Mutants.** Each was a replacement on 9954eb7 in internal/signer/rotate.go, never
committed. Each run was
`go test -race -count=1 -timeout 5m -v -run '^TestPrepareOpsGeneration$' ./internal/signer/`.
The sha256 of rotate.go (3f80f910e8586eed69f4e0174514bde1c13c33b1ec40855703f9e4ab67abd2b7)
was equal before each mutant and after each restore. None survived, and every kill was an
assertion.
1. The ops arm of `checkGenerationRole` kept refusing.
   `case keystore.RoleUser, keystore.RoleHost, keystore.RoleMachine, keystore.RoleLog, keystore.RoleOps:`
   → `case keystore.RoleUser, keystore.RoleHost, keystore.RoleMachine, keystore.RoleLog:`.
   Killed by `--- FAIL: TestPrepareOpsGeneration/prepare_ops_records_generation_2` and every
   other leaf that prepares ops.
2. retire-key admitting ops. `case keystore.RoleLog, keystore.RoleOps:` →
   `case keystore.RoleLog, keystore.RoleOps: if role == keystore.RoleOps { return nil }`.
   Killed by `--- FAIL: TestPrepareOpsGeneration/retire_key_ops_refused_names_03_13d`
   (`no_draining_entry` instead of `rotation_role_not_supported`).
3. (own) Prepare opens the ops key in force. `logKey, _, err := openKeyInForce(be, b, gens, "log")`
   → `if _, _, err := openKeyInForce(be, b, gens, "ops"); err != nil { return signerdb.CAGeneration{}, err }; logKey, _, err := openKeyInForce(be, b, gens, "log")`.
   Killed by `--- FAIL: TestPrepareOpsGeneration/prepare_ops_does_not_open_ops_key_in_force/created`
   and `/selected` (`bundle_key_unavailable`).
4. (own) The retire-key text names the log key for ops. `is 03-13d's", ErrRotationRole, role, role)`
   → `is 03-13d's", ErrRotationRole, role, keystore.RoleLog)`. Killed by
   `--- FAIL: TestPrepareOpsGeneration/retire_key_ops_refused_names_03_13d`.
5. (own) The ops key in force opened and its error ignored. The line of mutant 3 →
   `_, _, _ = openKeyInForce(be, b, gens, "ops"); logKey, _, err := openKeyInForce(be, b, gens, "log")`.
   Killed by `--- FAIL: TestPrepareOpsGeneration/prepare_ops_does_not_open_ops_key_in_force/created`
   and `/selected`, through the recorded open of ops generation 1.

**Lint.** golangci-lint v2.14.0 with the repository's configuration, on `./...` on 9954eb7,
for linux, `GOOS=windows` and `GOOS=darwin`: 0 issues each.

**UNVERIFIED.**
- A prepare of ops on the tpm and piv backends: the slot rule is applied by a test backend,
  and neither swtpm nor the fake card runs `--role ops`.
- No root ceremony signs an ops change from a prepare file yet (O8), and no end-to-end run
  covers the rotation (O9).

**Deviations.**
1. TestPrepareGeneration's role loop loses its `keystore.RoleOps` row (`role_ops_refused`),
   which pinned that prepare refuses ops. The plan named only the two leaves naming 03-13c;
   this leaf breaks with any implementation of the slice, and its removal was approved before
   the GREEN commit. `role_unknown_refused` stays, and TestRetireKey's `unsupported_role_refused`
   still checks retire-key of ops.
2. cmd/certlease/canext.go:97 (root sign's text for an ops prepare file, naming 03-13c) and
   its pin at cmd/certlease/root_test.go:2586 are unchanged: they belong to O8, and root sign
   cannot take an ops file until then.
3. The changed existing tests sit in the GREEN commit, beside the change that makes them
   obsolete, not in the RED commit.
4. Beyond the plan's list: `prepare_ops_does_not_open_ops_key_in_force` has the two rows
   `created` and `selected`, and `prepare_ops_records_generation_2` also installs the
   prepared generation.

Changed lines (committed, against the base, before this record): 8 files, 263 insertions,
54 deletions. go.mod and go.sum are unchanged.

## O9: TestOpsKeyRotation end to end, and the lane

Base: `8f6e048b362508ce48ee226bc81fd9a83f531ca9` (origin/main, PR #171). Branch
`p03/13c-o9o10-ops-e2e-runbook`, shared with O10 in one pull request. Light class: the
test and the lane change are one commit (592c919), with no RED pair, because O1 to O8
built the path and the test passes against main.

**What changed.**
- test/e2e/key_rotation_test.go (tags `e2e e2ekeyrotation`): TestOpsKeyRotation and its
  `keyRot` helpers. The helpers are a signer start that also returns the signer's log
  (`keyRotServe`), a stop and a restart of certlease-server with startServerEnv's
  arguments on the same ports and state directory (`keyRotStopServer`,
  `keyRotStartServer`), a KRL document verified under a given bundle (`keyRotKRLDoc`), the
  applier's last apply with its bundle version (`keyRotLastApply`, `keyRotWaitApply`), the
  wait for the host's first committed host certificate (`keyRotHostCertCommitted`) and the
  KRL version of a revoke answer (`keyRotRevoked`). The test reuses `joinHostCert` and
  `hostCertKR` (test/e2e/hostcert_test.go) unedited; no other e2e file changed.
- .github/workflows/e2e.yml: the e2e-keyrotation lane's `-run` list and PASS loop name
  `TestEmergencyCARotation|TestLogKeyRotation|TestOpsKeyRotation`. No job, matrix,
  timeout or check changed.

**The test, step by step.** certlease-server runs in front of a stoppable signer, with
the agent listener, and web1 is enrolled through it (`joinHostCert`, fetcher poll 5 s).
1. The host's first host certificate is committed before any login, because its
   install reloads sshd. c0 and c1 log in.
2. R1 (c1) is revoked through the admin CLI. The host applies its KRL under bundle v1
   and refuses c1, and c0 still logs in. The KRL route's document and certlease-server's
   kept copy (krl-served.json) verify under bundle v1's ops key and name bundle 1.
3. E1 is exported. The signer stops, and `ca-rotate prepare --role ops` records ops
   generation 2 (a new key in the role agent).
4. `root sign --ops-rotate` with a wrong fingerprint exits 1 with
   `ops_rotate_fingerprint_mismatch`, and its out dir does not exist. The right
   fingerprint signs. Root sign and trust verify each print
   `Ops key change: CHANGED <gen 1> -> <gen 2>`, `Log key change: unchanged` and
   `CA entries: unchanged`.
5. certlease-server stops. install-bundle with no `--previous` installs version 2 with
   the new ops key. The signer starts, and its log names the start publish under ops
   generation 2 of bundle v2. A missing line is `t.Errorf`, so a run without the start
   publish also shows what it costs in the steps after it.
6. certlease-server starts again on its state directory. The KRL route answers 200 with
   a KRL that verifies under bundle v2 and names it within 30 s of the restart, and that
   KRL fails under bundle v1 with `krl.ErrSigner`. The poll runs every 600 ms, inside the
   route's limiter. The server's log names its kept copy, at the version step 2 read, as
   the floor under the ops key of the earlier trust bundle v1.
7. The host's last apply is clean on bundle v2, with that KRL version or later and no
   error at all, so no `krl_signer_retired`.
8. c2, issued after the rotation, logs in. c1 (R1) stays refused.
9. R2 (c2) is revoked through the admin CLI, which prints its check against the
   root-pinned bundle. The route's KRL at R2's version or later verifies under bundle v2
   and fails under v1. Once the host applied it, c2 is refused and c0 still logs in.
10. The export taken at the end passes `certlease audit verify` with `--pin`, alone and
    with `--previous E1`, naming trust bundle v2.

Every refusal comes from its own loopback source (127.0.0.2 to .4). Admin requests: in
the first server process, joinHostCert spends ten (role add, host-group add and map, two
each; join-token, one; approve, three) plus one per host pending poll, and R1 is the
eleventh. The restarted server's limiter starts full, and R2 is its first. All of this
stays inside the bucket of 20, which refills one a second.

**Local pre-check.** The e2e loop of the plan's verify ran inside the namespace wrapper of
03-13b S8: `unshare -rm` bind-mounts a copy of /etc/hosts that maps certlease.localhost to
127.0.0.1, then `unshare -U` maps back to the caller's uid and gid. go test times on the
committed test (592c919), beside 03-13b S8's:

| OpenSSH | TestEmergencyCARotation | TestLogKeyRotation | TestOpsKeyRotation | package |
|---|---|---|---|---|
| 9.5p1 | 73.61 s (S8: 76.22 s) | 0.55 s (S8: 0.64 s) | 37.24 s | 127.15 s (S8: 99.06 s) |
| 10.5p1 | 72.91 s (S8: 76.95 s) | 0.55 s (S8: 0.59 s) | 34.04 s | 119.30 s (S8: 137.30 s) |

Each run had one `--- PASS:` line per test. The two workflow greps of the verify passed
as written, outside the wrapper. TestOpsKeyRotation alone, `-count=4` on 10.5p1: four
passes, 32.08 to 36.79 s.

**The measured KRL window.** From certlease-server's restart (just before its process
starts) to the first 200 with a generation-2 KRL: 33 ms on 9.5p1 and 34 ms on 10.5p1.
The first poll after /healthz answered already got it, with no 503 before it. In the
earlier runs of the same test it was between 32 and 35 ms. The signer published under the
new key before it served, so the restarted server's first KRL refresh found the new-key
KRL. The design bound of about 10 s (statusTTL plus krlTTL) applies when a server
was not restarted and still holds the old status; this test does not run that case.

**Mutants** (never committed). Each was one exact replacement on 592c919, run through the
e2e loop on 9.5p1 in the wrapper:
`go test -tags 'e2e e2ekeyrotation' -run '^(TestEmergencyCARotation|TestLogKeyRotation|TestOpsKeyRotation)$' -count=1 -timeout 12m -v ./test/e2e/...`.
1. O4's fallback removed, in internal/server/revoke.go (sha256
   f5753f34676ba71dab01281928897c8801ba5c0879be08318d9d7fafc7470a03 before and after):
   `if errors.Is(err, krl.ErrSigner) {` → `if false && errors.Is(err, krl.ErrSigner) {`.
   It was killed at step 6, by `--- FAIL: TestOpsKeyRotation (56.13s)` with "step 6: no
   KRL under ops generation 2 on the KRL route within 30s of certlease-server's restart
   (answers [503])". The other two tests passed.
2. O3's start publish removed, in internal/signer/krl.go (sha256
   aea6e2bab1d572fcaa957b1d4e7b3795cbb677392f6311bbb22879a8975870e3 before and after):
   `if !owed {` → `if !owed || true {`. It was killed by
   `--- FAIL: TestOpsKeyRotation (70.63s)`:
   - step 5's error: the signer's log has no start publish under ops generation 2;
   - step 6's fatal: no generation-2 KRL on the KRL route within 30 s (answers [503]).

   The restarted server's log repeated "KRL not served: ... it names the earlier trust
   bundle v1: an ops-key change the signer has not yet published a KRL for; waiting for
   its KRL under the ops key of v2". The plan names the host's step for this mutant. The
   route step comes first and fails for the same cause, the host step's source, so the
   run never reaches the host.

**Lint.** golangci-lint v2.14.0 with `--build-tags e2e,e2ekeyrotation` on ./test/e2e/...
reports no issue in key_rotation_test.go. Its 18 issues are all in other e2e files and
predate this slice. CI's lint runs without e2e tags. The full suite and CI's lint
invocation ran once for O9 and O10 together; the results are in O10's section.

**UNVERIFIED.**
- The window on a real host and network, and on a server whose disk or signer is slow:
  O9 measures it on loopback (the plan's list).
- The window of a certlease-server that is not restarted across the install (status
  cached at bundle v1, the new-key KRL refused until the status refresh). O4's
  `new_key_krl_waits_for_status` covers it in unit tests; no e2e run does.
- The CI lanes' times: this record precedes the pull request's checks.

**Deviations.**
1. The local OpenSSH builds sit in the cache directory made before the rename (03-13r),
   so `CERTLEASE_OPENSSH_PREFIX` named that directory, not the plan's
   `$HOME/.cache/certlease/openssh-$v`. CI builds into the plan's path.
2. The plan names the host's step as the killer of O3's mutant. It was killed one step
   earlier, at the KRL route, as mutant 2 above says.
3. Beyond the plan's list:
   - c0 as the control of every refusal;
   - the kept copy's check before the restart and the floor's log line after it;
   - each new-key KRL's refusal under bundle v1.
4. The wait for the committed host certificate (step 1) was added after the first run of
   mutant 2 failed at step 2 for another cause. The host's host-certificate install
   reloaded sshd while the refusal of c1 ran, so the refused login never reached
   authentication and sshd logged no "revoked by file". That race was in the test, not
   in the mutant: the joined host asks for its host certificate on a later poll than its
   first apply. The test was then changed before any push, and the pre-check and both
   mutants above ran on the changed, committed test.
5. The commit that records this slice also adds the O8 section (written in parallel with
   O7, not committed with it) and the ROADMAP and STATE entries O8 left out.

Changed lines (committed, against the base, before this record): 2 files, 382
insertions, 2 deletions. go.mod and go.sum are unchanged.

## O10: the runbook procedure, the hand-offs and completion

Base: O9's record (b795454), on the same branch and in the same pull request. Light class:
one commit (0f7c707) changes the docs and their pins together. No production Go code
changed.

**What changed.**
- docs/runbooks/ca-rotation.md:
  - Scope now names the ops key's own ceremony.
  - "Rotating the ops key" is new. It opens with five rules: one change per ceremony, no
    way back (`ops_key_not_newer`), agents first, and the attacker out first. The last
    rule says custody never changes, and after a wholly compromised backend the order is
    CA emergency, then ops, then log. The procedure then has six steps:
    1. The export, kept off the box.
    2. The prepare, with the fingerprint read aloud into the transcript.
    3. The ceremony, reading `Log key change: unchanged` and `Ops key change: CHANGED`.
    4. The install with no `--previous`, and each refusal marked burned or stop.
    5. The start publish and `ops_krl_not_published`, with systemd's restart bound.
    6. The server's window with its two log lines, the restarted server's floor line, and
       the hosts' wait.

    Two more rules close the section: the old ops key stays in the backend until 03-13d,
    and a host given an earlier ops key by other means accepts it.
  - "Run in CI" names TestOpsKeyRotation and what it leaves UNVERIFIED.
- docs/runbooks/signer-install.md:
  - The prepare section gains `--role ops`, with the sentence that an abandoned ops
    prepare holds one of the shared PIV generation slots until 03-13d removes old keys.
  - "Install an ops-key change" is new. It names `ops_key_not_newer` (install and walk),
    the ops form of `rotated_key_unavailable` and `ops_krl_not_published`, each with
    what the operator does.
- docs/runbooks/host-setup.md: the hour is no longer the end-to-end bound. The signer
  publishes under the new key before it serves, and the server's window is seconds. The
  hour stays only for an older signer that bypassed the start publish. The UNVERIFIED
  line now says "on a real host" and names TestOpsKeyRotation in CI.
- docs/runbooks/revoke.md: both 503 places name `ops_krl_not_published`.
- docs/runbooks/ceremony-transcript-template.md gains the `Ops key rotation` row.
- docs/adr/0012: the line on the ops key says its rotation is done and points at the
  procedure.
- docs/runbooks/server-install.md:323 drops ", 03-13c" (deviation 1).
- cmd/certlease/runbook_test.go:
  - TestOpsKeyRotationRunbook (new), with 56 sentence leaves and four subtests:
    `restart_bound`, `install_block_no_previous`, `replaced_sentences_gone` and
    `no_doc_names_the_ops_plan`. `restart_bound` pins the sentence in ca-rotation.md and
    signer-install.md, and the unit file's `RestartSec=5s`, `StartLimitBurst=5`,
    `StartLimitIntervalSec=10min` and `Restart=on-failure`. `no_doc_names_the_ops_plan`
    walks every file under docs/.
  - TestRootCeremonyPolicyChecks:
    - the `ops_rotate_sign` window;
    - the ops transcript row in the `transcript_template` window;
    - the prefixes `Ops key change: CHANGED ` and `Log key change: unchanged`. The
      ceremony goldens of O8 print both.
  - The plan-name allowlist of `TestCARotationSwitchRunbook/no_plan_numbers` drops
    03-13c.
  - The comment of TestSignerInstallSwitchFences no longer lists 03-13c.

  No other existing assertion changed.

**Verify.** The plan's command ran on the tree before the commit and exited 0:
- `go vet ./cmd/certlease/`;
- `go test -race -count=1 -timeout 15m ./cmd/certlease/`, which passed in 278.6 s;
- `git grep -n '03-13c' -- docs`, which is empty;
- the grep of `ops_krl_not_published` in signer-install.md, which matches.

After the last text change (one sentence dropped from step 6), the runbook tests ran again
and passed.

**Pin check** (never committed). In ca-rotation.md the sentence "systemd retries a transient
sign failure every 5 s, at most 5 starts within 10 minutes, after which the unit stays failed
until the operator runs `systemctl reset-failed certlease-signer` and starts it." was removed.
`go test -run '^TestOpsKeyRotationRunbook$'` then failed with
`--- FAIL: TestOpsKeyRotationRunbook/restart_bound (0.01s)` ("ca-rotation.md (ops_rotation)
lacks the restart bound ..."). The sentence was restored, the sha256
1aa92d65f2b6504a92a6117457e7dcee07f807be5138f50e178bb8565a97aed3 matched again, and the test
passed.

**Full suite and lint**, once for O9 and O10 together, on 0f7c707:
- `go test -race -count=1 -timeout 15m ./...` exited 0. All 36 packages with tests passed;
  the slowest were internal/agent/apply (645.9 s), internal/signer (593.3 s) and
  cmd/certlease (328.3 s).
- golangci-lint v2.14.0 ran with the repository's configuration on `./...`, as CI runs it,
  once each for linux, `GOOS=windows` and `GOOS=darwin`. Each run reported 0 issues.

**UNVERIFIED.**
- The procedure on a real signer host and fleet. The drill is 03-16's.
- The window of a server that is not restarted across the install, end to end. The runbook
  says so.
- An older agent across an ops rotation.
- The CI lanes' times: this record precedes the pull request's checks.

**Deviations.**
1. docs/runbooks/server-install.md is not in O10's file list. Its line 323 named 03-13c,
   which the plan's verify (`git grep -n '03-13c' -- docs` empty) does not allow. The
   owner's coordinator approved adding the file and removing only ", 03-13c". No pin held
   that sentence.
2. Step 1 of "Rotating the ops key" points at step 1 of "Rotating the log key" instead of
   repeating its export block. A fourth export-log block would break the existing pin
   `TestCARotationSwitchRunbook/exports_leave_the_box`, which counts three, and that test
   is not among the pins O10 may change.
3. The ops install block is pinned by its own subtest, `install_block_no_previous`, not
   by a new row in TestCARotationInstallBlocks, for the same reason.
4. One existing sentence was reworded beyond the plan's list, in host-setup.md's Limits
   bullet: "The hour counts only once ..." became "With an older signer, the hour counts
   only once ...". It was not pinned.

Changed lines (committed, against the base 8f6e048, O9 and O10 together, without
.planning): 10 files, 950 insertions, 23 deletions. O10's commit alone: 8 files, 568
insertions, 21 deletions. go.mod and go.sum are unchanged.

**Fix round** (2c4edb4, after the pull request opened). Docs and pins only; no production
code. Each change was checked against the code first.
1. Step 5 now checks the start publish: `systemctl is-active certlease-signer`, and the
   signer's journal line `msg="KRL published under the ops key in force before serving"
   ops_generation=<N>`, with its `ops_key=` and `bundle_version=`. Under `Type=exec`,
   `systemctl start` returns once the binary starts. doctor has no KRL check, and the
   export and audit verify pass without the publish.
2. A persisting "earlier trust bundle" line on the server now names its cause: a signer
   serving the new bundle skipped the start publish, because its binary is older or was
   downgraded. A signer that has not started sends no status, so the server cannot log that
   line.
3. The upgrade rule is renamed "Every agent upgraded before the rotation". The order stays
   the repository's usual one: signer and server first, then agents with their fetchers.
   T-03-484 needs only that every agent runs this version before the rotation.
4. In both runbooks, systemd restarts every failed exit except 78, not only transient sign
   failures. A `krl_too_large` start therefore needs `systemctl reset-failed
   certlease-signer` once the revocation set has shrunk.
5. `bundle_key_unavailable`:
   - Step 4 names it as the install's refusal for the log key in force, which every install
     opens (internal/signer/drain.go). It tells the operator not to start into the same
     failure.
   - The restart advice now covers only `ops_key_not_newer` from the install and
     `rotated_key_unavailable`.
   - At start, the refusal names either key by its role.

The pins changed with the text:
- TestOpsKeyRotationRunbook gains six leaves. Seven of its leaves and the `restart_bound`
  sentence are updated.
- `replaced_sentences_gone` now holds the five wrong phrasings.

Checks run:
- `go test -race -count=1 -timeout 15m ./cmd/certlease/` passed in 296.0 s.
- Pin check, never committed: with the journal line removed from step 5,
  `--- FAIL: TestOpsKeyRotationRunbook/start_publish_check_journal (0.00s)`. After the
  restore, the sha256 was equal (050212d3...02ec87) and the test passed.

Left for the backlog:
- the comment of TestOpsKeyRotation on its step order;
- `RestartPreventExitStatus=78` in the `restart_bound` pin;
- the word "burned" for `rotated_key_unavailable`;
- the `--prev-sha256` wording shared with four earlier sections.
