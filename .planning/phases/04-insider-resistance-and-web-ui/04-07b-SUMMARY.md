---
phase: 04-insider-resistance-and-web-ui
plan: 07b
subsystem: krl-statement
tags: [krl, audit-verify, directory, trust-bundle, format]
status: partial
requires: []
provides: [the certlease-installed/v1 KRL comment, krl.Installed and NewInstalled, krl.EncodeInstalled, krl.ParseInstalled, krl.HeaderComment, Parsed.Comment, audit verify's check of the statement, test/vectors/krl_installed_v1.hex, the statement in every KRL the signer publishes, a KRL publish after each directory install, spool.State.StatedDirectory and spool.VersionedDoc]
affects: [04-07b S3b, 04-07b S4]
requirements-completed: []
actuals:
  tasks: 3         # S1, S2 and S3a of 5 (S3b and S4 follow)
  commits: 12      # S1 (a58a6c0) and S2 (d2e85e7) as one squash commit each on main, and S3a's 10 measured by git rev-list --count 903542c..cb6af90, the plan commit included
plan_head_before: e72438e7f6a23637a1cec988b2f9df97f8d44626
plan_head_after: 9a56fe6969498c85dc8bc72032998094dd91f048    # the commit S3a's last record commit sits on
---

# Phase 04 Plan 07b: the KRL states what is installed, Summary

The plan runs in five slices. This file holds S1, S2 and S3a; S3b and S4 follow, so the plan stays `partial`.
`requirements-completed` stays empty: AUTHZ-03 completes with 04-09.

## S1: the statement in the KRL, and audit verify

Base: `e72438e7f6a23637a1cec988b2f9df97f8d44626`. Branch `p04/07b-s1-krl-states-directory`.

**What changed.**
- A KRL's header comment can be a statement: `certlease-installed/v1`, one space and one JSON object with
  `bundle_sha256`, `directory_version` and `directory_sha256`, in that order, without spaces. With no
  directory installed the version is 0 and its hash is empty.
- `krl.NewInstalled(bundle, directoryVersion, directory)` takes the stored bytes, not their hashes, so
  what is hashed is decided in one place: the bundle's bytes, and the directory's bytes without its
  signatures. `Comment` refuses a version without bytes and bytes without a version.
- `krl.EncodeInstalled` encodes a KRL with a statement; the comment counts towards `MaxKRL`. `Encode`
  writes the same bytes as before. `Parse` returns the comment byte for byte, and `ParseInstalled` accepts
  exactly the canonical form, at most 512 bytes.
- `certlease audit verify` re-encodes each published KRL without a statement and, if the hash differs, with
  the statement of the bundle and directory in force at that entry. Anything else is refused. The log holds
  a KRL's SHA-256 and not its bytes, so the command cannot show what a refused KRL stated.
- `Report` has `LastKRLStatement` and `LastKRLStatesInstalled`. The command prints a new last line,
  `last KRL states the installed directory: ...`, and `--json` has
  `last_krl_states_installed_directory`. "Installed" is the directory at the end of the log; the bundle's
  hash does not enter into that answer.
- docs/format-registry.md lists `certlease-installed/v1`.
- Nothing writes a statement yet (S2). No signer, server or agent code changed.

**Tests.** New: `TestInstalledStatement`, `TestKRLInstalledVector`, `TestOracleInstalledStatement`,
`FuzzParseInstalled`, `TestVerifyInstalledStatement`, and leaves in `TestEncode`, `TestEncodeSizeBound`,
`TestParse` and `TestAuditVerifyDirectoryLine`. Changed: `TestVerifyKRLPublishBeyondRowRange` passes the
directory to `verifyKRLPublish`, with the same expectation; `FuzzParseKRL` has the new vector as a seed.
The two existing golden-vector tests and their files are unchanged.

`krl_installed_v1.hex` is 653 bytes, SHA-256
`0b29648aabb0bd215a45d85eac3b6b9187aa9898bd521b4aac420fb3a7a0a6cc`. It was assembled from
`krl_full_v1.hex` outside the Go encoder, and the test compares it with the encoder's output.

**RED, then GREEN.** The test commit `c0c861a` holds declarations only and fails on assertions at every new
leaf except four that state what already held (`no_statement_bytes_unchanged`,
`foreign_comment_still_parses`, `no_statement_ok` and `no_statement_after_one_ok`). The change `cd69d49`
edits no test. GREEN: exit 0, no skip, both fuzzers
passed with `-fuzztime 60s`. In that run `FuzzParseKRL` stopped executing new inputs after about 27 s
(0 per second to the end, cause not established); run again alone with `-fuzzminimizetime 10x` it executed
for the whole 60 s (2147339 inputs) and passed. `go test -race` over internal/krl, internal/audit,
internal/signer, internal/agent/state and cmd/certlease: exit 0. The same over internal/tlog and
internal/wire, which pin docs/format-registry.md: exit 0. internal/krl/testdata is unchanged.
golangci-lint for linux, windows and darwin over the three changed packages: 0 issues.

**Mutants**, each one line, each restored:
1. The reader without the re-encoding comparison: `other_order_or_spaces_refused`.
2. Audit hashes the directory's signatures for its bytes: `other_directory_hash_refused`.
3. Audit hashes the policy for the bundle: `other_bundle_hash_refused`.
4. Audit without the comparison of the stated KRL's hash: `statement_of_the_previous_directory_refused`.
   The log is still refused, by the manifest's hash; the leaf fails on the cause.
5. Audit refuses a KRL without a statement: `no_statement_after_one_ok`.
6. The stated bytes not carried to the manifest check: `states_installed_ok`.
7. The report answers yes for any statement: `report_says_whether_stated` and `last_krl_states_it`.

**One fix round on pull request 203.** No verified log changes its verdict or its report.
- New leaf `TestVerifyInstalledStatement/states_installed_with_live_revocations`: a log with a live
  revocation, the KRL that lists it and states what is installed (accepted), and a correctly signed KRL with
  the same statement that leaves it out (refused, entry index and cause asserted). The earlier leaves all had
  an empty revocation set. It passed on the code as it was; re-encoding with `krl.Set{}` in place of the set
  in `verifyKRLPublish` fails it, and only it, among that test's leaves.
- `ParseInstalled`'s errors match `ErrNoStatement` only. For JSON that decodes to no valid statement they
  also matched `ErrMalformed`; the new assertions failed on that before the change.
- Comments, ADR 0010 and T-04-33 now say what holds: a comment `Parse` accepts and that is no statement
  leaves the KRL usable (`Parse` refuses an interior NUL, as before), and the encoder gives the same bytes
  for the same set, version, time and statement. installed.go no longer names sshd among what has been run.
- After the change: `go test -race` over internal/krl and internal/audit exit 0, golangci-lint for linux,
  windows and darwin 0 issues, `FuzzParseInstalled` 60 s passed.

**Deviations.**
- The plan words mutant 2 as "compares the directory's version only" and mutant 4 as "accepts any
  well-formed statement". Audit never sees a published statement, so neither can be written; mutants 2 to 4
  above are the nearest, and the leaves' wrong values are chosen so that 2 and 3 accept them.
- 981 changed lines without `.planning/` (935 before the fix round), above the plan's estimate of 550 to
  750; more than two thirds are tests.

**Not verified.**
- sshd with a KRL that carries a comment: only `ssh-keygen -Q` and `-Q -l` are run.
- A revocation set that fits `MaxKRL` only without the statement: no test reaches audit verify's handling of
  `ErrTooLarge` for the second encoding, nor its error for another encoding failure.
- Windows OpenSSH's reading of a KRL with a comment: the ssh-keygen comparison runs on Linux. The Windows
  CI job does not run internal/krl, so it does not read the vector; it runs cmd/certlease, whose tests
  build and verify KRLs with a statement.
- Nothing is run on a real installation.

## S2: the signer states what is installed

Base: `a58a6c0c01c9bcfd7d7e6b23918ec4403c2f06fa` (the merge of #203). Branch `p04/07b-s2-signer-states`, which
starts from `00734a9`, a correction of the plan's S2 text. Commits after it: 12 measured by
`git rev-list --count --first-parent --no-merges 00734a9..0c0500b`, plus the record commit and one text
correction on top of them (the earlier records, `93ef3a5` and `8c3978a`, are among the 12). Main was merged in once
(`45e0b6c`).

**What changed.**
- Every KRL the signer publishes states the SHA-256 of the bundle in force and the version and SHA-256 of
  the installed directory, also of one the policy in force does not authorize.
- `InstallDirectory` publishes a KRL after its transaction has committed and before it answers, under the
  lock it holds. A failed publish is logged and does not fail the install. Cancelling the caller's context
  does not cancel that publish.
- A KRL in force that answers for another installed pair than the one installed is due at once, in the
  minute loop and at start. A failed publish at start is logged and retried; only the ops-key case refuses
  the start.
- A KRL above `krl.MaxKRL` only with the statement is published without it and logged, and is then due
  after an hour or when the installed pair changes. A negative probe issuance needs room for the
  statement, whether its row publishes at once, rides or waits.
- A directory install whose COMMIT reached the disk although it returned an error: the signer keeps the
  old version loaded and works with it until a restart. The KRL in force goes on stating that version until
  the next publish (at most an hour, or the next revocation). A publish made after the failure finds that
  the stored directory version is not the loaded one and states nothing, until a restart.
- The start order is unchanged; signer.go changes for the new fields.
- signer-install.md has the upgrade order, revoke.md section 7 the statement, and enroll-user.md's
  signer-host section audit verify's new line.
- revoke.md section 4 shows the entries and KRL versions with the publish after each install, and section 7
  counts it (two `revoke` and three `krl_publish` entries for a `revoke user` that disables the user).
  enroll-user.md says what each `no` of audit verify's last line means. signer-install.md names the line of an
  installation without an installation ID, and what a slow ops key does to an install.

**What a host does now** (owner decision 2027-01-01). Every directory install and every new bundle brings a
KRL with other bytes, and the agent, which this slice does not change, never adds access in the swap that
changes the KRL. An addition therefore normally takes two swaps: an intermediate generation with the new KRL
and only what both versions allow, then the addition LoginGraceTime + 30 s later (150 s at the default).
Revocations, removals and an emergency that makes an installed next CA key the active one are still
immediate. host-setup.md, "How fast changes arrive", says this.

**Known limit.** The publish after an install signs with the ops key under the signer's lock, before the
install is answered. With an ops key that needs longer than `connDeadline` (10 s) the caller gets a timeout
although the directory is installed, and requests that need the lock wait as long.

**A crash between an install's commit and its publish** leaves the directory and its `directory_install`
entry committed and the previous KRL in force, which states the previous directory or nothing. audit verify
accepts that log and says that the last KRL does not state the installed directory. The next start
publishes: `TestKRLStatesInstalled/start_after_a_failed_publish_states_the_new_directory`, which produces
that state with a failing ops key and not with a crash.

**Tests.** New: `TestKRLStatesInstalled` in installed_test.go, with the plan's sixteen leaves and three more,
`start_after_a_failed_publish_states_the_new_directory`,
`loaded_directory_behind_the_stored_one_states_nothing` and `cancelled_caller_keeps_the_publish`. Changed
expectations in existing tests:
- `TestStartPublishUnderOpsKey/unchanged_ops_key_after_ca_install_publishes_nothing` is now
  `ca_install_with_unchanged_ops_key_publishes_the_new_bundle`. Old: the same KRL and no new
  `krl_publish` entry. New: one entry, and the KRL states the new bundle and still lists the serial revoked
  before the start.
- `TestKRLStartupAndRepublish`: the first KRL was the empty KRL, and is now the empty KRL that states no
  directory.
- `TestProbeIssue/krl_too_large_refuses_issuance/edge_exact_fits`: the fixture was tuned to `MaxKRL`
  without a statement, and is tuned smaller by the statement's length. Both assertions are unchanged.
- e2e `TestRevokeUserEndToEnd`: 3 `krl_publish` entries, now 8 (five directory installs).
- e2e `TestTPMCARotation`: audit verify counts 8 entries, now 9 (the start after the bundle installs
  publishes a KRL that states the new bundle).
- e2e `TestEmergencyCARotation`, step 8, adding the next user CA key: one wait and no intermediate, now an
  intermediate and the wait, with no sshd reload. While `current` names the intermediate the live KRL is the
  signer's new one and not the one from before the apply, the only user CA key listed is generation 2, and
  its certificate logs in; after the final swap generations 2 and 3 are listed, as before. The wait for the
  intermediate is one helper for steps 4 and 8. The promotion after it is unchanged: no intermediate and no
  wait.

**RED, then GREEN.** `5e81e87` holds the tests and only the unused field `statementLimit`. It fails on
assertions at the first four changed tests above and at every new leaf except
`loaded_directory_behind_the_stored_one_states_nothing` and `no_installation_id_publishes_nothing`, which
state what already held. `c380d73` edits no test. `7b0336b` adds one assertion, a revocation right after a
refused probe issuance, which passed at once. The fifth changed test, `TestTPMCARotation`, got its new
count in `145dbc7`. The sixth, `TestEmergencyCARotation`, got its new expectation in `704722a`; with the old
one step 8 fails on the change. Each new check of step 8 was made to fail once, by a temporary change to the
test alone: the KRL unchanged, another KRL, another CA line, the retired key's certificate for the login,
`current` moved, no intermediate, the wait, a reload, and another step in pending.json.
The additions of `e301380` passed at once too, since they need no change of behaviour:
the leaf `cancelled_caller_keeps_the_publish`, the revoked-serial assertion, and
`loaded_directory_behind_the_stored_one_states_nothing` with its steps in the order of a failed install (no
publish for the second install, no publish within the hour, then one that states nothing).
GREEN: `go test -race` over internal/signer, internal/audit, internal/server, cmd/certlease-signer,
cmd/certlease, internal/rootceremony and internal/signerclient exit 0. The e2e tests, first run, on the
change: 52 pass under the `e2e` tag; `TestHostCertNoTOFU` and
`TestHostTrustLongLines` fail at their start outside CI, by design, since they write in the real `~/.ssh`,
and CI runs them. The probe tests behind the `e2eprobe` and `e2emachine` tags pass. The TPM and
key-rotation lanes were not in that run. golangci-lint for linux, windows and darwin over internal/signer:
0 issues.

A later run on the code of `8afe3d9`. `go test -race -count=1` over the whole of internal/signer passes, and
gofmt, go vet and golangci-lint for linux, windows and darwin on internal/signer report nothing. The e2e
lanes, run locally on OpenSSH 10.5p1:
- `e2e`: 52 pass, with `TestHostCertNoTOFU` and `TestHostTrustLongLines` skipped.
- The probe and machine tests (`e2e e2eprobe e2emachine`): 5 pass.
- Rotation (`e2e e2erotation`): `TestCANextAndAbort` and `TestCARotationNoFailedLogin` pass.
  `TestHostCARotation` fails at its start outside CI, for the same reason as the two skipped tests.
- TPM (`e2e_tpm`, against swtpm): 6 pass.
- Key rotation (`e2e e2ekeyrotation e2ebreakglass e2eceremony`): `TestLogKeyRotation`,
  `TestOpsKeyRotation`, `TestBreakglassSSHDFacts`, `TestBreakglassMatch` and
  `TestSuccessorCeremonyRehearsal` pass. Step 8 of `TestEmergencyCARotation` failed here on its old
  expectation (above).
- Not run: the pkcs11, systemd and distribution lanes, and OpenSSH 9.5p1.

After main was merged in, on OpenSSH 10.5p1: the key-rotation lane passes, all six tests, on `704722a`
(`TestEmergencyCARotation` alone in 73 s, the five others beside it in 134 s), and `TestCANextAndAbort`
passes. The other lanes were not run again after the merge. gofmt and go vet, with the tags of the
key-rotation and rotation lanes, report nothing on test/e2e. golangci-lint for linux with those tags reports
nothing in key_rotation_test.go and ca_rotation_test.go; what it reports is in other e2e files, and in
revoke_test.go on lines that this slice does not change.

**Mutants**, each restored:
1. No publish after an install: `install_publishes_the_new_directory`.
2. The publish moved before the directory is set in memory: the same leaf (the KRL then states nothing,
   not the old directory).
3. A failed publish returned as the install's failure: `publish_failure_keeps_the_install`.
4. The loop looks at the KRL's age only: `loop_retries_after_failure`.
5. The size fallback removed: `too_large_with_statement_published_without`.
6. The start failure returned: `start_publish_failure_logged_not_returned`.
7. The probe size check without the statement: `probe_needs_room_for_the_statement/ride` and `/coalesced`.
8. The same for a probe that publishes at once: `probe_needs_room_for_the_statement/immediate`.
9. Without the check of the stored directory version:
   `loaded_directory_behind_the_stored_one_states_nothing`.
10. Every publish needs room for the statement: `too_large_with_statement_published_without` and
    `probe_needs_room_for_the_statement/immediate`.
11. The publish after an install under the caller's context, without `context.WithoutCancel`:
    `cancelled_caller_keeps_the_publish`.

**Deviations.**
- The plan names one place for the probe size check, `checkKRLFitsLocked`. A negative probe that publishes
  at once does not pass it, so `publishKRLLocked` applies the same rule in that transaction.
- The check of the stored directory version is not in the plan. Without it the signer would state a
  directory the log has replaced, and audit verify would refuse the log.
- Four files or tests changed that the plan does not name: the edge fixture above,
  test/e2e/revoke_test.go, test/e2e/tpm_rotation_test.go and test/e2e/key_rotation_test.go.
  test/e2e/ca_rotation_test.go has a corrected comment only.
- The plan expected no change in how hosts apply bundles. Additions now wait (above), and the plan's text on
  a partly merged plan is corrected.
- 1197 changed lines without `.planning/` (`git diff --numstat 903542c 0c0500b`), above the plan's estimate
  of 550 to 750; about two thirds are tests and fixtures.

**Not verified.**
- The upgrade order on a real installation, and what earlier releases of `certlease` and of the signer do
  (read from their code, not run).
- The COMMIT that reaches the disk although it fails: the leaf sets the loaded directory back.
- The size limit on a grown database: a lowered limit, and a set built in a transaction that is rolled
  back.
- The slow ops key: measured with a test key delayed by 11 s over the signer's socket, not with hardware
  and not committed as a test. The install's caller and a revocation sent during the publish each got an
  i/o timeout after 10 s, and the directory was installed and stated by the KRL.
- The sample output in revoke.md section 4 is from a local run of `TestRevokeUserEndToEnd` on OpenSSH
  10.5p1, not from CI.
- A directory whose version gains a digit after an edge-exact probe set was accepted makes the statement
  one byte longer; that KRL would be published without it. Not run.
- Windows OpenSSH's reading of a KRL with a comment, and real hosts.
- The wait is asserted end to end for a next CA key that arrives with a new bundle. No e2e test asserts it
  for an addition that only a directory install brings, such as a principal.
- certlease-server drops its directory cache at an install and not its KRL cache, so for up to 5 s a poll
  can bring the new directory with the KRL from before it. That addition gets no intermediate and waits only
  for what is left since the previous swap (read from the code, not run).
- The e2e-systemd lane adds a role, which now takes the wait; its 420 s deadline is not checked by a run
  here.

**Follow-up, not planned in this plan.** The agent compares the bytes of two KRLs. It could compare what
they revoke, which would remove the wait when only the statement changed.

## S3a: the spool reads the stated version

Base: `903542ca2b2688c4d50a515b461c0243f080f42e`. Branch `p04/07b-s3a-spool-stated`.

**What changed.**
- `spool.State` has `StatedDirectory`, a `spool.VersionedDoc` (version, body, signatures): the directory
  version that the statement in the newest complete KRL names (`krl.ParseInstalled`), when the spool holds
  that version complete. It is read also when it lies outside the window of `MaxVersionsPerKind` versions or
  below the floor, and taken from `Directories` when it is already there. Version 0 means none.
- The reader verifies neither the KRL nor the document. The field's comment says so, that only the version
  is matched (whether the document is the stated one, by its SHA-256, is for the reader that verifies), and
  that the applier's verify step (S3b) is to verify both before it uses the document.
- Of the KRL, the header alone is read: `krl.HeaderComment` returns the comment, reads nothing behind it and
  refuses a comment above `MaxInstalled` before it copies it. Nothing in the spool is verified at this point
  and the reader is the applier, which runs as root and otherwise verifies the signed manifest before it
  parses a KRL. `krl.Parse` reads its header with the same code; what it accepts, refuses and returns is
  unchanged. A KRL that is broken behind its header can give a hint, which is right for a hint that is
  unverified either way.
- Cost, measured once: `HeaderComment` of a 4 MiB KRL of revocations takes about 100 ns and allocates 224
  bytes, where `Parse` of the same takes about 30 ms and allocates 89 MB. Of a KRL whose comment fills the
  4 MiB it takes about 70 µs, the search for a NUL, and copies nothing.
- Everything `Read` returned before is the same. A KRL whose header does not read, a comment that is no
  statement, a statement of no directory, a version that is not complete in the spool and a file that cannot
  be read leave the field empty and do not fail the capture or cause its second attempt.
- Nothing outside internal/agent/spool reads the field, so no host behaves differently. No non-test file in
  internal/agent/apply, internal/agent/state or internal/agent/fetch changed.

**Tests.** New leaves of `TestSpool`: `stated_version_read_outside_the_window`,
`stated_version_inside_the_window_read_once`, `stated_version_below_the_floor_read`,
`newest_complete_krl_decides`, `broken_krl_gives_no_hint`, `no_statement_gives_no_hint`,
`none_installed_gives_no_hint`, `stated_version_missing_or_incomplete`,
`stated_file_refused_keeps_the_capture` and `statement_changes_nothing_else`. In internal/krl,
`TestHeaderComment` leaves `vectors_have_parse_s_comment`, `longest_comment_returned`,
`one_byte_too_long_refused`, `reads_nothing_behind_the_comment`, `header_refused` and
`long_comment_not_copied`, and `FuzzParseKRL` runs `HeaderComment` on every input and requires `Parse`'s
comment for whatever `Parse` accepts with a comment that fits.

One expectation changed, with the header reader: `TestSpool/broken_krl_gives_no_hint`. A KRL with a good
header and a bad section behind it gave no hint and now gives the stated version. A KRL that is empty, is no
KRL, has a wrong magic or is cut inside the header gives none. No expectation of the applier suite changed.

Fixtures of the applier suite:
- The harness's KRL states the newest bundle and directory the fixture has signed when the KRL is
  published; `states` gives another statement or none. `TestHarnessKRLStates` checks this.
- `testHost.publishDir` then publishes the next KRL with the offered KRL's revocations. `dirsAlone` turns
  that off for tests that need the directory alone.
- What runs how: by default a directory comes with its KRL. The directory comes alone (`dirsAlone`) where
  the test is about the wait, a move that only adds or only changes the probe file, a held addition of that
  kind (`TestProbeGate`'s pair, account and budget holds and `TestRunHeldTrigger`), a superseded widening,
  the KRL sequence, or a loop that reads the spool while it is written (`TestRunChecks`). The last of these
  tests got the lone directory in `9a56fe6`.
- A pass with a KRL beside the directory makes an intermediate swap first, and with that three tests passed
  without the rule they are for: `pending_marker_means_full_wait`,
  `last_swap_old_format_means_full_wait` and `superseded_target_reclassified`. With the lone directory each
  fails again without it (mutants 1, 2 and 11 below).
- `TestRunChecks` failed now and then for the same reason: a KRL written after its directory could be a
  second apply inside the quiet window the test waits for.
- KRLs that tests build for functions below the spool are unchanged.
- The KRL that test/e2e/agent_status_test.go builds keeps the statement of the current one when that has
  one.

**RED, then GREEN.** The test commit `8e0ea08` holds the declarations and the tests: the ten new leaves
fail on assertions and every older leaf passes. The change `2fd9dd9` edits no test. The fixtures follow in
`a55374d` and `04a29ce`.

**Mutants**, each one line in spool.go; the file's hash was equal before the first and after the last:
1. The stated document added to `Directories`: `statement_changes_nothing_else`.
2. Only a version that the window already holds: `stated_version_read_outside_the_window`.
3. An error for the stated file returned from the capture: `stated_file_refused_keeps_the_capture`.
4. The oldest KRL's statement used: `newest_complete_krl_decides`.
5. A KRL header error returned from the capture: `broken_krl_gives_no_hint`.
6. A stated file that is gone returned as the capture's error: `stated_version_missing_or_incomplete`.

The header reader, each one line in internal/krl or spool.go:
7. `HeaderComment` without the length limit: `one_byte_too_long_refused` and `long_comment_not_copied`.
8. The comment copied before it is refused: `long_comment_not_copied`.
9. The spool back on `Parse`: `broken_krl_gives_no_hint`.

The header reader's RED commit `284ac37` declares `HeaderComment` and changes no behaviour: its six leaves,
`FuzzParseKRL`'s seeds and `broken_krl_gives_no_hint` fail on assertions. The change `dad3107` edits no
test. `FuzzParseKRL` ran for 60 s with `-fuzzminimizetime 10x` (2800199 inputs) and passed.

**The applier's rules, before and after the fixtures.** Fifteen one-line mutants of the conditions that
decide waiting, widening, collapsing and recovery, each run with the applier suite of `903542c` and with the
one here. For every mutant both fail the same tests and leaves.

| mutant | fails, at both |
|---|---|
| no full wait for a pending marker | `TestApply/pending_marker_means_full_wait` |
| no full wait for an unreadable record | `TestApply/last_swap_old_format_means_full_wait` |
| another boot owes the wait too | `TestApply/other_boot_no_wait` |
| only the bound in force counts | none |
| only the recorded bound counts | none |
| no grace margin | `TestApply/two_step_order_and_wait` and others |
| a widening may change the KRL | `TestApply/widening_swap_with_other_krl_refused` |
| the wait never reads the spool | `TestApply/revocation_during_widening_wait_applied_at_once` and others |
| no wait | `TestApplyTracer` and others |
| a swap that is not monotone is made | `TestApply/swap_adding_and_removing_refused` |
| a superseded target that collapses is not held at its source | `TestProbeGate/superseded_target_reclassified` |
| a superseded target is never gated | `TestProbeGate/superseded_mixed_failure_keeps_removal` and others |
| recovery does not finish a commit | `TestApply/crash_anywhere_recovers` |
| recovery ignores a changed drop-in | none |
| recovery without the marker's generations | `TestRollbackSites/crash_at_settle_swap_on_kept_base_keeps_readd_out` |

With no wait, `TestApply/concurrent_apply_serialised` hangs at both and was skipped for the comparison. The
three mutants that no test fails are as uncovered at `903542c` as here.

The block coverage of internal/agent/apply is the same as at `903542c`: 3958 of 4723 blocks, no block lost.

**`TestRunChecks` under load**, 80 runs each while the signer's tests ran beside it: 10 failed before the
change to the test, none after.

**Runs on the final code.** `go vet` over internal/krl, internal/agent, internal/signer and internal/audit,
test/e2e with its tag, and gofmt: clean. `go test -race` over internal/krl, internal/agent/spool,
internal/agent/fetch, internal/agent/state, the KRL and revocation tests of internal/signer and
internal/audit and, in six groups by test name, internal/agent/apply (1441 tests and leaves passed, none
failed, 2 skipped): exit 0. golangci-lint for linux, windows and darwin over internal/krl,
internal/agent/spool and internal/agent/apply: 0 issues.

**Deviations.**
- `publishDir` publishes the next KRL itself instead of each test doing it.
- `TestHarnessKRLStates` is a test beside those the plan names.
- The slice also changes internal/krl (the header reader), which the plan first did not name for it.
- 836 changed lines without `.planning/`, above the plan's estimate of 250 to 450; more than three quarters
  are tests and fixtures.

**Not verified.**
- The e2e suite was not run locally, only vetted with its build tag. The branch of the e2e test that keeps a
  statement needs S2's signer, which came with the merge of main after these runs.
- `TestSelfTestIPv6DisabledHost` and `TestProbeStateIO/foreign_owner_resets` skip in the local
  environment.
- Nothing is run on a real installation.
