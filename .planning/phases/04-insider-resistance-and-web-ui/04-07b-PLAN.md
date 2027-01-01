---
phase: 04-insider-resistance-and-web-ui
plan: 07b
type: execute
wave: 1
depends_on: []
files_modified: [internal/krl/krl.go, internal/krl/parse.go, internal/krl/installed.go, internal/krl/installed_test.go, internal/krl/krl_test.go, internal/krl/oracle_test.go, internal/krl/fuzz_test.go, test/vectors/krl_installed_v1.hex, internal/audit/revoke.go, internal/audit/verify.go, internal/audit/verify_test.go, internal/audit/installed_test.go, cmd/certlease/audit.go, cmd/certlease/audit_test.go, docs/format-registry.md, internal/signer/krl.go, internal/signer/directory.go, internal/signer/signer.go, internal/signer/installed_test.go, "internal/signer/*_test.go", docs/runbooks/signer-install.md, docs/runbooks/revoke.md, docs/runbooks/enroll-user.md, internal/agent/spool/spool.go, internal/agent/spool/spool_test.go, "internal/agent/apply/*_test.go", test/e2e/agent_status_test.go, .planning/phases/04-insider-resistance-and-web-ui/04-07b-PLAN.md]
autonomous: false
requirements: [AUTHZ-03]

must_haves:
  truths:
    - "Every KRL the signer publishes states which trust bundle and which directory the signer has installed, in the KRL's comment and so under the KRL manifest's signature; sshd and ssh-keygen read the file as before"
    - "certlease audit verify derives the statement from the log's last bundle_install and directory_install before each krl_publish entry: a KRL that states anything else is refused, and one that states nothing is accepted and shown"
    - "Hosts and the CLI use the statement: a host takes exactly the directory the signer has installed, and the CLI builds on it (S3a, S3b and S4, whose tasks land with them)"
    - "go.mod, go.sum, certlease-server, internal/trust, internal/signerdb/migrations, internal/rootceremony and deploy are unchanged"
  artifacts:
    - path: "internal/krl/installed.go"
      provides: "the statement: its type, its canonical form and its strict reader"
    - path: "test/vectors/krl_installed_v1.hex"
      provides: "a KRL with a statement, its bytes pinned"
  key_links:
    - from: "internal/signer/krl.go (the one place that builds a KRL)"
      to: "internal/audit/revoke.go (verifyKRLPublish)"
      via: "both encode with internal/krl from the same three values, so signer and audit cannot disagree on the bytes"
    - from: "internal/signer/directory.go (InstallDirectory)"
      to: "internal/signer/krl.go"
      via: "a KRL is published right after the install commits, and by the minute loop when that publish failed"
---

<objective>
A host takes exactly the directory the signer has installed.

The signer is the one place that decides which directory is in force: it checks the admin quorum, the policy, the installation and the order of versions, and it records each install in the audit log. This plan lets the signer say so to everyone else. Each KRL it publishes states, in the KRL's comment, the SHA-256 of the installed trust bundle and the version and SHA-256 of the installed directory. The KRL manifest already binds the KRL's bytes, the installation, the bundle version, the KRL version, the time and the log index under the ops key's signature, and hosts already refuse an older KRL, so the statement needs no new document, route, message or namespace.

Hosts then use the statement as the rule for directories, the CLI uses it as the base for every edit and as the receipt of every install, and `certlease audit verify` checks each statement against the log.

AUTHZ-03 is served in part and does not complete here: 04-09 completes it.

Out of scope: any change to certlease-server, internal/trust, internal/signerdb/migrations, internal/rootceremony, deploy and docs/runbooks/root-ceremony.md (04-07 R4 owns that file); a new module; a rule for how new a new host's first KRL and directory must be (a later plan); inclusion proofs (04-02 and later), which show that a directory is in the log and complement this plan without replacing it.
</objective>

<execution_context>
@~/.claude/gsd-core/workflows/execute-plan.md
@~/.claude/gsd-core/templates/summary.md
</execution_context>

<context>
@.planning/ROADMAP.md
@.planning/REQUIREMENTS.md
@.planning/phases/03-linux-agent-and-revocation/03-13-PLAN.md
@internal/krl/krl.go
@internal/signer/krl.go

03-13-PLAN.md's "Delivery protocol" holds with this plan's names. What differs or matters most:
- **One pull request per slice**, branched from origin/main once the slices it depends on have merged: `p04/07b-s1-krl-states-directory`, `p04/07b-s2-signer-states`, and one branch for each later slice. The plan file lands with S1; the tasks and rules of S3a, S3b and S4 are added to it by those slices. S3a brings the threat row T-04-34, the other rows land with S3b and S4. `04-07b-SUMMARY.md` gains one section per slice and is the one file beyond `files_modified`. ROADMAP.md and STATE.md take the protocol's tracking edits and are left out of `files_modified`, because the orchestrator serializes them.
- **Goals, not dictation.** Names in backticks are fixed: `certlease-installed/v1`, its three keys, and the test and leaf names. Go names and messages are the executor's, within what the behaviour lists require them to say.
- **RED first** in every slice: tests marked (red) are committed first with declarations only, so they fail on assertions, never on a build; the next commit changes no test. A changed existing test counts as red when it fails before the change.
- **Mutants** per slice as the mutant rule states.
- **The git checks at the end of a verify command run outside `scripts/linux.sh`**, from the shell that starts it: inside, git does not work in a linked worktree and the check would show nothing. `BASE` is the commit of main the slice is branched from.
- **Stop rule:** stop and report if a slice passes about 1,500 changed lines or needs a file outside its list. `*_test.go` entries allow fixtures and the tests this plan names, nothing else.
- **Risk class: full** for S1, S2, S3a and S3b (audit, signer, agent trust state). S4 is cmd/certlease only and light by the rule of 2026-12-09, but it gets RED first, mutants and a full-strength pass.
- Runbook and reference text goes with the slice that makes it wrong. What no test runs is marked UNVERIFIED.
- Comments cite `(04-07b)`.
</context>

## Owner decisions this plan relies on

Owner decisions of 2026-12-31:
- **O1. A host takes only the directory the signer states is installed.** The statement lies in the signed KRL.
- **O2. A host whose stored directory differs from the signer's takes the signer's next higher version by itself**, without `reset-directory`. An older version, or other bytes at the stored version, is still refused and reported.

Earlier decisions kept: D-R2 (a refused bundle or directory step never stops the KRL), Q1 of 2026-10-25 (a KRL's version is max(previous + 1, issued_at)), and the lean process of 2026-12-09.

## Planner decisions

**The statement.**
- The comment is `certlease-installed/v1`, one space, and one JSON object with the keys `bundle_sha256`, `directory_version` and `directory_sha256`, in that order, without spaces. The reader is strict: known keys only, 64 lowercase hex digits per hash, at most 512 bytes, and the parsed value must encode back to the same bytes.
- `internal/krl.Parse` returns the comment. A comment that `Parse` accepts and that is no statement leaves the KRL usable: revocations do not depend on it.
- **No directory installed** is stated as version 0 with an empty hash, so readers can tell it from a KRL that states nothing.
- **The installed directory is stated also while the policy in force does not authorize it** (after an admin-set change). The statement says what is installed; authorization stays the reader's own check.

**The signer.**
- The statement is built where the KRL is built, from the installed bundle's and directory's stored bytes.
- A KRL is published right after a directory install has committed, before the install is answered, under the same lock. A failed publish is logged and does not fail the install.
- The loop that runs every minute also publishes when the stored KRL states something else than what is installed. The same check runs at start and covers a bundle change, since a bundle is installed only while the signer is stopped. At start a failure for this reason alone is logged and retried; only the existing ops-key case refuses the start.
- **Revocations before the statement:** if a KRL is above `MaxKRL` only because of the statement, it is published without one. Such a KRL is not republished every minute; it is due again after an hour, or when the installed pair or the revocations change. The size check before a probe certificate is issued (`checkKRLFitsLocked`) requires room for the statement too, so that probe rows cannot push it out.
- An installation without an installation ID publishes no KRL, as before, and so states nothing.
- **Effect of the extra KRL.** Its version is max(previous + 1, issued_at), a case audit verify and hosts already accept. Several installs within one second run the version ahead of the clock by one each; later KRLs then use previous + 1 until the clock has passed. Each install costs one more log entry.

**audit verify.**
- For each krl_publish entry it derives the statement from the last bundle_install and directory_install before it and accepts the KRL encoded with exactly that statement or with none.
- **A KRL without a statement is accepted also after one that had it.** A signer put back to an earlier release, or a revocation set at the size limit, must not make the log unverifiable for good. Leaving the statement out only makes directories wait; a false statement is refused. The command prints whether the last KRL states the installed directory.

**The spool.**
- The applier's spool reader also returns the directory version that the spool's newest complete KRL states, apart from the versions it reads today. That version is read also when it lies outside the window of `MaxVersionsPerKind` versions.
- The KRL is only a hint here for which file to read: nothing in the spool is verified at this point, and the spool reader says so. Whoever uses the document verifies the KRL and the document first.
- **The KRL's header alone is read** (`krl.HeaderComment`, which `krl.Parse` shares its header code with, so the two cannot differ). Nothing in the spool is verified at this point and the reader is the applier, which runs as root and otherwise verifies the signed manifest before it parses a KRL. The hint needs only the header comment, so no section is read, and a comment above 512 bytes is refused before it is copied. A KRL that is broken behind its header can therefore give a hint, which is right, since the hint is unverified either way.
- The reader matches the stated version only. Whether the document is the stated one (its SHA-256) is for the reader that verifies.
- The hint never costs the capture anything: a KRL whose header does not read, a comment that is no statement, a stated version that is not in the spool and a file that cannot be read all leave the field empty, and everything else is returned as before.
- No decision on a host changes with S3a: the versions read today, what is ignored, `More` and the order of steps stay, and nothing reads the new field until S3b.
- The applier's test fixtures publish KRLs that state what the fixture's signer has installed, as the signer does since S2.

**Upgrade order.** First certlease on every machine that runs `audit verify`, `directory resign` or `revoke recover` (all three verify the log), then the signer, then the agents (fetcher and applier together). certlease-server is not part of it. An agent of S3b upgraded before the signer keeps applying bundles and KRLs; its directories wait until the signer states one.

## Slices and order

Merge order **S1, S2, S3a, S3b, S4**. S3a may be open beside S2, and S4 beside S3b: they share no code file, only two documents.

| id | goal | risk class | depends on | est. lines |
|---|---|---|---|---|
| S1 | The statement in internal/krl, and audit verify | full | none | 550-750 |
| S2 | The signer states and publishes | full | S1 | 550-750 |
| S3a | The spool reads the stated version; the fixtures state what is installed | full | S1 | 250-450 |
| S3b | The host rule, its codes, the fetcher and the runbook | full | S2, S3a | 900-1,200 |
| S4 | The CLI's base, receipt and lists | light, full-strength pass | S1, S2 | 650-850 |

**Deploying a partly merged plan.** S1: certlease accepts statements that nobody makes yet. S2: agents of earlier releases ignore the comment; audit machines need S1 first. S3b and S4 need a signer with S2. Every merged state applies revocations and removals as main did before this plan. From S2 on an addition normally waits LoginGraceTime plus 30 s, also with unchanged agents: a directory install or a new bundle brings a new KRL, and the agent adds no access in the swap that changes it.

<tasks>

<task type="tracer">
  <name>S1: The statement in the KRL, and audit verify</name>
  <files>internal/krl/installed.go (new), internal/krl/installed_test.go (new), internal/krl/krl.go, internal/krl/parse.go, internal/krl/krl_test.go, internal/krl/oracle_test.go, internal/krl/fuzz_test.go, test/vectors/krl_installed_v1.hex (new), internal/audit/revoke.go, internal/audit/verify.go, internal/audit/verify_test.go, internal/audit/installed_test.go (new), cmd/certlease/audit.go, cmd/certlease/audit_test.go, docs/format-registry.md</files>
  <read_first>internal/krl/krl.go (`Encode` :153, the header at :217, the doc comment at :7); internal/krl/parse.go (:117, the comment; `Parsed`); internal/krl/krl_test.go (:83, `TestKRLGoldenVector`, `TestKRLFullGoldenVector`, `TestEncodeSizeBound`); internal/krl/oracle_test.go (`rawKRLComment`, `TestOracleSSHKeygenKRL`); internal/audit/revoke.go (:455-520, `verifyKRLPublish`); internal/audit/verify.go (`anchor`, `directoryInForce`, the `krl_publish` case at :1838, `Report`); internal/audit/verify_test.go (:2576, :2985, :3012, the direct call); cmd/certlease/audit.go (`printLastDirectory` :224, `verifyResult`); docs/format-registry.md (Evidence types and other prefixes :169, Installation binding).</read_first>
  <behavior>
    - A KRL can be encoded with or without a statement; without one the bytes are what they were, and every existing vector is unchanged.
    - `Parse` returns the comment; the statement reader accepts exactly the canonical form and says for anything else that there is no statement.
    - ssh-keygen gives the same answers for a KRL with and without a statement.
    - audit verify accepts a KRL that states exactly what the log has installed at that point, or nothing; every other statement is refused with the entry named. `Report` and the command say whether the last KRL states the installed directory, in text and in the JSON output.
  </behavior>
  <action>
Tracer for the plan: one KRL with a statement goes from the encoder through a log entry to audit verify's verdict, before the signer writes any.

Required tests (red = fails before the change):
- `TestInstalledStatement` (red) leaves `round_trip`, `no_directory_is_version_zero`, `version_zero_with_hash_refused`, `version_without_hash_refused`, `unknown_key_refused`, `other_order_or_spaces_refused`, `uppercase_hash_refused`, `other_prefix_is_no_statement`, `empty_comment_is_no_statement`, `over_512_bytes_refused`.
- `TestEncode` leaves `statement_in_comment` (red) and `no_statement_bytes_unchanged`; `TestParse` leaves `comment_returned` (red) and `foreign_comment_still_parses`; `TestEncodeSizeBound` leaf `statement_counts` (red).
- `TestKRLInstalledVector` (red): the vector decodes, re-encodes byte for byte, and its SHA-256 is logged. The two existing golden-vector tests are unchanged.
- `TestOracleInstalledStatement` (red): ssh-keygen -Q answers the same for revoked and unrevoked keys, certificates and serials with and without the statement, and -l prints it.
- `FuzzParseInstalled`: no panic; what parses encodes back to the same bytes. `FuzzParseKRL` gains the vector as a seed. Both run 60 s clean.
- In internal/audit/installed_test.go, `TestVerifyInstalledStatement` (red) leaves `states_installed_ok`, `states_no_directory_ok`, `no_statement_ok`, `no_statement_after_one_ok`, `other_directory_version_refused`, `other_directory_hash_refused`, `other_bundle_hash_refused`, `statement_of_the_previous_directory_refused`, `unauthorized_directory_still_stated_ok`, `statement_follows_bundle_install`, `report_says_whether_stated`.
- `TestAuditVerifyDirectoryLine` leaves `last_krl_states_it` and `last_krl_states_nothing` (red).

Existing tests that change: the direct call of `verifyKRLPublish` in `TestVerifyKRLPublishBeyondRowRange` gains the directory argument. No other expectation changes.

Mutants (each killed by the named leaf): (1) The re-encoding check left out of the reader: `TestInstalledStatement/other_order_or_spaces_refused`. (2) audit compares the directory's version only: `TestVerifyInstalledStatement/other_directory_hash_refused`. (3) audit leaves the bundle's hash out of the comparison: `TestVerifyInstalledStatement/other_bundle_hash_refused`. (4) audit accepts any well-formed statement: `TestVerifyInstalledStatement/statement_of_the_previous_directory_refused`. (5) audit refuses a KRL without a statement: `TestVerifyInstalledStatement/no_statement_after_one_ok`.

docs/format-registry.md gains `certlease-installed/v1` under the prefixes, with one sentence saying that the KRL manifest binds it to the installation. Out of scope: any signer, agent or directory command change.
  </action>
  <verify>
    <automated>bash scripts/linux.sh 'exec 2>&1; go vet ./internal/krl/ ./internal/audit/ ./cmd/certlease/ && test -z "$(gofmt -l internal/krl internal/audit cmd/certlease)" && go test -race -count=1 -timeout 15m -v -run "^(TestInstalledStatement|TestEncode|TestParse|TestEncodeSizeBound|TestKRLInstalledVector|TestKRLGoldenVector|TestKRLFullGoldenVector|TestOracleInstalledStatement|TestOracleSSHKeygenKRL)$" ./internal/krl/ && go test -race -count=1 -timeout 15m -v -run "^(TestVerifyInstalledStatement|TestVerifyKRLPublishBeyondRowRange|TestVerifyRevocations|TestVerifyLastKRL)$" ./internal/audit/ && go test -race -count=1 -timeout 15m -v -run "^TestAuditVerifyDirectoryLine$" ./cmd/certlease/ && go test -run "^$" -fuzz "^FuzzParseInstalled$" -fuzztime 60s ./internal/krl/ && go test -run "^$" -fuzz "^FuzzParseKRL$" -fuzztime 60s ./internal/krl/ && go test -race -count=1 -timeout 15m ./...' && out=$(git status --short -- internal/krl/testdata) && test -z "$out"</automated>
    <fails_when>non-zero exit: a test fails, a fuzz run fails or leaves a corpus file, or the full suite fails.</fails_when>
  </verify>
  <done>A KRL can state the installed bundle and directory; audit verify checks each statement against the log and accepts a KRL without one; every KRL written before keeps its bytes and its verdict.</done>
</task>

<task type="auto" tdd="true">
  <name>S2: The signer states what is installed</name>
  <files>internal/signer/krl.go, internal/signer/directory.go, internal/signer/signer.go (only if the start order needs it), internal/signer/installed_test.go (new), internal/signer/krlloop_test.go, internal/signer/opskey_test.go, other internal/signer/*_test.go files whose counts change, docs/runbooks/signer-install.md, docs/runbooks/revoke.md, docs/runbooks/enroll-user.md (the signer-host section only)</files>
  <read_first>internal/signer/krl.go (all: `publishKRLLocked`, `buildKRLLocked`, `checkKRLFitsLocked`, `krlLoop`, `republishIfDue`, `publishNowLocked`, `publishAtStart`, `opsKRLOwed`, `loadKRL`, `checkKRLLogged`); internal/signer/directory.go (`InstallDirectory`, `setDirectoryLocked`, `loadDirectory`); internal/signer/recovery.go (:354-365); internal/signer/krlloop_test.go; internal/signer/opskey_test.go (`TestStartPublishUnderOpsKey`); internal/signer/directory_test.go (`TestDirectoryConcurrent`, `TestDirectoryLogConsistency`); internal/signer/statuswriters_test.go; docs/runbooks/revoke.md sections 6 and 7; docs/runbooks/enroll-user.md "Confirm on the signer host".</read_first>
  <behavior>
    - Every KRL the signer publishes, for whatever reason, states the installed bundle and directory, and the exported log verifies.
    - An install is followed by exactly one more KRL before its answer; a refused install by none. A failed publish leaves the install in force and answered as installed, and the loop publishes within a minute.
    - A start with a stored KRL that states nothing or something else publishes one; a failure there is logged, the signer serves, and the loop retries. A start whose stored KRL states what is installed and is under an hour old publishes nothing.
    - A revocation set that fits without the statement but not with it is published without; it is not published again at the next tick.
  </behavior>
  <action>
Required tests in internal/signer/installed_test.go, `TestKRLStatesInstalled` (red), each leaf ending with a verified export where a log is written: `first_krl_states_no_directory`, `install_publishes_the_new_directory`, `refused_install_publishes_nothing`, `publish_failure_keeps_the_install`, `loop_retries_after_failure`, `start_with_an_unstated_krl_publishes`, `start_after_bundle_install_publishes`, `start_publish_failure_logged_not_returned`, `start_with_a_current_krl_publishes_nothing`, `revoke_and_hourly_krl_state_it`, `installs_in_one_second_have_rising_versions`, `unauthorized_directory_still_stated`, `too_large_with_statement_published_without`, `published_without_is_not_due_each_minute`, `probe_needs_room_for_the_statement`, `no_installation_id_publishes_nothing`.

Existing tests that change, each named with its new expectation in the pull request:
- `TestStartPublishUnderOpsKey/unchanged_ops_key_after_ca_install_publishes_nothing` becomes `ca_install_with_unchanged_ops_key_publishes_the_new_bundle`: one KRL at start, for the statement; the start is not refused if it fails.
- `TestKRLStartupAndRepublish`: the first KRL is the empty set with the statement for version 0; its counts stay.
- Tests that count leaves or KRLs after a directory install gain one per install. `TestOpsKeyRotationInstall/install_appends_one_leaf` is unchanged, since a bundle install runs while the signer is stopped.
- `TestStatusWriters` is unchanged.

Mutants (each killed by the named leaf): (1) No publish after an install: `TestKRLStatesInstalled/install_publishes_the_new_directory`. (2) The publish made before the installed directory is set in memory: the same leaf. (3) A failed publish returned as the install's failure: `TestKRLStatesInstalled/publish_failure_keeps_the_install`. (4) The loop looks at the KRL's age only: `TestKRLStatesInstalled/loop_retries_after_failure`. (5) The size fallback removed: `TestKRLStatesInstalled/too_large_with_statement_published_without`. (6) The start failure returned: `TestKRLStatesInstalled/start_publish_failure_logged_not_returned`. (7) The probe size check without the statement: `TestKRLStatesInstalled/probe_needs_room_for_the_statement`.

Runbooks: signer-install.md gets the upgrade order of this plan (audit machines, signer, agents) and says that a signer put back to an earlier release states nothing (what hosts do then is written with S3b). revoke.md section 7 says what the comment is and that an install publishes a KRL. enroll-user.md's signer-host section adds audit verify's new line. revoke.md section 7 and signer-install.md also say what a certlease from 03-03 up to the release before S1 answers for a log with statements: that a KRL's SHA-256 differs ("an entry omitted, added or pruned early?"). That is an older binary, not tampering. Pins in cmd/certlease/runbook_test.go must stay green unchanged. Out of scope: any wire, server or migration change.
  </action>
  <verify>
    <automated>bash scripts/linux.sh 'exec 2>&1; go vet ./internal/signer/ && test -z "$(gofmt -l internal/signer)" && go test -race -count=1 -timeout 15m -v -run "^(TestKRLStatesInstalled|TestKRLStartupAndRepublish|TestKRLRepublishAfterClockStepBack|TestStartPublishUnderOpsKey|TestOpsKeyRotationInstall|TestDirectoryConcurrent|TestDirectoryRestart|TestDirectoryLogConsistency)$" ./internal/signer/ && go test -race -count=1 -timeout 15m ./cmd/certlease/ && go test -race -count=1 -timeout 15m ./...' && git diff --quiet "$BASE" -- internal/server internal/wire internal/signerdb/migrations go.mod go.sum</automated>
    <fails_when>non-zero exit: a test fails, a file this plan leaves alone changed, or the full suite fails.</fails_when>
  </verify>
  <done>From the signer's first start on, the KRL it serves states the installed bundle and directory, a directory install is followed by its KRL at once or within a minute, and no revocation is held back by the statement.</done>
</task>

<task type="auto" tdd="true">
  <name>S3a: The spool reads the stated version</name>
  <files>internal/krl/parse.go, internal/krl/installed.go, internal/krl/krl_test.go, internal/krl/fuzz_test.go, internal/agent/spool/spool.go, internal/agent/spool/spool_test.go, internal/agent/apply/*_test.go, test/e2e/agent_status_test.go</files>
  <read_first>internal/agent/spool/spool.go (`State`, `Read`, `readOnce`, `pick`, `pickAbove`, `readCapped`); internal/agent/spool/spool_test.go; internal/krl/installed.go (`ParseInstalled`, `NewInstalled`, `EncodeInstalled`); internal/krl/parse.go (`Parse`); internal/agent/apply/apply.go (the call of `spool.Read`) and preflight.go (its call); internal/agent/apply/harness_test.go (`krlWithHeader`, `publishKRL`, `publishKRLNaming`); internal/agent/apply/rollbackkeep_test.go, breakglass_test.go and interleave_test.go (their own KRLs); test/e2e/agent_status_test.go (its KRL).</read_first>
  <behavior>
    - `Read` returns the directory document that the newest complete KRL states, in a field of its own, when the spool holds that version complete: inside the window, above it and below the floor.
    - Everything `Read` returned before is the same with and without a statement: the three version maps, the KRL, the ignored names, `More` and the error.
    - A KRL whose header does not read, a comment that is no statement, a statement of no directory, a version that is not complete in the spool, and a file that is a symlink, too large or gone leave the field empty and never fail the capture.
    - Only the KRL's header is read for the hint: nothing in the spool is verified at this point and the applier runs as root. What `Parse` accepts, refuses and returns is what it was.
    - The applier's tests run with KRLs that state the fixture's installed bundle and directory.
  </behavior>
  <action>
Tests first, in spool_test.go, as leaves of `TestSpool` (red): `stated_version_read_outside_the_window`, `stated_version_inside_the_window_read_once`, `stated_version_below_the_floor_read`, `newest_complete_krl_decides`, `broken_krl_gives_no_hint`, `no_statement_gives_no_hint`, `none_installed_gives_no_hint`, `stated_version_missing_or_incomplete`, `stated_file_refused_keeps_the_capture` (symlink, oversize, FIFO) and `statement_changes_nothing_else` (the same spool with a KRL with and without a statement: every other field equal).

The stated file is opened only through the spool's own capped reader, and only by a name built from the parsed number.

The KRL is read by `krl.HeaderComment` alone: nothing in the spool is verified at this point, so no section of the KRL is parsed by the reader. `Parse` reads its header with the same code. `TestHeaderComment` (red) in internal/krl leaves `vectors_have_parse_s_comment`, `longest_comment_returned`, `one_byte_too_long_refused`, `reads_nothing_behind_the_comment`, `header_refused` and `long_comment_not_copied`, and `FuzzParseKRL` gains the invariant that both return the same comment. `broken_krl_gives_no_hint` covers both sides: broken in the header, no hint; broken only behind it, the hint.

Fixtures: the harness's KRL states by default the newest bundle and directory the fixture has signed when the KRL is published, with a way to state something else or nothing. Tests that offer a new directory alone then publish the next KRL after it, as the signer does, unless the lone directory is what the test is about. A KRL published with a directory can bring an intermediate generation where there was none; every expectation that changes for that reason is named in the pull request, old and new. No other expectation changes.

Mutants (each killed by the named leaf): (1) The stated version added to the versions read before: `statement_changes_nothing_else`. (2) The window applied to the stated version: `stated_version_read_outside_the_window`. (3) An error for the stated file returned: `stated_file_refused_keeps_the_capture`. (4) An older KRL's statement used: `newest_complete_krl_decides`. (5) A header error returned: `broken_krl_gives_no_hint`.
  </action>
  <verify>
    <automated>bash scripts/linux.sh 'exec 2>&1; go vet ./internal/krl/ ./internal/agent/... ./test/e2e/ && test -z "$(gofmt -l internal/krl internal/agent test/e2e)" && go test -race -count=1 -timeout 15m ./internal/krl/ && go test -run "^$" -fuzz "^FuzzParseKRL$" -fuzztime 60s -fuzzminimizetime 10x ./internal/krl/ && go test -race -count=1 -timeout 15m ./internal/agent/spool/ ./internal/agent/fetch/ && go test -race -count=1 -timeout 30m ./internal/agent/apply/' && git diff --quiet "$BASE" -- internal/agent/apply/apply.go internal/agent/state internal/agent/fetch internal/server internal/trust go.mod go.sum</automated>
    <fails_when>non-zero exit: a test fails, or a file this slice leaves alone changed.</fails_when>
  </verify>
  <done>The spool reader returns the stated directory beside what it returned before, no host behaves differently, and the applier's tests run with KRLs that state what is installed.</done>
</task>

</tasks>

<threat_model>
## Trust Boundaries

| Boundary | Description |
|----------|-------------|
| signer → everyone | the KRL, signed by the ops key, is the one document that says what is installed |
| signer → audit log | each publish is an entry, and audit verify checks its statement against the installs before it |

## STRIDE Threat Register

| Threat ID | Category | Component | Severity | Disposition | Mitigation Plan |
|-----------|----------|-----------|----------|-------------|-----------------|
| T-04-26 | Spoofing | a statement in a KRL that the ops key did not sign | high | mitigate | the statement lies in the bytes the manifest's hash binds, and every reader that acts on the statement verifies the manifest first; the spool reader uses it only to choose which file to read |
| T-04-27 | Repudiation | the ops key signs a statement that differs from the log | high | mitigate | audit verify derives each statement from the log and refuses any other (S1, mutants 2 to 4); residual: a host that is shown a KRL outside the log learns it only when checkpoints are witnessed (04-02 and later) |
| T-04-28 | Denial of service | the statement holds back a revocation: a size limit or a failed publish | high | mitigate | a KRL that is too large only with the statement is published without it; a failed publish is retried by the loop (S2, mutants 4 and 5) |
| T-04-33 | Denial of service | malformed or oversized comments | low | mitigate | a 512-byte strict reader, fuzzed; a comment `Parse` accepts and that is no statement leaves the KRL usable (S1) |
| T-04-34 | Tampering / Denial of service | the root applier reads the header of an unverified KRL to pick a file | medium | mitigate | the header reader is bounded (it reads nothing behind the comment and refuses one above 512 bytes before copying it) and fuzzed, and the hint decides nothing (S3a) |
| T-04-SC | Tampering | dependencies | low | mitigate | no module added; go.mod and go.sum unchanged in every slice |

S3a brings T-04-34. The other rows (T-04-24, T-04-25 and T-04-29 to T-04-32) land with S3b and S4.
</threat_model>

<verification>
Each slice's verify passes locally and its pull request's required checks are green; each slice records its RED commit failing at the named leaves on assertions and its mutants killed by the named leaves; S1 records the new vector's SHA-256 and that the existing vectors are unchanged; each slice lists the existing tests it changed, with the old and the new expectation.
</verification>

<success_criteria>
The signer states the installed bundle and directory in every KRL and audit verify checks it; a host's directory is the stated one, and a host that differs follows the signer's next higher version without a command on the host; the CLI signs on the stated directory; certificate revocations and bundles never wait for a statement; certlease-server is unchanged.
</success_criteria>

<output>
`.planning/phases/04-insider-resistance-and-web-ui/04-07b-SUMMARY.md`, one section per slice. Its `requirements-completed` is empty: AUTHZ-03 completes with 04-09.
</output>

## What stays UNVERIFIED

- Real hosts: the upgrade order is not run on a real installation here.
- A signer at the revocation size limit for a long time: the fallback is tested with a lowered limit or a constructed set, not on a grown database.
- Mixed releases: an older agent with a new signer is tested by the bytes it reads, not by running the older binary.
- Windows OpenSSH's reading of a KRL with a comment: the oracle runs on Linux. S1 records whether the Windows lane reads the vector.

## Notes for the orchestrator's report to the owner

- **audit verify accepts a KRL without a statement**, also after one that had it, and prints it. The alternative, refusing it, would make a log unverifiable for good after one start of an earlier signer release.

## Cross-plan notes

- **04-07** R4 edits docs/runbooks/root-ceremony.md, enroll-user.md, docs/cli-reference.md and one runbook pin. S4 builds on its R3, which is merged; nothing here waits for R4, and whichever merges later rebases and keeps the other's text.
- **03-15 (the lab upgrade).** Order: certlease on the admin machines first, and one `audit verify` of a fresh export with it; then the signer, whose first start publishes a KRL with a statement, confirmed with `audit verify`'s new line; then the agents one at a time, fetcher and applier together, each checked with `certlease host status` before the next. certlease-server can stay as it is. On an installation whose bundle already names an installation ID, all of this comes before the ceremony that changes the bundle. On one whose bundle names none, the signer states nothing until that ceremony's bundle is installed, and hosts are enrolled only after it.
- **04-02** and the plans that follow give proofs that a statement's directory is in the witnessed log. They complement the statement.
- **04-09** stages directories. A staged directory is not installed and must not be stated; its plan keeps "stated" equal to "in force" and extends audit verify's derivation accordingly.
