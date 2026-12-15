---
phase: 03-linux-agent-and-revocation
plan: 13c
type: execute
wave: 44
depends_on: ["03-13r"]
files_modified:
  - internal/trust/successor.go
  - internal/trust/successor_test.go
  - internal/trust/fuzz_test.go
  - internal/audit/verify.go
  - internal/audit/opskey_test.go
  - internal/audit/verify_test.go
  - internal/audit/fuzz_test.go
  - internal/signer/server.go
  - internal/signer/krl.go
  - internal/signer/opskey_test.go
  - internal/signer/opswalk_test.go
  - internal/server/revoke.go
  - internal/server/agent.go
  - internal/server/revoke_test.go
  - internal/server/agent_test.go
  - docs/runbooks/server-install.md
  - internal/signer/logstate.go
  - internal/signer/trust.go
  - internal/signer/drain.go
  - internal/signer/logkey_test.go
  - internal/signer/recovery.go
  - cmd/certlease-signer/doctor.go
  - cmd/certlease-signer/doctor_test.go
  - internal/signer/rotate.go
  - internal/signer/rotate_test.go
  - cmd/certlease-signer/rotate.go
  - cmd/certlease-signer/rotate_test.go
  - docs/cli-reference.md
  - cmd/certlease/root.go
  - cmd/certlease/canext.go
  - cmd/certlease/canext_test.go
  - cmd/certlease/root_test.go
  - cmd/certlease/ceremony_golden_test.go
  - cmd/certlease/testdata/ceremony/successor_ops_rotate.root_sign.golden
  - cmd/certlease/testdata/ceremony/successor_ops_rotate.trust_verify.golden
  - test/e2e/key_rotation_test.go
  - .github/workflows/e2e.yml
  - docs/runbooks/ca-rotation.md
  - docs/runbooks/signer-install.md
  - docs/runbooks/host-setup.md
  - docs/runbooks/revoke.md
  - docs/runbooks/ceremony-transcript-template.md
  - docs/adr/0012-log-key-change-sealed-by-old-key.md
  - cmd/certlease/runbook_test.go
  - .planning/phases/03-linux-agent-and-revocation/03-13c-PLAN.md
  - .planning/ROADMAP.md
  - .planning/STATE.md
  - .planning/REQUIREMENTS.md
autonomous: false
requirements: [KEY-08]

must_haves:
  truths:
    - "Planned out in full on 2026-12-15 against main at 845a90a, replacing the early specification of 2026-12-05 (split off the old 03-13 by the owner): its scope and must_haves are kept here, sharpened by the owner decisions of 2026-12-15"
    - "The ops key rotates through a root-signed successor; the KRL is republished under the new key with every live entry; certlease-server never answers 503 for good across the change: its KRL route and the agents' state route answer 503 only for a bounded window between the new bundle and the first new-key KRL (about 10 s), named in its log (the option the owner chose for Q3 on 2026-12-15), and every agent follows with no lockout"
    - "Owner decision Q1 (2026-12-15): a new ops key must be a higher stored generation than the one in force, and the signer's install, every signer walk and audit verify refuse anything else; the refusal name ops_key_not_newer is the planner's, by analogy with log_key_not_newer. Agents keep accepting a key that the newest bundle names again (03-08k Q4), an accepted residual"
    - "Owner decision Q2 (2026-12-15): the first start after an ops change publishes the KRL under the bundle's ops key before the first request; if that publish fails the start is refused by name and the signer issues nothing; the name ops_krl_not_published is the planner's"
    - "Owner decision Q3 (2026-12-15): the agents' state route keeps answering 503 while the KRL item cannot be delivered. From the specification of 2026-12-05 and the planner's design: a certlease-server that restarts after an ops install keeps its copy under the previous ops key as the version floor (verified under the ops key of the bundle version its manifest names) and serves the new-key KRL once the signer publishes it, while a copy signed by no bundle's ops key stays refused"
    - "root sign --ops-rotate needs its fingerprint and refuses a wrong one (ops_rotate_fingerprint_mismatch) before writing; ca-rotate prepare --role ops records the next ops generation; install-bundle installs an ops-only change without --previous, opens and proves the new key and never opens the old one"
    - "TestOpsKeyRotation passes in both e2e-keyrotation lanes, through certlease-server with enrolled hosts and a server restart, with its admin requests counted and no new check; KEY-08 completes"
  artifacts:
    - path: "internal/signer/krl.go"
      provides: "the start publish under the ops key in force and its refusal ops_krl_not_published"
    - path: "internal/server/revoke.go"
      provides: "the kept copy verified under the ops key of the bundle version its manifest names"
    - path: "test/e2e/key_rotation_test.go"
      provides: "TestOpsKeyRotation"
      contains: "func TestOpsKeyRotation("
  key_links:
    - from: "internal/signer/drain.go"
      to: "internal/signer/krl.go"
      via: "an installed ops change leaves the stored KRL signed by the previous ops key, which the next start republishes under the new key before it accepts a request, or refuses to start"
    - from: "internal/server/revoke.go"
      to: "internal/signer/krl.go"
      via: "every manifest the signer publishes names the bundle version whose ops key signs it, so the server can verify a kept copy under that bundle's ops key"
    - from: "internal/trust/successor.go"
      to: "internal/trust/onlinekeys.go"
      via: "BuildSuccessor runs checkSuccessorChain, so root sign never signs an ops change the 03-13b chain rule refuses"
    - from: ".github/workflows/e2e.yml"
      to: "test/e2e/key_rotation_test.go"
      via: "the e2e-keyrotation job's -run list and PASS loop name TestOpsKeyRotation"
---

<objective>
The ops-key rotation with the certlease-server fix (D-14, KEY-08), the third of the four plans the owner cut the old 03-13 into on 2026-12-05. KEY-08 completes with it.

Today the ops key chosen at ca-init never changes. 03-13b left the pieces in place: the chain rule already accepts an ops entry that is unchanged or a key the previous bundle never held, every successor ceremony prints an `Ops key change:` line, and the signer finds its ops key from the bundle in force (`keyInForce`). What stops a rotation: the builder has no ops field, `ca-rotate prepare` refuses role ops, install-bundle refuses any ops change (`checkOnlineKeysUnchanged`), the signer republishes its KRL under a new key only at its hourly republish, and certlease-server, after a restart, refuses for good a kept KRL copy that the previous ops key signed (`servedFloor`, internal/server/revoke.go:340, called by `keepKRL` at :417 and :430 and by `checkNoKRL` at :392).

After this plan one root ceremony replaces the ops key. The signer installs it after proving the new key signs, never needing the old key, and its next start publishes the KRL under the new key before any request, or refuses to start by name. certlease-server keeps its old-key copy as the version floor across a restart and serves the new-key KRL within a bounded, logged window. Hosts follow through 03-08k's rules, and a revocation made after the rotation reaches them. The signer, every signer walk and audit verify refuse an ops key that is not a newer generation.

Out of scope: retire-key for an old ops key and its removal from the backend, recovery imports signed under an ops key the restored bundle does not name, and every restore across an ops change (03-13d); witnesses (Phase 4); a drill on real hosts (03-16). No module, route, leaf kind or CI check is added. The one new operator-facing name at start is `ops_krl_not_published`.
</objective>

<execution_context>
@~/.claude/gsd-core/workflows/execute-plan.md
@~/.claude/gsd-core/templates/summary.md
</execution_context>

<context>
@.planning/phases/03-linux-agent-and-revocation/03-CONTEXT.md
@.planning/phases/03-linux-agent-and-revocation/03-13-PLAN.md
@.planning/phases/03-linux-agent-and-revocation/03-13b-PLAN.md
@.planning/phases/03-linux-agent-and-revocation/03-08k-PLAN.md

03-13-PLAN.md's "Delivery protocol" holds with this plan's names, as 03-13b-PLAN.md's context restates it. What differs or matters most:
- **One pull request per slice**, branched from origin/main once the slices it depends on have merged; each records its base SHA, and each merge leaves main building and green. Branch names `p03/13c-<slice id lowercased>-<short name>`; the first slice's branch may be `p03/13c-ops-key-rotation`, which already holds this file.
- **Tracking.** The plan file lands with O1, uncommitted until then. Each slice updates ROADMAP and STATE as the protocol requires; `03-13c-SUMMARY.md` gains one section per slice and is the one file beyond `files_modified`. O10 marks 03-13c `[x]` and KEY-08 complete in REQUIREMENTS.md.
- **Goals, not dictation.** Names in backticks are fixed; prose texts (messages, log lines, runbook sentences) are the executor's, and each names the key, generation or bundle version concerned.
- **RED first** in full-process slices and in O4: tests marked (red) are committed first and fail on assertions, never on a build; the next commit changes no test. Light slices commit tests and change together.
- **Mutants** as in 03-13-PLAN.md's mutant rule (each compiles, one exact replacement, `-timeout 5m`, the e2e mutants `-timeout 12m`, the file restored and hash-checked), numbered per slice as in 03-13b. The SUMMARY records the exact replacement and the killing `--- FAIL:` line.
- **Stop rule:** stop and report if a slice passes about 1,500 changed lines (code, tests and docs, against its base) or needs a file outside its list.
- **Review class.** Full: O1, O2, O3, O5, O6, O7 (internal/trust, internal/signer, internal/audit). Light: O8, O9, O10. O4 changes internal/server, light by the rule of 2026-12-09, but holds the server's rollback floor; it gets RED first, mutants and a full-strength review (the owner was told on 2026-12-15).
- Comments cite `(03-13c)`; hand-offs name `03-13d` (or `03-16` for the real-host drill).
- Shells, staging, authorship, long lines and the e2e home directory as 03-13-PLAN.md states them. The local e2e pre-check runs inside the namespace wrapper 03-13b S8 used, which gives the test a private `/etc/hosts` naming the e2e host name.
</context>

## Owner decisions (final; do not ask again)

Daniel, 2026-12-15, in answer to three questions; each time he chose the recommended option.

- **Q1, the generation rule for the ops key: yes, refuse.** A new ops key must be a stored ops generation above the one in force. The signer's install, every signer walk and audit verify refuse anything else. The refusal name `ops_key_not_newer` is the planner's, by analogy with the log key's `log_key_not_newer`. The chain rule from 03-13b already refuses a key of the immediately previous bundle. Agents keep accepting a key that the newest bundle they know names again (03-08k Q4, pinned by `TestKRLSigner/rotated_back_key_is_current`); this plan does not change that, and it is an accepted residual (T-03-511).
- **Q2, a failed publish at the first start after an ops change: refuse to start.** The first start after an ops change publishes the KRL under the bundle's ops key before the first request. If that publish fails, the start is refused by name and the signer issues nothing. The name, `ops_krl_not_published`, is the planner's.
- **Q3, the agents' state route while the KRL cannot be delivered: no, keep the 503.** The route keeps answering 503 while the KRL item cannot be delivered. The option he chose was described to him as: the window after a change is about 10 seconds and gets a name in the log, and no contract changes. Not his decision but the 2026-12-05 specification's scope with the planner's design: the permanent 503 after a server restart is fixed by verifying the kept copy under the ops key of the bundle version its manifest names, while the `wrong_ops_key` refusal holds (planner decision "The server's floor across an ops change").
- **Standing.** 03-13-PLAN.md's owner decisions of 2026-12-05 hold (new keys in the same backend with the custody of generation 1, T-03-487; the e2e-keyrotation lane stops at 900 s; one role per ceremony advised). 03-13b's decisions of 2026-12-10 and 2026-12-11 hold for the log key. The process of 2026-12-09 holds: slices of at most about 1,500 changed lines, one thing per pull request, goals not dictation, full process only for internal/trust, the signer, audit and krl.

Defaults the owner was told on 2026-12-15 and did not object to (not his decisions):
- No `--previous` for an ops-only install: there is no seal or handover to verify. A successor that also changes the log key, or switches a CA, still needs it as today.
- retire-key for an ops key waits for 03-13d; its refusal text names 03-13d, as the log key's already does.
- No new required CI check: TestOpsKeyRotation joins the e2e-keyrotation lane's `-run` list and PASS loop under its 900 s stop.
- One change per ceremony is advised in the runbook and allowed in code.
- O4 gets a fuller review than the light class.

## Planner decisions

- **The trigger of the start publish is the signing key, not the bundle version.** At the start of `Serve`, the start publish is owed when a stored KRL's signature (the SSHSIG over its manifest) is not by `s.opsKey`, the ops key of the bundle in force, or when no KRL is stored and the ops key in force is above generation 1 (an ops change installed before the signer ever served); that check bypasses the under-an-hour early return of `republishIfDue`. A trigger on the bundle version would republish after every CA-only install and break `TestKRLStartupAndRepublish`'s "a restarted signer whose KRL is under an hour old publishes nothing". Otherwise (no KRL under ops generation 1, or a KRL under the ops key in force) the start behaves exactly as today, failures logged and left to `krlLoop`. The trigger applies only when the bundle in force has an installation ID: a bundle may carry none (root sign then prints that no KRL can be published under it, cmd/certlease/root.go:829-830), `republishIfDue` returns at once for it (internal/signer/krl.go:237-239), and such a start stays exactly today's, whatever its ops generation. The ops generation in force, which neither `Signer` nor `trustState` stores, is derived inside krl.go from the stored generations through `keyInForce`, so O3 stays within its files.
- **Only the start refuses.** `Serve` returns `ops_krl_not_published` when the trigger fired and the publish failed, wrapping the publish's own error (`ops_key_unavailable`, `krl_too_large`, `revocations_not_logged`, a failed trust check) so `errors.Is(err, keystore.ErrCredentialRefused)` still holds and the exit status that stops systemd restarts is kept. `krlLoop` is unchanged: the bundle is fixed for the life of the process (install-bundle needs the state lock that serve holds), so the loop can never meet an ops change. The signer's unit (deploy/systemd/certlease-signer.service) has `StartLimitIntervalSec=10min` and `StartLimitBurst=5` (:21-22), `Restart=on-failure` and `RestartSec=5s` (:27-28) and `RestartPreventExitStatus=78` (:35): a transient sign failure (a PIV touch, an agent not yet up) is retried every 5 s, at most 5 starts within 10 minutes; after that the unit stays failed until the operator runs `systemctl reset-failed certlease-signer` and starts it again. A refused credential (exit 78) is not retried. That settles the scout's open point on the restart.
- **The restore gate comes first.** `lockStateDir` refuses `restore_recovery_pending` before the database is opened (cmd/certlease-signer/lock.go:30-78), and the recovery configuration never reaches `Serve` (`ErrRecoveryConfiguration`, internal/signer/server.go). recover-revocations publishes under `s.opsKey`, the restored bundle's ops key, through `publishKRLLocked`. So the start publish runs only after the gate, at the first serve once the marker is gone, and also covers a restored database whose stored KRL predates its bundle's ops key. The probe prompt flag is unrelated: it only shortens the hourly wait for a negative probe certificate.
- **Install proves the new ops key signs; it never opens the old one.** Under Q1 (no going back) and Q2 (refuse to start), an installed bundle whose new ops key opens but cannot sign leaves a signer that cannot start until a new prepare and a new ceremony. So before the transaction the install opens the new ops generation through `keystore.KeyFor` and makes one signature over a fresh random challenge, verified under the bundle's ops key and discarded (never logged, stored or returned; it is not an SSHSIG and carries no namespace, so it cannot be taken for a manifest). A failure of either is `rotated_key_unavailable`, naming role ops, the generation and the fingerprint, with nothing written. This mirrors the log key's handover signature (T-03-86) and departs from the scout's default of no test signature, which was not among the defaults the owner was told. The old ops key is never opened, at install or at start: a lost or compromised old key is the reason to rotate.
- **The server's floor across an ops change.** `servedFloor` keeps today's path byte for byte when the kept copy verifies under the status bundle. Only on `krl.ErrSigner` it reads the copy's manifest `bundle_version` V and requires V below the status bundle's version; it fetches V through `GetBundle`, requires the answer's version to be V and its installation ID to be the status bundle's, and verifies the copy under V's ops key with the status bundle's installation ID. A verified copy becomes the floor, logged once as a copy under the previous ops key of bundle vV. A V at or above the status version, a `GetBundle` failure, a copy that does not verify under V's ops key, and a copy that does not parse are refused as today (503, not cached, logged, the copy kept). No chain of `prev` hashes is checked: certlease-server pins no roots and takes the status bundle from the same signer unverified, so a chain check over bundles the same signer serves would add no guarantee. A genuine old-key copy at a huge version, planted by a writer of the server's state directory who holds the old ops key, still gives 503 for good; that is no new capability (T-03-510). The order of the checks is part of the design: the parse, the `krl.ErrSigner` test and the version bound come before `GetBundle`, so only a copy naming an earlier bundle fetches. `budgetSigner.GetBundle` takes the agent share (internal/server/signer.go:331-334) and a refused fallback is not cached, so while such a copy stays refused each KRL refresh, which an anonymous GET can start (one in flight at a time), costs one `GetBundle` against the agents' share; the executor records that cost in the SUMMARY and does not cache the refusal (the copy must be checked again once the signer's bundle changes).
- **No answer pairs a new ops key with a KRL kept under an older one.** A cached KRL view records the ops key it was verified under; the KRL route and the agents' state route treat a cached view whose ops key is not the current status bundle's as expired. Otherwise, for up to `krlTTL` after the status refresh, the state route could hand hosts the new bundle with an old-key KRL newer than theirs, which 03-08k refuses as `krl_signer_retired` for the whole capture. No status refresh is forced on `ErrSigner` (the scout's lever): the window it would shorten is already bounded by `statusTTL` (5 s, internal/server/signer.go:372) and `krlTTL` (5 s), and failed refreshes are never cached.
- **The window is named on both sides.** The signer logs the start publish under the ops key in force with its ops generation and bundle version; certlease-server logs a KRL refused because it names a bundle version above the status's, or because it is signed by the ops key of an earlier bundle than the status's, each naming both versions and saying it waits.
- **The walk's ops rule mirrors the log rule.** `loggedInstalls.chain` keeps the ops generation in force beside `logGen`: the first logged bundle names ops generation 1 (else `logged_bundles_not_chained`); a later bundle naming another ops key names an ops generation that the ca_init and ca_generation leaves before it record, with equal algorithm and custody, above the one in force (else `ops_key_not_newer`, wrapping `errLogMismatch` as `log_key_not_newer` does). `loggedGenerations` already records role ops (ca_init names all five roles).
- **Audit mirrors it.** `installAt` checks an ops change as it checks a log change: a logged `ca_generation` of role ops with the bundle's algorithm and custody above the generation in force, else `ops_key_not_newer`; the first bundle's ops key counts as ops generation 1 among the logged keys even without a ca_init entry (the analogue of `addFirstLogKey`), so a return to it is refused either way. Today audit accepts any ops change the chain rule accepts (no check in `installAt`); O2 closes that before any signer can write one. krl_publish entries need no change: each is verified under the bundle in force at its place (internal/audit/revoke.go), so an old-key KRL after the install, or a new-key KRL before it, is already refused; O2 pins both.
- **No revocation code for ops generations.** `krl.UnrevocableKeys` refuses every stored key that the bundle does not name as a retired or draining CA entry, and both callers pass every role's generations: the signer reads `ca_key_generations` with no role filter (`CAGenerationsTx`, internal/signerdb/trust.go:126-131), audit passes every logged generation (`a.gens.keys`). So a prepared, current or replaced ops key is never revocable by key (T-03-85); O2 and O6 add test rows only.
- **The server's test fake already serves bundles.** `fakeSigner.GetBundle` reads `f.bundles` (internal/server/server_test.go:495-507); `newCopyEnv` never seeds it, so O4 adds a helper that builds a real version 1 and a version 2 with another ops key and seeds both. That settles the scout's open point.
- **Prepare opens in its own slice.** O5 and O6 create ops generations with the existing test helper `logGeneration(t, e, keystore.RoleOps, true)` (internal/signer/logkey_test.go:114), so `checkGenerationRole` opens to ops only in O7, together with the command.
- **The generalized `rotated_key_unavailable` keeps the log text.** Its message names the role: "the new log key" stays word for word for role log (pinned in cmd/certlease/runbook_test.go and recover_test.go), "the new ops key" is new.
- **Slices are cut ahead of the stop.** The walk rule (O5) is its own slice before the install (O6), as 03-13b's S6a preceded S6b; the runbook procedure (O10) is its own slice after the e2e test (O9). The scout's eight slices become ten, numbered in merge order.
- **No estimate block.** 03-13b's frontmatter carries none; each slice states its estimate in changed lines.

## Slices and order

Merge order **O1, O2, O3, O4, O5, O6, O7, O8, O9, O10**. O1, O3, O4 and O5 share no file and may be open at once; O2 follows O1 (its fixtures build ops successors with O1's field); O6 follows O3 and O5, whose test files it extends. The order invariant: no merged state lets a signer install, or a ceremony produce, an ops change that audit, the signer's start, certlease-server or the agents cannot follow. So audit (O2), the start publish (O3), the server floor (O4) and the walk (O5) all merge before the install accepts an ops change (O6); prepare (O7) and root sign (O8) follow the install, so no prepared ops key or signed ops bundle exists that no signer installs; the e2e test (O9) and the procedure (O10) come last. Before O6 no signer installs an ops change, so O3's trigger fires only on a restored database or a test fixture.

| id | goal | risk class | depends on | est. lines |
|---|---|---|---|---|
| O1 | The builder can set a new ops key | full | none | 150-300 |
| O2 | audit verify follows an ops-key change only to a newer logged generation and checks the KRLs on both sides | full | O1 | 450-750 |
| O3 | The first start after an ops change publishes under the new key before any request, or refuses `ops_krl_not_published` | full | none | 450-750 |
| O4 | certlease-server keeps the old-key copy as its floor across a restart and never pairs a new ops key with an old-key KRL | light by rule, reviewed as full | none | 500-850 |
| O5 | Every signer walk refuses an ops change to no newer logged generation | full | none | 400-700 |
| O6 | install-bundle installs an ops change, proving the new key and never opening the old one | full | O2, O3, O4, O5 | 750-1,250 |
| O7 | `ca-rotate prepare --role ops` | full | O6 | 250-450 |
| O8 | `root sign --ops-rotate FILE --ops-rotate-fingerprint SHA256:...` | light | O1, O6 | 350-550 |
| O9 | TestOpsKeyRotation end to end through certlease-server, in the e2e-keyrotation lane | light | O7, O8 | 450-800 |
| O10 | The runbook procedure, the hand-off texts and their pins; 03-13c and KEY-08 complete | light | O9 | 600-1,000 |

Calibration: 03-13b's merged diffs without `.planning` (S1 474, S2 302, S4 1,232, S3 1,072, S6a 1,523, S6h 504, S6b 799, S5 389, S7 400, S8 969 changed lines). Test files dominate. If O6's RED commit shows it heading past about 1,500, the "ops and log in one bundle" and "beside a CA switch" leaves and their fixtures move to a slice O6b that merges before O7. If O9 passes about 1,500 with the server-restart helper, stop and report; nothing in it can move to O10.

<tasks>

<task type="tracer">
  <name>O1: The builder's ops field</name>
  <files>internal/trust/successor.go, internal/trust/successor_test.go, internal/trust/fuzz_test.go (a seed, only if the model of `FuzzCATransitions` builds successors through the builder)</files>
  <read_first>`SuccessorOptions` and its `LogRotate` field (successor.go:43), the comments at successor.go:10-14 and :42, `BuildSuccessor`, `checkSuccessorChain`, `checkOnlineKeyTransitions` (internal/trust/onlinekeys.go), TestBuildSuccessorLogRotate.</read_first>
  <behavior>
    - `SuccessorOptions` gains `OpsRotate *KeyEntry`; the builder sets the successor's ops entry before `Validate` and `checkSuccessorChain`, and refuses prev's own ops key. No new chain rule: `checkOnlineKeyTransitions` already accepts an ops entry that is unchanged or a key equal to no key of prev and to none the successor adds elsewhere.
    - The comments at successor.go:14 and :42 no longer hand the ops field to 03-13c.
    - Together with `LogRotate` and with any CA change the builder accepts both; the chain rule decides.
  </behavior>
  <action>
Tracer for the plan: the field is the one path every later ops slice builds on (audit fixtures in O2, root sign in O8), wired through the builder's existing Validate and chain check.

Required tests (red = fails before the change), TestBuildSuccessorOpsRotate: `sets_ops_entry` (red: alg and custody carried, every other field as prev), `same_as_prev_refused` (red), `key_of_prev_ca_refused` (red), `key_of_prev_log_refused`, `with_log_rotate_ok` (both changed, distinct keys), `ops_equal_to_new_log_key_refused` (`ErrDuplicateKey` or the chain reason; the test asserts which wins), `with_ca_next_ok`. TestBuildSuccessorLogRotate, TestOnlineKeyTransitions and TestCATransitions unchanged.

Mutants (single lines on the GREEN commit, never committed; each killed by the named leaf): the field ignored (`sets_ops_entry`); the field applied after `checkSuccessorChain` (`same_as_prev_refused` or `key_of_prev_ca_refused`, whichever the executor shows fails).

Out of scope: the flag (O8), anything that installs. Stop rule as in the context.
  </action>
  <verify>
    <automated>bash scripts/linux.sh 'exec 2>&1; go vet ./internal/trust/ && test -z "$(gofmt -l internal/trust)" && go test -race -count=1 -timeout 15m -v -run "^(TestBuildSuccessorOpsRotate|TestBuildSuccessorLogRotate|TestOnlineKeyTransitions|TestCATransitions)$" ./internal/trust/ && go test -run "^$" -fuzz "^FuzzCATransitions$" -fuzztime 60s ./internal/trust/ && test -z "$(git status --short -- internal/trust/testdata)" && go test -race -count=1 -timeout 15m ./...'</automated>
    <fails_when>non-zero exit: a test fails, or the fuzz run fails or leaves a corpus file</fails_when>
  </verify>
  <done>BuildSuccessor sets a new ops key under the existing chain rule; nothing outside internal/trust changes.</done>
</task>

<task type="auto" tdd="true">
  <name>O2: audit verify across an ops-key change</name>
  <files>internal/audit/verify.go, internal/audit/opskey_test.go (new), internal/audit/verify_test.go (fixture helpers only, if the existing ones cannot build an ops successor), internal/audit/fuzz_test.go (a seed)</files>
  <read_first>`installAt` (verify.go:418-500) and its log-generation block; `generationRegistry`, `logChange`, `addFirstLogKey`, `addGeneration`, `checkLoggedGenerations`; the krl_publish checks (internal/audit/revoke.go:451-530) and recovery manifests (internal/audit/recovery.go:95); the TargetKey arm (internal/audit/revoke.go:278-290); internal/audit/logkey_test.go's fixture and export helpers.</read_first>
  <behavior>
    - A bundle_install whose bundle names another ops key than the bundle in force is accepted only when that key is a ca_generation of role ops the log records before the entry, with the bundle's algorithm and custody, above the ops generation in force; else `ops_key_not_newer`, naming the bundle version, both fingerprints and the generations (owner decision Q1). The first bundle's ops key is ops generation 1 among the logged keys, with or without a ca_init entry, so a return to it is refused.
    - KRL entries across the change verify as today: each krl_publish before the install under the old key, each after it under the new key; an old-key KRL after the install and a new-key KRL before it are refused with today's reasons. Recovery manifests likewise.
    - A key revocation of the replaced or the current ops key, or of a prepared ops generation, is refused (`key_is_ca_of_this_installation`), with no code change (planner decision "No revocation code for ops generations").
    - Report, output lines and every log-key rule are unchanged; an export without an ops change verifies as today.
  </behavior>
  <action>
Implement the ops analogue of `logChange` and `addFirstLogKey` (shared helpers taking the role are the executor's choice, provided every log-key message keeps its text) and call it from `installAt`. The doc comments of `installAt` and `Verify` name the ops rule.

Required tests (red = fails before the change), TestVerifyOpsKeyRotation in internal/audit/opskey_test.go. Accepted: `ops_change_verifies` (KRLs published on both sides, a revocation before and after), `ops_change_without_ca_init_to_logged_generation_ok`, `two_ops_changes_ok`, `ops_and_log_change_in_one_bundle_ok` (with the log change's seal and handover), `ops_change_beside_ca_next_ok`, `recovery_manifest_under_later_ops_generation_ok`. Refused, each beside a twin that verifies: `ops_change_to_unlogged_key_refused` (red), `ops_change_to_earlier_generation_refused` (red), `ops_change_back_to_generation_1_refused` (red, with and without ca_init), `first_ops_key_relogged_without_ca_init_refused` (red: a log without ca_init in which the first bundle names K1, a later one K2, then a ca_generation of role ops records K1 again and a bundle names it; refused at that ca_generation entry with the reason that the key is already a logged generation, and the leaf asserts that reason and its entry), `ops_change_alg_or_custody_differs_refused` (red), `ops_generation_logged_after_its_bundle_refused` (red: asserts `ops_key_not_newer` and the bundle version, since today audit refuses that export at the later ca_generation entry with another reason), `ops_change_to_log_generation_refused` (red: the key of a logged log generation named as the ops key), `krl_under_old_ops_key_after_change_refused`, `krl_under_new_ops_key_before_change_refused`, `revoke_replaced_ops_key_refused`, `revoke_prepared_ops_generation_refused`. `FuzzVerifyExport` gains a seed of an export across an ops change and runs 60 s clean. Every existing test of internal/audit passes unchanged.

Mutants (single lines on the GREEN commit; each killed by the named leaf):
1. The ops rule not called: `ops_change_to_unlogged_key_refused`.
2. The generation compared with 1 instead of the one in force: `ops_change_to_earlier_generation_refused` (back to 2 after 3).
3. Algorithm and custody not compared: `ops_change_alg_or_custody_differs_refused`.
4. The first bundle's ops key not counted as generation 1 (the `addFirstLogKey` analogue for ops skipped): `first_ops_key_relogged_without_ca_init_refused`. A plain return to K1 without ca_init is refused either way (no ca_generation of role ops records K1), so `ops_change_back_to_generation_1_refused` does not kill it.
5. Generations looked up among every role instead of role ops (a log generation's key accepted as an ops key): `ops_change_to_log_generation_refused`.

Out of scope: the signer (O3 to O7), the CLI. Stop rule as in the context.
  </action>
  <verify>
    <automated>bash scripts/linux.sh 'exec 2>&1; go vet ./internal/audit/ && test -z "$(gofmt -l internal/audit)" && go test -race -count=1 -timeout 15m -v -run "^(TestVerifyOpsKeyRotation|TestVerifyLogKeyRotation)$" ./internal/audit/ && go test -run "^$" -fuzz "^FuzzVerifyExport$" -fuzztime 60s ./internal/audit/ && test -z "$(git status --short -- internal/audit/testdata)" && go test -race -count=1 -timeout 15m ./...'</automated>
    <fails_when>non-zero exit: a test fails, or the fuzz run fails or leaves a corpus file</fails_when>
  </verify>
  <done>Audit verify accepts an ops change only to a newer logged ops generation, checks each KRL under the key in force at its place, and refuses a return to an earlier key.</done>
</task>

<task type="auto" tdd="true">
  <name>O3: The start publish under the ops key in force</name>
  <files>internal/signer/server.go, internal/signer/krl.go, internal/signer/opskey_test.go (new)</files>
  <read_first>`Serve` (server.go:156-162), `republishIfDue` (krl.go:234-283), `publishKRLLocked`, `checkTrustCurrent`, `loadTrust` (trust.go:708, `ts.opsKey`), `krlLoop`; TestKRLStartupAndRepublish (krlloop_test.go:72); the helpers `logGeneration`, `setOps`, `putInForce` and the test `krl_signed_by_later_ops_generation` (logkey_test.go:114-180, :294); `RecoverRevocations` and `checkRecoveryImports` (recovery.go:347-375).</read_first>
  <behavior>
    - At the start of `Serve`, before the accept loop, when the bundle in force has an installation ID, a stored KRL whose signature is not by the ops key in force, or a missing KRL while the ops key in force is above generation 1, is published at once, whatever the last publish's age, under that key, as the next version with every live entry (T-03-264), one krl_publish entry appended (planner decision "The trigger of the start publish is the signing key"). The log line names the ops generation and the bundle version.
    - If that publish fails, `Serve` returns `ops_krl_not_published` (new exported sentinel), naming the ops generation, its fingerprint and the bundle version and wrapping the publish's error, before any connection is accepted; nothing but what a failed `logTx` leaves is written (owner decision Q2). `errors.Is` with `keystore.ErrCredentialRefused` holds through it.
    - With no installation ID in the bundle in force, with no KRL under ops generation 1, or with a KRL under the ops key in force, the start is exactly today's: an hourly-due publish at start that fails is logged and left to `krlLoop`; a young KRL publishes nothing. `krlLoop` is unchanged.
    - A recovery-configuration signer publishes under the restored bundle's ops key as today, a later ops generation included.
    - `republishIfDue`'s doc comment and `Serve`'s describe the trigger and the refusal.
  </behavior>
  <action>
Tests build the ops change without the install, as 03-13b S4's `krl_signed_by_later_ops_generation` did: publish a KRL under generation 1, then `logGeneration(t, e, keystore.RoleOps, true)` and `putInForce(t, e, setOps(t, g))`, then start.

Required tests (red = fails before the change), TestStartPublishUnderOpsKey in internal/signer/opskey_test.go:
- `ops_change_publishes_before_first_request` (red): a KRL under generation 1, minutes old, then generation 2 in force. The test backend blocks generation 2's signature until the test releases it; while it is blocked, a dial to the started signer gets no answer; after the release, the first GetKRL answer verifies under generation 2 and not generation 1, its version is above the old one, it lists every live serial and key entry of the old KRL, exactly one krl_publish entry was appended, and the signer's log line names ops generation 2 and the bundle version (the signer's half of the named window). The block makes the leaf deterministic: a publish that runs beside the accept loop answers the dial while the signature is blocked.
- `ops_change_publish_fails_start_refused` (red): the ops key opens but its signature fails; `Serve` returns `ops_krl_not_published` wrapping `ops_key_unavailable`, no connection is accepted (a dial gets no answer), and the log gains no krl_publish entry.
- `credential_refused_stays_wrapped` (red): the backend refuses the credential at signing; `errors.Is(err, keystore.ErrCredentialRefused)`.
- `krl_too_large_refuses_start` (red): the start refuses `ops_krl_not_published` wrapping `krl_too_large`.
- `unchanged_ops_key_after_ca_install_publishes_nothing`: a CA-only successor in force and a young KRL: no publish at start (the twin that kills a bundle-version trigger).
- `no_krl_start_unchanged`: a bundle with an installation ID, ops generation 1 and no KRL publishes as today, and a failure there is logged, not returned.
- `no_krl_after_ops_change_publish_fails_start_refused` (red): ops generation 2 in force and no KRL stored; a failing publish refuses the start `ops_krl_not_published`.
- `no_installation_id_ops_change_start_unchanged`: a bundle in force with no installation ID, ops generation 2 and no KRL: the start succeeds, publishes nothing and refuses nothing, as today.
- `recovery_publishes_under_later_ops_generation`: recover-revocations with generation 2 in force publishes a KRL that verifies under generation 2.
TestKRLStartupAndRepublish and every other test of internal/signer pass unchanged.

Mutants (single lines on the GREEN commit; each killed by the named leaf):
1. The trigger removed: `ops_change_publishes_before_first_request`.
2. The trigger keyed on the manifest's bundle version instead of the signing key: `unchanged_ops_key_after_ca_install_publishes_nothing`.
3. The failure logged and `Serve` continuing: `ops_change_publish_fails_start_refused`.
4. The publish error wrapped with `%v`: `credential_refused_stays_wrapped`.
5. The start publish moved into the `krlLoop` goroutine (first statement of its body): `ops_change_publishes_before_first_request` (the dial is answered while the signature is blocked).
6. The installation-ID gate skipped for the trigger: `no_installation_id_ops_change_start_unchanged`.

Out of scope: install (O6), doctor's facts (O6), the server (O4). Stop rule as in the context.
  </action>
  <verify>
    <automated>bash scripts/linux.sh 'exec 2>&1; go vet ./internal/signer/ && test -z "$(gofmt -l internal/signer)" && go test -race -count=1 -timeout 15m -v -run "^(TestStartPublishUnderOpsKey|TestKRLStartupAndRepublish|TestOnlineKeyInForce|TestStartBundleKeyUnavailable)$" ./internal/signer/ && go test -race -count=1 -timeout 15m ./...'</automated>
    <fails_when>non-zero exit: a test fails</fails_when>
  </verify>
  <done>A signer whose stored KRL is not under the ops key in force publishes under it before its first request or refuses to start by name; every other start is today's.</done>
</task>

<task type="auto" tdd="true">
  <name>O4: certlease-server across an ops-key change</name>
  <files>internal/server/revoke.go, internal/server/agent.go (only if the cache rule needs it), internal/server/revoke_test.go, internal/server/agent_test.go, docs/runbooks/server-install.md, cmd/certlease/runbook_test.go (only if a changed sentence is pinned)</files>
  <read_first>`handleKRL`, `currentKRL`, `refreshKRL`, `krlView`, `servedKRL`, `loadServedKRL`, `servedFloor` (revoke.go:337-358), `signerBundle`, `checkNoKRL`, `keepKRL` (:400-450); `currentStatus` and `statusTTL` (internal/server/signer.go:361-372); `handleAgentState`, `bundleItems`, `krlItem` (agent.go:529-660); TestKRLServedCopy, `copyEnv`, `copyBundle`, `krlDoc` (revoke_test.go:420-700); `fakeSigner.GetBundle` (server_test.go:495); the agent-call budget (internal/server/capacity_test.go:77 counts `GetBundle` as an agent call): the floor's `GetBundle` runs inside `refreshKRL`, outside any agent request, so the executor checks which budget and timeout it takes (`signerCallTimeout` at least) and records it; server-install.md:255-282.</read_first>
  <behavior>
    - A kept copy that verifies under the status bundle is the floor exactly as today. One that fails only with `krl.ErrSigner` is verified as the planner decision "The server's floor across an ops change" states and, if it verifies, becomes the floor; the log says once that the copy is under the ops key of the earlier bundle vV and is kept as the floor until the signer's KRL under the new key replaces it (the specification of 2026-12-05 with the planner decision "The server's floor across an ops change"; not the owner's Q3 answer).
    - Refused as today (503, not cached, the copy kept and unchanged, the log naming why): a copy naming a bundle version at or above the status's; a `GetBundle` failure or an answer of another version or installation ID; a copy that verifies under neither; every row of `copy_unverified_not_floor`, whose `wrong_ops_key` keeps its logged text.
    - A signer KRL refused with `krl.ErrSigner` is logged as the window when its manifest names a bundle version above the status's, or the ops key of an earlier bundle than the status's, naming both versions (planner decision "The window is named on both sides").
    - The KRL route and the agents' state route never serve a cached KRL verified under another ops key than the current status bundle's (planner decision "No answer pairs a new ops key with a KRL kept under an older one"). The state route keeps answering 503 while the KRL item fails (owner decision Q3).
    - server-install.md's kept-copy paragraph says what holds now: a copy under the previous ops key is the floor after a restart across an ops change; a copy that verifies under no bundle's ops key is still refused; moving the file stays the UNVERIFIED remedy for that case only.
  </behavior>
  <action>
Add a copyEnv helper that seeds `e.fake.bundles` with a real version 1 (ops key K1) and version 2 (ops key K2, `Prev` the SHA-256 of version 1's bytes) and sets the status to version 2.

Required tests (red = fails before the change), in TestKRLServedCopy unless named otherwise:
- `copy_under_previous_ops_key_is_floor` (red): a K1 copy at version 5 naming bundle 1, the status at bundle 2; a K2 signer KRL at version 3 is 503 "below version 5"; at version 6 it is 200 and replaces the copy.
- `copy_naming_bundle_above_status_refused` (passes before the change too; it is the killer of mutant 2): a copy signed by the ops key of a bundle 3 the fake serves, the status at 2: 503, `GetBundle` not called for it or its answer not used.
- `copy_wrong_ops_key_naming_earlier_bundle_refused`: a copy by a random key naming bundle 1: 503, not cached.
- `copy_named_bundle_unavailable_not_cached`: `GetBundle` fails: 503, and the next GET calls the signer again.
- `copy_named_bundle_other_installation_refused`: the fake serves a bundle 1 of another installation whose ops key K1 signed a copy whose manifest names the status bundle's installation ID; the copy would verify under K1 with the status's ID, so only the check of the fetched bundle's installation ID refuses it (503, the copy kept).
- `copy_status_key_other_failure_no_fetch` (passes before the change too; it is the killer of mutant 3): status v2 is a CA-only successor of v1 with the same ops key K1; a copy signed by K1 naming bundle 1 fails under the status bundle with `krl.ErrInstallation` (and, as a second row, `krl.ErrDigest`): 503, the copy kept, and `GetBundle` is not called (the fake's call count stays 0), because only `krl.ErrSigner` takes the fallback.
- `new_key_krl_waits_for_status` (red): status cached at bundle 1, the signer's KRL under K2 naming bundle 2: 503 with the window log line; after `statusTTL` it is 200.
- `cached_krl_not_paired_with_new_ops_key` (red): a K1 KRL cached under status 1, then status 2 with K2: the next GET within `krlTTL` asks the signer instead of serving the cached K1 KRL.
- In internal/server/agent_test.go: `state_route_after_restart_across_ops_change` (red: a restarted server with a K1 copy, status 2, a K2 KRL: the state route answers bundles and the K2 KRL) and `state_route_503_while_krl_unservable` (the window: 503, no bundle delivered).
- `copy_unverified_not_floor/*`, `copy_verified_is_floor` and every other existing test of internal/server pass unchanged.

Mutants (single lines on the GREEN commit; each killed by the named leaf):
1. The fallback removed (today's code): `copy_under_previous_ops_key_is_floor`.
2. The version bound removed: `copy_naming_bundle_above_status_refused`.
3. The fallback taken on any verify error, not only `krl.ErrSigner`: `copy_status_key_other_failure_no_fetch` (`GetBundle` called). The rows of `copy_unverified_not_floor` cannot kill it: their copies name bundle 1 under status v1 and are refused before any fetch.
4. The check that the fetched bundle's installation ID is the status's removed: `copy_named_bundle_other_installation_refused`.
Dropped as equivalent: passing the fetched bundle's installation ID instead of the status's to `krl.VerifyManifest`. With the check of mutant 4 in place both IDs are equal, so no leaf can tell the two apart.
5. The cache's ops-key check removed: `cached_krl_not_paired_with_new_ops_key`.
O9 also kills mutant 1 end to end.

Out of scope: the signer, the agents (03-08k's rules stand), a status refresh forced on `ErrSigner`. Stop rule as in the context.
  </action>
  <verify>
    <automated>bash scripts/linux.sh 'exec 2>&1; go vet ./internal/server/ ./cmd/certlease/ && test -z "$(gofmt -l internal/server cmd/certlease)" && go test -race -count=1 -timeout 15m -v -run "^(TestKRLServedCopy|TestAgentState)$" ./internal/server/ && go test -race -count=1 -timeout 15m ./...'</automated>
    <fails_when>non-zero exit: a test fails (the two state-route leaves join TestAgentState, internal/server/agent_test.go:692)</fails_when>
  </verify>
  <done>A server restarted after an ops install keeps its old-key copy as the floor and serves the new-key KRL once the signer publishes it; a copy no bundle's ops key signed stays refused; no answer pairs a new ops key with an old-key KRL.</done>
</task>

<task type="auto" tdd="true">
  <name>O5: Every signer walk refuses an ops change to no newer generation</name>
  <files>internal/signer/logstate.go, internal/signer/opswalk_test.go (new), internal/signer/logkey_test.go (one fixture, below)</files>
  <read_first>`loggedInstalls`, `add`, `chain` (logstate.go:290-385), `errLoggedBundlesNotChained`, `errLogKeyNotNewer`, `loggedGenerations` (:920); TestLogWalkRules and its log builders (internal/signer/logkey_test.go); `CheckTrust`'s walk and every caller of `rebuildLogFromWith`.</read_first>
  <behavior>
    - The chain rule gains the ops rule of the planner decision "The walk's ops rule mirrors the log rule": `logged_bundles_not_chained` for a first logged bundle not naming ops generation 1; `ops_key_not_newer` (unexported `errOpsKeyNotNewer`, wrapping `errLogMismatch`) for an ops change to a key no ca_init or ca_generation entry before it records as an ops generation with equal algorithm and custody above the one in force, naming the entry, the bundle version, both keys and generations.
    - Every walk applies it: start (serve and recovery), install-bundle, prepare, retire-key, doctor's `CheckLog`, `LogDrain` and `CheckTrust`. An honest log (no ops change, or a change to a newer logged generation) is refused by no walk.
    - The chain's doc comment names the ops rule.
  </behavior>
  <action>
The install still refuses every ops change until O6, so the tests build logs by hand as 03-13b S6a did: a ca_generation entry of role ops, then a root-signed successor naming it; an ops change has no seal and no handover.

Required tests (red = fails before the change), TestOpsWalkRules in internal/signer/opswalk_test.go (its own file, so O5 shares no file with O3). Each row is a log refused by exactly one rule beside an honest twin that passes, run through every walk, each refused run asserting its name and that nothing was written: `return_to_earlier_ops_key` (red: 1 to 2 to 1, and 1 to 2 to 3 to 2), `ops_change_to_unlogged_key` (red), `ops_change_to_generation_logged_after_its_bundle` (red), `ops_change_alg_or_custody_differs` (red), `first_logged_bundle_ops_not_generation_1` (red: `logged_bundles_not_chained`), `ops_and_log_change_in_one_bundle_honest` (accepted; the log change sealed and handed over). One existing leaf changes, as S6a's log half of it did: `TestOnlineKeyInForce/bundle_log_key_with_no_row_refused`'s ops half puts a bundle naming an unlogged ops key in force with `putInForce`, which logs its bundle_install, so every walk now refuses it `ops_key_not_newer` before the stored-trust check the leaf pins ("no stored generation"); its fixture stores that bundle as a trust_bundle row with no bundle_install entry, as the log half already does, and its assertions stay. The S4 leaves that put a later ops generation in force through `logGeneration` and `putInForce(setOps(...))` (`resolves_later_ops_generation_by_key`, `krl_signed_by_later_ops_generation`, `later_generation_unopenable_no_fallback`) log that generation before the bundle and pass unchanged, as do TestStartBundleKeyUnavailable's ops rows; `alg_or_custody_differs_refused` calls `checkStoredTrust` directly and passes unchanged; O3's TestStartPublishUnderOpsKey uses the same helpers and passes unchanged. TestLogWalkRules and every other existing test pass unchanged. Any further test the rule breaks has built an unchained or unlogged ops change by hand: stop and report it.

Mutants (single lines on the GREEN commit; each killed by the named leaf):
1. The ops rule dropped: `ops_change_to_unlogged_key`.
2. Compared with generation 1 instead of the one in force: `return_to_earlier_ops_key` (back to 2 after 3).
3. Looked up among the stored rows instead of the entries logged before the bundle: `ops_change_to_generation_logged_after_its_bundle`.
4. The first-bundle ops check dropped: `first_logged_bundle_ops_not_generation_1`.
No mutant for "the rule only in `rebuildLogFromWith`, not in `CheckTrust`'s walk": both walks reach the rule through `installs.add` and `chain` (logstate.go:588, :701, :320-337), so no single replacement can split them; each row's `CheckTrust` run proves the rule applies there.

Out of scope: accepting the change at install (O6). Stop rule as in the context.
  </action>
  <verify>
    <automated>bash scripts/linux.sh 'exec 2>&1; go vet ./internal/signer/ ./cmd/certlease-signer/ && test -z "$(gofmt -l internal/signer cmd/certlease-signer)" && go test -race -count=1 -timeout 15m -v -run "^(TestOpsWalkRules|TestLogWalkRules|TestLogKeyRotationRead|TestOnlineKeyInForce|TestStartBundleKeyUnavailable)$" ./internal/signer/ && go test -race -count=1 -timeout 15m ./...'</automated>
    <fails_when>non-zero exit: a test fails</fails_when>
  </verify>
  <done>Every signer walk refuses by name an ops change to an earlier, unlogged or mismatched generation, and a first bundle not naming ops generation 1.</done>
</task>

<task type="auto" tdd="true">
  <name>O6: install-bundle installs an ops-key change</name>
  <files>internal/signer/trust.go, internal/signer/drain.go, internal/signer/opskey_test.go, internal/signer/logkey_test.go (TestInstallStillRefusesKeyChange removed, with its comment at :679-683), internal/signer/recovery.go (the comment at :356), cmd/certlease-signer/doctor.go (only if a fact needs it), cmd/certlease-signer/doctor_test.go, docs/runbooks/signer-install.md (:941 and :1811), cmd/certlease/runbook_test.go (the pin of :941 at :2829)</files>
  <read_first>`InstallBundleWithPrevious` (drain.go:94 onward), `checkOnlineKeysUnchanged` (trust.go:547), `checkLogKeyChange`, `keyInForce`, `openKeyInForce`, `openRotatedKey`, `openGenerationKey`, `checkBundleKeys`, `checkSwitchInstall`; `generationFacts` (doctor.go:274); TestInstallStillRefusesKeyChange (logkey_test.go:679-700); the revoke TargetKey arm (internal/signer/revoke.go:244-259).</read_first>
  <behavior>
    - A successor naming another ops key installs when that key is a stored ops generation above the one in force with the bundle's algorithm and custody; else `ops_key_not_newer` (exported `ErrOpsKeyNotNewer`), naming both generations and the key, with nothing written (owner decision Q1). `checkOnlineKeysUnchanged` keeps the genesis rule (ops and log at generation 1) and loses its ops refusal for successors.
    - Before the transaction the new ops key opens and signs as the planner decision "Install proves the new ops key signs" states, else `rotated_key_unavailable` naming role ops (the log message unchanged), nothing written. The old ops key is never opened, at install or at the next start.
    - An ops-only change needs no `--previous` and appends exactly one leaf, the bundle_install. With a log change in the same successor, the log rules of 03-13b apply unchanged (`--previous`, seal, handover); beside a CA switch, `checkSwitchInstall` applies unchanged.
    - The next start runs O3's start publish under the new key, the old key gone from the backend. Status reports the ops key in force. Doctor shows a replaced ops generation as no longer in force, never as prepared. A key revocation of the replaced or the new ops key is refused `key_is_ca_of_this_installation`.
    - Texts that become false change in this slice: recovery.go's comment names 03-13d for imports under another ops key; signer-install.md's restore warning no longer says the ops key does not change (a restore from before an ops-key change makes the old ops key the key in force again, not covered in this version: stop and escalate, 03-13d), and its `recovery_import_invalid` line names 03-13d for an import under another ops key; the pin at runbook_test.go:2829 changes with its sentence.
  </behavior>
  <action>
Required tests (red = fails before the change), TestOpsKeyRotationInstall in internal/signer/opskey_test.go. Accepted (red unless noted): `install_and_restart_publishes_under_new_key` (generation 1 removed from the backend before the start; the first KRL verifies under generation 2 only; an export of the log passes `audit.Verify` with the krl_publish entries on both sides), `install_needs_no_previous`, `install_appends_one_leaf`, `two_ops_rotations_ok`, `ops_and_log_change_in_one_bundle_ok` (with `--previous`), `ops_change_beside_ca_switch_ok`, `old_ops_key_never_opened` (a recording backend: neither install nor start opens generation 1 of ops), `status_reports_ops_key_in_force`, `revoke_replaced_and_new_ops_key_refused`. Refused, each asserting nothing written and a start on the old bundle: `new_ops_key_not_a_stored_generation_refused`, `new_ops_key_earlier_generation_refused`, `return_to_generation_1_refused`, `new_ops_key_alg_or_custody_differs_refused`, `new_ops_key_unopenable_refused`, `new_ops_key_signature_fails_refused` (the test backend's Sign returns, with no error, a well-formed signature by another key, or over other data; only the verification catches it), `new_ops_key_sign_error_refused` (Sign returns an error). In doctor_test.go: `doctor_replaced_ops_generation_not_prepared`, `doctor_after_ops_rotation_ok`. Changed: TestInstallStillRefusesKeyChange loses both its rows, `ops_key_change_refused` and `ops_key_change_with_previous_refused` (logkey_test.go:690-692), and with them the whole function and its comment, since it has no log rows left (the behaviour it pinned is gone; the accepted and refused leaves above replace it). In runbook_test.go the pin of the old restore sentence becomes a pin of its replacement. Every other existing test passes unchanged.

Mutants (single lines on the GREEN commit; each killed by the named leaf):
1. The generation rule dropped: `new_ops_key_earlier_generation_refused`.
2. Algorithm and custody not compared: `new_ops_key_alg_or_custody_differs_refused`.
3. The new key not opened before the transaction: `new_ops_key_unopenable_refused` (nothing written).
4. The signature not verified: `new_ops_key_signature_fails_refused`.
5. The old ops key opened at install (`openKeyInForce` on the installed bundle's ops role): `old_ops_key_never_opened`.
6. `--previous` demanded for an ops-only change: `install_needs_no_previous`.

Out of scope: the prepare command (O7), the flag (O8), retire-key and removal of old ops keys (03-13d). Stop rule and the O6b cut as in "Slices and order".
  </action>
  <verify>
    <automated>bash scripts/linux.sh 'exec 2>&1; go vet ./internal/signer/ ./cmd/certlease-signer/ ./cmd/certlease/ && test -z "$(gofmt -l internal/signer cmd/certlease-signer cmd/certlease)" && go test -race -count=1 -timeout 15m -v -run "^(TestOpsKeyRotationInstall|TestOpsWalkRules|TestStartPublishUnderOpsKey|TestLogKeyRotationInstall)$" ./internal/signer/ && go test -race -count=1 -timeout 15m ./...'</automated>
    <fails_when>non-zero exit: a test fails</fails_when>
  </verify>
  <done>A signer installs a newer ops generation after proving it signs, never opens the old key, restarts and publishes under the new key; every unusable or older key is refused by name with nothing written; doctor and status agree.</done>
</task>

<task type="auto" tdd="true">
  <name>O7: ca-rotate prepare --role ops</name>
  <files>internal/signer/rotate.go, internal/signer/rotate_test.go, cmd/certlease-signer/rotate.go, cmd/certlease-signer/rotate_test.go, docs/runbooks/signer-install.md (:496 and :550), docs/runbooks/ca-rotation.md (:76), docs/cli-reference.md (:763), cmd/certlease/runbook_test.go (:852)</files>
  <read_first>`ErrRotationRole` and its comment (rotate.go:27-29), `errOpsGenerations` (:126), `checkRotationRole` (:133), `checkGenerationRole` (:150), `PrepareGeneration`, `prepareGeneration`; the PIV slot table and `generationSlot` (internal/keystore/piv/piv.go:133-146, :364); rotate_test.go:520-555; TestCARotatePrepareLog (cmd/certlease-signer/rotate_test.go:1000), the model for the new command-level test.</read_first>
  <behavior>
    - `certlease-signer ca-rotate prepare --role ops` records the next ops generation (custody of generation 1, the next free PIV slot of the shared pool, `rotation_key_revoked` and the distinctness checks as for the other roles), its leaf signed by the log key in force, and prints the prepare file and fingerprint. The ops key in force is not opened.
    - retire-key of ops stays `rotation_role_not_supported`, its text naming 03-13d (as role log's does); `errOpsGenerations` goes. The help texts, the comments and the runbook and reference lines that say prepare refuses ops or that ops rotates in 03-13c change in one commit with their pins.
  </behavior>
  <action>
Required tests (red = fails before the change): `prepare_ops_records_generation_2` (red), `prepare_ops_after_rotation_records_generation_3` (red), `prepare_ops_custody_mismatch_refused`, `prepare_ops_revoked_key_refused`, `prepare_ops_piv_takes_next_free_slot` (the `slotCard` test backend that S5's `prepare_log_piv_takes_next_free_slot` uses, applying the piv backend's slot rule: ops generation 2 takes the next free slot of the shared pool; the fake card builds only with cgo and the `piv,pivfake` tags, which internal/signer's tests do not use, 03-13b-SUMMARY S5 deviation 2), `prepare_ops_does_not_open_ops_key_in_force`, `retire_key_ops_refused_names_03_13d` (red; replaces the two rotate_test.go assertions that name 03-13c), and TestCARotatePrepareOps/`ca_rotate_prepare_role_ops` (red, new function beside TestCARotatePrepareLog in cmd/certlease-signer/rotate_test.go); the runbook pin at :852 names the new sentence.

Mutants: the ops arm of `checkGenerationRole` kept refusing (`prepare_ops_records_generation_2`); retire-key admitting ops (`retire_key_ops_refused_names_03_13d`).

Out of scope: retire-key for ops (03-13d). Stop rule as in the context.
  </action>
  <verify>
    <automated>bash scripts/linux.sh 'exec 2>&1; go vet ./internal/signer/ ./cmd/certlease-signer/ ./cmd/certlease/ && test -z "$(gofmt -l internal/signer cmd/certlease-signer cmd/certlease)" && go test -race -count=1 -timeout 15m ./internal/signer/ ./cmd/certlease-signer/ ./cmd/certlease/'</automated>
    <fails_when>non-zero exit: a test or a runbook pin fails</fails_when>
  </verify>
  <done>An operator prepares the next ops key from the command line; retire-key of ops is refused naming 03-13d.</done>
</task>

<task type="auto">
  <name>O8: certlease root sign --ops-rotate</name>
  <files>cmd/certlease/root.go, cmd/certlease/canext.go, cmd/certlease/canext_test.go, cmd/certlease/root_test.go, cmd/certlease/ceremony_golden_test.go, cmd/certlease/testdata/ceremony/successor_ops_rotate.root_sign.golden (new), cmd/certlease/testdata/ceremony/successor_ops_rotate.trust_verify.golden (new), docs/cli-reference.md (the two flag rows)</files>
  <read_first>The `--log-rotate` usage checks (root.go:405-439) and fingerprint check (about :573-585); `parseLogRotateFile` and `readLogRotateFile` (canext.go:87-130); the pin at root_test.go:2586; TestCeremonyGolden's `successor_log_rotate` cases.</read_first>
  <behavior>
    - The root holders build the successor from the ops prepare file and the fingerprint read from the signer console, through O1's `OpsRotate`.
    - `--ops-rotate FILE` needs `--ops-rotate-fingerprint` and `--prev` (usage refusals, exit 2); a wrong fingerprint is `ops_rotate_fingerprint_mismatch` (exit 1, nothing written or signed); a file of a CA role or of log is refused naming its role and the flag that takes it; `--log-rotate` given an ops file now names `--ops-rotate` instead of 03-13c (the pin at root_test.go:2586 changes with it). The flag combines with `--log-rotate` and with CA flags; the chain rule decides.
    - Root sign and trust verify print `Ops key change: CHANGED <old> -> <new>` through the existing `OpsKeyLine`; no existing golden changes.
  </behavior>
  <action>
Required tests: `ops_rotate_fingerprint_mismatch` (out dir absent), `ops_rotate_needs_fingerprint`, `ops_rotate_fingerprint_without_file`, `ops_rotate_needs_prev`, `ops_rotate_file_of_ca_role_refused`, `ops_rotate_file_of_log_role_refused`, `log_rotate_file_of_ops_role_names_ops_rotate`, `ops_rotate_with_log_rotate_ok`, `ops_rotate_with_ca_next_ok`, and TestCeremonyGolden's two `successor_ops_rotate` cases (ops line `CHANGED`, log line unchanged).

Out of scope: a key-line change (03-13b S2 made both lines). Stop rule as in the context.
  </action>
  <verify>
    <automated>bash scripts/linux.sh 'exec 2>&1; go vet ./cmd/certlease/ && test -z "$(gofmt -l cmd/certlease)" && go test -race -count=1 -timeout 15m ./cmd/certlease/' && B=<the slice base SHA> && test "$(git diff --name-only --diff-filter=A "$B" -- cmd/certlease/testdata/ceremony/ | wc -l)" -eq 2 && git diff --quiet "$B" -- $(MSYS_NO_PATHCONV=1 git ls-tree --name-only "$B" cmd/certlease/testdata/ceremony/)</automated>
    <fails_when>non-zero exit: a test fails, the slice adds other than two goldens, or an existing golden changed</fails_when>
  </verify>
  <done>A root ceremony rotates the ops key from a prepare file; a wrong fingerprint never reaches a signature.</done>
</task>

<task type="auto">
  <name>O9: TestOpsKeyRotation end to end, and the lane</name>
  <files>test/e2e/key_rotation_test.go, .github/workflows/e2e.yml</files>
  <read_first>key_rotation_test.go's `keyRot` helpers and TestLogKeyRotation (:511 onward); TestEmergencyCARotation's server and admin CLI use (:190 onward); TestHostCARotation's `startServerEnv(serverOpts{PoPHosts, PoPMachines, AgentListen, StoppableSigner})` (test/e2e/hostca_rotation_test.go:466); `startEnrolled` and `startFetch` (agent_enroll_test.go); `serverEnv` and the start pattern at server_test.go:521; the admin rate limit (burst 20, refill 1/s); e2e.yml:183-228.</read_first>
  <behavior>
    - TestOpsKeyRotation (tags `e2e e2ekeyrotation`), through certlease-server with an enrolled host whose fetcher and applier run against a real sshd: before the rotation a certificate is revoked (R1) and the host holds bundle v1 and a KRL under ops generation 1; an export E1; the signer stopped; `ca-rotate prepare --role ops`; `root sign --ops-rotate` refused first with a wrong fingerprint (`ops_rotate_fingerprint_mismatch`, no out dir), then signed, root sign and trust verify each printing `Ops key change: CHANGED` and `Log key change: unchanged`; certlease-server stopped; install-bundle without `--previous`; the signer started (its log names the start publish under generation 2); certlease-server started again on the same state directory, whose kept copy is under generation 1.
    - Then: the KRL route answers 200 with a KRL under generation 2 within 30 s of the server's start (the measured time recorded; the design bound is about 10 s), not 503 for good; the host takes bundle v2 and that KRL with no `krl_signer_retired` in its last apply; a login with a certificate issued after the rotation succeeds; R1 stays refused; a certificate revoked after the rotation (R2) through the admin CLI, whose confirmation verifies the KRL under bundle v2, is refused by sshd once the host applied the next KRL; `certlease audit verify` of an export taken at the end passes with `--pin` and with `--previous E1`.
    - Every admin request carries an "(admin request N)" comment and the count stays inside the limiter's burst plus refill. A server-restart helper with the `keyRot` prefix lives in key_rotation_test.go, so the other e2e files stay unedited.
    - The lane's `-run` list and PASS loop name `TestEmergencyCARotation|TestLogKeyRotation|TestOpsKeyRotation`; no job, matrix, timeout or check changes; the 900 s stop holds.
  </behavior>
  <action>
Required: the local pre-check on OpenSSH 9.5p1 and 10.5p1 inside the namespace wrapper (see the context), each go test time recorded beside 03-13b S8's (TestEmergencyCARotation about 76 s, package 99 to 137 s); then both CI lanes with three PASS lines each.

Lane time: no CI log was read for this plan; with the local times above and a third test of the size of TestEmergencyCARotation, the package is expected at about 200 to 300 s. Stop and report if a local package run passes about 450 s, or the first CI run's go test time passes about 600 s; 900 s stays the hard stop (owner, 2026-12-05).

Mutants (never committed; product mutants run through the e2e loop on 9.5p1 with `-timeout 12m`): O4's fallback removed (the KRL route stays 503 past 30 s); O3's start publish removed (the host gets no generation-2 KRL within the bound); each must fail TestOpsKeyRotation at its named step.

Out of scope: a drill on real hosts (03-16), runbook text (O10).
  </action>
  <verify>
    <automated>bash scripts/linux.sh 'exec 2>&1; for v in 9.5p1 10.5p1; do CERTLEASE_OPENSSH_PREFIX="$HOME/.cache/certlease/openssh-$v" go test -tags "e2e e2ekeyrotation" -run "^(TestEmergencyCARotation|TestLogKeyRotation|TestOpsKeyRotation)$" -count=1 -timeout 20m -v ./test/e2e/... || exit 1; done' && test "$(grep -cF 'TestEmergencyCARotation|TestLogKeyRotation|TestOpsKeyRotation' .github/workflows/e2e.yml)" -eq 1 && grep -qF 'for t in TestEmergencyCARotation TestLogKeyRotation TestOpsKeyRotation;' .github/workflows/e2e.yml</automated>
    <fails_when>non-zero exit: the e2e test fails on either OpenSSH build, or the lane does not name all three tests; in CI each lane's log holds one `--- PASS:` line per test and a go test time of at most 900 s. Locally the e2e loop (the `scripts/linux.sh` part) runs inside the namespace wrapper of the context, because the e2e host name does not resolve in the local WSL without it (03-13b-SUMMARY S8); the two workflow greps run as written, outside it</fails_when>
  </verify>
  <done>An ops-key rotation runs end to end against real sshd builds through certlease-server and a server restart, in CI, with no lockout and revocations on both sides.</done>
</task>

<task type="auto">
  <name>O10: The runbook procedure, the hand-offs and completion</name>
  <files>docs/runbooks/ca-rotation.md, docs/runbooks/signer-install.md, docs/runbooks/host-setup.md, docs/runbooks/revoke.md, docs/runbooks/ceremony-transcript-template.md, docs/adr/0012-log-key-change-sealed-by-old-key.md, cmd/certlease/runbook_test.go, .planning/ROADMAP.md, .planning/STATE.md, .planning/REQUIREMENTS.md</files>
  <read_first>ca-rotation.md "Scope" (:17-38), "Rotating the log key" (:1114 onward), "Older agents" (:1066), "The old key in the backend" (:1082), "Run in CI" (:1378); signer-install.md's "Install a log-key change" section; host-setup.md:1147-1231 ("An ops-key rotation"); revoke.md's 503 rows (:547, :599); the transcript template's log-key row (:25); ADR 0012 line 33; runbook_test.go's TestLogKeyRotationRunbook and the plan-name allowlist (:1158-1159).</read_first>
  <behavior>
    - ca-rotation.md gains "Rotating the ops key": the export first, kept off the box; prepare (read the fingerprint aloud into the transcript); the ceremony reading both key lines; the install, with no `--previous` for an ops-only change; the start publish and `ops_krl_not_published` (the signer refuses to start; systemd retries a transient sign failure every 5 s, at most 5 starts within 10 minutes, after which the unit stays failed until the operator runs `systemctl reset-failed certlease-signer` and starts it; a refused credential is not retried); the server's window and its two log lines; the hosts' wait; each refusal (`ops_key_not_newer` at install and in the walk, told apart by their messages; `rotated_key_unavailable`; `bundle_key_unavailable`) with whether the bundle is burned, stays usable, or the operator stops; no way back but a new prepare and ceremony; one change per ceremony advised, and after a wholly compromised backend the order CA emergency, then ops, then log, effective only once the attacker no longer reaches the signer host, its backend or the unlock secret (T-03-487); the old ops key stays in the backend until 03-13d; a root-signed bundle that names an earlier ops key is refused by the signer and audit but accepted by a host given it by other means (03-08k Q4, T-03-511); agents older than 03-08k get no KRL they can verify after an ops rotation, so agents are upgraded first (T-03-484). Its Scope names the ops key and "Run in CI" names TestOpsKeyRotation.
    - signer-install.md names `ops_krl_not_published`, `ops_key_not_newer` and the ops form of `rotated_key_unavailable`, each with what the operator does (its slot line is O7's).
    - The comment at cmd/certlease/runbook_test.go:844 no longer names 03-13c among the plans still to come.
    - host-setup.md's ops-rotation paragraph replaces "at most about an hour" by what holds now (the signer publishes under the new key before it serves, the server's window of seconds, the hour only when the start publish was bypassed by an older signer), and its UNVERIFIED line says "on a real host", naming TestOpsKeyRotation in CI.
    - revoke.md's 503 rows name `ops_krl_not_published` among the signer's reasons; the transcript template gains the ops-key row; ADR 0012's line on the ops key says it is done.
    - No runbook names 03-13c any more; the allowlist at runbook_test.go:1158-1159 drops it, and its test proves no doc names it. Each new sentence and refusal name is pinned (TestOpsKeyRotationRunbook, new).
    - ROADMAP marks 03-13c `[x]`; REQUIREMENTS.md marks KEY-08 complete; the SUMMARY's `requirements-completed` is `[KEY-08]`.
  </behavior>
  <action>
Required tests: TestOpsKeyRotationRunbook (one leaf per new sentence and refusal name, and the replaced sentences absent: "at most about an hour" as the end-to-end bound, "no ceremony on main rotates the ops key yet"); the allowlist change with a leaf that greps docs for the removed plan name; TestRootCeremonyPolicyChecks gains an `ops_rotate_sign` window and the transcript row; a leaf pins the restart sentence with its bound (5 s, 5 starts in 10 minutes, `systemctl reset-failed certlease-signer`). If the slice passes about 1,500 lines, the pins of signer-install.md and host-setup.md move to an O10b that merges before the tracking commit.

Out of scope: retire-key and removal of old ops keys, restore across an ops change (03-13d); a drill (03-16).
  </action>
  <verify>
    <automated>bash scripts/linux.sh 'exec 2>&1; go vet ./cmd/certlease/ && go test -race -count=1 -timeout 15m ./cmd/certlease/' && test -z "$(git grep -n '03-13c' -- docs)" && git grep -q 'ops_krl_not_published' -- docs/runbooks/signer-install.md</automated>
    <fails_when>non-zero exit: a pin fails, a doc still names 03-13c, or signer-install.md does not name the start refusal</fails_when>
  </verify>
  <done>An operator can follow the ops-key rotation from the runbook; no doc hands work to 03-13c; 03-13c and KEY-08 are complete.</done>
</task>

</tasks>

<threat_model>
## Trust Boundaries

| Boundary | Description |
|----------|-------------|
| root holders → every verifier | an ops change is trusted only through the root threshold; the `Ops key change:` line is what each root holder checks |
| signer console → root sign | the fingerprint read from the console is the only link from the ops prepare file to the stored key |
| signer backend → signer | the install needs the new ops key to open and sign; the start needs the ops key of the bundle in force; the old ops key is never needed |
| signer → certlease-server | the server pins no roots; it verifies KRLs under bundles the signer serves, and keeps a copy as its rollback floor |
| certlease-server → agents | agents verify every bundle and KRL against their root-pinned chain (03-08k): a KRL lands only under the ops key of a bundle the host knows and has not seen retired |
| signer database → signer walk | the logged bundles count only as one chain whose ops key never returns to an earlier generation |

## STRIDE Threat Register

Threat IDs are unique within the phase. T-03-83 is carried from this plan's early text; T-03-85, T-03-264, T-03-484, T-03-485 and T-03-487 are 03-13's rows, updated here where this plan changes their mitigation; T-03-507 to T-03-515 are new (T-03-506 is the highest row defined before this plan, checked with `git grep` at 845a90a).

| Threat ID | Category | Component | Severity | Disposition | Mitigation Plan |
|-----------|----------|-----------|----------|-------------|-----------------|
| T-03-83 | Spoofing | KRLs signed by a stale or unauthorised ops key | high | mitigate | agents accept a KRL only under the ops key of a bundle they verified and refuse one whose key a newer known bundle dropped (03-08k, `krl_signer_retired`); the signer publishes under the new key before its first request or refuses to start (O3); certlease-server never pairs a new ops key with a KRL verified under an older one (O4); audit refuses an old-key KRL after the install and a new-key KRL before it (O2); end to end with a host and a restart (O9). Residual: T-03-507 |
| T-03-85 | Denial of service | one admin revokes by key the ops key in force, a replaced one or a prepared one | high | mitigate | `krl.UnrevocableKeys` refuses every stored generation the bundle does not name as a retired or draining CA entry, and both callers pass every role's generations (planner decision); pinned for ops by O2's `revoke_replaced_ops_key_refused` and `revoke_prepared_ops_generation_refused` and O6's `revoke_replaced_and_new_ops_key_refused` |
| T-03-264 | Tampering | the start publish drops a live KRL entry | high | mitigate | the start publish rebuilds the KRL from the whole revocation table through `publishKRLLocked`, as every publish does; O3's `ops_change_publishes_before_first_request` asserts every live entry of the previous KRL is in it; O9's R1 stays refused after the rotation |
| T-03-484 | Denial of service | an agent older than this build refuses a successor and stays on its bundle | medium | mitigate | after an ops rotation such an agent gets no KRL it can verify (every new KRL is under the new key), so its revocations stop until it is upgraded: the runbook's upgrade order says agents first (O10); it reports `bundle_behind`. Residual: not run on an older build (UNVERIFIED) |
| T-03-485 | Elevation of privilege | the ops key stays in the backend the attacker reached | high | mitigate | one root ceremony now replaces the ops key (O6 to O8), installed without the old key (O6); hosts stop accepting the old key's KRLs once they know the new bundle (03-08k). Residual: the old ops key stays in the backend until 03-13d's removal (retire-key for ops refuses naming 03-13d, O7), and the new key is created in the same backend (T-03-487) |
| T-03-487 | Elevation of privilege | the new ops key is created in a signer backend the attacker still reaches | high | accept | a rotation never changes custody (`rotation_custody_mismatch`), so the new ops key lives where the old one did; the ops-key procedure says the replacement helps only once the attacker no longer reaches the signer host, its backend or the unlock secret (O10) |
| T-03-507 | Spoofing | a holder of the retired ops key signs KRLs that hosts still on the old bundle accept, dropping entries or raising the version floor, until they take the new bundle | high | mitigate | convergence speed: the start publish before the first request (O3) and the server's bounded window (O4), so hosts receive the new bundle with a new-key KRL within seconds of the signer's start; once a host knows the new bundle every old-key KRL is `krl_signer_retired` (03-08k). Residual, accepted: a host that has not synced, or is served by a withholding server, keeps accepting such KRLs (03-08k's withholding-server residual) |
| T-03-508 | Denial of service | the start publish fails, so the signer does not start and issues nothing | medium | accept | the owner's decision Q2; `ops_krl_not_published` names the cause (O3); systemd retries a transient failure every 5 s, at most 5 starts within 10 minutes, after which the unit stays failed until the operator runs `systemctl reset-failed certlease-signer` and starts it, and does not retry a refused credential; the install's signature check (T-03-513) makes a key that cannot sign unlikely at start. Residual: `krl_too_large` blocks the start until the revocation set shrinks; the runbook says so (O10) |
| T-03-509 | Denial of service | the window between the new bundle and the new-key KRL blocks hosts (503 on the state route), or a host receives the new bundle with an older old-key KRL and refuses the capture | low | mitigate | the owner's decision Q3 keeps the 503; the window is bounded by `statusTTL` plus `krlTTL` after the signer's start and named in the server's log (O4: `new_key_krl_waits_for_status`); the cache rule refuses to pair a new ops key with an old-key KRL (O4: `cached_krl_not_paired_with_new_ops_key`); O9 records the measured window |
| T-03-510 | Denial of service | a writer of certlease-server's state directory who holds an old ops key plants a genuine old-key copy at a huge version, so the floor refuses every real KRL | low | accept | no new capability: the same writer can already force a permanent 503 with an unverifiable copy (`copy_unverified_not_floor`, pinned); the fallback accepts only a copy naming a bundle below the status's whose ops key signed it (O4: `copy_naming_bundle_above_status_refused`); the log names the copy and the runbook says keep it as evidence (O4) |
| T-03-511 | Elevation of privilege | a root-signed bundle puts an earlier, possibly leaked, ops key back in force | high | mitigate | the owner's decision Q1 (refusal name the planner's, `ops_key_not_newer`): at install (O6), in every signer walk (O5) and in audit verify (O2). Residual, accepted: agents accept a key the newest bundle names again (03-08k Q4), so a host given such a bundle by other means than this signer follows it; the runbook says so (O10) |
| T-03-512 | Tampering | a rewriter of the signer database logs a made-up ops change to a key the backend opens | high | mitigate | every walk refuses an ops change to an unlogged, earlier or mismatched generation and a first bundle not naming ops generation 1 (O5: TestOpsWalkRules), on top of 03-13b's chain rule. Residual: as T-03-497, a made-up bundle in force chained to the genuine log is not refused by the signer; `certlease audit verify --pin` refuses it |
| T-03-513 | Denial of service | an installed ops change whose new key cannot sign leaves a signer that can neither start (Q2) nor go back (Q1) | medium | mitigate | the install opens the new key and verifies one discarded signature before the transaction, else `rotated_key_unavailable` with nothing written (O6). Residual: a key that signs at install and not at the next start (a PIN or touch policy, an agent that forgets keys) stops the start by name; UNVERIFIED on TPM, PIV and real agent backends |
| T-03-514 | Denial of service | a lost or compromised old ops key blocks its own rotation | medium | mitigate | neither the install nor the start opens the old ops key (O6: `old_ops_key_never_opened`; O6's restart runs with generation 1 removed from the backend) |
| T-03-515 | Tampering | a restore across an ops change: a backup between the install and the first start, or from before the install | medium | transfer | the first case is covered by O3's trigger at the next start (`ops_change_publishes_before_first_request` covers any stored KRL under another key); a restore from before the install, which makes the old key the key in force again, and recovery imports signed under an ops key the restored bundle does not name, are 03-13d's; signer-install.md says stop and escalate (O6) |
| T-03-SC | Tampering | dependencies | low | mitigate | no module added; go.mod and go.sum unchanged in every slice |
</threat_model>

<verification>
Each slice's verify passes locally and its pull request's required checks are green; full-process slices and O4 record RED commits failing at the named leaves on assertions and their mutants killed by the named leaves. After O10 every truth of `must_haves` holds on main, both e2e-keyrotation lanes show `--- PASS: TestOpsKeyRotation (` within 900 s, `git grep -n '03-13c' -- docs` finds nothing, and no code comment or message hands a case to 03-13c (comments that cite `(03-13c)` as the plan that built them stay).
</verification>

<success_criteria>
Every truth of `must_haves` holds on main after O10: an ops key rotates through one root ceremony, the signer publishes under it before serving or refuses by name, certlease-server and the hosts follow with no lasting 503 and no lockout, and every signer walk and audit verify refuse a return to an earlier ops key. 03-13d finds retire-key for ops and the restore cases handed to it by name.
</success_criteria>

<output>
One section per slice in `.planning/phases/03-linux-agent-and-revocation/03-13c-SUMMARY.md`. Its `requirements-completed` is `[KEY-08]`.
</output>

## What stays UNVERIFIED

- A later ops generation on TPM, PIV and real ssh-agent backends: the e2e lane runs the agent backend in CI only; the PIV slot rule for ops is applied by a test backend (O7), and neither swtpm nor the fake card runs a prepare, install or start with ops generation 2.
- That the install's discarded signature proves the key signs at the next start on every backend (PIN or touch policy, an agent that forgets keys).
- The end-to-end window on a real host and network, and on a server whose disk or signer is slow; O9 measures it on loopback.
- An agent older than 03-08k across an ops rotation (T-03-484).
- A restore across an ops change (03-13d).
- That the signer's walk lets a made-up bundle in force, chained to the genuine log and naming an ops generation the backend opens, pass (T-03-512's residual): follows from the design, no test runs it.

## Notes for the orchestrator's report to the owner

None of these changes an owner decision.
- **Install proves the new ops key signs** (planner decision): one discarded signature before the transaction, which the scout's default left out. Without it, under his Q1 and Q2 answers, a key that opens but cannot sign would leave a signer that cannot start until a new prepare and ceremony.
- **A new start refusal name**, `ops_krl_not_published`, wraps the publish's own error; it applies only when the stored KRL is under another ops key than the bundle's, or no KRL is stored while the ops key in force is above generation 1. Every other start publish keeps today's log-and-retry behaviour.
- **The server never pairs a new ops key with an old-key KRL from its cache** (planner decision); without it a host could refuse one capture for up to 5 s inside the window.
- **Ten slices instead of the scout's eight**: the walk rule and the runbook procedure are cut out ahead of the stop rule, about 4,350 to 7,400 changed lines in all.

## Cross-plan notes

- **03-13b (merged).** Its chain rule (S1), key lines (S2) and `keyInForce` (S4) are used unchanged; its log-key rules hold where an ops change and a log change share a successor.
- **03-08k (merged).** The agents' successor rule, retired-key rule and Q4 are unchanged; 03-08k-SUMMARY confirms `rotated_back_key_is_current` landed GREEN and that a mutant switching Q4 off was killed by it. The hour in host-setup.md becomes the fallback bound (O10).
- **03-13d (wave 45).** Gets: retire-key for an old ops key and its removal from the backend (refusal text names 03-13d, O7); recovery imports signed under an ops key the restored bundle does not name (`recovery_import_invalid`, comment and runbook naming 03-13d, O6); a restore from before an ops install, which makes the old ops key the key in force again while hosts may hold the newer bundle (the lost-bundle case); a lost ops generation row.
- **03-16.** Its drill on real hosts is the first evidence of an ops rotation beyond loopback and of the window on a real network.
