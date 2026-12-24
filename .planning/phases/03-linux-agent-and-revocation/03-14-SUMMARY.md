---
phase: 03-linux-agent-and-revocation
plan: 14
subsystem: agent
tags: [break-glass, sshd, match-block, e2e, distro]
status: complete
requires: [03-13c]
provides: [TestBreakglassSSHDFacts with its PASS check, in the e2e-keyrotation job since P10 (owner decision 2026-12-24; before that in the main e2e lane), B1's FACT lines for both OpenSSH builds, the bundle's optional breakglass field (B2), the break-glass key in the installation's key set and never online in the signer and audit (B3), the kbg1 key ID and the break-glass profile (B4), sk (FIDO) break-glass keys signed only under the break-glass profile and proven with sk-dummy on both OpenSSH builds (Bsk), trust.SigningIdentity and every key comparison of trust, the signer, krl and audit taking an sk key as the plain key over its point (Bsk fix round), audit's install and generation checks matching the signer's and cert.CheckSubjectKey and the probe key's checks by signing identity (Bsk review fix round), the three break-glass files in every rendered generation with their classes, intersection and rollback (B6a), the drop-in's break-glass Match block and the account guard (B6b), the break-glass account check in the heartbeat's breakglass object, the preflight and check line and host status's note and alert (B7), certlease breakglass init and sign, the offline break-glass key and certificates through internal/breakglass, the only caller of the break-glass profile (B5), root sign --breakglass-key and --breakglass-remove at genesis and in successors (B8), TestBreakglassMatch with its PASS check in the e2e-keyrotation job, BREAK-01 end to end on both OpenSSH builds with the signer and server stopped, configurations A and B, the main files corrupted, a FIDO key through breakglass sign --agent-key, replacement and removal, and the FACT that sshd -T -C reports the block's AuthorizedKeysCommand none (B9), TestDistroBreakglass in every e2e-distro job with its PASS check, test/distro/breakglass-account.sh, and host-setup.md's break-glass account section held to the script by TestBreakglassAccountRunbook (B10), docs/runbooks/break-glass.md with its add, replace and remove sections pinned in TestRootCeremonyPolicyChecks, the break-glass lines of root-ceremony.md and the transcript template, and break-glass in the CLI reference, the format registry, custody.md, ADR 0009, ADR 0013 and CONTRIBUTING.md's e2e-keyrotation rows (B11), BREAK-01 complete]
affects: [03-15, 03-16]
requirements-completed: [BREAK-01]
actuals:
  tasks: 13        # B1, B2, B3, B4, B6a, Bsk, B6b, B7, B5, B8, B9 and B10 merged (#175, #177, #178, #176, #179, #186, #185, #187, #188, #189); B11 in P11
  commits: 65      # P1's 6, counted as P1 recorded them, P6's 7 (B6a RED, B6a GREEN, the lint fix, the first record, and the fix round's test, fix and record), P5's 9 (Bsk RED, Bsk GREEN, the first record, the fix round's test, fix and record, and the review fix round's test, fix and record), P7's 11 as its section names them, P8's 9 on its merged branch (B7 RED, B7 GREEN, the first record, the capslock baseline and its record, and the fix round's two tests, fix and record), P9's 5 on its merged branch (B5 RED, B5 GREEN, B8 RED, B8 GREEN and its record), and P10's 12 (B9's test, B10's test and its runbook, the first record, the distro fix, the review fix round's e2e test, distro test, runbook and record, the Q3 step's distro fix, the move to the e2e-keyrotation job, and its record) on its merged branch, head 21329db, and P11's 6 (the runbook and its pins, the reference docs, the ADRs with CONTRIBUTING.md and the heartbeat comment, the first record, the storage rule's correction and its record); P2's, P3's and P4's commits were squash-merged before their sections were recorded and are not counted here
plan_head_before: 459919579922c980e08297251e20115e86b1fcdd
---

# Phase 03 Plan 14: the break-glass CA Summary

The plan runs in twelve slices in eleven pull requests, merged in the order P1 to P11 (see
the plan's "Slices and order"). B11 (P11) completes 03-14 and BREAK-01 ("Completion of
03-14" at the end).

The owner's decisions of 2026-12-19 (the plan's "Owner decisions (2026-12-19)"): the
emergency account comes from the agent's flag `--breakglass-account` (default
`certlease-breakglass`) and the bundle carries only the key (Q1); FIDO break-glass keys are
supported (Q2, slice Bsk); the Match block also sets `AuthenticationMethods publickey` and
`AuthorizedKeysFile none` (Q3); B4 and B6b get the full process (Q4). Full-process slices are
each their own pull request, and light slices are paired as the plan's table says.

## B1: sshd facts for a break-glass Match block (P1, #175)

Base: `c0d3f0663c25e636483d8643d8a7dc2c989c869b`, the plan commit on top of origin/main at
`459919579922c980e08297251e20115e86b1fcdd` (PR #173). Branch `p03/14-p1-sshd-facts`. Light
slice: the test and the workflow change in one commit.

**What changed.** test/e2e/breakglass_test.go (new, tag `e2e`) holds
TestBreakglassSSHDFacts. No product code changed. Each sshd is non-root, and its main config
starts with an `Include` of an agent-style drop-in, as distribution configs include
sshd_config.d. The drop-in holds global `TrustedUserCAKeys`, `RevokedKeys` and
`AuthorizedPrincipalsFile` lines for a user CA. It ends with a `Match User <account>` block that
holds the break-glass CA list, a fixed principals file (`breakglass`) and a zero-byte KRL. The
main config sets `MaxSessions 7` after the Include. Configuration A's block names the runner's
account; configuration B's block names `certlease-breakglass`, which the runner is not. The
keys and certificates come from ssh-keygen at test time. The main e2e lane
(.github/workflows/e2e.yml) gains a step after its test run. The step fails unless that
matrix entry's log holds `--- PASS: TestBreakglassSSHDFacts (`. It is written as a loop, so
that B9 can add TestBreakglassMatch. No job, matrix entry or required check changed.

**Tests.** Asserted, each its own leaf (every sshd start and ssh run happens in the parent
body, so each leaf passes or fails alone):
- `a_breakglass_logs_in`, `a_user_ca_refused`: under A, the break-glass certificate logs in
  and a user-CA certificate is refused.
- `b_breakglass_refused`, `b_user_ca_logs_in`: under B, the break-glass certificate is
  refused for the runner and the user-CA certificate logs in.
- `a_main_krl_corrupt`, `a_main_krl_missing`, `a_main_ca_list_garbage_first_line`,
  `a_main_principals_emptied`: each breaks the shared main files one way and then restores
  them. The corrupt KRL is a valid KRL with a section of unknown type appended, the form
  TestSshdRereadsTrustFiles shows refuses every key. Under A the break-glass certificate still
  logs in and the user-CA certificate is refused. Under B the user-CA certificate is refused,
  the control showing that each fault does break the main path.
- `a_block_krl_missing_refuses`, `a_block_krl_corrupt_refuses`,
  `a_block_principals_emptied_refuses`: under A, the block's own KRL missing, the block's KRL
  corrupt, or the block's principals file emptied, each refuses the break-glass certificate.
  It logs in again once the file is restored, so sshd reads the block's files at login. The
  CA list and the block's other file stay intact, so each refusal comes from the broken file
  alone.
- `include_does_not_leak`: `sshd -T -C` in the agent's connection specification (user, host,
  addr, laddr, lport) on A. For another account it shows `MaxSessions 7` and the three main
  trust paths. For the runner it shows `MaxSessions 7` and the three break-glass paths.

The user-CA certificate also carries the principal `breakglass`, and the runner's main
principals file also lists it. With every file intact, each refusal therefore comes from the
CA list alone, and with one file broken, from that file alone. Every ssh
run uses its own loopback source (127.0.0.2 upward), so OpenSSH 10.x's PerSourcePenalties never
touch a later run.

Recorded as FACT lines, never asserted:
- The empty KRL forms as the block's `RevokedKeys`: a zero-byte file, and a header-only KRL
  from `krl.Encode(krl.Set{}, ...)`.
- The owner's two Q3 lines, measured on two more sshds whose globals offer a password and a
  plain key: `PasswordAuthentication yes`, `KbdInteractiveAuthentication yes`, and an
  `AuthorizedKeysFile` that lists a plain key for the runner. C's block (with both lines) names
  the runner. D's block (with both lines) names another account, so D shows what the globals
  allow the runner. The FACT records:
  - whether `sshd -t` accepts the lines;
  - what `sshd -T` shows for the runner;
  - the method list sshd sends with its refusal of a password-only attempt, and from it
    whether the account is offered password or keyboard-interactive: "no" only when both
    method lists were read, D's offers one of them and C's offers neither; "yes" when C's
    offers one; otherwise "unknown" with the reason;
  - the plain key's outcome;
  - the break-glass certificate's outcome under C.
- An sk-ssh-ed25519@openssh.com CA created through sk-dummy, alone in the block's CA list,
  signing a break-glass certificate.

**FACT lines (2026-12-19).** The two OpenSSH builds from the local cache, each run inside the
namespace wrapper (see "Verify"). Both e2e lanes of P1's checks on 164c66b printed the same
eight lines, byte for byte. The fix round (below) changed only the wording of the two Q3
AuthenticationMethods lines, from "password offered" to "password or keyboard-interactive
offered", with the same readings; the block shows the fix round's local run on 78108d7.
`<dir>` stands for the test's temporary directory.

```
FACT B1 KRL OpenSSH_9.5p1: as the Match block's RevokedKeys, a zero-byte file: accepted; a header-only KRL (internal/krl, no sections): accepted
FACT B1 Q3 AuthenticationMethods OpenSSH_9.5p1: sshd -t accepts it in the block: yes; sshd -T for the account: "publickey" (outside the block: "any"); methods offered to the account: publickey (outside the block: publickey,password,keyboard-interactive); password or keyboard-interactive offered to the account: no; the break-glass certificate with both lines: accepted
FACT B1 Q3 AuthorizedKeysFile OpenSSH_9.5p1: sshd -t accepts it in the block: yes; sshd -T for the account: "none" (outside the block: "<dir>/ak/%u"); a plain key the global AuthorizedKeysFile lists, for the account: refused (outside the block: accepted)
FACT B1 sk OpenSSH_9.5p1: a certificate signed by an sk-ssh-ed25519@openssh.com CA through sk-dummy, in the block's CA list, for the account: accepted
FACT B1 KRL OpenSSH_10.5p1: as the Match block's RevokedKeys, a zero-byte file: accepted; a header-only KRL (internal/krl, no sections): accepted
FACT B1 Q3 AuthenticationMethods OpenSSH_10.5p1: sshd -t accepts it in the block: yes; sshd -T for the account: "publickey" (outside the block: "any"); methods offered to the account: publickey (outside the block: publickey,password,keyboard-interactive); password or keyboard-interactive offered to the account: no; the break-glass certificate with both lines: accepted
FACT B1 Q3 AuthorizedKeysFile OpenSSH_10.5p1: sshd -t accepts it in the block: yes; sshd -T for the account: "none" (outside the block: "<dir>/ak/%u"); a plain key the global AuthorizedKeysFile lists, for the account: refused (outside the block: accepted)
FACT B1 sk OpenSSH_10.5p1: a certificate signed by an sk-ssh-ed25519@openssh.com CA through sk-dummy, in the block's CA list, for the account: accepted
```

What they settle for the later slices:
- **The empty KRL (B6a).** Both forms are accepted on both builds, so the planner's preferred
  zero-byte form holds.
- **Q3 (B6b).** Both builds accept both lines in the block and apply them to the block's
  account only. Neither offers the account password or keyboard-interactive, while both offer
  them outside the block, and both refuse the account a plain key
  the global file lists. The break-glass certificate still logs in with both lines.
- **Q2 (Bsk).** Both builds accept a certificate from an sk-ed25519 CA through sk-dummy.

**Checkpoint after B1.** No FACT line, local or in CI, contradicts owner decision Q2 or Q3, so
the plan goes on without asking the owner again. The fix round's lines keep the same
readings.

**Verify.** The plan's B1 verify ran with two changes. The prefix named the local cache
directory (deviation 1). The go commands ran inside the namespace wrapper of 03-13b S8: `unshare
-rm` bind-mounts a copy of /etc/hosts that maps certlease.localhost to 127.0.0.1, then
`unshare -U` maps back to the caller's uid and gid. Inside the wrapper, `id -u` printed the
caller's uid. The workflow grep ran outside the wrapper. Exit code 0 on a63c1fa:
- go vet with `-tags e2e` and gofmt were clean;
- one `--- PASS: TestBreakglassSSHDFacts` per build: 4.61 s on 9.5p1 and 3.19 s on 10.5p1
  (package 9.66 s and 8.65 s, the e2e binaries' build included).

The same verify, in the same wrapper, exited 0 on 78108d7 (the fix round). Each build printed
one `--- PASS: TestBreakglassSSHDFacts` and twelve passing leaves: 5.77 s on 9.5p1 and 4.18 s
on 10.5p1 (package 11.25 s and 8.49 s).

`go test -race -tags e2e -run '^TestBreakglassSSHDFacts$' -count=1 -timeout 15m` passed on both
builds in the wrapper, on a63c1fa and again with the fix round's test. The e2e package has no
test without a build tag, so this is the slice's `-race` run of its touched package. go vet
also passed under each tag set CI compiles the file with:
- `e2e`;
- `e2e e2eprobe e2emachine`;
- `e2e e2erotation`;
- `e2e e2ekeyrotation`;
- `e2e systemdsmoke` (test/systemd/agent-smoke.sh), checked in the fix round.

Every helper of the new file is prefixed `bg`, so it collides with no name in those lanes.

**Lint.** golangci-lint v2.14.0 as CI runs it (no build tags) does not compile test/e2e, for
GOOS linux, windows and darwin. With `--build-tags e2e` it reports nothing in
breakglass_test.go for the three GOOS values, on a63c1fa and on 78108d7. Its first run flagged
three `fmt.Errorf` calls with `%v` for an error (errorlint), and those now use `%w`. The issues
it reports in other e2e files (18 for linux) predate this slice.

**Fix round (78108d7).** After the first checks, the test gained:
- the three `a_block_*_refuses` leaves and the fourth broken main file,
  `a_main_principals_emptied` (see "Tests"), so the block's own KRL and principals file are
  shown to be read at login (T-03-88);
- the three-valued password fact, which before read "no" for any attempt that gave no method
  list (a timeout, a dropped connection or a login);
- a stricter refusal: `outcome()` counts as refused only exit 255 with sshd's method list
  (`Permission denied (...)`), not any "Permission denied";
- a 30 s context for `sshd -T`, as ssh runs have.

No assertion was weakened, and the FACT readings are unchanged.

**Staged diffs.** Every staged file was read in full with `git diff --cached`, one file per
call, after the last edit and before each commit of this slice's executor:
- e2e.yml and breakglass_test.go for a63c1fa;
- this file, ROADMAP.md and STATE.md for 164c66b;
- breakglass_test.go for 78108d7;
- this file for the fix round's record.

**UNVERIFIED.**
- An actual password login. A non-root sshd cannot check a password, so the FACT records the
  method list sshd offers (neither password nor keyboard-interactive for the account), not a
  refused password.
- An sk-ecdsa CA, and FIDO on real hardware: Bsk, 03-15 and 03-16.
- OpenSSH versions outside the CI matrix (the plan's "What stays UNVERIFIED").

**Deviations.**
1. The local OpenSSH builds sit in the cache directory made before the rename (03-13r), so
   `CERTLEASE_OPENSSH_PREFIX` named that directory, not the plan's
   `$HOME/.cache/certlease/openssh-$v`. CI builds into the plan's path.
2. The test needs no e2e host name. The verify still ran inside the wrapper, as the dispatch
   asked.
3. On 10.5p1 `sshd -T` prints keywords as written (`MaxSessions 7`), while 9.5p1 prints them in
   lower case. The first local 10.5p1 run failed `include_does_not_leak` because every
   expected key read as empty. That was a fault in the test's parser, not a failed fact. The
   parser now compares keys in lower case, as the agent's `ParseDump`
   (internal/agent/apply/sshd.go) already does.
4. Beyond the plan's list:
   - each fault's control under B;
   - the principals arranged so that each refusal comes from the CA list alone;
   - `sshd -T` for the runner under A showing the break-glass paths;
   - D as the control of the two Q3 lines;
   - the break-glass certificate's outcome with the Q3 lines in the block.

## B2: the bundle's breakglass field (P2, #177)

Base: `c0d3f0663c25e636483d8643d8a7dc2c989c869b` (the plan commit). Branch
`p03/14-p2-bundle-field`.

**What changed.** `trust.Bundle` gains its last field, `Breakglass *KeyEntry`
(`json:"breakglass,omitempty"`), so every earlier bundle keeps its bytes and
`"breakglass":{}` and `"breakglass":null` are refused as non-canonical (internal/trust/bundle.go).
`Validate` checks the entry through `checkBreakglassKey`: the key parses (`ErrInvalid`), its type
is `ssh-ed25519` or `ecdsa-sha2-nistp256` and `alg` names that type (`ErrAlgorithm`), and its
custody follows `checkRootCustody` (`ErrCustody`). It then joins the `use` map as "breakglass", so
it equals no root, CA, ops or log key. The chain rule (internal/trust/castate.go) adds prev's
break-glass key to `prevKeys`, so no CA role and no ops or log rotation takes it up, and runs the
new `checkBreakglassTransition` last: prev's break-glass key is none of next's root keys; a carried
key keeps its algorithm and custody (`ErrVersionChain` wrapping `ErrCustody`); a new key is in
neither `prevKeys` nor `added` and joins `added`. `SuccessorOptions` gains `Breakglass` and
`BreakglassRemove`; `BuildSuccessor` carries a copy of prev's entry and `applyBreakglass` sets or
removes it, refusing both at once (`ErrInvalid`), a removal with nothing to remove and prev's own
key as the new one (`ErrVersionChain`). `rootceremony.Summary` prints
`Break-glass key: <fp>  <alg>  custody=<c>` or `Break-glass key: none` after the log key line; the
new export `rootceremony.BreakglassLine` prints `Break-glass key change: unchanged | ADDED | REMOVED |
CHANGED`, which root sign and trust verify --prev print after `OpsKeyLine`, so before the summary,
the installation line and the policy block. verify.go changed in a doc comment only. The genesis
path and flags are untouched (B8).

**Tests.**
- TestBundleBreakglass (internal/trust/breakglass_test.go), 11 leaves: `field_round_trips`,
  `absent_keeps_bytes`, `empty_object_refused` (with a positive control, and both `{}` and `null`
  refused as `ErrNotCanonical`, not as an unknown field; empty strings in the entry are
  `ErrInvalid`), `rsa_refused`, `sk_refused_without_bsk`, `alg_not_the_key_type_refused`,
  `custody_rule_refused` (an Ed25519 key labelled fido, and vtpm), `custodies_accepted`,
  `equal_to_ca_key_refused`, `equal_to_root_key_refused`, `equal_to_ops_or_log_key_refused`.
- TestBuildSuccessorBreakglass, 14 leaves: `add_ok`, `carried_without_options`, `replace_ok`,
  `remove_ok`, `remove_without_breakglass_refused`, `set_and_remove_refused`,
  `same_as_prev_refused`, `prev_ca_key_as_breakglass_refused`,
  `prev_key_in_other_role_as_breakglass_refused`, `prev_breakglass_key_as_new_ca_refused`,
  `prev_breakglass_key_as_new_ops_key_refused`, `prev_breakglass_key_as_new_root_refused`,
  `custody_relabel_refused`, `with_root_rotation_installation_id_and_ca_next_ok`.
- TestSummaryBreakglass (internal/rootceremony/summary_test.go): `line_present` (new golden
  breakglass.golden), `line_none`, `change_lines/{unchanged, added, removed, replaced,
  carried_key_unchanged, same_key_other_custody}`. TestBundleReflectGate pins the field and its
  mutation; TestExportedAPI lists `BreakglassLine`.
- The vector test/vectors/bundle_breakglass_v1.json (a genesis bundle with an Ed25519 software
  break-glass key) joins TestGoldenVectors and seeds FuzzParseBundle. FuzzCATransitions reads two
  more bytes for prev's and next's break-glass entries and checks them against a model
  (`breakglassFuzzModel`), with nine new seeds (#16 to #24).
- Goldens, added lines only: the four existing summary goldens gain `Break-glass key: none`; the 24
  ceremony goldens gain that line and, in successors, `Break-glass key change: unchanged` (29
  golden files, 74 added lines, 0 deleted).

**RED** (3805691; stubs so the tests compile: the field tagged `json:"-"`, the options declared and
ignored while the builder carries prev's entry, `BreakglassLine` returning ""): every failure an
assertion, no panic, no build failure. internal/trust: every TestBundleBreakglass leaf failed except
`absent_keeps_bytes` and `custodies_accepted`; every TestBuildSuccessorBreakglass leaf failed
except `carried_without_options`; TestGoldenVectors/bundle_breakglass_v1.json and
FuzzCATransitions seeds #20 to #24 failed (seeds #16 to #19 passed); the existing
TestInstallationIDFormat/pre_phase3_bundles_unchanged failed, because it walks every vector and
the new one has the field. internal/rootceremony: TestSummaryGolden/{genesis, pop_hosts_machines,
pop_machines_only, draining}, TestBundleReflectGate and every TestSummaryBreakglass leaf failed;
TestExportedAPI passed. cmd/certlease: TestCeremonyGolden failed in all 13 groups;
TestCeremonyKeyLineInvariants passed.

**GREEN** (b620a7e, no test changed): the same runs pass.

**Verify** (the plan's B2 command without its final `go test ./...`, on the GREEN tree): exit 0.
FuzzParseBundle ran 330,453 execs and FuzzCATransitions 603,035 execs in 60 s each, with no
failure and no corpus file (internal/trust/testdata absent, checked with git). The golden numstat
check against c0d3f06 exited 0.
Before the push, `go test -race -count=1 -timeout 15m ./internal/trust/ ./internal/rootceremony/
./cmd/certlease/` on b620a7e exited 0 (internal/trust 3.6 s, internal/rootceremony 27.8 s,
cmd/certlease 359.3 s).

**Mutants** (single lines on b620a7e, never committed; `-count=1 -timeout 5m`; `go vet` of the
package exit 0 under each; the unmutated runs passed first; each file's sha256 equal before and
after the restore, and `git status` listing only the mutated file). The sha256 values, before
each mutant and after each restore: bundle.go
4d39d7771e2c79b85f8cfedf973dcc1fca905f407afc52c78c55ea33d0bf01cb (mutants 1 and 4), castate.go
2a74b4466c82c4261f13aeef14bc204a9588e329568aa4483de73a1ce7215567 (mutants 2 and 3), successor.go
3dea23f292880a74b1ba0a74dbca51f0a1248884a37329380402efb3c4b880f9 (mutant 5),
internal/rootceremony/summary.go ee9e046c5fcc47d62cebc1a70504fa5fdbd9cf7660833af190a47adf76e486cb
(mutant 6).
1. bundle.go `if err := use("breakglass", pub); err != nil {` →
   `if err := use("breakglass", pub); err != nil && false {`:
   `--- FAIL: TestBundleBreakglass/equal_to_ca_key_refused` (also `equal_to_root_key_refused`,
   `equal_to_ops_or_log_key_refused`, `TestBuildSuccessorBreakglass/prev_ca_key_as_breakglass_refused`).
2. castate.go `if bg := prev.Breakglass; bg != nil {` → `if bg := prev.Breakglass; bg != nil && false {`:
   `--- FAIL: TestBuildSuccessorBreakglass/prev_breakglass_key_as_new_ca_refused` (also
   `prev_breakglass_key_as_new_ops_key_refused`).
3. castate.go `if cur.Alg != old.Alg || cur.Custody != old.Custody {` → `if cur.Alg != old.Alg {`:
   `--- FAIL: TestBuildSuccessorBreakglass/custody_relabel_refused`.
4. bundle.go `if err := checkRootCustody(pub, e.Custody); err != nil {` →
   `if err := checkRootCustody(pub, e.Custody); err != nil && false {`:
   `--- FAIL: TestBundleBreakglass/custody_rule_refused`.
5. successor.go `next.Breakglass = nil` → `next.Breakglass = cloneKeyEntry(prev.Breakglass)`:
   `--- FAIL: TestBuildSuccessorBreakglass/remove_ok` (also `prev_breakglass_key_as_new_ca_refused`,
   `prev_breakglass_key_as_new_ops_key_refused`, `prev_breakglass_key_as_new_root_refused`).
6. summary.go `w.WriteString("Break-glass key: none\n")` → `w.WriteString("")`:
   `--- FAIL: TestSummaryBreakglass/line_none`.

None survived, so no test was added after GREEN.

**Lint.** golangci-lint v2.14.0 over ./internal/trust/, ./internal/rootceremony/ and
./cmd/certlease/ for linux, `GOOS=windows` and `GOOS=darwin`: 0 issues each.

**Deviations.**
1. The goldens, the vector and the reflect-gate pin went into the RED commit with the tests, so
   the GREEN commit changes no test file; they fail in RED against the stubs.
2. Beyond the plan's list of leaves: `alg_not_the_key_type_refused`, `custodies_accepted`,
   `carried_without_options`, `remove_without_breakglass_refused`, `set_and_remove_refused`,
   `prev_key_in_other_role_as_breakglass_refused`, `prev_breakglass_key_as_new_ops_key_refused`,
   `prev_breakglass_key_as_new_root_refused`, and the change-line leaves `carried_key_unchanged` and
   `same_key_other_custody`.
3. The relabel error wraps both `ErrVersionChain` and `ErrCustody`, so FuzzCATransitions's existing
   assertion (every chain error is `ErrVersionChain`) stays unedited.
4. `checkBreakglassTransition` checks next's root keys against prev's break-glass key explicitly,
   because `prevKeys` guards no root role.
5. `prev_ca_key_as_breakglass_refused` is refused by `Validate` (`ErrDuplicateKey`), since CA
   entries are always carried; the chain rule's own refusal of a previous key in another role is
   shown by `prev_key_in_other_role_as_breakglass_refused` (a retired root and a rotated ops key,
   `ErrVersionChain`).
6. `equal_to_ops_or_log_key_refused`, not marked red in the plan, also failed in RED, since the
   stub field never reached Validate.
7. The existing TestInstallationIDFormat/pre_phase3_bundles_unchanged failed in RED only, from the
   new vector; it passes unedited in GREEN.

Changed lines (committed at b620a7e, against c0d3f06): 44 files, 890 insertions, 25 deletions; the
same without .planning. go.mod and go.sum are unchanged.

### B2 second round: admin keys, the summary's fields and warning, the ceremony invariants

**What changed.** `checkAdminsNotBreakglass` (internal/trust/verify.go) refuses a policy admin
equal to a bundle's break-glass key (`ErrDuplicateKey`, "policy admin <name> is the break-glass
key <fp>"). `VerifyGenesisBundle` runs it for the genesis bundle; `checkSuccessorChain`, which
`BuildSuccessor` and `VerifySuccessor` share, runs it for the new policy and the policy in force
against next's and prev's break-glass keys, so a key never moves between the offline break-glass
role and the online admin role (T-03-518). `ErrKeyIsRoot`'s text names the break-glass key among
the roles it covers. `rootceremony.Summary` prints
`  WARNING: SOFTWARE BREAK-GLASS KEY - this key is not hardware-protected; keep it on offline media`
after a break-glass key in software custody, as it flags a software root; no ceremony golden holds
a break-glass key, so only breakglass.golden gains the line. checkInvariants (cmd/certlease) checks
the summary's break-glass line (exactly one, directly after the log key line, in every output) and
the break-glass change line (exactly one in a successor, after the ops-key line and before the
summary; none in a genesis output).

**Tests.**
- TestBreakglassAdminKeys (internal/trust/breakglass_test.go), 8 leaves:
  `genesis_admin_is_breakglass_refused` (with its control), `admin_change_beside_breakglass_ok`,
  `breakglass_is_admin_refused`, `breakglass_is_new_admin_refused`,
  `breakglass_was_previous_admin_refused`, `previous_breakglass_as_new_admin_refused`,
  `carried_breakglass_as_new_admin_refused`, `verify_successor_refuses_admin_as_breakglass` (a
  hand-built successor through VerifySuccessor).
- TestBundleBreakglass/`account_member_refused`: an `account` member, first or last in the entry,
  is an unknown field (owner decision Q1).
- TestSummaryBreakglass/`line_fields/{base, key_changed, alg_changed, custody_changed,
  ecdsa_p256_piv}`: the exact line for each field changed alone, and for a P-256 key in piv
  custody; `software_warning/custody_{software, piv, pkcs11, fido, none}`: the warning directly
  after a software key's line, and no warning otherwise.
- TestCeremonyKeyLineInvariants: for both successor kinds, `missing_`, `doubled_` and
  `breakglass_change_line_before_ops_line_refused` for the change line, and `missing_`, `doubled_`
  and `breakglass_line_before_log_line_refused` for the summary's line; and
  `genesis_with_a_breakglass_change_line_refused`, `genesis_without_breakglass_line_refused`.

**RED** (32c1c91): every failure an assertion, no panic, no build failure. All seven refusal leaves
of TestBreakglassAdminKeys failed with the bundle accepted (a nil error);
`admin_change_beside_breakglass_ok` and `account_member_refused` passed (strict decode already
refuses the member). TestSummaryBreakglass/`line_present` (the golden's warning line) and
`software_warning/custody_software` failed; `line_fields` and the other `software_warning` leaves
passed, since the line already rendered its fields. checkInvariants is test code, so its extension
is in the test commit; run before that extension, the 14 new TestCeremonyKeyLineInvariants leaves
failed and the existing ones passed, and with it all pass, as does TestCeremonyGolden.

**GREEN** (626aabc, no test changed): internal/trust and internal/rootceremony pass in full.

**Mutants** (single lines on 626aabc, never committed, as above; the unmutated runs of both
commands passed first; summary.go sha256
31e5c6d4146e4fbbf806dca5ba9b229edfceb14c47eb22bc4d1f4f3b8ae45931 and verify.go sha256
580119f571ac6dd75e4e4aafd77f589ec5fcd4e13558198a52cacb57dfbe4853, equal before each mutant and
after each restore):
7. summary.go `fmt.Fprintf(&w, "Break-glass key: %s  %s  custody=%s\n", fp, bg.Alg, bg.Custody)` →
   `... fp, bg.Alg, "software")`: `--- FAIL: TestSummaryBreakglass/line_fields/base` (and the other
   four `line_fields` leaves; `line_present`, a software key, passes under it).
8. The same line → `... fp, "ssh-ed25519", bg.Custody)`:
   `--- FAIL: TestSummaryBreakglass/line_fields/alg_changed` (also `ecdsa_p256_piv`).
9. summary.go `if bg.Custody == "software" {` → `if bg.Custody != "software" {`:
   `--- FAIL: TestSummaryBreakglass/software_warning/custody_software` (also `line_present` and the
   piv, pkcs11 and fido leaves).
10. verify.go `for _, pol := range []*Policy{p, pp} {` → `for _, pol := range []*Policy{p} {`:
    `--- FAIL: TestBreakglassAdminKeys/breakglass_was_previous_admin_refused`.
11. verify.go `if err := checkAdminsNotBreakglass(pol, next, prev); err != nil {` →
    `if err := checkAdminsNotBreakglass(pol, next); err != nil {`:
    `--- FAIL: TestBreakglassAdminKeys/previous_breakglass_as_new_admin_refused`.
12. verify.go `if err := checkAdminsNotBreakglass(p, b); err != nil {` →
    `if err := checkAdminsNotBreakglass(p, b); err != nil && false {`:
    `--- FAIL: TestBreakglassAdminKeys/genesis_admin_is_breakglass_refused`.

None survived.

**Verify.** `go vet` and gofmt clean; FuzzParseBundle 1,237,686 execs and FuzzCATransitions
767,200 execs in 60 s each, no failure and no corpus file. `go test -race -count=1 -timeout 15m` over internal/trust, internal/rootceremony and cmd/certlease
on 626aabc exited 0 (3.4 s, 27.7 s, 409.5 s). golangci-lint v2.14.0 over the
three packages for linux, `GOOS=windows` and `GOOS=darwin`: 0 issues each.

**Deviations.**
1. root sign's own admin check (cmd/certlease/root.go, `CheckAdminsNotRoots` before the bundle is
   built) is unchanged: a successor's break-glass key is refused by `BuildSuccessor` before
   anything is written, and root sign cannot put a break-glass key into a genesis bundle until B8,
   which must add the check beside `CheckAdminsNotRoots` there.
2. Only `VerifyGenesisBundle` and the chain (`BuildSuccessor`, `VerifySuccessor`) run the check.
   The other callers of `CheckAdminsNotRoots`, all outside B2's files, do not: the agent's state
   verify (internal/agent/state/verify.go, `VerifySelfSigned` and `MatchPins`, no chain),
   serverclient (internal/serverclient/client.go, a pinned bundle from the server, no chain), and
   the signer's `checkPolicyAdmins` and logged installs (internal/signer/trust.go, logstate.go). On
   those paths a bundle whose break-glass key equals a policy admin key is accepted today, so
   T-03-518's admin direction stays open there, for B3 or the backlog. `checkAdminsNotBreakglass`
   stays unexported until such a caller needs it.

Changed lines (committed, against c0d3f06): 45 files, 1,222 insertions, 31 deletions; the same
without .planning. The goldens changed by added lines only. go.mod and go.sum are unchanged.

## B3: the break-glass key in the installation's key set, never online (P4, #178)

Base: `b1676ff8eb3805a2b864b14a18a8a996853d4d7d` (origin/main after PR #177, P2). Branch
`p03/14-p4-keyset`. Full slice: RED first, the plan's four mutants and one more.

**What changed.**
- `krl.InstallationKeys` and `krl.UnrevocableKeys` (internal/krl/krl.go) add the bundle's
  break-glass key when it has one. The signer and audit read them, so both refuse the key:
  - as a machine key (`machine_key_unusable`) and as a probe key (`probe_key_unusable`);
  - as an explicit-key revocation target (`key_is_ca_of_this_installation`). Revoking it in
    the main KRL would do nothing, because the emergency account has its own KRL.
- `checkBundleKeys` (internal/signer/trust.go) ends with the new `checkBreakglassOffline`.
  It refuses a bundle whose break-glass key equals any `ca_keys` row or stored generation
  of any role, prepared generations and those no longer in the bundle included.
  - The refusal is `ErrBundleKeys` with the key's fingerprint, the bundle version and the
    stored role (and generation). Nothing is written.
  - The same check runs on the stored record at start (`checkStoredTrust`) and on the drain
    path, as the root check does.
- `checkPolicyAdmins` counts the break-glass key among the bundle's keys, so a stored
  record whose policy names it as an admin is refused at start. On install, trust's
  `checkAdminsNotBreakglass` (P2) refuses it first.
- `reservedNames` (internal/signer/directory.go) refuses `account_reserved` for a
  host-group account named `breakglassAccountName` (`certlease-breakglass`, unexported).
  internal/cert and internal/directory are not touched.

**Tests** (all new; no existing test edited):
- internal/krl/krl_test.go, `TestInstallationKeysBreakglass`: `includes_breakglass` and
  `unrevocable_includes_breakglass`. Each set holds the key with the field, lacks it
  without, and is exactly one key larger.
- internal/signer/breakglass_test.go (tag linux, as the helpers it uses):
  - `TestInstallBundleBreakglass`:
    - `breakglass_equal_to_stored_generation_refused`: ops generation 1 after an ops-key
      change, a key neither the bundle in force nor its successor names, so only the
      signer's store can refuse it.
    - `breakglass_equal_to_prepared_generation_refused`: a prepared user generation.
    - `add_replace_remove_install_ok`: through `trust.BuildSuccessor`; the signer starts
      after each install, and audit verify of the export reports v4.
  - `TestSubjectKeyBreakglass`:
    - `issue_with_breakglass_subject_key_refused`, with leaves `probe` and `machine`.
    - `revoke_breakglass_key_refused`.
  - `TestDirectoryReservedBreakglass`: `maps_breakglass_account_refused`, and
    `similar_names_fine` (`certlease-breakglas`, `certlease-breakglass2`).
  - `TestPolicyAdminsBreakglass`: `admin_equal_to_breakglass_refused`.
- internal/audit/breakglass_test.go, `TestVerifyBreakglass`:
  - `export_with_breakglass_add_and_remove_verifies`: genesis without the field, then v2
    adds, v3 replaces and v4 removes, with an issuance after each.
  - `revoke_breakglass_key_in_log_refused`.

**RED** (31254f3, tests only, no stub needed). The plan's run plus TestPolicyAdminsBreakglass
exited 1, every failure an assertion, with no build failure and no panic.

Failing, 9 leaves:
- `includes_breakglass` and `unrevocable_includes_breakglass`: the key left out, and the
  set size equal with and without it.
- `breakglass_equal_to_stored_generation_refused` and
  `breakglass_equal_to_prepared_generation_refused`: `install = <nil>`.
- `probe` and `machine`: a serial issued.
- `revoke_breakglass_key_refused`: the revoke accepted.
- `maps_breakglass_account_refused`: the directory installed as v2.
- `admin_equal_to_breakglass_refused`: `checkPolicyAdmins = <nil>`.
- `revoke_breakglass_key_in_log_refused`: `Verify = <nil>`.

Passing already: TestUnrevocableKeys (7 leaves), `add_replace_remove_install_ok`,
`similar_names_fine` and `export_with_breakglass_add_and_remove_verifies`.

**GREEN** (21c62e4, no test changed): the same run exited 0, every leaf passing.

**Verify.** The plan's command without its final `go test ./...` (vet, gofmt and the `-v`
run of the six named tests) exited 0 on 21c62e4: 26 `--- PASS` lines, with no FAIL or SKIP
line. Before the push, `go test -race -count=1 -timeout 15m` on the three packages, on
b042067:
- internal/krl: ok in 7.9 s.
- internal/audit: ok in 104.6 s.
- internal/signer: ok in 689.0 s.

**Mutants** (single lines on 21c62e4, never committed; `-timeout 5m`). Each unmutated
command passed first, `go vet` of the mutated package exited 0, and each file's sha256 was
equal before the mutant and after the restore. sha256 values:
- krl.go: 37b6f52c3bc347337debf318b5617095b53edaed20163dbc4e4e2fb065746f01
- trust.go: 19b3a28bdae0e9be0c88bf9aad845bebc4886296432d61ba8861486cf047acda
- directory.go: deab0a55b397c268af5b4932bb41f8784f83a3f9e1b8f45dae2224f730208fc3

1. `InstallationKeys` without the break-glass key, `if b.Breakglass != nil {` →
   `if b.Breakglass != nil && false {`:
   `--- FAIL: TestSubjectKeyBreakglass/issue_with_breakglass_subject_key_refused` (both
   leaves: a serial issued).
2. `UnrevocableKeys` without it, `if bg := b.Breakglass; bg != nil {` →
   `if bg := b.Breakglass; bg != nil && false {` (krl.go):
   `--- FAIL: TestSubjectKeyBreakglass/revoke_breakglass_key_refused`.
3. `checkBundleKeys` skipping it, `if b.Breakglass == nil {` →
   `if b.Breakglass == nil || true {` (trust.go, `checkBreakglassOffline`):
   `--- FAIL: TestInstallBundleBreakglass/breakglass_equal_to_stored_generation_refused`.
4. `reservedNames` without the emergency account, `if a.Account == breakglassAccountName {` →
   `if a.Account == breakglassAccountName && false {`:
   `--- FAIL: TestDirectoryReservedBreakglass/maps_breakglass_account_refused`.
5. (own) `checkPolicyAdmins` without it, `if bg := b.Breakglass; bg != nil {` →
   `if bg := b.Breakglass; bg != nil && false {` (trust.go):
   `--- FAIL: TestPolicyAdminsBreakglass/admin_equal_to_breakglass_refused`.

None survived.

**Lint.** golangci-lint v2.14.0 with the repository's configuration, over ./internal/krl/...,
./internal/signer/... and ./internal/audit/..., for linux, `GOOS=windows` and `GOOS=darwin`:
0 issues each, on b042067. The first run on 21c62e4 found 0 issues for linux and a
typecheck failure for windows and darwin; b042067 fixes it.

**Deviations.**
1. Beyond the plan's list: TestPolicyAdminsBreakglass and mutant 5. The P4 brief asked
   whether the signer's admin checks refuse an admin equal to the break-glass key. They
   did not, so `checkPolicyAdmins` (in B3's files) now does, for the stored record at
   start; on install, trust refused it already.
2. The leaves `probe` and `machine` under `issue_with_breakglass_subject_key_refused`, and
   `similar_names_fine`.
3. The windows and darwin typecheck failure. breakglass_test.go uses helpers from
   linux-only test files, so it needs `//go:build linux`. It came in a further test commit
   (b042067) after GREEN: the build tag only, no assertion changed.
4. Not fixed, outside B3's files, and UNVERIFIED (found by reading, no test exercises it):
   `loggedInstalls.checkAdmins` (internal/signer/logstate.go) refuses as an admin every
   root of every logged bundle, but no earlier break-glass key. trust's install check
   covers the new bundle and its predecessor only. So a break-glass key removed two or
   more bundles back appears able to become an admin.

Changed lines (committed, against the base): 6 files, 456 insertions, 9 deletions. No
file under `.planning/` changed. go.mod and go.sum are unchanged.

### B3 fix round: break-glass keys of earlier bundles (owner decision 2026-12-21)

The owner widened P4 to cover every break-glass key the log records, not only the one in
force. Two commits on b042067: RED 3222773 (tests only), then fix 8fcc46b (no test edited).

**What changed.**
- The signer's log walk (`loggedInstalls`, internal/signer/logstate.go) now records two sets,
  filled by `recordKeys` beside the root sets:
  - the break-glass key of every logged bundle;
  - every admin key of every logged policy.
- Audit's `anchor` (internal/audit/verify.go) keeps the same two sets per accepted bundle
  (`recordBreakglass`).
- Generations: `checkGenerationDistinct` (internal/signer/rotate.go) refuses `ErrBundleKeys`
  for a key that any logged bundle named as its break-glass key, before anything is written.
  Audit's `addGeneration` mirrors it.
- Install, retired keys:
  - `checkBreakglass` (new, logstate.go) refuses `ErrBundleKeys` when the bundle's
    break-glass key equals a root of any logged bundle or an admin of any logged policy.
    install-bundle calls it once, in internal/signer/drain.go after `checkAdmins` and
    before anything is written.
  - `loggedInstalls.checkAdmins` also refuses an admin equal to any logged break-glass key.
  - Audit's `checkBreakglassHistory` (called by `installAt`) mirrors both.
  - This closes round deviation 4 above.
- Subject keys: `New` (internal/signer/signer.go) adds the logged break-glass keys to
  `installationKeys`, so machine and probe keys refuse them. `Issue` and `LoginIssue` refuse
  them as user subject keys with `bad_subject_key`. Audit mirrors each path:
  - machine: `machine_key_unusable`;
  - probe: `probe_key_unusable` (`checkProbeKey` takes the set);
  - issue and login entries: `checkUserSubject`, called at those two sites only, because
    host certificates share `checkIssue`.
- Out of scope: user certificates are still not checked against ops, log or root keys.

**Tests** (new, no existing test edited):
- internal/signer/breakglass_history_test.go (tag linux), `TestBreakglassHistory`, 11 leaves:
  - `prepare_equal_to_breakglass_in_force_refused`, `prepare_equal_to_removed_breakglass_refused`;
  - `admin_equal_to_removed_breakglass_refused`;
  - `breakglass_equal_to_retired_root_refused` (v2 replaces root R with R2, v3 signed by R2
    names R);
  - `breakglass_equal_to_earlier_admin_refused`;
  - `machine_key_equal_to_removed_breakglass_refused`,
    `probe_key_equal_to_removed_breakglass_refused`;
  - `issue_subject_key_equal_to_breakglass_in_force_refused` and `..._removed_...`, each with
    a fresh-key issue as control;
  - `login_subject_key_equal_to_breakglass_in_force_refused` and `..._removed_...`, each with
    a fresh-key login as control.
- internal/audit/breakglass_test.go, `TestVerifyBreakglassHistory`, 11 leaves:
  - `ca_generation_equal_to_breakglass_in_force_refused` and `..._removed_...`;
  - the five above for admin, retired root, earlier admin, machine and probe;
  - issue and login, each in force and removed.

**RED** (3222773): all 22 leaves failed on assertions, with no build failure and no panic.
- Signer: `PrepareGeneration ... = <nil>` (2), `install = <nil>` (3), a serial issued
  (machine, probe), `request issued` (issue, 2) and `login issued` (2).
- Audit: `Verify = <nil>` (11).

**GREEN** (8fcc46b): the 22 leaves with the round's tests (`TestInstallBundleBreakglass`,
`TestSubjectKeyBreakglass`, `TestPolicyAdminsBreakglass`, `TestVerifyBreakglass`) and
`TestPrepareGeneration` exited 0. That is 57 `--- PASS` lines, with no FAIL or SKIP line.

**Mutants** (single lines on 8fcc46b, never committed; `-timeout 5m`). Each unmutated leaf
passed first, `go vet` of the mutated package exited 0, and each file's sha256 was equal
before the mutant and after the restore. Killing leaves are under TestBreakglassHistory
(signer) or TestVerifyBreakglassHistory (audit). sha256 values:
- internal/signer/logstate.go: f299df654ee1e6d0e16da01075389b62ec1f6027123d304651eb80cc690377a4
- internal/signer/drain.go: a50374486538b6cb30a0d75cf0d0c504c0d3cba4724d8d1a14c13b12e1d3d643
- internal/signer/rotate.go: c50361f57f5021cb6d3a805ff5772dc1e76a795c3463469867f800bdfad8e3b8
- internal/signer/signer.go: ea7bb1c7b394cb0cd0e7f8e8f80407c87248edf9324b2007b770183b6aba69cc
- internal/signer/issue.go: 61e7b20fd229960c207837269c4b6f7ebe222286646b5466befd363f4aefaf92
- internal/signer/login.go: f6605677f424ce39f480186c71a9e403106e117448cd528d013fa086c61acb90
- internal/audit/verify.go: ef1842798c309f7bf4c53f859c80cf3d7494b41303f6e873bdc2d0ad1bce8eca
- internal/audit/machineissue.go: e265832b3d57c59c2a81259978fc6dd2c4ecb60164fb2982c889f6833142baea
- internal/audit/probeissue.go: 4990050679c2014de56a4c3a68e285906d4e9dcfef2643af99c8294d9de78d1e

Signer:
1. logstate.go `checkAdmins`, `if li.breakglass[string(pub.Marshal())] {` + `&& false`:
   `admin_equal_to_removed_breakglass_refused`.
2. logstate.go `checkBreakglass`, `if roots[string(pub.Marshal())] {` + `&& false`:
   `breakglass_equal_to_retired_root_refused`.
3. logstate.go `checkBreakglass`, `if li.admins[string(pub.Marshal())] {` + `&& false`:
   `breakglass_equal_to_earlier_admin_refused`.
4. logstate.go `recordKeys`, `li.breakglass[string(pub.Marshal())] = true` →
   `li.breakglass[pub.Type()] = true`: `prepare_equal_to_removed_breakglass_refused`.
5. drain.go, `if err := lw.loaded.checkBreakglass(b); err != nil {` + `&& false`:
   `breakglass_equal_to_retired_root_refused`.
6. rotate.go, `if breakglass[string(pub)] {` + `&& false`:
   `prepare_equal_to_removed_breakglass_refused`.
7. signer.go, `s.installationKeys[k] = true` → `s.installationKeys[k] = s.installationKeys[k]`:
   `machine_key_equal_to_removed_breakglass_refused`.
8. issue.go, `if s.breakglassKeys[string(subject.Marshal())] {` + `&& false`:
   `issue_subject_key_equal_to_breakglass_in_force_refused`.
9. login.go, the same line + `&& false`: `login_subject_key_equal_to_breakglass_in_force_refused`.

Audit:
10. verify.go `checkBreakglassHistory`, `if a.breakglass[string(key.Marshal())] {` + `&& false`:
    `admin_equal_to_removed_breakglass_refused`.
11. `if a.roots[string(bg.Marshal())] {` + `&& false`: `breakglass_equal_to_retired_root_refused`.
12. `if a.admins[string(bg.Marshal())] {` + `&& false`: `breakglass_equal_to_earlier_admin_refused`.
13. `addGeneration`, `if a.breakglass[string(pub.Marshal())] {` + `&& false`:
    `ca_generation_equal_to_removed_breakglass_refused`.
14. `recordBreakglass`, `a.breakglass[string(pub.Marshal())] = true` →
    `a.breakglass[pub.Type()] = true`: `ca_generation_equal_to_breakglass_in_force_refused`.
15. `checkUserSubject`, `if a.breakglass[string(c.Key.Marshal())] {` + `&& false`:
    `issue_subject_key_equal_to_removed_breakglass_refused`.
16. issue site, `if err := trustState.checkUserSubject(c); err != nil {` + `&& false`:
    `issue_subject_key_equal_to_breakglass_in_force_refused`.
17. login site, `if err := a.checkUserSubject(c); err != nil {` + `&& false`:
    `login_subject_key_equal_to_removed_breakglass_refused`.
18. machineissue.go, `if a.breakglass[string(key.Marshal())] {` + `&& false`:
    `machine_key_equal_to_removed_breakglass_refused`.
19. probeissue.go, `if breakglass[string(req.ProbeKey)] {` + `&& false`:
    `probe_key_equal_to_removed_breakglass_refused`.

None survived.

**Race and lint** on 8fcc46b:
- `go test -race -count=1 -timeout 15m`:
  - internal/krl: ok in 8.3 s.
  - internal/audit: ok in 112.0 s.
  - internal/signer: ok in 498.5 s. An earlier run on the tree before the fix commit, before
    the SA6001 change and a variable rename, also passed (599.4 s).
- golangci-lint v2.14.0 over the three packages: 0 issues for linux, windows and darwin.
  An earlier run, before the fix commit, found one staticcheck SA6001 in `checkBreakglass`;
  it was fixed before that commit.

**Remaining, not in scope, UNVERIFIED** (found by reading; no test exercises it):
- A later bundle appears able to name a break-glass key from two or more bundles back as a
  root key. trust's chain rule refuses this only for the predecessor's break-glass key.
- New CA, ops and log keys mostly need a logged generation, which the generation check now
  guards. Whether every CA entry state needs one was not checked.
- Audit's `installAt` does not compare the break-glass key with the logged generations, as
  round 1's signer check `checkBreakglassOffline` does with the stored ones. A log in which a
  bundle names an unused logged generation key as break-glass key may pass audit while the
  signer refuses the install.
- The subject check in `Issue` and at audit's issue site runs for every CA role of the admin
  path, not only for user certificates. Signer and audit agree, but only the user role is
  tested.
- At start, `New` repeats `checkAdmins` (now with the logged break-glass keys), but not
  `checkBreakglass` on the stored bundle. The grant allowed only the install path.

Changed lines (committed, against the base): 16 files, 1054 insertions, 20 deletions; the
fix round alone is 11 files, 598 insertions, 11 deletions. No file under `.planning/`
changed. go.mod and go.sum are unchanged.

## B4: the kbg1 key ID and the break-glass profile (P3, #176)

Full process (owner decision Q4). Base c0d3f0663c25e636483d8643d8a7dc2c989c869b (main 4599195 plus the plan commit). Branch `p03/14-p3-kbg1`.

### What changed

- `internal/cert/keyid.go`: `BreakglassKeyID{Operator, At, Serial}`, formatted as `kbg1/sub={operator}/at={unix seconds}/ser={serial}`, with its own strict parser `ParseBreakglassKeyID`. The operator follows kr1's subject grammar (at most 64 bytes), at and serial are canonical decimals, and serial 0 is refused. `ParseKeyID` now refuses the `kbg1/` prefix in a case of its own, with an ErrKeyID that names it as a break-glass key ID. Before this change it refused kbg1 only through its default case. kr1 to kr3 parsing is byte-for-byte unchanged.
- `internal/cert/builder.go`: an unexported `breakglass` mark on `Profile`, set only by `BreakglassProfile()`; `BreakglassPrincipal = "breakglass"`; `BreakglassMaxTTL = 1h`; `Request.BreakglassKeyID`. Build chooses the key ID by which one the request carries:
  - a kbg1 key ID only under the marked profile;
  - a kr1, kr2 or kr3 key ID only under any other profile;
  - never both, and never neither.

  For kbg1, the serial must equal the certificate's, `at` must equal `Now` in Unix seconds, and the key ID must round-trip. Under the mark, Build also applies `checkBreakglass`, whatever a copy of the profile changed:
  - a user certificate;
  - principal `breakglass` and no other;
  - `ValidFor` at most 1 h;
  - extensions exactly `{permit-pty: ""}`;
  - no critical option.
- The principal `breakglass` is reserved. `checkReserved`, which Build and `CheckIssued` both call, now takes the profile and refuses the exact principal `breakglass` under every profile without the mark: user, host, machine and probe. The error is `ErrBreakglassPrincipal`, an `ErrPrincipal`, which the signer reports as `bad_principal`. Under `BreakglassProfile()` the principal is signed and accepted. Before reserving it, the module's test fixtures, goldens and vectors were searched for a certificate or log entry with that principal, in plain text and base64. None exists.
- `docs/format-registry.md`: two rows were added. The Reserved names table gains `breakglass`, refused under every profile but `cert.BreakglassProfile`; the table's opening sentence now names both reserving plans ("Names reserved for probe certificates (03-10) and break-glass certificates (03-14). They are refused everywhere else"). The Key ID budget table gains kbg1 at 122 bytes, which is within 211.
- `CheckIssued` changes only through `checkReserved`. `signcert_guard_test.go` is unchanged: TestBreakglassProfileGuard went into the new test file, using that file's helpers, and the signing-path entries are B5's.

### Tests (internal/cert/breakglass_test.go)

- TestKeyIDBreakglass:
  - `kbg1_round_trips`
  - `kbg1_budget_max_length`: the longest kbg1 key ID is exactly 122 bytes and round-trips; a 65-byte operator is refused.
  - `zero_serial_refused`
  - `parse_keyid_refuses_kbg1`
  - `kbg1_grammar_refusals`: 21 malformed forms.
- TestBuildBreakglass:
  - `kbg1_signed`: checks the key ID, `ParseBreakglassKeyID` equality, `ParseKeyID` refusing the signed certificate's key ID, type, principal, serial, extensions, critical options and validity.
  - `kbg1_under_user_profile_refused`
  - `kr_under_breakglass_profile_refused`: includes a control in which the same request is signed under the user profile.
  - `both_key_ids_refused`
  - `no_key_id_refused`
  - `kbg1_grammar_enforced`
  - `zero_serial_refused`
  - `serial_differs_refused`
  - `at_differs_from_now_refused`
  - `breakglass_ttl_over_1h_refused`: covers 1 h + 1 s, and a profile copy with MaxTTL 12 h asked for 2 h, with a 1 h control.
  - `principal_other_than_breakglass_refused`
  - `extension_other_than_permit_pty_refused`: an extra extension, widened allowed or default extensions, no permit-pty, permit-pty with a value, and a critical option.
  - `host_cert_type_refused`
- TestBreakglassPrincipalReserved:
  - `build_refuses_under_{user,host,machine,probe}_profile`
  - `check_issued_refuses_under_{user,host,machine,probe}_profile`: a certificate built for `web1`, its principals then set to `breakglass`.
  - `exact_name_only`: `breakglass2`, `xbreakglass`, `break-glass` and `breakglas` still sign under the user profile.
  - `signed_and_checked_under_breakglass_profile`
- TestBreakglassProfileGuard, a checker on the Go syntax tree (`go/ast`) over internal/cert's non-test files. Outside `BreakglassProfile` it fails on any write of the mark: an assignment with the field in any left-hand position, a range clause, a keyed composite literal, an unkeyed `Profile` literal (also when the type is elided), and taking the field's address. It also fails on any use of `BreakglassProfile` other than its declaration, which catches a second wrapper, and on an import of `unsafe`.
  - `checker_catches_planted_writes`: 15 planted source snippets, each required to be caught. They cover a plain assignment, multi-assignment in first and last position, an embedded selector, a range clause, keyed literals elsewhere and elided, unkeyed literals plain and elided, the field's address assigned and passed as an argument, a second wrapper, the constructor as a function value, a copy wrapper and an unsafe import. A control shows that the constructor alone and reads of the mark pass, with exactly one write counted inside the constructor.
  - `mark_set_only_in_constructor`: the real files have no violation, and the mark is written only inside `BreakglassProfile`, in builder.go.
  - `constructor_named_only_in_cert_and_breakglass`: no non-test file outside internal/cert/builder.go and internal/breakglass/ names `BreakglassProfile`, and builder.go names it at least once.
- FuzzParseBreakglassKeyID:
  - The parser never panics and refuses only with ErrKeyID.
  - Every accepted ID formats back to the input and has a non-zero serial.
  - No string is accepted by both parsers.

  A 60 s fuzz run was clean and wrote no corpus file.

### RED (134fdc1) and GREEN (2faedf9)

RED was run with `go test -count=1 -timeout 5m -v -run "^(TestKeyIDBreakglass|TestBuildBreakglass|TestBreakglassProfileGuard|TestSignCertOnlyInBuild|TestNoGenerateKeyOnSigningPath|FuzzParseBreakglassKeyID)$" ./internal/cert/`, after vet and gofmt were clean. Every failure was an assertion; there was no build, setup or panic failure.

These leaves failed:
- TestKeyIDBreakglass: `kbg1_round_trips`, `kbg1_budget_max_length`, `zero_serial_refused`.
- TestBuildBreakglass: `kbg1_signed`, `kbg1_under_user_profile_refused`, `kr_under_breakglass_profile_refused`, `both_key_ids_refused`, `no_key_id_refused`, `kbg1_grammar_enforced`, `at_differs_from_now_refused`, `breakglass_ttl_over_1h_refused`, `principal_other_than_breakglass_refused`, `extension_other_than_permit_pty_refused`, `host_cert_type_refused`.

These already passed, as expected:
- TestKeyIDBreakglass: `parse_keyid_refuses_kbg1` (ParseKeyID's default case already refused kbg1) and `kbg1_grammar_refusals` (the stub refused everything).
- TestBuildBreakglass: `zero_serial_refused` and `serial_differs_refused` (Build's existing serial checks).
- TestBreakglassProfileGuard (both leaves), TestSignCertOnlyInBuild, TestNoGenerateKeyOnSigningPath, and the FuzzParseBreakglassKeyID seeds.

All other internal/cert tests passed at RED.

GREEN changes no test. The B4 verify without its final `./...` exited 0, with 25 PASS lines and no FAIL or SKIP. 4f7d954 is a further test-only commit: an untyped constant for the fixed test time, because gosec G115 flagged three int64 to uint64 conversions. It changes no assertion. The verify was re-run after it and exited 0.

### Mutants (on GREEN, one at a time, `-timeout 5m`, each restored with `git checkout --` and its sha256 checked)

Before each mutant, the same command passed unmutated, the replacement string occurred exactly once in its file, and `go vet ./internal/cert/` exited 0 with the mutant applied. The sha256 values after restore were keyid.go `ce6adaac8e02f53f7bdc7968fad7936e93d09eb104a1ba4d322926716838858c` and builder.go `b4a67562e7b108f22b31a88d319716bdc5eaf98ff974e0d86b19da57799c0e11`, equal to the values before. All four were re-run, one at a time, on the final test file (4f7d954), and were killed by the same leaves.

1. In internal/cert/keyid.go, `ParseKeyID` accepts the kbg1 prefix. `return k, fmt.Errorf("%w: a kbg1 key ID names a break-glass certificate, never one of the signer's (03-14)", ErrKeyID)` became `return k, nil`. It was killed by `--- FAIL: TestKeyIDBreakglass/parse_keyid_refuses_kbg1`, with `ParseKeyID("kbg1/sub=owner/at=1700000000/ser=42") = kr1/ca=/sub=/req=/pol=0/ser=0, <nil>; want ErrKeyID`.
2. In internal/cert/builder.go, Build no longer checks the profile mark for kbg1. `if !req.Profile.breakglass {` became `if false {`. It was killed by `--- FAIL: TestBuildBreakglass/kbg1_under_user_profile_refused`, with `Build = (true, <nil>), want no certificate and cert: invalid key ID`.
3. In internal/cert/builder.go, the break-glass lifetime cap is removed. `if req.ValidFor > BreakglassMaxTTL {` became `if false {`. It was killed by `--- FAIL: TestBuildBreakglass/breakglass_ttl_over_1h_refused`, with `Build = (true, <nil>), want no certificate and cert: invalid validity period`, in the case where the profile copy's MaxTTL is 12 h.
4. In internal/cert/builder.go, a kr key ID is accepted under the break-glass profile. `if req.Profile.breakglass {` became `if false {` in `keyID`. It was killed by `--- FAIL: TestBuildBreakglass/kr_under_breakglass_profile_refused`, with `Build = (true, <nil>), want no certificate and cert: invalid key ID`.

An extra unnumbered check of the guard: two temporary files were planted, then deleted and never staged. One was a `cert.BreakglassProfile` reference in internal/signer; the other was a `Profile{breakglass: true}` literal in internal/cert. They made both guard leaves fail.

### Race runs before the push (`go test -race -count=1 -timeout 15m`, one package per run)

| Package | Result |
|---|---|
| internal/cert | ok, 10.4 s; again after 4f7d954, ok, 10.6 s |
| internal/agent/hostcert | ok, 1.1 s |
| internal/agent/probe | ok, 1.2 s |
| internal/krl | ok, 14.7 s |
| internal/signerdb | ok, 30.7 s |
| internal/audit | ok, 121.9 s |
| internal/signer | ok, 852.0 s |
| cmd/certlease, first run | FAIL, 540.5 s, one leaf (details below) |
| cmd/certlease, TestHostStatus alone | ok, 1.7 s |
| cmd/certlease, whole package again, unchanged | ok, 455.4 s |

These are the packages of every non-test caller of `cert.ParseKeyID`, plus internal/cert. test/e2e has the `e2e` tag, so `go vet -tags e2e ./test/e2e/` was run on it instead, and exited 0.

The one failure in the first cmd/certlease run was `TestHostStatus/table`. It got `identity rotated 2h ago` where the fixture had set the rotation 3 h earlier (`time.Now()` minus 3 h), so the age it read was below the fixture's. That run took 24.35 s for TestHostStatus, against 0.66 s in the rerun. The failing path is host-status rendering, which this slice does not touch. Under the clock-flake rule, the package was rerun once, unchanged, and passed. Both readings are recorded here.

golangci-lint v2.14.0 on `./internal/cert/`, under GOOS linux, windows and darwin, reported 0 issues after 4f7d954.

### Second round: the syntax-tree guard and the reserved principal (ca6829e, ec2604d, 3238a7e)

- **ca6829e (test, red).** Adds TestBreakglassPrincipalReserved, rewrites TestBreakglassProfileGuard on `go/ast`, and adds `ErrBreakglassPrincipal` to builder.go as an unused declaration so the test compiles. The new guard's self-tests went green in the same commit, because they test the checker in the test file. Two existing TestBuildBreakglass leaves now use principal `alice` for their user-profile requests (`kbg1_under_user_profile_refused`, and the control in `kr_under_breakglass_profile_refused`), so that each still refuses or signs for the reason it names once the principal is reserved. No assertion changed.
- **RED reading** (`go test -count=1 -timeout 5m -v ./internal/cert/`, after vet and gofmt were clean): exactly 8 leaves failed, all on assertions, with no build failure or panic: `build_refuses_under_{user,host,machine,probe}_profile` ("Build = (true, <nil>), want ErrBreakglassPrincipal") and `check_issued_refuses_under_{user,host,machine,probe}_profile` ("CheckIssued with principal breakglass = <nil>, want ErrBreakglassPrincipal"). `exact_name_only`, `signed_and_checked_under_breakglass_profile`, all three guard leaves and every other test in the package passed.
- **ec2604d (fix, green).** `checkReserved` takes the profile and refuses the exact principal `breakglass` without the mark. The registry row and the `BreakglassProfile` doc say the certificate is valid until at most 1 h after issuance, and that the window starts 5 min earlier. No test changed. The verify (`go vet`, gofmt, then `go test -race -count=1 -timeout 15m -v -run "^(TestKeyIDBreakglass|TestBuildBreakglass|TestBreakglassPrincipalReserved|TestBreakglassProfileGuard|TestSignCertOnlyInBuild|TestNoGenerateKeyOnSigningPath)$" ./internal/cert/`) exited 0 with 37 PASS lines and no FAIL or SKIP. The whole cert package and TestFormatRegistry passed.
- **3238a7e (test, lint).** Lint found gosec G304 on the guard's read of the module's own source, and a G101 false positive on a case name. The read gained a `//nolint:gosec` comment with its reason, and the case was renamed to `address_as_argument`. No assertion changed. The verify was re-run and exited 0 with 37 PASS lines.
- **Mutant 5**, under the same rule as mutants 1 to 4. In internal/cert/builder.go the new refusal is dropped: `if !p.breakglass && name == BreakglassPrincipal {` became `if false {`. It was killed by all 8 refusal leaves, for example `--- FAIL: TestBreakglassPrincipalReserved/build_refuses_under_user_profile` ("Build = (true, <nil>), want ErrBreakglassPrincipal") and `--- FAIL: TestBreakglassPrincipalReserved/check_issued_refuses_under_user_profile`. After restore builder.go hashed `76b93ad476f1c65e9929cb238c16dcdb29cfd38f4397c9a98d82af435b089d07`, equal to before. Mutants 1 to 4 were re-run one at a time on this state and were killed by the same leaves as before. Mutant 2 is now killed with principal `alice`.
- **Guard check on real files.** A temporary internal/cert file with a multi-assignment of the mark and a second wrapper was planted, then deleted and never staged. Both guard leaves failed on it.
- **Race runs** (`go test -race -count=1 -timeout 15m`): internal/cert ok, 9.8 s. internal/audit, the package of `CheckIssued`'s only non-test callers, ok, 111.5 s.
- **Lint.** golangci-lint v2.14.0 on `./internal/cert/` under GOOS linux, windows and darwin reported 0 issues after 3238a7e.
- **The guard's reference rule.** Outside its declaration, no non-test file in internal/cert may name `BreakglassProfile` at all; a call, a function value and a copy all fail. The test file's own calls are outside the scan. This is stricter than allowing one reference, and it holds at this state.

### Deviations

- **4f7d954.** This further test-only commit was made for lint (gosec G115 in the test file). It was not made for a surviving mutant, and it changes no assertion.
- **A discarded double-mutant run.** One re-confirmation run on the final test file applied mutants 1 and 2 together. It does not count. Each mutant was then re-run alone, as recorded above. Some of those mutant re-runs edited the working tree while the internal/signer and cmd/certlease race runs were in flight. Every mutant touches only the kbg1 path or the marked-profile path, which no test in those packages reaches, and the tree was restored and hash-checked after each one.

- **The reserved principal and the registry sentence.** The reservation is enforced in Build and CheckIssued alike, through the shared `checkReserved`. A host or machine named exactly `breakglass` can no longer get a certificate under that name. No fixture, golden or vector in the module carried the principal. The Reserved names opening sentence was reworded to name 03-14 beside 03-10; besides the two added rows, it is the only registry change.
- **Signed lifetime.** "At most 1 h" applies to `ValidFor`. As for every profile, Build backdates ValidAfter by 5 minutes, so a break-glass certificate spans at most 1 h 5 min. The registry row and the constructor's doc say so.
- **Issuance time.** Build also requires the kbg1 `at` to equal the request's `Now`. The plan does not state this; it was added so the key ID cannot lie about the issuance time.
- **signcert_guard_test.go** is unchanged. It is in the plan's file list, but the guard needed nothing there.
- **Size.** 873 changed lines against the base (846 added, 27 removed, in 4 files), the same with and without `.planning`. The second round alone is 357 lines (301 added, 56 removed). The total is above the 300-500 estimate and under the stop rule.

## Bsk: sk (FIDO) break-glass keys, proven with sk-dummy (P5, #186)

Full process. Base `8e3f809c715432378d6e1a93593ca708dbd2d348` (main after #178). Branch
`p03/14-p5-sk`. The checkpoint after B1 is clear: both builds accept a certificate from an
sk-ed25519 CA through sk-dummy (B1's FACT lines).

**What changed.**
- internal/trust/bundle.go: `breakglassKeyTypes` adds `sk-ssh-ed25519@openssh.com` and
  `sk-ecdsa-sha2-nistp256@openssh.com`. `checkRootCustody` already ties sk-* keys to custody
  fido, so a FIDO break-glass key is an sk-* key with custody fido, and an sk-* key with
  software, piv or pkcs11 is refused as a custody error. `onlineAlgs` is unchanged, so CA, ops
  and log entries still refuse both types. B2's chain and carried-custody rules apply as they
  are; in this first round nothing in successor.go, castate.go or verify.go changed (the fix
  round below changed how they compare keys).
- internal/cert/validate.go: the new unexported `checkCAKeyFor(pub, profile)`. Under the
  break-glass profile it admits the two security-key types, never a certificate; otherwise,
  and for every other key, it is `CheckCAKey`. It reads the profile's mark and does not name
  `BreakglassProfile`, so TestBreakglassProfileGuard holds.
- internal/cert/builder.go: `Build` calls `checkCAKeyFor` where it called `CheckCAKey`. The
  constructor's doc names the rule. `CheckCAKey` is unchanged, so every keystore, the signer
  and audit (recovery.go, verify.go) keep refusing sk CA keys.

**The break-glass checks of B3 and an sk key.** Read for this slice; none needed a change in
the first round, and the fix round below changed how each compares keys:
- signer: `checkBreakglassOffline` (trust.go); `checkPolicyAdmins` (trust.go);
  `loggedInstalls.recordKeys`, `checkBreakglass` and `checkAdmins` (logstate.go);
  `checkGenerationDistinct` (rotate.go); the subject-key refusals in `Issue` and `LoginIssue`
  (issue.go, login.go); `installationKeys` in `New` (signer.go).
- internal/krl: `InstallationKeys` and `UnrevocableKeys`.
- audit, the mirrors: `checkBreakglassHistory`, `recordBreakglass`, `addGeneration`,
  `checkUserSubject` (verify.go), machineissue.go and probeissue.go.

Each parses the key with `trust.ParseKey`, which takes sk-* keys as it does sk roots, and
compares SSH wire encodings (`Marshal`), with no type gate. So each catches an sk key that is
byte for byte the same key, as for an Ed25519 one. In the first round none caught a key with
another encoding over the same point; the fix round below closes that. The agent's
`renderTrust` writes the key with `trust.FormatKey` and checks no type. No `cert.CheckCAKey`
caller receives the break-glass key.

**Tests.**
- internal/trust/breakglass_test.go:
  - TestBundleBreakglass: `sk_accepted_with_fido` (both types with custody fido are accepted
    and round-trip through ParseBundle), `sk_with_software_custody_refused` (both types with
    software, piv and pkcs11: `ErrCustody`), `sk_alg_not_the_key_type_refused`, and
    `sk_ca_entry_refused` (an sk key as the user CA, the ops key and the log key, with the
    online custody `agent`, so only the algorithm can refuse it: `ErrAlgorithm`).
    `sk_accepted_with_fido` replaces B2's `sk_refused_without_bsk`, whose name says it held
    only until this slice.
  - TestBuildSuccessorBreakglass: `sk_add_carry_replace_remove_ok` (for each type: add, carry,
    replace by the other type and by a plain key, remove, each verified by VerifySuccessor),
    `sk_same_as_prev_refused` and `sk_prev_breakglass_key_as_new_root_refused` (each with a
    control that the same rotation without the reuse is accepted), and
    `sk_custody_relabel_refused` (the carried sk entry relabelled software or piv:
    `ErrCustody`).
- internal/cert/breakglass_test.go, TestBuildBreakglass. In-process stand-ins for both
  security-key types sign as a FIDO key does: Ed25519, or ECDSA P-256 over SHA-256, of
  SHA-256(application), flags, counter and SHA-256(data).
  - `sk_ca_signs_under_breakglass_profile`: both stand-ins sign a kbg1 certificate. The
    signature key and format are the sk type, the signature verifies, and x/crypto's
    CertChecker accepts the certificate.
  - `sk_ca_under_user_profile_refused`: both stand-ins under the user, host, machine and probe
    profiles: `ErrCAKeyAlgorithm` and no certificate. The control: the same CA signs under the
    break-glass profile.
  - `checkcakey_still_refuses_sk`: `CheckCAKey` called directly with sk-ed25519 and
    sk-ecdsa256 keys: `ErrCAKeyAlgorithm`.
  - `sk_certificate_as_ca_refused`: a certificate whose key is an sk key is refused as a CA
    under the break-glass profile (`ErrCertificateKey`).
- test/e2e/breakglass_test.go, TestBreakglassSSHDFacts: `a_sk_ed25519_breakglass_via_build_logs_in`
  and `a_sk_ecdsa_breakglass_via_build_logs_in`. ssh-keygen creates an ed25519-sk and an
  ecdsa-sk CA key through sk-dummy, and ssh-add loads them into a private ssh-agent that
  accepts providers from the build only. `cert.Build` signs a kbg1 certificate under the
  break-glass profile with the agent's signer, as `breakglass sign --agent-key` will. Under
  configuration A, with that CA alone in the block's list, the certificate logs in, and sshd
  logs `Accepted certificate ID "kbg1/..."`. All work happens in the parent body, as in B1,
  and a missing sk-dummy fails the leaf instead of skipping it. B1's sk FACT line is
  unchanged.

**RED** (4a7bcd1, tests only). Vet (with and without `-tags e2e`) and gofmt were clean. Every
failure was an assertion, with no build failure, panic or skip.
- `go test -race -count=1 -timeout 15m -v -run "^(TestBundleBreakglass|TestBuildSuccessorBreakglass|TestBuildBreakglass)$" ./internal/trust/ ./internal/cert/`
  exited 1:
  - failing: `sk_accepted_with_fido` and `sk_with_software_custody_refused` ("trust: algorithm
    not allowed"); `sk_add_carry_replace_remove_ok`, `sk_same_as_prev_refused`,
    `sk_prev_breakglass_key_as_new_root_refused` and `sk_custody_relabel_refused` (the sk
    entry refused by type); `sk_ca_signs_under_breakglass_profile` and
    `sk_ca_under_user_profile_refused` (its control: "cert: CA key algorithm not allowed").
  - passing already: `sk_alg_not_the_key_type_refused`, `sk_ca_entry_refused`,
    `checkcakey_still_refuses_sk` and `sk_certificate_as_ca_refused`, the guards the mutants
    below need.
- TestBreakglassSSHDFacts on 9.5p1 and on 10.5p1: both new leaves failed ("cert.Build: cert:
  CA key algorithm not allowed"); every B1 leaf passed.

A first form of `sk_same_as_prev_refused` passed at RED, because a previous bundle with an sk
break-glass key was refused for another reason. Its control was added before the RED commit,
and `sk_prev_breakglass_key_as_new_root_refused` gained the same kind of control.

**GREEN** (fafe409, no test changed). The plan's Bsk verify without its final `go test ./...`
exited 0. It ran `go vet ./internal/trust/ ./internal/cert/`, then
`go test -race -count=1 -timeout 15m -v -run "^(TestBundleBreakglass|TestBuildBreakglass)$"`
on both packages, then TestBreakglassSSHDFacts on 9.5p1 (6.36 s) and 10.5p1 (4.54 s). It
printed 64 `--- PASS` lines and no FAIL or SKIP; both sk FACT lines read "accepted", as at B1.

**Race runs before the push** (`go test -race -count=1 -timeout 15m`, one package per run):
- internal/trust: ok, 3.2 s.
- internal/cert: ok, 9.1 s.
- test/e2e, TestBreakglassSSHDFacts with `-tags e2e`: ok on 9.5p1 (24.2 s) and 10.5p1 (12.4 s).
  The rest of the e2e package is left to CI.

Also run without the race detector: internal/rootceremony and internal/krl, ok.

**Mutants** (single lines on fafe409, never committed; `-timeout 5m`; the leaf's test run
alone, `-run "^TestBundleBreakglass$"` or `-run "^TestBuildBreakglass$"`, which passed
unmutated). Each file was restored with `git checkout --`, and its sha256 was the same before
and after:
- internal/trust/bundle.go: 5abb03ff9a2ae3637957cc33db458770dbca539224e762f010aa95e85a8c9621;
- internal/cert/validate.go: 3755abc2fc148c704408ab9091bdf1c52e02aa74cd9735b85295424d130a28b6.

1. sk accepted with custody software. In `checkRootCustody`, `if isSK != (custody == "fido") {`
   became `if !isSK && custody == "fido" {`. Killed by
   `--- FAIL: TestBundleBreakglass/sk_with_software_custody_refused`.
2. sk accepted outside the break-glass field. `onlineAlgs    = set(ssh.KeyAlgoED25519, ssh.KeyAlgoECDSA256)`
   became `onlineAlgs    = set(ssh.KeyAlgoED25519, ssh.KeyAlgoECDSA256, ssh.KeyAlgoSKED25519, ssh.KeyAlgoSKECDSA256)`.
   Killed by `--- FAIL: TestBundleBreakglass/sk_ca_entry_refused`.
3. Build accepting an sk CA key under the user profile. In `checkCAKeyFor`,
   `if pub != nil && !isCertificate(pub) && p.breakglass {` became
   `if pub != nil && !isCertificate(pub) {`. Killed by
   `--- FAIL: TestBuildBreakglass/sk_ca_under_user_profile_refused`.
4. `CheckCAKey` widened to admit sk types. `case ssh.KeyAlgoED25519, ssh.KeyAlgoECDSA256:`
   became `case ssh.KeyAlgoED25519, ssh.KeyAlgoECDSA256, ssh.KeyAlgoSKED25519, ssh.KeyAlgoSKECDSA256:`.
   Killed by `--- FAIL: TestBuildBreakglass/checkcakey_still_refuses_sk`, and also by
   `sk_ca_under_user_profile_refused`.

None survived, so no test was added after GREEN.

**Lint.** golangci-lint v2.14.0 with the repository's configuration over ./internal/trust/...
and ./internal/cert/...: 0 issues for linux, windows and darwin. CI's lint runs without build
tags, so it does not see the e2e file. A run with `--build-tags e2e` over ./test/e2e/...
reported 18 issues, all in other e2e files and none in breakglass_test.go.

**Staged diffs.** Each staged file was read in full with `git diff --cached`, one file per
call, after its last edit and before its commit: the three test files for 4a7bcd1, and
bundle.go, validate.go and builder.go for fafe409. For this record, ROADMAP.md, STATE.md and
this file were each read in full, one per call, before the commit.

**Fix round: an sk key is the plain key over its point** (owner decision 2026-12-21). The
first round compared keys by their SSH wire encodings everywhere. An sk-ed25519 key and an
Ed25519 key over the same 32-byte point have different encodings and fingerprints, yet whoever
holds that Ed25519 private key makes valid sk-ed25519 signatures, and the same holds for
sk-ecdsa256 and ECDSA P-256. A throwaway leaf, run and deleted, showed Validate accepting a
FIDO break-glass entry over the point of the golden user CA key, the ops key and root A. So
with Bsk, the holder of an online CA, ops or log key could have signed break-glass
certificates if a bundle reused that key's point, and the same gap already lay between sk
roots and plain keys. The record left it open; the owner chose to close it in this slice, at
every site.

- The helper, in internal/trust/bundle.go: `SigningIdentity(pub)` returns the wire encoding of
  the key that signs as pub. sk-ssh-ed25519 is the plain ssh-ed25519 key over the same point,
  sk-ecdsa-sha2-nistp256 the plain ecdsa-sha2-nistp256 key over the same point, whatever the
  application string; every other key is its own encoding. `SigningIdentityOfWire(blob)` is
  the same for a wire blob; bytes that are no key or no sk key are their own identity. Its doc
  gives the reason: a security-key signature is a plain Ed25519 or ECDSA signature over the
  application hash, flags, counter and data hash. Only comparisons use it; nothing stored,
  signed or written into a KRL changed.
- Sites that now compare signing identities:
  - trust: Validate's key map and `RootSet.validate` (bundle.go), `ParseRootsFile`
    (roots.go), the policy's admins (policy.go), the chain's `prevKeys` and `added` in
    `checkCATransitions`, `checkRoleTransition`, `checkRoleEmergency` and
    `checkBreakglassTransition`, the previous break-glass key against next's roots (castate.go,
    formerly a text match), `checkOnlineKeyTransitions` (onlinekeys.go), `RootKeySet`,
    `CheckAdminsNotRootSet`, `checkAdminsNotBreakglass` and `checkCarriedCustody` (verify.go).
  - signer: roots against stored keys and generations (`checkBundleKeys`),
    `checkBreakglassOffline` and `checkPolicyAdmins` (trust.go); `recordKeys`, `checkAdmins`
    and `checkBreakglass` (logstate.go); every comparison in `checkGenerationDistinct`
    (rotate.go); the subject-key refusals in `Issue` and `LoginIssue`; the `installationKeys`
    lookups for machine and probe keys; the `UnrevocableKeys` lookup for a key revocation.
    `installationKeys` and `breakglassKeys` (signer.go) now hold identities.
  - krl: `InstallationKeys` and `UnrevocableKeys`, its `revocable` set and its stored keys.
  - audit: `checkBreakglassHistory`, `recordBreakglass`, `checkUserSubject` and
    `addGeneration`'s roots, break-glass and bundle-key checks (verify.go); the machine key
    against the bundle and the break-glass keys (machineissue.go); the probe key against them
    (probeissue.go); the key-revocation lookup (revoke.go).
  - Added in the review fix round (below), as recorded after #186 merged:
    - audit: `installAt`'s check of every root, the break-glass key and every admin against
      the logged generations (`generationRegistry.checkNotGeneration`, verify.go);
      `addGeneration`'s `cert.CheckCAKey` on every `ca_generation` key, and its generation
      registry (`generationRegistry.keys`) keyed by signing identity
      (`trust.SigningIdentityOfWire`);
    - cert: `CheckSubjectKey` (validate.go), through the unexported `signingIdentity` with
      `trust.SigningIdentity`'s mapping;
    - the probe-key comparisons against the request's host key and the directory's host and
      machine keys: the signer's `probeKeyUsable` (probeissue.go) and audit's `checkProbeKey`
      (probeissue.go);
    - trust: `SigningIdentity(nil)` returns what `SigningIdentityOfWire(nil)` returns instead
      of panicking.
- `Marshal()`-keyed comparisons in these four packages left on the wire encoding, and why:
  - Checks that grant or bind, where an identity would widen what is accepted:
    `CAKeyTrustedAt` (castate.go); the signer match in `requireSigners` (trust verify.go); the
    signature-key and certificate-key checks in the signer's hostissue.go and probeissue.go
    and audit's hostissue.go, machineissue.go, probeissue.go, export.go and verify.go; the
    `SignatureKey` against `e.CAKey` matches in hostindex.go, machineindex.go and audit's
    hostissue.go and machineissue.go; recovery CA-key matching (signer and audit
    recovery.go, krl recovery.go); the drain lookups (`drain.For`, krl drain.go).
  - Consistency of stored and logged rows with each other or with the key in force:
    `checkCAKeysGeneration1` and the generation-row matches in the signer's trust.go;
    logstate.go's key-in-force, ca_generation and row checks; rotate.go's row match in
    force; audit's generation-row, log-key and ops-key matches, the row match in
    `generationRegistry.keyChange` among them. (Corrected after #186: `keyChange`'s lookup
    of the label its refusal names goes through the identity-keyed registry,
    `generationRegistry.keys`; only its match against the logged generation rows stays on
    the encoding.)
  - KRL contents: krl.go's sections, parse.go, recovery.go, audit's revoke.go entry checks,
    and the check in rotate.go that a new generation's key is not revoked by key. A KRL
    revokes an exact blob, and sshd matches it so.
  - Sets of online keys, which trust admits only as plain types, so identity and encoding
    agree: ca-pubkeys (capubkeys.go) and the ca_init keys (the signer's trust.go). Audit's
    generation registry is not in this list (corrected in the review fix round, below): it
    held the exact encoding while audit never ran `cert.CheckCAKey` on a `ca_generation`, so
    an sk generation key was not refused there. It is now keyed by signing identity and
    every `ca_generation` key must pass `cert.CheckCAKey`, as in the signer.
  - Directory keys: this round left the probe key against the request's host key and the
    directory's host and machine entries (signer `probeKeyUsable`, audit `checkProbeKey`) on
    the exact encoding. Corrected in the review fix round: host keys cannot be sk keys (the
    directory's hosts.go admits only plain host key types); the alias was through sk machine
    keys, where a plain probe key over an sk machine key's point passed. Both sites now
    compare signing identities and fail closed on a directory key that does not parse.
  - `LogOrigin` hashes the log key's encoding.

**Fix round tests** (RED 66d1a9c, tests only; every new leaf failed on an assertion, with no
build failure, panic or skip, except the first, which is a fact about x/crypto and passed as
expected):
- internal/trust/breakglass_test.go, TestSKPointAlias:
  `plain_private_key_makes_sk_signatures` (an sk-ed25519 and an sk-ecdsa256 signature made
  with the plain private keys of root A and root B verify, and fail over other data);
  `validate_sk_breakglass_over_bundle_key_refused` (an sk break-glass key over each CA, ops
  and log point: `ErrDuplicateKey`; over root A and root B: `ErrKeyIsRoot`);
  `sk_root_over_plain_root_refused` (an sk root beside the plain root over its point, in the
  bundle and in a roots file: `ErrDuplicateKey`); `policy_sk_admin_over_plain_admin_refused`;
  `genesis_admin_over_breakglass_or_root_refused` (a plain admin over an sk break-glass point,
  the reverse, and an sk admin over root A); `chain_breakglass_over_previous_key_refused` (the
  previous break-glass key replaced by the other kind over its point, both ways and both
  types: `ErrVersionChain`); `chain_previous_sk_breakglass_as_plain_root_refused`. Each refusal
  that could pass for another reason has a control.
- internal/krl/krl_test.go, TestInstallationKeysBreakglass/`sk_keys_held_as_their_plain_point`:
  with an sk break-glass key of either type and an sk root, both sets hold the plain points.
- internal/signer/breakglass_test.go, TestSKPointAlias: install refuses an sk break-glass key
  over a stored generation no bundle names, a prepared generation, a retired root and an
  earlier admin, with no leaf written; an admin and a prepared key over a removed sk
  break-glass point are refused; `checkPolicyAdmins` refuses an admin over the sk break-glass
  point; a user issue (over a removed break-glass key) and a login are refused
  `bad_subject_key` in both directions, a plain subject over an sk break-glass point and an sk
  subject over a plain one; machine and probe keys over an sk break-glass point are refused;
  revoking the plain key over it is refused `key_is_ca_of_this_installation`.
- internal/audit/breakglass_test.go, TestVerifySKPointAlias: the same aliases in a log are
  refused: a ca_generation and an admin over a removed sk break-glass point, an sk break-glass
  key over a retired root and an earlier admin, machine and probe keys with the break-glass key
  in force and removed, user issues and logins in both directions, and the key revocation.
- RED readings (each package's new tests alone): trust exit 1, 6 leaves failing; krl exit 1,
  1 leaf; audit exit 1, all 9 leaves, with both states of the machine and probe leaves and
  both directions of the issue and login leaves failing; signer exit 1, all 11 leaves, with
  both directions of the issue and login leaves failing.

**Fix round GREEN** (8beba38, no test file staged). The same runs with `-v` exited 0: trust 8
`--- PASS` lines, krl 4, audit 18, signer 17, none failing or skipped. The full trust, krl and
audit suites passed. The plan's Bsk verify (without its final `./...`, with the build cache
prefix of deviation 1) exited 0 again with 64 `--- PASS` lines and no FAIL or SKIP;
TestBreakglassSSHDFacts took 6.48 s on 9.5p1 and 4.65 s on 10.5p1.

**Fix round race runs** (`go test -race -count=1 -timeout 15m`, one package per run, on
8beba38): internal/trust ok, 3.5 s; internal/cert ok, 9.3 s; internal/krl ok, 8.2 s;
internal/audit ok, 109.4 s; internal/signer ok, 621.1 s.

**Fix round mutants** (single lines on 8beba38, never committed; each restored by the editor,
its sha256 the same before and after):
- internal/trust/bundle.go: 1376ff8c9e7c69f1af14984dd257364161d88e817b2f94c497880c4b7e377701;
- internal/signer/trust.go: d60be8845aabf9a24055896932aeff5395d02617626de85674ef6703e00e0040;
- internal/krl/krl.go: d4dbda3b67c281d6f68d325764fbed36fc32122f51b01a12884ffaf9ec0bb645;
- internal/audit/verify.go: 3c95d1cefda1bff8d81e77c307b6e09aead859b96c77f10e607b03681dfdd83d.

5. trust bypassed at Validate's key map: `if prior, ok := seen[SigningIdentity(pub)]; ok {`
   became `if prior, ok := seen[string(pub.Marshal())]; ok {`. Killed by
   `--- FAIL: TestSKPointAlias/validate_sk_breakglass_over_bundle_key_refused`.
6. signer bypassed in `checkBreakglassOffline`: `id := trust.SigningIdentity(bg)` became
   `id := string(bg.Marshal())`. Killed by
   `--- FAIL: TestSKPointAlias/install_sk_breakglass_over_stored_generation_refused` and
   `.../install_sk_breakglass_over_prepared_generation_refused`.
7. krl bypassed in `InstallationKeys`: `out[trust.SigningIdentity(pub)] = true` became
   `out[string(pub.Marshal())] = true`. Killed by
   `--- FAIL: TestInstallationKeysBreakglass/sk_keys_held_as_their_plain_point`.
8. audit bypassed in `checkUserSubject`: `if a.breakglass[trust.SigningIdentity(c.Key)] {`
   became `if a.breakglass[string(c.Key.Marshal())] {`. Killed by
   `--- FAIL: TestVerifySKPointAlias/issue_subject_key_over_removed_breakglass_point_refused/sk_subject_plain_breakglass`
   and the login leaf's same direction. The other direction survives this mutant, as it
   must: there the subject key is already the plain identity.
9. The helper reduced to the key's own encoding: in `SigningIdentityOfWire`,
   `if t := pub.Type(); t != ssh.KeyAlgoSKED25519 && t != ssh.KeyAlgoSKECDSA256 {` became
   `if true {`. Killed by every new trust leaf but the x/crypto one, by
   `--- FAIL: TestInstallationKeysBreakglass/sk_keys_held_as_their_plain_point`, and by
   every TestVerifySKPointAlias leaf. A first attempt, returning `blob` in place of the plain
   key, did not compile and was discarded.

None survived, so no test was added after GREEN.

**Fix round lint.** golangci-lint v2.14.0 over ./internal/trust/..., ./internal/cert/...,
./internal/krl/..., ./internal/audit/... and ./internal/signer/...: 0 issues for linux,
windows and darwin.

**Fix round staged diffs.** Each staged file was read in full with `git diff --cached`, one
file per call, after its last edit and before its commit: the four test files for 66d1a9c and
the twenty source files for 8beba38 (logstate.go and audit's verify.go again after a comment
reflow). This file was read the same way before this record's commit.

**Review fix round** (07ffefc tests, cbd7918 fix). The review of #186 found six gaps; each is
closed here, with a test written first.
1. Audit's install checks now match the signer's in both orders. The signer refuses a bundle
   whose root, break-glass key or policy admin is a key of a stored or prepared generation;
   audit refused only the other order (a generation over a key already in a bundle). Audit's
   `installAt` now checks every root, the break-glass key and every admin against the logged
   generations by signing identity (`checkNotGeneration`, verify.go).
2. Audit's `addGeneration` now runs `cert.CheckCAKey`, as the signer's `PrepareGeneration`
   does, so an sk `ca_generation` key is refused, and its generation registry is keyed by
   signing identity, so a plain generation over an sk generation's point (or the reverse) is
   refused. The rows stored in the log are unchanged.
3. `cert.CheckSubjectKey` compared the subject key and the CA key by encoding. It now
   compares their signing identities through an unexported `signingIdentity` in
   internal/cert, with the same mapping as `trust.SigningIdentity`; a test checks that the two
   agree on the same keys.
4. The probe key against the request's host key and every directory host and machine key, in
   the signer's `probeKeyUsable` and audit's `checkProbeKey`, now compares signing identities,
   and a directory key that does not parse makes the probe key unusable.
5. Tests with the sk key on the stored side, the direction the first fix round did not cover,
   for every site where a mutant had survived, plus direct tests of `SigningIdentity` and
   `SigningIdentityOfWire`.
6. `trust.SigningIdentity(nil)` returns the same as `SigningIdentityOfWire(nil)` instead of
   panicking.

**Review fix round tests** (RED 07ffefc, tests only):
- internal/trust/breakglass_test.go: TestSKPointAliasStoredSide
  (`validate_sk_root_over_bundle_key_refused`, `sk_key_kept_first_then_plain_refused`,
  `carried_custody_across_sk_and_plain_refused`, `root_set_sk_root_then_plain_admin_refused`)
  and TestSigningIdentity (both sk types under two application strings, other points apart,
  P-384, P-521, RSA and plain keys as their own encoding, broken and nil blobs, a nil key).
- internal/cert/breakglass_test.go: TestCheckSubjectKeyPointAlias (an sk subject over a plain
  CA, a plain subject over an sk break-glass CA, two sk keys over one point with different
  application strings, an sk-ecdsa subject over a plain P-256 CA) and its agreement with
  `trust.SigningIdentity` over seven keys.
- internal/signer/breakglass_test.go: TestSKPointAliasStoredSide, seven leaves: a bundle's sk
  root over a stored or prepared generation, a policy's sk admin over a generation or the
  break-glass key, logged sk keys then their plain twins, a prepared key over an sk root or
  admin, a machine key and a key revocation over an sk installation key, and the probe key
  over a directory key's point in both directions, with the fail-closed case.
- internal/audit/breakglass_test.go: TestVerifySKPointAliasStoredSide, eighteen leaves: for a
  break-glass key, a root and an admin, each plain and sk, a bundle over a logged generation
  (each after a control with a fresh key verifies) and a generation over that bundle's key; an
  sk `ca_generation`; a generation over an sk key of a ca_init mid-log; logged sk keys then
  their plain twins; machine, revocation and probe leaves as in the signer.
- RED readings (each package's new tests alone): trust exit 1, TestSigningIdentity failing on
  the nil key, the four stored-side leaves passing at once; cert exit 1, all four alias cases
  and eight agreement pairs failing; signer exit 1, the probe leaf failing (four cases and the
  fail-closed case), six leaves passing at once; audit exit 1, nine leaves failing (the six
  bundle-over-generation leaves, the sk `ca_generation`, the generation over the ca_init key
  and the probe leaf), nine passing at once. The leaves that passed at once fill test gaps: the
  code already refused them, and the mutants below show they now guard it. Every failure was
  on an assertion, with no build failure, panic or skip.

**Review fix round GREEN** (cbd7918, no test file staged). The same runs with `-v` exited 0:
trust 6 `--- PASS` lines, cert 1, signer 8, audit 19, none failing or skipped. The full
trust, cert, krl, audit and signer suites passed.

**Review fix round race runs** (`go test -race -count=1 -timeout 15m`, one package per run, on
cbd7918): internal/trust ok, 3.6 s; internal/cert ok, 8.7 s; internal/krl ok, 8.0 s;
internal/audit ok, 114.4 s; internal/signer ok, 562.8 s.

**Review fix round mutants** (single lines on cbd7918, never committed; each restored by the
editor, every file's sha256 the same before and after):
- internal/trust: bundle.go 53b2263829eed5375c46782028b16613d0e69902428a5206dafe11686c7caebb,
  verify.go 1671301af949d28260395dc13e3f95cf3c0ceb2a4fe6e02f9211d3e5ea3142b6, policy.go
  9d4c0c8584151cd5ea6893cef23ae17204c444007c85d53879e1cc82a64af648, roots.go
  0f0cd05e2d7fd5a41a9690e7055a5cf03b1307bdc22f9e9f7d2cfdee2030935d;
- internal/signer: logstate.go 147896c0af4ca78232a495a07429733bc4f4c52edfe0ad09b0ecdcbb48cca66a,
  trust.go d60be8845aabf9a24055896932aeff5395d02617626de85674ef6703e00e0040, rotate.go
  fb5b1580b2bdb67cc4dc60ab2ded4882ba19d5569a1d420e95dc0cf83a38b97e, machineissue.go
  9159f36435479ff233a23ed53011126e3d7d9120fafddce6692571af8641553c, revoke.go
  b5389f2fb3d10fa176e17bcc21e8ff2e3b2a7ebf84fdc74fa25b49b89e3a432d, probeissue.go
  64700ccb72ca5f82bc29fba4981f16bbd6f5acb03183fe90c601f19839a29c6e;
- internal/audit: verify.go 117172d492d36c88009f9201e004376e4945624955c8dc7f7486f361c8b4df31,
  machineissue.go 44d9571e86dafd58d234994681c49705d62a819cb7b750fe9fe4e3ce697dad12, revoke.go
  f639e1037b7f9b58df0795d2170bddd476c08bad705640236e2d2ca9a91872a5, probeissue.go
  8b616f82dab3754fa8b8752668f79e2244dec1070bfff670bcfdfe4a059266fc;
- internal/cert: validate.go 5bc878b5035c54379a1045168b68a219bd19c43024e069ed0121062160b2b337.

Each mutant puts one comparison back on the key's encoding (`string(k.Marshal())` for the
signing identity) unless it says otherwise; the leaf that killed it is named.
- trust bundle.go, Validate's root seeding: `validate_sk_root_over_bundle_key_refused`.
- trust bundle.go, `RootSet.validate`; policy.go's admin set; roots.go's root set:
  `sk_key_kept_first_then_plain_refused`.
- trust verify.go, `checkCarriedCustody`'s insert, and its lookup:
  `carried_custody_across_sk_and_plain_refused`.
- trust `RootKeySet.Add`: trust `root_set_sk_root_then_plain_admin_refused`, and the signer's
  and audit's `logged_sk_keys_then_plain_refused`.
- signer logstate.go, the break-glass insert and the admins insert:
  `logged_sk_keys_then_plain_refused`.
- signer trust.go, `checkBundleKeys`: `bundle_sk_root_over_stored_or_prepared_key_refused`;
  `checkPolicyAdmins`: `policy_sk_admin_over_generation_or_breakglass_refused`.
- signer rotate.go, `checkGenerationDistinct`: `prepare_over_sk_root_or_admin_refused`.
- signer machineissue.go: `machine_sk_key_over_installation_key_refused`; revoke.go's
  `UnrevocableKeys` lookup: `revoke_sk_blob_over_installation_key_refused`.
- signer probeissue.go, the directory comparison, and the fail-closed parse turned back to
  pass (`err == nil &&`): both by `probe_key_over_directory_key_point_unusable`.
- audit verify.go, `recordBreakglass`'s insert: `sk_breakglass_then_generation_refused` and
  `logged_sk_keys_then_plain_refused`; the admins insert: `logged_sk_keys_then_plain_refused`;
  `addGeneration`'s bundle-key check: `sk_admin_then_generation_refused`.
- Item 1, audit `checkNotGeneration`'s lookup: `sk_breakglass_over_logged_generation_refused`,
  `sk_root_over_logged_generation_refused` and `sk_admin_over_logged_generation_refused`.
- Item 2, audit `addGeneration`'s `cert.CheckCAKey` bypassed (`&& false`):
  `sk_ca_generation_refused`; the registry keyed by encoding in `record`:
  `ca_generation_over_sk_ca_init_key_refused`.
- audit machineissue.go: `machine_sk_key_over_installation_key_refused`; revoke.go's lookup:
  `revoke_sk_blob_over_installation_key_refused`.
- Item 4, audit probeissue.go, the directory comparison, and the fail-closed parse turned to
  pass: both by `probe_key_over_directory_key_point_unusable`.
- Item 3, cert `signingIdentity` with its sk case never taken: TestCheckSubjectKeyPointAlias.
- Item 6, the nil guard in `SigningIdentity` disabled (`if false {`): TestSigningIdentity.

One mutant survives and is equivalent: in trust's Validate, the insert of each bundle key
(`seen[SigningIdentity(pub)] = where`) put back on the encoding. The keys inserted there before
a later lookup are CA, ops and log keys, which trust admits only as plain types, so identity
and encoding agree; the break-glass key, the one key that may be sk, is inserted last and never
looked up again. No other mutant survived, so no test was added after GREEN.

**Review fix round lint.** golangci-lint v2.14.0 over ./internal/trust/..., ./internal/cert/...,
./internal/krl/..., ./internal/audit/... and ./internal/signer/...: 0 issues for linux,
windows and darwin.

**Review fix round staged diffs.** Each staged file was read in full with `git diff --cached`,
one file per call, after its last edit and before its commit: the four test files for 07ffefc,
the six source files for cbd7918, and this file before this record's commit.

**Deviations.**
1. The local OpenSSH builds are in the cache directory made before the rename (03-13r), as in
   B1, so `CERTLEASE_OPENSSH_PREFIX` named that directory, not the plan's
   `$HOME/.cache/certlease/openssh-$v`. The e2e runs needed no e2e host name and ran without
   the namespace wrapper; the test needs neither.
2. `sk_accepted_with_fido` replaces B2's leaf `sk_refused_without_bsk`. This is the one
   existing assertion this slice changed. The plan's Bsk behaviour contradicts it, and its
   name marked it as holding only until Bsk.
3. Beyond the plan's leaves: `sk_alg_not_the_key_type_refused`, `sk_certificate_as_ca_refused`,
   the four TestBuildSuccessorBreakglass leaves, and an ecdsa-sk CA beside ed25519-sk in the
   e2e leaves. P1's record left the sk-ecdsa CA to this slice. Both builds' sk-dummy create
   ecdsa-sk keys.
4. The B3 section was copied as P4's executor wrote it; only its heading changed, to name
   #178. B6a's heading gained #179 the same way. This section stands in slice order, after B4
   and before B6a.
5. The fix round, by owner decision, widened the slice's files to internal/trust's castate.go,
   onlinekeys.go, policy.go, roots.go and verify.go, and to the comparison sites in
   internal/signer, internal/krl and internal/audit with their tests.
6. Tooling: in the first round one e2e test edit used a one-line script and one commit
   message came from a here-document; in the fix round one mechanical replacement in
   bundle.go and roots.go ran through sed. Each of those files was checked for CR bytes (none)
   and its staged diff read in full; every other edit used the editor and every message a
   file.
7. Pre-1.0 log compatibility: a log written before this slice that revoked by key the plain
   twin of an sk root now fails audit, since the revocation lookup takes signing identities.
8. Tooling, review fix round: during one mutant run the build script was started once with no
   argument from another checkout's working directory instead of this worktree. It printed
   nothing (its error output was discarded); no file there was opened or edited, and the
   mutant's test run was made from this worktree.

Changed lines against 8e3f809, without .planning (4a7bcd1, fafe409, 66d1a9c, 8beba38, 07ffefc
and cbd7918): 28 files, 2049 insertions, 142 deletions. Up to the first fix round's record
(af396f3) they were 28 files, 1279 insertions, 110 deletions. The first round's six files:
- internal/trust/breakglass_test.go: 170 insertions, 4 deletions (183 more in the fix round);
- internal/cert/breakglass_test.go: 152 insertions;
- test/e2e/breakglass_test.go: 131 insertions, 1 deletion;
- internal/cert/validate.go: 15 insertions;
- internal/trust/bundle.go: 8 insertions, 5 deletions (47 and 6 more in the fix round);
- internal/cert/builder.go: 3 insertions, 2 deletions.

The fix round alone (66d1a9c and 8beba38): 24 files, 800 insertions, 98 deletions, of which
the four test files hold 630 insertions.

The review fix round alone (07ffefc and cbd7918): 10 files, 776 insertions, 38 deletions, of
which the four test files hold 651 insertions; the six source files hold 125 insertions and
38 deletions.

No golden or vector changed. go.mod and go.sum are unchanged.

## B6a: the break-glass files in every generation (P6, #179)

Base: `b1676ff8eb3805a2b864b14a18a8a996853d4d7d` (main after #177). Branch `p03/14-p6-bg-files`.
Full process by the owner's decision of 2026-12-20, which replaced the light class: RED first,
numbered mutants, a full review later.

**Owner decision 2026-12-20 (the deviation from the plan).** The plan said that registering the
three files in `GenerationFiles` was enough and that swap.go stays as it is. That was wrong in two
places, both in swap.go:
- `readGeneration` read only `user_ca_keys`, `revoked.krl` and `principals/*`. The break-glass
  files would have been written but never read back, so every reader of an installed generation
  would have lost them.
- `checkLimitsFixed` counted every file that is neither a KRL nor a CA list as an account, so
  `breakglass_principals` pushed a host group with the maximum number of accounts and the probe file
  over the cap.

A throwaway test proved both before any change, and the slice stopped there for the owner. The
owner added swap.go to B6a's files, made the slice full process, and asked for two fixes in
render.go: `keepPrincipals` limited to `principals/`, and a fix for the RollbackKeeping case that
does not keep the trio whole, with a `trio_whole` leaf. apply.go was to join only if a committed
RED test proved that dropDue can split the trio. Intermediate and the swap classification stay
unchanged. The keepPrincipals fix is made. The RollbackKeeping change is not needed under the
trio rule the owner chose (below).

**Owner decision 2026-12-21: the trio rule.** The owner chose the content rule for B6a. A key
line in `breakglass_ca_keys` needs `breakglass.krl`, and `breakglass` in
`breakglass_principals`. An empty CA list may stand without the KRL, because it trusts no key.
- Under the plan's presence wording the split does occur. When last-good lacks the trio and the
  result drops a line of last-good, RollbackKeeping writes an empty `breakglass_ca_keys` and a
  header-only `breakglass_principals` without `breakglass.krl`. The unchanged Intermediate does
  the same for a removal beside a main CA replacement. A throwaway leaf, run and deleted, showed
  both shapes. Meeting the presence rule would mean changing Intermediate and rollback, the core
  of the swap, for no gain in what sshd trusts.
- Under the content rule, RollbackKeeping and dropDue keep the trio whole without a code change,
  so RollbackKeeping and apply.go are unchanged.
- The Match block, by contrast, follows the presence of the file. B6b writes the block while the
  generation in force holds `breakglass_ca_keys`, empty or not. The emergency account then never
  loses the block's `AuthorizedKeysFile none` and `AuthenticationMethods publickey` during a key
  replacement's intermediate (T-03-520). See "For B6b".

**What changed.**
- internal/agent/apply/render.go:
  - Declares `BreakglassCAFile` (`breakglass_ca_keys`), `BreakglassPrincipalsFile`
    (`breakglass_principals`) and `BreakglassKRLFile` (`breakglass.krl`), and registers them in
    `GenerationFiles` as a CA list, a principals file and a KRL.
  - While the verified bundle has a break-glass key, `renderTrust` writes:
    - the key alone, as one plain line;
    - `# certlease: break-glass principals; do not edit` followed by `breakglass`
      (`cert.BreakglassPrincipal`);
    - a zero-byte KRL (B1's FACT: both builds accept it, and `newerKRL` never counts it as
      newer).
  - Every render path goes through `renderTrust`: Render for an active entry and for an
    unauthorized directory, and RenderFallback with no directory and for a disabled, removed,
    rotated or disagreeing host. So the trio follows the bundle alone.
  - `keepPrincipals` copies only files under `principals/`, so a fallback after the field is
    removed never carries last-good's break-glass principals file over.
  - The new `classCap` gives each class its cap.
- internal/agent/apply/swap.go:
  - `readGeneration` reads every fixed name in `GenerationFiles`, each within its class's cap.
  - `checkLimitsFixed` takes its caps from `classCap`. It counts `principals/` files and any name
    `GenerationFiles` does not register as accounts. Only the registered fixed names are exempt:
    the CA lists, the KRLs and the break-glass principals file.

**The trio rule.** The tests define "whole" by what sshd acts on (`trioWhole`). A key line in
`breakglass_ca_keys` needs `breakglass.krl` and a `breakglass_principals` file that holds
`breakglass`. An empty CA list without the KRL, or a KRL without a CA list, trusts no key and counts
as whole. File presence alone cannot be the rule, because the unchanged Intermediate yields an
empty `breakglass_ca_keys` and a header-only principals file without `breakglass.krl` for a removal
that does not collapse: a removal beside a main CA replacement. A pure removal collapses to the
target, which holds none of the three files.

- **For B6b: the Match block follows the file.** The block is written while the generation in
  force holds `breakglass_ca_keys`, empty or not. B6b's ordering invariant reads "the drop-in
  never names a CA list the generation in force lacks". It accepts a missing `breakglass.krl`
  beside an empty CA list, which fails closed (B1's `a_block_krl_missing_refuses`).
- **RollbackKeeping.** It cannot split the trio under this rule. A key line survives only if
  last-good and every other input hold it. Every input that holds a key line also holds
  `breakglass`, and last-good, which then also holds the zero-byte KRL, is where its KRL selection
  starts. The `trio_whole_rollback_keeping` leaf checks every combination and passed once the
  files were rendered. No RollbackKeeping change was made (owner decision 2026-12-21).
- **dropDue (item 4).** Checked and not reproduced. `krlOnly` bounds the render's lines by current
  through RollbackKeeping, so a key line survives only if both the render and current hold it,
  and each of them holds `breakglass.krl`. `trio_whole_krl_kept_from_current` drives the real
  pass through Apply three ways: the accepted bundle with the field and current without the trio,
  the reverse, and the field on both sides. None splits, so apply.go is unchanged.
- **Also for B6b: the probe gate.** `classify` (probegate.go) counts only `principals/` accounts.
  A break-glass addition on a host with no account principals is therefore classed trust-only
  and skips the probe gate. B6b must change `classify` so that such an addition is held by the
  gate; adding the leaf `addition_held_by_failing_probe_gate` alone is not enough.
- **For B6b or B9: e2e leaves.** Add e2e leaves for an empty block CA list and for a missing
  block principals file.

**Tests.**
- TestRenderBreakglass (internal/agent/apply/breakglass_test.go):
  - `files_in_every_render_path`, `no_field_no_files` and `main_ca_file_never_lists_breakglass`,
    each over the seven render paths;
  - `keep_principals_skips_breakglass`;
  - `trio_installs_and_reads_back` and `cap_counts_principals_dir_only`, the two proof leaves made
    permanent;
  - `cap_counts_unknown_top_level_names` (fix round);
  - `caps_by_class`.
- TestRollbackBreakglass:
  - `rollback_keeps_breakglass_krl` and `rollback_keeping_intersects_breakglass_lines`;
  - one `trio_whole_<reader>` leaf per reader of a KRL file: `rollback_target`,
    `rollback_keeping`, `keep_krl_in_force`, `krl_only`, `krl_kept_from_current` (dropDue,
    through Apply, three subtests), `probe_gate` and `change_report`. The probe-gate leaf checks
    that `failureKey` tells no key, key 1 and key 2 apart, and that every Intermediate is whole.
    The change-report leaf checks that `diff` names all three files on an addition and on a
    removal.
  - Each loops over twelve generations: no key, key 1 or key 2; two main contents; main KRL
    version 1 or 2.
- New rows of TestIntermediate (interleave_test.go):
  - `every_breakglass_file_classified`;
  - `intermediate_add`: an intermediate that trusts no break-glass key, with a header-only
    principals file and the target's zero-byte KRL, then a narrowing swap and a widening one;
    the direct swap is not monotone;
  - `intermediate_replace_trusts_neither_key`;
  - `intermediate_remove`: one narrowing swap to the target when removed alone; beside a CA
    replacement, an intermediate that trusts no break-glass key and is whole;
  - `interleaving_never_accepts_outside_endpoints`, which drives the shipped Transition between
    every ordered pair of no key, key 1 and key 2 and back. Every read set of the emergency
    account inside a LoginGraceTime window is accepted by a generation in force during it:
    the block's KRL twice, then its CA list, then its principals file, and a missing KRL
    refuses as B1 showed. Each endpoint accepts exactly its own key's
    certificate. No generation accepts a user-CA certificate or another principal. The run
    checked 122 read sets, and since the fix round it fails if it checks none.
- `every_generation_field_classified` and every existing test pass unchanged.

**RED** (728a336; render.go declares only the three names and the header). Every new leaf failed
on an assertion, with no build failure, panic or skip, except one.
`keep_principals_skips_breakglass` passed, because the stub does not register the file, so
`keepPrincipals` could not copy it. Mutant 4 kills it on GREEN. Sample failures:
- `files_in_every_render_path`: "active: breakglass_ca_keys = "" (present false)";
- `trio_installs_and_reads_back`: "breakglass_ca_keys: installed true (81 bytes), read back false";
- `cap_counts_principals_dir_only`: "generation_too_large: 4100 principals files, above 4097";
- `intermediate_add`: "adding the break-glass key collapsed to one swap".

The eight existing TestIntermediate leaves passed.

**GREEN** (58dab86, no test changed). Exit 0 for the plan's B6a verify without its final
`go test ./...`: `go vet ./internal/agent/...`, gofmt clean, then
`go test -race -count=1 -timeout 15m -v -run "^(TestRenderBreakglass|TestIntermediate|TestRollbackBreakglass)$" ./internal/agent/apply/`.
It printed 34 PASS lines, with no FAIL or SKIP. The whole package under the race detector,
`go test -race -count=1 -timeout 15m ./internal/agent/apply/`, passed in 591 s on 58dab86. Before the RED
commit, a run without the race detector over `./internal/agent/... ./cmd/certlease-agent/` on the
GREEN code passed every package.

**Mutants.** Each is one line on 58dab86, never committed, with
`go test -count=1 -timeout 5m -v -run "^(TestRenderBreakglass|TestIntermediate|TestRollbackBreakglass)$" ./internal/agent/apply/`.
The unmutated run passed first. `go vet` exited 0 under each mutant. Each file was restored with
`git checkout --`, and its sha256 was equal before and after:
- render.go: 52c939e7fd512d0eb4d9fc9985d342505b6d51bc35b8e2de994794f39c290396;
- swap.go: b22a9c64e16d12bb0a3ef67407ae3268366b69fc40f430b8f0a0a7591b107ee3.

1. renderTrust: `if bg := v.Bundle.Breakglass; bg != nil {` → `... bg != nil && false {`.
   Killed by `--- FAIL: TestRenderBreakglass/files_in_every_render_path` ("active:
   breakglass_ca_keys = "" (present false), want the break-glass key's line only"), and most other
   new leaves.
2. GenerationFiles: `{Pattern: BreakglassKRLFile, Class: FileKRL},` →
   `{Pattern: BreakglassKRLFile, Class: FileCAList},`. Killed by
   `--- FAIL: TestIntermediate/every_breakglass_file_classified` ("breakglass.krl has class 2
   (true), want 1"); also `intermediate_add`, `caps_by_class`, `rollback_keeps_breakglass_krl` and
   `trio_whole_change_report`.
3. classCap: `return maxCAFile` → `return maxPrincipalsFile`. Killed by
   `--- FAIL: TestRenderBreakglass/caps_by_class` ("install: generation_too_large:
   breakglass_ca_keys would be 65538 bytes, above 65536").
4. keepPrincipals: `ok && class == FilePrincipals && strings.HasPrefix(n, PrincipalsDir+"/") {` →
   `ok && class == FilePrincipals {`. Killed by
   `--- FAIL: TestRenderBreakglass/keep_principals_skips_breakglass` ("host_keys_rotated: holds
   breakglass_principals without a break-glass key in the bundle"); also `no_field_no_files`.
5. checkLimitsFixed: `if strings.HasPrefix(name, PrincipalsDir+"/") {` →
   `if class != FileKRL && class != FileCAList {`. Killed by
   `--- FAIL: TestRenderBreakglass/cap_counts_principals_dir_only` ("generation_too_large: 4098
   principals files, above 4097").
6. readGeneration: `for _, f := range GenerationFiles {` → `for _, f := range GenerationFiles[:2] {`.
   Killed by `--- FAIL: TestRenderBreakglass/trio_installs_and_reads_back` ("breakglass.krl:
   installed true (0 bytes), read back false (0 bytes)"); also `caps_by_class`,
   `trio_whole_krl_kept_from_current/accepted_without_current_field` and
   `interleaving_never_accepts_outside_endpoints`.
7. renderTrust: `g.Files[BreakglassKRLFile] = []byte{}` → `_ = []byte{}`. Killed by
   `--- FAIL: TestRenderBreakglass/files_in_every_render_path` ("active: breakglass.krl present
   false with 0 bytes, want present with zero bytes"); also every `trio_whole_*` leaf, because a
   key line without its KRL is not whole.
8. renderTrust: `certpkg.BreakglassPrincipal + "\n"` → `certpkg.BreakglassPrincipal[:5] + "\n"`.
   Killed by `--- FAIL: TestRenderBreakglass/files_in_every_render_path` (principals
   `...\nbreak\n`); also `intermediate_replace_trusts_neither_key`, the interleaving and every
   `trio_whole_*` leaf except `trio_whole_krl_kept_from_current`.
   A first form of this mutant (dropping the principal and its `certpkg` reference) did not
   compile, because the import became unused. It was discarded and does not count.

None survived, so no test was added after GREEN. After 9049d6e, all eight were re-run one at a
time on the final test file, the same way. The unmutated run passed first, with 34 PASS lines,
and each mutant was killed by the same leaves as before, with both sha256 values unchanged.

**Lint.** golangci-lint v2.14.0 over `./internal/agent/apply/`:
- GOOS=linux reported one gosec G115, an int-to-byte conversion in the test helper `bgKey`.
  9049d6e makes its index a byte; no assertion changed. Then 0 issues, and the B6a verify above
  exited 0 again with 34 PASS lines.
- GOOS=windows and GOOS=darwin exited 7 with "build constraints exclude all Go files": the
  package builds only on Linux. CI lints `./...`, which skips it for those two.

**Staged diffs.** Every staged file was read in full with `git diff --cached`, one file per call,
after its last edit and before each commit:
- render.go, breakglass_test.go and interleave_test.go for 728a336;
- render.go and swap.go for 58dab86;
- breakglass_test.go for 9049d6e;
- this file, ROADMAP.md and STATE.md for this record;
- breakglass_test.go for c90ecf1, swap.go for 26540d0, and this file and STATE.md for the fix
  round's record.

**Fix round (owner decision 2026-12-21).**
- **c90ecf1 (test).** Three changes:
  - `cap_counts_unknown_top_level_names`: a generation at the account cap plus an unknown
    top-level file is refused;
  - `trio_whole_krl_kept_from_current/both_with_field`: the field in current and in the
    accepted render, and after the drop the committed generation holds the whole trio with
    key 1;
  - bgInterleaving fails when no read set was checked.
- **RED reading.** With vet and gofmt clean, the focused run had one failure, on its assertion:
  `cap_counts_unknown_top_level_names` ("at the account cap plus an unknown top-level file:
  <nil>, want generation_too_large"). The other two changes fill test gaps and passed at once.
  `both_with_field` passed, and the interleaving checked 122 read sets.
- **26540d0 (fix, no test changed).** `checkLimitsFixed` counts a name `GenerationFiles` does not
  register as an account again, as before this slice.
- **Verify.** Exit 0, with 39 PASS lines and no FAIL or SKIP: `go vet ./internal/agent/...`,
  gofmt, then `go test -race -count=1 -timeout 15m -v -run
  "^(TestRenderBreakglass|TestIntermediate|TestRollbackBreakglass|TestCheckLimitsProbeFile)$"
  ./internal/agent/apply/`. The whole package under the race detector passed in 701 s on
  26540d0.
- **Mutants.** Same procedure as above, on 26540d0.
  9. apply.go, dropDue: `if b, ok := cur.Files[name]; ok {` →
     `if b, ok := cur.Files[name]; ok && name == KRLFile {`. Killed by
     `--- FAIL: TestRollbackBreakglass/trio_whole_krl_kept_from_current/both_with_field`
     ("after the drop: breakglass.krl present false with 0 bytes, want present with zero
     bytes"). apply.go sha256
     d16f5e6a985044e5946ff7fea900aaacb2e846e6e40a73c0c6f432e5523233ae before and after.
  10. swap.go, checkLimitsFixed: `if !known || strings.HasPrefix(name, PrincipalsDir+"/") {` →
      `if !known && false || strings.HasPrefix(name, PrincipalsDir+"/") {`. Killed by
      `--- FAIL: TestRenderBreakglass/cap_counts_unknown_top_level_names`. swap.go sha256
      89b9305c151d72ad5d940d0022978a49e368f4d2e34632a065c1dbed61b58095 before and after.
- **Lint.** golangci-lint v2.14.0 over `./internal/agent/apply/` under GOOS=linux: 0 issues.

**Deviations.**
1. The trio rule is defined by what sshd acts on, not by file presence; the owner chose it on
   2026-12-21. Under it RollbackKeeping needed no change, and dropDue was checked and not
   reproduced, so apply.go is unchanged. The Match block follows the file's presence (B6b).
2. swap.go joined B6a's files by the owner's decision of 2026-12-20, against the plan's "swap.go
   stays as it is". The class changed from light to full.
3. `cap_counts_principals_dir_only` checks the cap only. Installing and reading back a generation
   with the full number of accounts took 28 s, and `trio_installs_and_reads_back` covers the
   trio's read-back.
4. The B2 and B4 sections were copied as their executors wrote them; only their headings
   changed, to name their pull requests. B1's heading gained #175 the same way.
5. Beyond the plan's leaves: `keep_principals_skips_breakglass`, `trio_installs_and_reads_back`,
   `cap_counts_principals_dir_only`, `caps_by_class`, `every_breakglass_file_classified`,
   `trio_whole_rollback_target`, `trio_whole_rollback_keeping`, and the removal beside a CA
   replacement in `intermediate_remove`.

Changed lines against b1676ff, without .planning (728a336, 58dab86, 9049d6e, c90ecf1 and
26540d0): 4 files, 968 insertions, 31 deletions.
- breakglass_test.go: 803 insertions;
- interleave_test.go: 83 insertions;
- render.go: 65 insertions, 12 deletions;
- swap.go: 17 insertions, 19 deletions.

go.mod and go.sum are unchanged.

## B6b: the break-glass Match block and the account guard (P7, #185)

Base: `8e3f809c715432378d6e1a93593ca708dbd2d348` (main after #178). Branch `p03/14-p7-match`.
Full process (owner decision Q4): RED first, numbered mutants, a full review later.

Commits:
- b8494db (RED);
- 8a72560 (GREEN);
- a19672b and 3ab1cd4 (first fix round);
- 262bf46 and 07aeaa1 (second fix round);
- 52a4e6f (test), 615b27a (fix) and 9156b11 (test, a lint fix) (third fix round, after
  PR #185);
- 535cff0 (test) and 809b4c6 (fix) (fourth round, on the item the third round left open).

**Owner and orchestrator decisions (deviations from the plan's task text).**
- **2026-12-21, the block follows the file.** The plan says the block is written "while the bundle
  has the field". Instead, the block follows the presence of `breakglass_ca_keys` in the
  generation in force, empty or not (T-03-520), so an intermediate whose break-glass CA list is
  empty still has the block.
- **2026-12-21, the invariant.** The ordering invariant reads "the drop-in never names a CA list
  the generation in force lacks". A missing `breakglass.krl` beside an empty CA list is accepted.
  The crash-point leaves assert this wording (`bgMissing` in the test file).
- **The probe gate.** The first decision of 2026-12-21 had `classify` hold a break-glass addition
  on a host with no `principals/` account. The first B6b run showed that such an addition never
  passes the gate: the probe needs the probe account's principals file, and only a host with
  accounts has one.
  - The owner then decided that the gate holds a break-glass addition only where the probe can
    run, that is, on a host whose generation has `principals/` accounts, as any widening there.
  - On a host with none, the addition is trust-only. It still waits LoginGraceTime plus 30 s and
    must pass the `sshd -T -C` check of the block.
  - `classify` and probegate.go are unchanged against the base.
- **E2e leaves move to B9.** The e2e leaves for an empty block CA list and for a missing block
  principals file go to B9 (P10). test/e2e is unchanged.
- **2026-12-22, owner decisions after PR #185.** In plain words:
  - **A third block line.** The block also sets `AuthorizedKeysCommand none`, so no keys command
    can let the emergency account in. `sshd -T -C` must show it for the account.
    **UNVERIFIED until P10, now closed:** sshd accepts `AuthorizedKeysCommand none` inside the
    agent's Match block on both OpenSSH builds, and `sshd -T -C` reports it for the account and
    not for another. B9's FACT line shows it (see "B9", "FACT lines").
  - **Foreign Match blocks read first.** In sshd's Match pass the first value a matching block
    sets wins. So a foreign Match block that sshd reads before the agent's, and that may match
    the account, can override `AuthenticationMethods`, `AuthorizedKeysFile` or
    `AuthorizedKeysCommand` for connections the loopback probe does not stand for. While such a
    block exists, the agent withholds its own block and records
    `breakglass_config_not_effective`.
    - A `User` criterion is decided as sshd decides it: comma list, `*` and `?`, and a matching
      `!` pattern means no match.
    - Every other criterion (Group, Address, Host, LocalAddress, LocalPort, RDomain, All, Exec,
      or anything unknown) counts as a match, because the agent cannot decide it.
    - A block read after the agent's does not count.
  - **The emergency account must be local.** The block is withheld, and
    `breakglass_account_missing` recorded, when the host's passwd file has no line for the
    account. A duplicate line, an unparseable line or an unreadable file still withhold it as
    `breakglass_account_privileged`, as before. This is the reading of "as now for the last
    three": those three keep their code.
  - **D-07 on an addition.** The block is written after the addition's swap, so the drop-in
    check used to skip it. The preflight now checks the drop-in with the block the new
    generation calls for, before anything is swapped, and refuses as D-07 refuses.
  - **check and preflight** take `--breakglass-account`, validated as for run and apply.
- **The test double and "global line".** The brief says the fake sshd must not let a later
  block replace a value "set by an earlier Match or global line". The global-line half is not
  followed, because it contradicts sshd's Match semantics:
  - sshd_config(5) says a matching block's keywords "override those set in the global section";
  - the agent's own drop-in sets `TrustedUserCAKeys` globally before its own block, and B1's
    facts show the block winning on both builds.
  - `matchRunner` lets an earlier Match block (the fake's per-user match map) win, lets the
    agent's block replace global values, and reads no block under `noInclude`. No existing leaf
    failed under the new model.

**What changed.**
- internal/agent/apply/apply.go:
  - **The block.** `DropIn` renders the closing block when `DropInSpec.Breakglass` is set:
    `Match User <account>`, then `TrustedUserCAKeys`, `RevokedKeys` and
    `AuthorizedPrincipalsFile` under `current` naming the three break-glass files, then
    `AuthenticationMethods publickey`, `AuthorizedKeysFile none` and (third fix round)
    `AuthorizedKeysCommand none`. The block comes after the sorted HostCertificate lines. The
    empty spec still renders the 03-05 bytes.
  - **Where the account comes from.** `wantDropIn` takes the block's account from the generation
    in force (`breakglassInForce`) in every spec it returns. `writeDropInSpec` and
    `activateDropIn` (the host-certificate paths) do the same, so a host-certificate write keeps
    the block.
  - **The order.**
    - An addition needs no new step: its swap comes first, and forward's existing `writeDropIn`
      then writes the block from the generation in force.
    - Before any swap that removes the break-glass CA list, `blockBeforeSwap` writes the drop-in
      without the block, checks it with `sshd -t` and reloads sshd.
    - It reloads even when the drop-in on disk already lacks the block, because a crash may have
      come between the write and the reload.
    - It keeps `dropin.prev` and the marker's `dropin_changed` for the run's first change, as
      `writeDropIn` does.
    - It runs before forward's Transition, dropDue's, backToLastGood's (rollback and start-up
      recovery) and both swaps of `recoverToLastGood`.
  - **Why `settleFailedAddition` has no such step.** It moves from the failed target to `m`, and
    `m` keeps the break-glass CA list whenever the target holds it:
    - `m` is either `Intermediate(base, target)` or a generation reused because it has the same
      content.
    - `Intermediate` keeps every CA-list name that either side holds, with an empty list when the
      sides share no key.
    - The content comparison treats an empty and an absent CA list alike, but compares KRL files
      byte for byte, an absent file against a zero-byte one included. So a reused generation
      could lack the list only if it held the target's zero-byte `breakglass.krl` without
      `breakglass_ca_keys`.
    - No render makes that shape: every render writes the trio together, and `newerKRL` never
      counts a zero-byte KRL as newer, so a rollback target never takes one alone.
    - Even that state would fail closed for the emergency account alone: sshd refuses its login
      while the block names a missing CA list, and normal access is untouched (T-03-519).
    - The step was taken out in 07aeaa1, because an untested guard on an unreachable path is not
      kept.
  - **The effectiveness check.** In `checkDropInEffective`, with the block in the spec,
    `sshd -T -C user=<account>` must report the three break-glass paths,
    `authenticationmethods publickey`, `authorizedkeysfile none` and no principals command
    (`checkBlockEffective`).
    - Otherwise the apply refuses with `dropin_not_effective`, naming the account, and rolls back.
    - With no managed account, the probe account must still show the main paths.
  - **The account guard.**
    - `CheckBreakglassAccount` refuses at start (`config_invalid`, `breakglass_account_invalid`)
      a name outside `directory.ValidAccountName`, or one equal to the probe account, in both
      directions and with both defaults.
    - At each render, `breakglassFor` withholds the block as `breakglass_account_mapped` while
      the generation in force holds `principals/<account>`. This covers an account mapped to a
      role or a bare one.
    - It withholds the block as `breakglass_account_privileged` while `<root>/etc/passwd` gives
      the account uid 0, holds more than one line for it, or cannot be read or parsed. This
      reuses `checkProbeAccount`'s minimal check.
    - It withholds the block as `breakglass_account_missing` while passwd lists no such account
      (third fix round; before, such an account got the block).
    - It withholds the block as `breakglass_config_not_effective` while `earlierMatchOverride`
      (configgraph.go, third fix round) finds a foreign Match block that sshd reads before the
      drop-in, that may match the account and that sets one of the three login keywords.
      - The walk follows sshd's parse order: each file's lines in turn, the files of an Include
        line at that line, stopping at the drop-in (counted where its Include's pattern would
        read it, present or not).
      - A line in a file that an Include inside such a block reaches counts too.
      - A configuration the walk cannot read whole counts as well; the preflight refuses it
        anyway (`sshd_config_unsafe`).
    - The code goes to the report's `breakglass_withheld`, for B7, and is logged as a warning;
      for `breakglass_config_not_effective` the warning names the file and line.
  - **D-07 before an addition's swap (third fix round).** `preflightApply` (preflight.go)
    compares the drop-in on disk with the one the candidate generation calls for, its block
    included, so an addition runs the full check, foreign trust settings included, before
    anything is swapped. A removal keeps the bytes of the generation in force, so a foreign line
    never holds back a narrowing.
    - After a crash in an addition, the marker is pending: HostCerts holds (`unfinished`), and
      the next run's recovery rolls back to a generation without the list.
  - **The break-glass files are checked, not only the block (fourth round, orchestrator
    decision 2026-12-22).** This closes the item the third round left open. The three
    break-glass files are in force with the generation even while the block is withheld. So a
    foreign configuration line that names one of them for another account would trust the
    break-glass CA as soon as the generation holds them, with no block written and, with the
    drop-in unchanged, no D-07 check. Two rules now cover this:
    - **(a) A swap that brings the files in.** When the candidate generation holds
      `breakglass_ca_keys` and the generation in force does not, `preflightApply` runs the D-07
      check whatever the drop-in's bytes, and refuses as D-07 refuses. Nothing is swapped. A
      first install always runs the full check anyway.
    - **(b) A write that adds the block.** Every write of the drop-in takes the block's account
      from `breakglassInForce`: `wantDropIn` (and through it the pre-repair, `restoreDropIn` and
      apply's drop-in repair), `writeDropInSpec` from HostCerts, and `activateDropIn`. While the
      drop-in on disk lacks the block, `foreignTrustBeforeBlock` first runs the D-07 check
      (`trustSettingHits` over the configuration). If it finds a foreign trust setting, or a file
      it cannot read, the block stays out and `breakglass_config_not_effective` is recorded,
      with the file and line in the warning. None of these paths refuses. A drop-in that already
      holds the block passed the check when the block was written.
    - **A removal never waits on either check.** A swap that removes the list does not trigger
      (a). Taking the block out needs no check.
    - **Three readings of the rule (deviations to confirm):**
      - **dropDue never brings the files in.** When the generation in force lacks
        `breakglass_ca_keys`, a due drop's new generation leaves out all three break-glass files
        instead of running the check, so a drop never waits on it. The next forward apply brings
        them in behind (a).
      - **A rollback is not checked by (a).** A rollback or a start-up recovery to a last-good
        that holds the list (the rollback of a removal) is not refused: a rollback must not fail
        on this, and that list passed (a) when it first came in. The block it restores still
        goes through (b): on an installed host `restoreDropIn` writes `wantDropIn`'s bytes. Its
        branch that writes `dropin.prev` verbatim runs only before the first committed install
        (last-good not the agent's), where that file is the drop-in from before the agent's
        first write; that branch is unchanged since PR #68.
      - **Apply's released block withholds instead of refusing.** When the generation in force
        already holds the list and the reason for withholding goes away on the host (passwd
        fixed), forward has no swap. Its drop-in repair
        compares against `wantDropIn`, so with a foreign line the block stays out and the code is
        recorded, as on HostCerts. Without one, the repair runs `preflightApply` and writes the
        block.
    - HostCerts' report now also carries `breakglass_withheld` (`HostCertReport`), so the code
      recorded on that path reaches B7.
  - **A fault point after the rename (third fix round).** `swapCurrent` (swap.go) has the fault
    point `linked` right after the rename, but only for a swap that adds or removes the
    break-glass CA list. So the crash loops see the state where current already names the new
    generation, other crash loops keep their indices, and the name does not contain "swap"
    (a test counts that substring).
  - **dropDue's guard: a deviation the whole-package race run found.**
    - B6a's `trio_whole_krl_kept_from_current/accepted_without_current_field` writes the trio
      into current by hand and leaves the drop-in without a block. That is the agent's own
      drop-in on a host updated from a build without the block, or in the window after an
      addition's swap.
    - dropDue's exact-bytes guard (PR #108) held the due drop there.
    - `dropInIsWantedButBlock` now also accepts the agent's drop-in without a block while the
      generation in force calls for one. Such a drop-in names no break-glass file.
    - The guard never accepts the reverse: a block that the generation in force does not call
      for.
  - `DropInSpec`'s comment no longer hands work to 03-14.
- cmd/certlease-agent/run.go:
  - `--breakglass-account` (default `certlease-breakglass`) is on `run`, `apply --once` and,
    since the third fix round, `preflight` and `check` (`addProbeAccountFlag`; their usage
    lines name it).
  - It is checked with `apply.CheckBreakglassAccount` before anything is resolved, and copied
    into `Config.BreakglassAccount`.
- probegate.go is unchanged. In configgraph.go only the walk above is new:
  - the agent's own drop-in is already skipped by `trustSettingHits`;
  - another file's Match trust line is still refused (`foreign_match_trust_keyword_still_refused`).

**Tests** (internal/agent/apply/breakglass_test.go):
- **The fake sshd.** It answers `sshd -T -C` for the drop-in's Match User block as B1 found both
  builds do (`matchRunner`).
- **TestDropInBreakglass:** `no_field_no_block`, `block_after_hostcert_lines` (exact bytes),
  `dropin_match_names_breakglass_files_only`, `password_and_plain_key_lines_in_block`,
  `foreign_match_trust_keyword_still_refused`, `hostcert_write_keeps_block`.
- **TestApplyBreakglass:**
  - `apply_adds_replaces_removes` (the replacement waits in an intermediate);
  - `addition_waits_grace_margin` (`host_with_accounts`, `host_without_accounts`);
  - `addition_held_by_failing_probe_gate/host_with_accounts`;
  - `addition_lands_on_host_without_accounts`: with the probe gate on and no `principals/`
    account, the key is in force after the first apply and the wait, with probes
    `skipped:exempt_trust_only`;
  - `removal_not_held`.
  - The guard:
    - `uid0_account_no_block` (`uid_0`, `duplicate`);
    - `directory_granted_account_no_block` (`mapped`, `mapped_to_no_role`);
    - `probe_account_flag_refused` (`probe_account`, `invalid`, `probe_named_alike`,
      `same_names`);
    - `match_not_effective_refused`.
  - The order. At every fault point, after the crash, and through the next start's recovery and
    apply, neither the drop-in on disk nor the one sshd read last names a missing file:
    - `crash_after_dropin_before_swap_never_names_missing_file` (an addition: 18 points);
    - `crash_on_removal_never_names_missing_file` (a removal: 15 points);
    - `rollback_of_addition_never_names_missing_file`.
- **Existing B6a leaves (orchestrator decisions).** Only their setup changed; no assertion, golden
  or harness_test.go line changed.
  - `TestRollbackBreakglass/trio_whole_krl_kept_from_current`'s `accepted_field_current_without`
    and `both_with_field` get `matchRunner` (a19672b). Both install a bundle with the field. The
    product now requires the Match block to be in force for the emergency account, which the
    plain fake sshd cannot show.
  - `accepted_field_current_without` also deletes the trio from current by hand after the
    install. Its precondition now also writes the drop-in the agent renders for that generation
    (`wantDropIn`, so no block) (262bf46). Before, it left a block naming a CA list the
    generation in force lacks, a state the agent never produces, and dropDue's unchanged guard
    rightly refused to land a drop under it.

**RED** (b8494db: apply.go declares only the new names, and `DropIn` ignores the field). The run
exited 1 on assertions, with no build failure, panic or skip. Every new leaf failed except two:
- `no_field_no_block`, which holds before the change;
- `addition_held_by_failing_probe_gate/host_with_accounts`, an existing behaviour.

Sample failures:
- `block_after_hostcert_lines`: "drop-in";
- `password_and_plain_key_lines_in_block`: "the block lacks "AuthenticationMethods publickey"";
- `uid0_account_no_block`: "breakglass_withheld "", want "breakglass_account_privileged"";
- `match_not_effective_refused`: "an ineffective block: <nil>, rollback false".

The 13 TestIntermediate leaves passed.

**GREEN** (8a72560, no test changed). The plan's B6b verify passed with 43 PASS lines. The
whole-package race run failed only in `trio_whole_krl_kept_from_current`:
- `accepted_without_current_field` was fixed in GREEN by the dropDue deviation above;
- `accepted_field_current_without` and `both_with_field` were left to the fix rounds.

**Fix rounds.**
- **a19672b**, run on 8a72560's code, exited 1 on assertions:
  - `addition_lands_on_host_without_accounts` failed with "probe_held: account_is_managed ... probe
    "skipped:not_ready"";
  - `accepted_field_current_without` failed with "want the drop landed and committed";
  - `both_with_field` and `addition_waits_grace_margin/host_without_accounts` (gate off) passed.
- **3ab1cd4** (`classify` reverted) left only `accepted_field_current_without` failing.
- **262bf46** made all four tests pass: TestDropInBreakglass, TestApplyBreakglass,
  TestIntermediate and TestRollbackBreakglass.
- **07aeaa1** removed the step in `settleFailedAddition`.

**Verify** on 07aeaa1, the plan's B6b verify without its final `go test ./...`: **exit 0**.
- `go vet ./internal/agent/... ./cmd/certlease-agent/` passed and gofmt was clean.
- `go test -race -count=1 -timeout 15m -v -run "^(TestDropInBreakglass|TestApplyBreakglass|TestIntermediate)$" ./internal/agent/apply/`
  printed 45 PASS lines and no FAIL or SKIP.

**Mutants.** Each is one line on 07aeaa1, never committed, run with `go vet ./internal/agent/apply/`
and then
`go test -count=1 -timeout 5m -v -run "^(TestDropInBreakglass|TestApplyBreakglass|TestIntermediate)$" ./internal/agent/apply/`.
- The unmutated run passed first, with 45 PASS lines.
- `go vet` passed under each mutant.
- Each file was restored with `git checkout --`, and its sha256 was equal before and after:
  - apply.go: 649478b6cfac452ca944ef757593ee00874e608780920de117361f22a0a9c3e8;
  - render.go: 52c939e7fd512d0eb4d9fc9985d342505b6d51bc35b8e2de994794f39c290396;
  - swap.go: 89b9305c151d72ad5d940d0022978a49e368f4d2e34632a065c1dbed61b58095.

1. **The block written before the generation on an addition.** blockBeforeSwap:
   `if !holdsBreakglass(from) || holdsBreakglass(to) {` →
   `if holdsBreakglass(from) == holdsBreakglass(to) {`.
   - Killed by `--- FAIL: TestApplyBreakglass/crash_after_dropin_before_swap_never_names_missing_file`
     ("the crash at dropin: at the fault point reload: the drop-in on disk names the break-glass
     CA list, which the generation in force lacks").
   - Also killed by `apply_adds_replaces_removes`, `addition_lands_on_host_without_accounts`,
     `rollback_of_addition_never_names_missing_file`, `match_not_effective_refused` and
     `crash_on_removal_never_names_missing_file`.
2. **The block kept on a removal until after the swap.** The same line → `if true {`.
   - Killed by `--- FAIL: TestApplyBreakglass/crash_on_removal_never_names_missing_file` ("the
     crash at marker: at the fault point marker: the drop-in on disk names the break-glass CA
     list, which the generation in force lacks").
   - Also killed by `apply_adds_replaces_removes`.
   - `rollback_of_addition_never_names_missing_file` did not see it. In backToLastGood no fault
     point lies between the rollback's swap and the drop-in restore, so the leaf only checks the
     end state.
3. **The block naming the user CA list.** DropIn:
   `"\tTrustedUserCAKeys " + filepath.Join(cur, BreakglassCAFile) + "\n" +` →
   `... filepath.Join(cur, CAFile) ...`.
   - Killed by `--- FAIL: TestDropInBreakglass/dropin_match_names_breakglass_files_only` ("apply:
     dropin_not_effective: sshd -T -C user=certlease-breakglass reports trustedusercakeys
     .../current/user_ca_keys, want .../current/breakglass_ca_keys").
   - Also killed by `block_after_hostcert_lines` and most leaves that apply the block.
4. **An addition not classified as a widening.** In render.go (B6a's file):
   `{Pattern: BreakglassCAFile, Class: FileCAList},` →
   `{Pattern: BreakglassCAFile, Class: FileKRL},`.
   - Killed by `--- FAIL: TestApplyBreakglass/addition_waits_grace_margin/host_with_accounts` and
     `.../host_without_accounts`, and by most other leaves.
   - The reason is that validation parses the list as a KRL ("apply: krl_invalid:
     breakglass_ca_keys: krl: malformed revocation set: bad magic"), not a missing wait.
   - So a second form went straight at the wait, in swap.go:
     `if cur != nil && !isNarrowing(cur, target) {` →
     `if cur != nil && !isNarrowing(cur, target) && false {`.
   - It was killed by the same two `addition_waits_grace_margin` subtests ("the addition waited
     0 ms (intermediate 3), want at least 150000"), and by
     `addition_lands_on_host_without_accounts`.
5. **The uid 0 check removed.** breakglassFor: `case accountUIDZero, accountUnparsable:` →
   `case accountUnparsable:`.
   - Killed by `--- FAIL: TestApplyBreakglass/uid0_account_no_block/uid_0` ("withheld: a Match
     block in the drop-in").
6. **`AuthorizedKeysFile none` left out.** DropIn: `"\tAuthorizedKeysFile none\n"` → `""`.
   - Killed by `--- FAIL: TestDropInBreakglass/password_and_plain_key_lines_in_block` ("apply:
     dropin_not_effective: sshd -T -C user=certlease-breakglass reports authorizedkeysfile "",
     want "none"").
   - Also killed by `block_after_hostcert_lines` and most leaves that apply the block.

None survived, so no test was added after the mutants. The `classify` mutant of the first plan
went with the owner's probe-gate decision.

**Third fix round** (after PR #185; on 07aeaa1, no amend, rebase or main merge).
- **Tests (52a4e6f).** New leaves in breakglass_test.go:
  - TestDropInBreakglass: `authorized_keys_command_none_in_block`.
  - TestApplyBreakglass:
    - `keys_command_not_none_refused`;
    - `addition_refused_by_foreign_match_trust_line`;
    - `earlier_foreign_match_withholds` (`address_conditioned`, `group`,
      `keys_command_wildcard`, `other_user`, `user_negated`, `after_agent_block`,
      `sshd_config_after_include`);
    - `missing_local_account_no_block`;
    - `check_named_account_no_drift`;
    - `crash_on_rollback_of_addition_never_names_missing_file`;
    - `dropdue_removal_never_names_missing_file`;
    - `recover_to_last_good_removes_block` (`direct_swap`, `transition`).
  - cmd/certlease-agent/breakglass_test.go: `TestBreakglassAccountFlag` (`preflight`, `check`).
  - Existing leaves changed:
    - `block_after_hostcert_lines` pins the exact bytes, so it gains the third line. This is the
      one changed assertion, and the owner's decision requires it.
    - `match_not_effective_refused` now runs with `matchRunner` and an earlier Match value for
      `trustedusercakeys` (the fake's match map), not a replaced runner.
  - The `address_conditioned` leaf uses the documentation range 192.0.2.0/24 instead of a
    private one. The criterion is undecidable either way.
  - The `sshd_config_after_include` reading above was taken on its first form; 9156b11 changed
    how the leaf writes the file, not what it asserts.
- **RED** (52a4e6f's tests on 07aeaa1's code): exit 1 on assertions, with no build failure,
  panic or skip. These failed:
  - `block_after_hostcert_lines`;
  - `authorized_keys_command_none_in_block`;
  - `keys_command_not_none_refused` ("an ineffective block (authorizedkeyscommand
    /usr/local/bin/keys first): <nil>, rollback false");
  - `addition_refused_by_foreign_match_trust_line` ("<nil>, current 2 (before 1)");
  - `earlier_foreign_match_withholds/{address_conditioned, group, keys_command_wildcard}` and
    `missing_local_account_no_block` ("withheld: a Match block in the drop-in");
  - `TestBreakglassAccountFlag/{preflight, check}` ("flag provided but not defined:
    -breakglass-account").
- **Test gaps that passed at once:**
  - `match_not_effective_refused`;
  - `earlier_foreign_match_withholds/{other_user, user_negated, after_agent_block,
    sshd_config_after_include}`;
  - `check_named_account_no_drift`;
  - `crash_on_rollback_of_addition_never_names_missing_file`;
  - `dropdue_removal_never_names_missing_file`;
  - `recover_to_last_good_removes_block/{direct_swap, transition}`.
  Every existing leaf passed under the new `matchRunner`, before any other change.
- **GREEN (615b27a, no test edits).** All of TestDropInBreakglass, TestApplyBreakglass,
  TestRollbackBreakglass and TestRenderBreakglass passed (71 PASS lines), as did
  TestBreakglassAccountFlag. The whole apply package passed without race in 704.4 s, and the
  cmd package passed.
  - The crash loops now count the new point: 19 for an addition, 16 for a removal and 15 for a
    failing addition's rollback (`linked` among them).
- **9156b11 (test only).** golangci-lint's gosec G703 (taint analysis) flagged the harness's
  `writeRootFile` once `sshd_config_after_include` passed the file's own bytes back to it. The
  leaf now writes the harness's known `Include` line plus the block. This is a third commit
  beside the brief's two.
- **Verify** on 9156b11, the plan's B6b verify without its final `go test ./...`: exit 0, with
  63 PASS lines and no FAIL or SKIP.
- **Mutants**, on 615b27a's code (9156b11 changes no product code). Each is one line, never
  committed, run with `go vet ./internal/agent/apply/` and then
  `go test -count=1 -timeout 5m -v -run "^(TestDropInBreakglass|TestApplyBreakglass|TestIntermediate)$" ./internal/agent/apply/`.
  The unmutated run passed first, with 63 PASS lines. Each file was
  restored with `git checkout --`, and its sha256 was equal before and after:
  - apply.go: 9bbea24c98ec6ceaafb98533b49cc5d131119848167b003c91e240b84f5f0dde;
  - configgraph.go: 1121ae6b217ad15f5ddb749c9e76051ef5e121b5d6d0e376d3e1330f6a0afdfc;
  - render.go: 52c939e7fd512d0eb4d9fc9985d342505b6d51bc35b8e2de994794f39c290396;
  - swap.go: d4fdb7fe64313a22263e7630ef9b29a272328d87a86ee96d7eaa6a19086adc2d.

  The plan's six, re-run:
  1. `if holdsBreakglass(from) == holdsBreakglass(to) {`: killed by
     `crash_after_dropin_before_swap_never_names_missing_file` and seven more.
  2. `if true {`: killed by `crash_on_removal_never_names_missing_file`, and now also by
     `rollback_of_addition_never_names_missing_file`, `dropdue_removal_...` and both
     `recover_to_last_good_removes_block` subtests.
  3. The block's `TrustedUserCAKeys` naming `CAFile`: killed by
     `dropin_match_names_breakglass_files_only` and `block_after_hostcert_lines`.
  4. Two forms:
     - render.go's `FileKRL`: killed by both `addition_waits_grace_margin` subtests and more,
       through krl_invalid as before;
     - swap.go's `&& false`: killed by both `addition_waits_grace_margin` subtests ("the
       addition waited 0 ms (intermediate 4), want at least 150000") and
       `addition_lands_on_host_without_accounts`.
  5. `case accountUnparsable:`: killed by `uid0_account_no_block/uid_0`.
  6. `AuthorizedKeysFile none` → `""`: killed by `password_and_plain_key_lines_in_block` and
     `block_after_hostcert_lines`.

  This round's mutants:
  - `AuthorizedKeysCommand none` → `""`: killed by `authorized_keys_command_none_in_block`
    ("dropin_not_effective: ... reports authorizedkeyscommand "", want "none"") and
    `block_after_hostcert_lines`.
  - `loginKeywords` without `authorizedkeyscommand`: killed by
    `earlier_foreign_match_withholds/keys_command_wildcard`.
  - In `matchMayApply`, `if crit == "user" && ...` → `if crit != "user" || ...` (an undecidable
    criterion counted as no match): killed by `earlier_foreign_match_withholds/group` and
    `/address_conditioned`.
  - `return "", CodeBreakglassMissing` → `return a, ""`: killed by
    `missing_local_account_no_block`.
  - `blockBeforeSwap(...)` → `error(nil)`, one mutant per call site:
    - in backToLastGood: killed by `rollback_of_addition_never_names_missing_file` and
      `crash_on_rollback_of_addition_never_names_missing_file` ("at the fault point linked: the
      drop-in on disk names the break-glass CA list, which the generation in force lacks"), and
      three more;
    - in dropDue: killed by `dropdue_removal_never_names_missing_file` ("after the drop: a
      Match block in the drop-in");
    - in recoverToLastGood's direct swap: killed by
      `recover_to_last_good_removes_block/direct_swap`;
    - in recoverToLastGood's Transition: killed by
      `recover_to_last_good_removes_block/transition`.

**Fourth round** (orchestrator decision 2026-12-22; on 9156b11, no amend, rebase or main merge).
- **Tests (535cff0).** New leaves in TestApplyBreakglass, using a foreign `50-other.conf` with
  `Match User deploy` and `TrustedUserCAKeys` naming current's `breakglass_ca_keys`:
  - `withheld_addition_refused_by_foreign_line`: an addition whose block is withheld (no local
    account) beside the foreign line is refused with a preflight error; current, the CA list in
    force and the drop-in are unchanged.
  - `hostcerts_released_block/foreign_line`: the block was withheld (no local account), passwd
    is then fixed while the foreign line names the files; HostCerts writes no block, and its
    report carries `breakglass_config_not_effective`.
  - `hostcerts_released_block/no_foreign_line`: the same without the foreign line; HostCerts
    writes the block, and the code is not recorded.
  - `dropdue_never_adds_breakglass_files`: a due drop from a generation in force without the
    break-glass files leaves all three out of the new generation.
  No existing test changed.
- **RED** (535cff0's tests on 9156b11's code): exit 1 on assertions, with no build failure,
  panic or skip. These failed:
  - `withheld_addition_refused_by_foreign_line` ("a withheld addition beside a foreign line
    naming the break-glass CA list: <nil>, current 2 (before 1)");
  - `hostcerts_released_block/foreign_line` ("HostCerts beside a foreign line: a Match block in
    the drop-in");
  - `dropdue_never_adds_breakglass_files` ("the drop brought breakglass_ca_keys in").
  `hostcerts_released_block/no_foreign_line` passed at once: it guards the release, not the
  check.
- **GREEN (809b4c6, no test edits).** TestDropInBreakglass, TestApplyBreakglass,
  TestRollbackBreakglass and TestRenderBreakglass passed, with 76 PASS lines and no FAIL or SKIP;
  `go vet ./internal/agent/... ./cmd/certlease-agent/` passed and gofmt was clean.
- **Verify** on 809b4c6, the plan's B6b verify without its final `go test ./...`: exit 0
  (vet and gofmt clean), with 68 PASS lines and no FAIL or SKIP.
- **Mutants**, on 809b4c6. Each is one line, never committed, run with
  `go vet ./internal/agent/apply/` and then
  `go test -count=1 -timeout 5m -v -run "^(TestDropInBreakglass|TestApplyBreakglass|TestIntermediate)$" ./internal/agent/apply/`.
  The unmutated run passed first, with 68 PASS lines. Each file was restored with
  `git checkout --`, and its sha256 was equal before and after:
  - apply.go: b9d35ef98f639b3a0d62b9a189c502d257e65c4f66be8817b86288a8e69da881;
  - preflight.go: c93801a3355e6d55cb15ec92993e106872383c420bd1ec23fb66ab786a191fbb.

  This round's two:
  - **(a) skipped when the drop-in is unchanged.** preflightApply:
    `if lg.kind != linkNone && bytes.Equal(old, want) && !brings {` →
    `if lg.kind != linkNone && bytes.Equal(old, want) && (!brings || true) {` (the form keeps
    `brings` used, so it compiles). Killed by
    `--- FAIL: TestApplyBreakglass/withheld_addition_refused_by_foreign_line` ("<nil>, current 2
    (before 1)").
  - **(b) skipped for a HostCerts write.** `writeDropInSpec` takes the block's account only from
    `breakglassInForce`, so the check sits there, shared by every path. breakglassInForce:
    `if a != "" {` → `if false {`. Killed by
    `--- FAIL: TestApplyBreakglass/hostcerts_released_block/foreign_line` ("HostCerts beside a
    foreign line: a Match block in the drop-in").

  The plan's mutants 1 and 2, re-run:
  1. `if holdsBreakglass(from) == holdsBreakglass(to) {`: killed by
     `crash_after_dropin_before_swap_never_names_missing_file` ("the crash at dropin: at the
     fault point reload: the drop-in on disk names the break-glass CA list, which the generation
     in force lacks") and seven more.
  2. `if true {`: killed by `crash_on_removal_never_names_missing_file`,
     `rollback_of_addition_never_names_missing_file`, `dropdue_removal_never_names_missing_file`
     ("after the drop: a Match block in the drop-in"), both
     `recover_to_last_good_removes_block` subtests ("after the recovery: a Match block in the
     drop-in") and five more.

**Lint.** golangci-lint v2.14.0, as CI runs it:
- GOOS=linux over `./internal/agent/apply/ ./cmd/certlease-agent/`: 0 issues.
- GOOS=windows and GOOS=darwin exited 7 with "build constraints exclude all Go files" for
  internal/agent/apply, which builds only on Linux. CI lints `./...`, which skips it.
- GOOS=windows and GOOS=darwin over `./cmd/certlease-agent/` alone: 0 issues.

On 9156b11 (third fix round) the readings are the same: 0 issues for GOOS=linux over both
packages and for GOOS=windows and darwin over ./cmd/certlease-agent/, and exit 7 for windows and
darwin over both, for the same reason. 615b27a alone had the one gosec G703 that 9156b11 removed.

On 809b4c6 (fourth round, which changes only Linux-only files of internal/agent/apply): 0 issues
for GOOS=linux over both packages.

**Race runs before the push** (`go test -race -count=1 -timeout 15m`, one package per run):
- on 07aeaa1: ./internal/agent/apply/ passed in 824.8 s, and ./cmd/certlease-agent/ in 1.5 s;
- on 9156b11: ./internal/agent/apply/ passed in 586.6 s, and ./cmd/certlease-agent/ in 1.4 s;
- fourth round: ./internal/agent/apply/ passed in 600.1 s on the uncommitted fix (the same tree
  809b4c6 then committed) and in 636.0 s on 809b4c6; ./cmd/certlease-agent/ passed in 2.8 s.

**Hand-offs.**
- **B7:** `breakglass_withheld` in the report is the guard's record. Its codes are
  `breakglass_account_mapped`, `breakglass_account_privileged`, and from the third fix round
  `breakglass_account_missing` and `breakglass_config_not_effective`. From the fourth round,
  HostCerts' report carries the same field. Preflight and check now take
  `--breakglass-account` (the earlier hand-off about them is closed).
- **B9 (P10):**
  - the e2e leaves for an empty block CA list and a missing block principals file;
  - a FACT that sshd accepts `AuthorizedKeysCommand none` inside a Match block on both builds,
    and that `sshd -T -C` then reports it for the account (UNVERIFIED until then; closed in
    P10, see "B9").
- **B11:** docs/cli-reference.md for `--breakglass-account`, on run, apply, preflight and check.

**Staged diffs.** Every staged file was read in full with `git diff --cached`, one file per call,
after its last edit and before each commit:
- apply.go and breakglass_test.go for b8494db;
- apply.go, probegate.go and run.go for 8a72560;
- breakglass_test.go for a19672b and 262bf46;
- probegate.go for 3ab1cd4 and 07aeaa1;
- the two breakglass_test.go files for 52a4e6f;
- apply.go, configgraph.go, preflight.go, swap.go, run.go, check.go and the cmd preflight.go for
  615b27a;
- breakglass_test.go for 9156b11;
- breakglass_test.go for 535cff0;
- apply.go, preflight.go and hostcert.go for 809b4c6.

The staged scan exited 0 before every commit but 07aeaa1. That commit only deletes lines, and the
scan exits 1 when there is no added line to scan.

**Changed lines** against 8e3f809: 10 files, 1678 insertions and 30 deletions (1708 in all; the
fourth round adds 187 and removes 12 in 4 files; before it: 9 files, 1503 and 30; before the
third fix round: 3 files, 1036 and 23). The count is the same without `.planning`, because no
planning file changed.

## B7: the break-glass account check and its report (P8, #187)

Base: `b7d6201561d9a7f3a58204a517522249645f050b` (main after #186). Branch `p03/14-p8-check`.
Light slice: RED, GREEN with no test edit, and this record. Two mutants were run anyway.

**Orchestrator decision 2026-12-22 (the deviations from the plan's file list).** The executor
stopped before RED, because the design needs files the plan's B7 list does not name. The
orchestrator approved them and accepted the design:
- internal/agent/apply/status.go: a few lines in `buildStatus`. A swap's status carries
  `prev.Breakglass`, and the other branch calls `breakglassStatus` with the `sshd -T` dump it
  already takes. All logic stays in breakglass.go.
- internal/agent/apply/apply.go: the guard's decision moves into `breakglassDecision`, a helper
  with no side effects that the guard (`breakglassInForce`) and the check share. The check of a
  dump against the Match block's values moves out of `checkBlockEffective` into
  `blockEffectiveIn`, which both use. Neither changes what the guard does.
- cmd/certlease-agent/breakglass_test.go: TestBreakglassLine runs preflight and check.
- internal/agent/apply/account.go: only its header comment. The plan's action asks for the
  comment at account.go:26 to stop handing work to 03-14.

**What changed.**
- internal/agent/heartbeat/heartbeat.go:
  - the `breakglass` object in Status (`state`, `account`, `problems`), omitted while the
    generation in force holds no break-glass CA list;
  - `BreakglassProblems()`, the closed set of eight codes in the order a report lists them:
    `breakglass_account_missing`, `breakglass_shell_missing`, `breakglass_account_locked`,
    `breakglass_password_unusable`, `breakglass_account_excluded`,
    `breakglass_config_not_effective`, `breakglass_account_privileged`,
    `breakglass_account_mapped`;
  - `Validate` refuses, naming `breakglass.state`, `breakglass.account` or
    `breakglass.problems`:
    - a state other than `configured` or `usable`;
    - an account outside directory.ValidAccountName's grammar;
    - `usable` with a problem, or `configured` without one;
    - a code outside the set, or one repeated or out of order;
  - `BreakglassText`, the text the agent's line and host status share: `-`,
    `usable, account <a>` or `NOT USABLE (<problems>), account <a>`;
  - the package comment no longer hands `breakglass` to 03-14, and says that it follows
    probe_detail's rule: servers are upgraded before agents.
- internal/agent/apply/breakglass.go:
  - `breakglassDecision` and `breakglassStatus`, the account check. It is nil while the
    generation current names holds no `breakglass_ca_keys`. The file's presence decides, as the
    Match block's does (B6a's trio rule). Otherwise the state is `usable`, or `configured` with
    the problems found:
    - the guard's code when it withholds the block. `breakglass_account_missing` and
      `breakglass_account_privileged` end the check there;
    - the shell: an existing executable regular file under the root (checkProbeAccount's rule),
      neither nologin nor false;
    - the password class (`passwordClass`): a hash is usable, a locked one is
      `breakglass_account_locked`, and anything else is `breakglass_password_unusable`;
    - `sshd -T -C user=<account>` on the first loopback target: a definite exclusion
      (`ExcludedDefinite`) is `breakglass_account_excluded`. While the block is not withheld it
      must be in force (`blockEffectiveIn`), else `breakglass_config_not_effective`. A dump that
      failed counts the same way;
  - `CheckBreakglass` runs the check for preflight and check. It takes no lock and writes
    nothing. `BreakglassLine` gives their line.
- internal/agent/apply/status.go: every heartbeat that runs sshd carries the check, and a swap's
  heartbeat carries the previous one (publishPending runs nothing).
- cmd/certlease-agent/preflight.go and check.go: after the report, one `break-glass:` line on
  stderr:
  - `break-glass: -`;
  - `break-glass: usable, account <a>`;
  - `break-glass: configured: NOT USABLE (<problems>), account <a>`.
  It is report only: stdout's JSON and the exit status do not count it. The line comes from a
  `defer`, so it is printed after a tool error too (exit 2, no report).
- cmd/certlease/hoststatus.go: each host gets a note `<host>: break-glass: <text>`, with `-` for
  no object, an agent before 03-14 or no heartbeat. A configured but unusable account is also an
  alert, `break-glass: not usable`. There is no new column and no new Trust call: the note is
  read from the heartbeat the answer already carries, which renderHostsStatus validates.

**The guard's code in the check.** `breakglassStatus` takes `withheld` from
`breakglassDecision`, the same function the guard calls. A block the guard withholds therefore
reports `configured` with the guard's code: `breakglass_account_missing`,
`breakglass_account_privileged`, `breakglass_account_mapped`, or
`breakglass_config_not_effective` for an earlier foreign Match. The leaves under those four codes
drive the guard's own cases, and each checks both the heartbeat's object and CheckBreakglass's.

**Readings.**
- A nologin or false shell counts as `breakglass_shell_missing`: a login gets no shell.
- The agent never reads sudoers. `breakglass_password_unusable` says only that sudo has no
  password hash to ask for.
- An older server reads the new object as follows. This was read in internal/server and not
  tested. Its strict decode refuses the heartbeat with 400 `heartbeat_field_invalid`, after
  `TouchAgent` has updated last seen. Its stored status stops changing and shows `status_stale`
  after 1,920 s (StatusStaleAfterS). So servers are upgraded before agents, as for
  probe_detail.

**Tests.**
- TestBreakglassAccount (internal/agent/apply/breakglass_test.go):
  - `usable` and `no_field_omitted`;
  - one leaf per code. The guard's: `breakglass_account_missing`,
    `breakglass_account_privileged/{uid_0,duplicate}`, `breakglass_account_mapped` and
    `breakglass_config_not_effective/{earlier_foreign_match,sshd_overrides_block}`. The
    check's: `breakglass_shell_missing/{nologin,false,absent,not_executable}`,
    `breakglass_account_locked/{locked_hash,never_set}`,
    `breakglass_password_unusable/{no_shadow,star,empty,malformed,other_only}` and
    `breakglass_account_excluded`;
  - `problems_in_order`, `swapping_status_carries_previous`, `codes_in_closed_set` and
    `preflight_and_check_line`.
- TestHeartbeatBreakglass (internal/agent/heartbeat/heartbeat_test.go):
  - `closed_set`, `usable` and `every_code_accepted`;
  - the refusals: `usable_with_problems_refused`, `configured_without_problems_refused`,
    `unknown_state_refused`, `heartbeat_unknown_code_refused`,
    `duplicate_or_unordered_codes_refused` and `account_invalid_refused`;
  - `heartbeat_breakglass_round_trips`;
  - `no_field_omitted`, which checks that a status without the object hashes as before 03-12c;
  - `old_heartbeat_without_field_accepted`.
- TestRenderHostsStatusBreakglass (cmd/certlease/hoststatus_test.go): `usable`, `not_usable`,
  `none` (a host without the object and one not yet polled), `alert` and
  `hostile_heartbeat_refused`.
- TestBreakglassLine (cmd/certlease-agent/breakglass_test.go): preflight and check, each without
  the field and with a configured account. The line is on stderr and never on stdout. Stdout
  decodes strictly as the command's report, and the exit status is the report's.

**RED** (05d2bd6: the new names are stubs, so `BreakglassProblems` and `CheckBreakglass` return
nil and `BreakglassLine` returns ""). The plan's B7 verify run without its final `./...`, plus
TestBreakglassLine, had clean vet and gofmt and exited 1 on assertions alone. There was no panic,
skip or build failure. These failed:
- every TestBreakglassAccount leaf but `no_field_omitted`;
- TestHeartbeatBreakglass `closed_set` and its six refusals;
- all five TestRenderHostsStatusBreakglass leaves and all four TestBreakglassLine leaves.

These passed already, because the type and its field existed and only the checks were missing:
TestBreakglassAccount's `no_field_omitted`, and the heartbeat's `usable`, `every_code_accepted`, `round_trips`,
`no_field_omitted` and `old_heartbeat_without_field_accepted`.

**GREEN** (2e99f37, no test changed). The plan's B7 verify without its final `go test ./...`
exited 0 on 2e99f37, with 49 PASS lines and no FAIL or SKIP. TestBreakglassLine passed in
cmd/certlease-agent's race run (below).

**Mutants.** Each is one line on 2e99f37, never committed, run with `go vet` and `-timeout 5m`,
and restored with `git checkout --`. The sha256 was the same before and after
(breakglass.go `614638d6edb880d561adcc8b1b8243ddc2120fd19014c279dbf482d137392856`, heartbeat.go
`8ce3daa4440bfaf018effed5f213933ac90d3e1de80612c8f2d01120e377a322`).
1. The problem codes (breakglass.go:109): `problems[CodeBreakglassLocked] = true` became
   `problems[CodeBreakglassPasswordUnusable] = true`. Killed by
   TestBreakglassAccount/breakglass_account_locked/locked_hash and `never_set`
   (breakglass_test.go:2026), and by `problems_in_order` (breakglass_test.go:2074).
2. `Validate` (heartbeat.go:258): `if (b.State == BreakglassUsable) != (len(b.Problems) == 0) {`
   became `if b.State == BreakglassConfigured && len(b.Problems) == 0 {`. Killed by
   TestHeartbeatBreakglass/usable_with_problems_refused (heartbeat_test.go:529).

**Lint.** golangci-lint v2.14.0, as CI runs it:
- GOOS=linux over `./internal/agent/apply/ ./internal/agent/heartbeat/ ./cmd/certlease-agent/
  ./cmd/certlease/`: 0 issues.
- GOOS=windows and GOOS=darwin over `./internal/agent/heartbeat/ ./cmd/certlease-agent/
  ./cmd/certlease/`: 0 issues.
- GOOS=windows and GOOS=darwin over `./internal/agent/apply/`: exit 7, "build constraints exclude
  all Go files", as in B6b. The package builds only on Linux.

**Capslock (066b4b0).** CI's capslock check failed on the first push. It found two pairs that
test/capslock/certlease-agent.json did not list: internal/agent/apply with
CAPABILITY_UNSAFE_POINTER, and internal/agent/execsite with CAPABILITY_UNANALYZED. Neither
package can do anything new. Capslock lists the packages on one example path per capability, and
with the new break-glass line those paths now run through apply and execsite. For
UNSAFE_POINTER the path is `printBreakglass`, then `apply.CheckBreakglass`, then `readCurrent`
and `trust.DecodeStrict`.
- With the base's files, the check passes, and capslock's graph already takes both capabilities
  through these packages. That includes the edge from `execsite.ExecRunner.Run` to `errors.As`.
- B7 adds no exec site.
- The EXEC check still passes: every program the agent runs leaves the module through
  execsite, on 2 edges.
- The two pairs were added to the agent's baseline by hand, so the file keeps its order and
  format. `--update` was not run, because it would also have dropped the signer's two pairs
  that capslock no longer reports, which belong to another change.
- `bash scripts/capslock-check.sh` then exited 0.

**Race runs before the push** (`go test -race -count=1 -timeout 15m`, one package per run):
- on 2e99f37:
  - ./internal/agent/heartbeat/ passed in 1.1 s;
  - ./cmd/certlease-agent/ in 8.9 s;
  - ./cmd/certlease/ in 345.8 s;
  - ./internal/server/ in 97.0 s;
  - ./internal/agent/apply/ in 674.6 s.
- Two earlier apply runs hit the 15-minute timeout. Neither run had a failing test.
  - The first ran on the uncommitted GREEN tree while lint and other race runs were going. It
    was in TestStatusHostStatus when the timeout hit.
  - The second ran alone on 2e99f37. It was in TestKRLAlone when the timeout hit.
- Timing check. The apply package was run twice with `-v -timeout 40m`, one run after the other:
  once on 2e99f37, and once with the base's apply and heartbeat files written into the working
  tree only.
  - 2e99f37 passed in 689.5 s and b7d6201 in 725.7 s.
  - Per test, the largest gap was TestHostCertStep (79.4 s against 46.4 s). Three runs of it
    alone took 50.7 s and 76.5 s on 2e99f37, and 47.2 s with the status check removed.
  - These timings vary from run to run. They show no slowdown from B7's status path.

**Fix round after PR #187** (orchestrator decision 2026-12-22; on 6e3cd7c, no amend, rebase or
main merge). Two cases reported `usable` although no break-glass login could succeed. Both
are now `configured` with `breakglass_config_not_effective`, so that code also means the
break-glass files in force trust no key, or sshd cannot use them. No ninth code was added.
The fixes are in breakglass.go alone: the guard, `breakglassDecision` and `blockEffectiveIn`
are unchanged, so B6b's refusals are the same.
1. **The files in force let no certificate in.** One of these holds:
   - `breakglass_ca_keys` holds no key line. Lines are counted with `caKey`, the reader the
     renderer uses, and an unparsable line counts as no key.
   - `breakglass.krl` is missing. sshd then refuses every key for the account.
   - `breakglass_principals` is missing or lacks `breakglass`.

   The Match block follows the CA list's presence (B6a's rule), so the block stays in force in
   two states whose list is empty: a key replacement's intermediate, and a rollback through
   RollbackKeeping after a failed key 1 to key 2 rotation. In both, the report is expected
   and correct: no break-glass key can log in at that moment.
2. **Public key login off.** sshd -T -C for the account reports `pubkeyauthentication` other
   than yes, for example through a foreign `Match all` or a later global line. An absent
   value is sshd's default, yes, as for the probe account.
- **Tests.**
  - 5e4c599 adds, in TestBreakglassAccount:
    - `files_in_force_trust_no_key` (`no_key_line`, `unparsable_line`, `krl_missing`,
      `principals_missing`, `principal_absent`);
    - `rollback_keeping_rotation_trusts_no_key`: the real path. The self-test stalls while
      current trusts key 2, the apply rolls back, and the CA list in force is present and
      trusts neither key;
    - `pubkey_authentication_off`, through matchRunner.

    Before the fix (on 5e4c599) all seven failed on their final assertion, which got
    `usable` and no problem. `usable`, run beside them, passed.
  - c38f292 changes only the setup of TestBreakglassLine's host. It wrote an empty CA list
    alone, which the files check now reports. It now writes a key line, a zero-byte KRL and
    the principal, and the expected line is unchanged. That is a second test commit beside
    the brief's one: the fix commit could not carry it, because the fix commit has no test
    edits. The leaf passed with and without the fix.
- **Fix (ea03f31, no test edits).** TestBreakglassAccount, TestDropInBreakglass and
  TestApplyBreakglass passed, with no FAIL or SKIP. TestBreakglassAccount had 38 PASS lines.
  TestBreakglassLine passed.
- **Mutants**, one line each on ea03f31, never committed. Each was run with `go vet` and
  `-timeout 5m` and restored with `git checkout --`; breakglass.go's sha256 was
  `1e6b8127a1d02eb6c2ca6f9a3006cba0f220a00eb80e26b76c8ffabcd6477574` before and after.
  1. `if !breakglassFilesTrust(cur) {` became `if false && !breakglassFilesTrust(cur) {`.
     All five `files_in_force_trust_no_key` subtests and
     `rollback_keeping_rotation_trusts_no_key` killed it.
  2. `if v := d.One("pubkeyauthentication"); v != "" && v != "yes" {` gained `false &&`
     before `v != ""`. `pubkey_authentication_off` killed it.
- **Lint and race.**
  - golangci-lint, GOOS=linux, over ./internal/agent/apply/ and ./cmd/certlease-agent/:
    0 issues.
  - Race runs on ea03f31: ./cmd/certlease-agent/ passed in 1.5 s, and ./internal/agent/apply/
    in 671.3 s.

**Hand-offs.**
- **B10 (P10):** the codes on the seven images (the plan's T-03-91). Here the `sshd -T -C`
  readings come from the test harness's fake sshd, and passwd and shadow from files under a
  temporary root.
- **B11:** docs/cli-reference.md for preflight's and check's break-glass line and for host
  status's break-glass note and alert.
- **Backlog** (the plan's T-03-91 residual): sudoers is not read, so an account without a sudo
  rule can still show as `usable`.

**Staged diffs.** Every staged file was read in full with `git diff --cached`, one file per call,
after its last edit and before each commit:
- the four test files and the stubs in heartbeat.go and breakglass.go for 05d2bd6;
- check.go, preflight.go, hoststatus.go, account.go, apply.go, breakglass.go, status.go and
  heartbeat.go for 2e99f37;
- 03-14-SUMMARY.md, ROADMAP.md and STATE.md for this record.

The staged scan exited 0 before every commit.

**Changed lines** of the merged branch, 34e32e4 against b7d6201: without `.planning`, 13 files,
992 insertions and 32 deletions; with it, 16 files, 1834 insertions and 40 deletions.

## B5: certlease breakglass init and sign (P9, #188)

Base: `4620219e918ec9de63dce204f4560fff39932aaa` (main after #187). Branch `p03/14-p9-cli`, shared
with B8. Light slice: RED, then GREEN with no test edit; B8 follows on the same branch, and one
record covers both.

**What changed.**
- internal/breakglass (new package):
  - keyfile.go: `GenerateKeyFile` and `OpenKeyFile`, the software break-glass key. It is built as
    a root key file is (an Ed25519 key, age's scrypt recipient at age's default work factor,
    armored, the passphrase under `ValidatePassphrase`'s rules). Its plaintext is a PEM block
    labelled `CERTLEASE BREAK-GLASS KEY` with the key comment `certlease break-glass`, where a
    root key file holds an `OPENSSH PRIVATE KEY`. `Key` holds the decrypted key and hands out
    neither its signer nor its private key; `Close` zeroes it. Key generation lives in this file
    alone.
  - sign.go: `Key.Sign` and `SignWithAgent`, the only path that signs break-glass certificates.
    The checks, in order:
    - the bundle has a break-glass key (`no_breakglass_key`);
    - the signing key is that key by its exact encoding (`breakglass_key_mismatch`), since sshd
      matches the certificate's CA key blob and a key that only signs as it is not enough;
    - a software key signs only for custody software (`breakglass_custody_mismatch`);
    - the validity is a positive whole number of seconds and at most 1 h
      (`breakglass_ttl_too_long`); `DefaultTTL` is the cap;
    - the subject key is not, and does not sign as, any key of the bundle: the ops, log and
      break-glass keys, every root and every CA entry (`breakglass_subject_key_in_bundle`,
      `trust.SigningIdentity`);
    - a random non-zero serial, and the kbg1 key ID checked by `cert.ParseBreakglassKeyID`
      before signing.

    It then signs through `cert.Build` under `cert.BreakglassProfile()` with principal
    `breakglass`.
- cmd/certlease/breakglassinit.go: `breakglass init --out-dir DIR [--passphrase-fd N]`. It
  refuses an existing `breakglass.age` or `breakglass.pub` before the passphrase is read, writes
  `breakglass.age` (0600, created exclusively) and `breakglass.pub` with `custody=software`
  (0644; the key file is removed if the pub file cannot be written), prints a SOFTWARE
  BREAK-GLASS KEY banner and the paths on stderr and the fingerprint on stdout.
- cmd/certlease/breakglass.go: the `breakglass` command and `breakglass sign (--key FILE |
  --agent-key SHA256:...) --bundle FILE --pub FILE --operator NAME [--ttl D] --out FILE`.
  - Usage errors (exit 2): a missing flag, both or neither of `--key` and `--agent-key`, and
    `--passphrase-fd` without `--key`.
  - Before the passphrase is asked for: an existing `--out`, a bundle that fails strict decode
    or Validate, a certificate given as `--pub`, a bundle without a break-glass key, and `--key`
    for custody other than software. With `--agent-key`, the fingerprint must be the bundle's
    break-glass key, and the agent key is matched by its exact encoding.
  - It prints the certificate path, key ID, serial, principal, validity, the account and both
    fingerprints. The account line names the agent's default, `certlease-breakglass`, and says
    that a host whose agent sets `--breakglass-account` serves that account instead (owner
    decision Q1: the bundle names no account).
- internal/cert/signcert_guard_test.go: sign.go and cmd/certlease/breakglass.go join the signing
  path of TestNoGenerateKeyOnSigningPath, and TestGuardMatcherSelfCheck lists the four new files
  (sign.go and breakglass.go on the path, keyfile.go and breakglassinit.go off it).

**Readings.**
- `breakglass.age` is refused by root sign (`rootceremony.OpenRoot`) because x/crypto parses no
  PEM label but its own, not because of the comment. The plan's "the file comments differ" is
  read as the plaintexts differ; rootceremony is unchanged.
- `breakglass sign` checks the bundle strictly but does not verify its root signatures, as the
  plan says: the operator brings the bundle in force.
- cmd/certlease/commands.go, on the plan's list, needed no change: the command registers through
  `init`.
- The default account is a constant in cmd/certlease, `defaultBreakglassAccount`, since
  internal/agent/apply builds only on Linux and cmd/certlease does not import it.

**Tests.**
- internal/breakglass/breakglass_test.go:
  - TestBreakglassInit: `key_file_round_trips`, `short_passphrase_refused`,
    `wrong_passphrase_refused`, `root_key_file_refused`, `refused_as_root_key` (rootceremony's
    `OpenRoot` refuses the file) and `closed_key_cannot_sign`;
  - TestBreakglassSign: `signs_kbg1_certificate`, `ttl_at_cap_signs`,
    `agent_signer_signs_hardware_custody`, `key_mismatch_refused` (another key, an agent signer,
    and an sk key over the same point labelled fido), `custody_mismatch_refused` (piv, pkcs11),
    `ttl_too_long_refused` (1h0m1s, 2h, 12h), `ttl_invalid_refused`,
    `subject_bundle_key_refused` (every root, CA, ops, log and break-glass key and an sk key over
    root A's point), `no_breakglass_refused`, `operator_invalid_refused` and
    `serial_random_and_non_zero`;
  - TestExportedAPI pins the exported names and refuses any that returns a signer, a private
    key, a crypto or ed25519 type, `any` or an interface.
- cmd/certlease/breakglass_test.go:
  - TestBreakglassInit: `writes_key_and_pub`, `refuses_existing_files`,
    `short_passphrase_refused` and `out_dir_required`;
  - TestBreakglassSign: `age_key_signs` (the certificate read back with `ssh-keygen -L`: type,
    key ID, serial, signing CA, principal `breakglass`, no critical options, only permit-pty),
    `agent_key_signs_with_default_ttl` (a software key in a test agent for a piv bundle),
    `key_mismatch_refused`, `custody_mismatch_refused`, `ttl_too_long_refused`,
    `subject_bundle_key_refused`, `no_breakglass_refused`, `out_exists_refused`,
    `bundle_not_canonical_refused`, `root_key_file_refused`, `refused_as_root_by_root_sign`
    (`root sign --key breakglass.age` exits 1 with nothing signed and no signature file) and
    `usage_errors`.

**RED** (adbc65b: keyfile.go, sign.go and breakglass.go are stubs with the final names). vet and
gofmt were clean; every failure was an assertion, with no panic, skip or build failure.
- internal/breakglass: TestBreakglassInit's `key_file_round_trips`, `short_passphrase_refused`
  and `root_key_file_refused` failed, and every TestBreakglassSign leaf but
  `ttl_invalid_refused` and `operator_invalid_refused`.
- cmd/certlease: TestBreakglassInit and TestBreakglassSign failed in their setup, which runs
  `breakglass init` ("not implemented").
- **Deviation (accepted by the orchestrator, 2026-12-23):** these new leaves passed already,
  because a stub that refuses everything satisfies them: TestBreakglassInit's
  `wrong_passphrase_refused`, `refused_as_root_key` and `closed_key_cannot_sign`,
  TestBreakglassSign's `ttl_invalid_refused` and `operator_invalid_refused`, and
  TestExportedAPI. Mutants 1 to 3 below show that each signing refusal is killed by a named
  leaf.
- internal/cert's guards and rootceremony's TestRootCannotReachCertificateSigning passed.

**GREEN** (6da3333, no test changed). The plan's B5 verify without its final `go test ./...`
(vet, gofmt and `go test -race -count=1 -timeout 15m -v` over TestBreakglassInit,
TestBreakglassSign, TestExportedAPI, TestSignCertOnlyInBuild, TestNoGenerateKeyOnSigningPath and
TestRootCannotReachCertificateSigning in ./internal/breakglass/, ./internal/cert/,
./internal/rootceremony/ and ./cmd/certlease/) exited 0. Every leaf passed, and the
`ssh-keygen -L` oracle ran.

**Mutants.** Each is one line, never committed, run with `go vet` and `-timeout 5m`, and
restored with `git checkout --`. sign.go's sha256 was
`eb9242fef514fab54b616983aec3bdba282384121039c10be08f2a2558cdc566` before and after each.
1. The exact-key check (sign.go:78): `if caPub := ca.PublicKey(); !bytes.Equal(` became
   `if caPub := ca.PublicKey(); false && !bytes.Equal(`. Killed by
   TestBreakglassSign/key_mismatch_refused (breakglass_test.go:243: a certificate and no error).
2. The TTL cap (sign.go:88): `if req.TTL > cert.BreakglassMaxTTL {` became
   `if false && req.TTL > cert.BreakglassMaxTTL {`. Killed by
   TestBreakglassSign/ttl_too_long_refused (breakglass_test.go:266). cert.Build's own profile
   cap still refused the validity, so no certificate was signed, but with cert's error instead
   of `breakglass_ttl_too_long`.
3. The subject check (sign.go:91): `if err := checkSubject(b, req.Subject); err != nil {` became
   `...; false && err != nil {`. Killed by TestBreakglassSign/subject_bundle_key_refused
   (breakglass_test.go:306): a certificate for every bundle key but the break-glass key, which
   cert.Build refuses as the CA key.

**Hand-offs.**
- **B9 (P10):** the FIDO path through `breakglass sign --agent-key`, end to end with sk-dummy on
  both OpenSSH builds (owner decision Q2). Here the agent path runs with a software key in a test
  agent only, so the FIDO path is UNVERIFIED in this pull request. Closed in P10:
  TestBreakglassMatch's `a_new_fido_key_logs_in` on both builds (see "B9").
- **B11 (P11):** docs/cli-reference.md and break-glass.md for `breakglass init` and `sign`.
- **Private backlog:** a test pinning `defaultBreakglassAccount` to the agent's default.

## B8: root sign adds, replaces and removes the break-glass key (P9, #188)

Base and branch as B5's. Light slice: RED with the new goldens, then GREEN in root.go alone.

**Orchestrator decision 2026-12-23 (the size).** The brief's stop rule (2,000 changed lines
without `.planning`) fired before the B8 feat commit. The branch was at 1999 insertions and 8
deletions at the B8 RED commit, and B8's root.go brings it to 2081 and 14. The orchestrator
accepted the size (the owner's limit is about 2,000, and 282 of B8's lines are the new goldens),
said not to trim the tests, and set a new stop at 2,300.

**What changed** (cmd/certlease/root.go):
- `--breakglass-key FILE`: one public key with `custody=<value>`, as `breakglass init` writes
  `breakglass.pub`. It sets the genesis bundle's break-glass key (`buildBundle` gains the entry),
  or adds or replaces it in a successor (`SuccessorOptions.Breakglass`). `--breakglass-remove`
  removes it (`SuccessorOptions.BreakglassRemove`). With neither, a successor carries the key in
  force. There is no account flag (owner decision Q1).
- Usage errors (exit 2): both flags together, and `--breakglass-remove` without `--prev`.
- `parseBreakglassKeyFile`, read through canext.go's `readPrepareFile` (a regular file, its size
  checked first; canext.go is called, not edited). It refuses an age file by name (armored or
  binary), then applies roots.pub's rules (`trust.ParseRootsFile`: the custody comment, no
  options, no certificate) and requires exactly one key. The bundle's Validate checks the type and
  custody, and the chain rule refuses the key in force given again.
- `checkAdminsNotBreakglassKey`: a policy admin equal to the break-glass key, compared by
  `trust.SigningIdentity`, is refused before anything is written, at genesis and in a successor.
  This follows B2's hand-off: trust refuses such a genesis bundle only when it is verified, and
  its `checkAdminsNotBreakglass` stays unexported.
- The flags are inputs a co-signer must repeat; the comment above `inputs` names them, and the
  `inputs` text is unchanged (`successorInputs` in root_test.go pins it).

**Tests.**
- TestRootSignBreakglass (cmd/certlease/root_test.go):
  - `genesis_sets_the_key`;
  - `successor_adds_replaces_carries_and_removes`: five successors in a row, each checked in the
    bundle and in root sign's and trust verify's change line (ADDED, unchanged, CHANGED, REMOVED,
    unchanged);
  - `both_flags_usage_error` and `remove_needs_prev` (exit 2);
  - `remove_without_key_in_force_refused`, `key_in_force_again_refused`, `file_refused` (an age
    file, two keys, no custody comment, a root key, a line that is not a key; each at genesis
    and in a successor) and `admin_as_breakglass_refused` (genesis and successor), each exit 1
    with nothing in `--out-dir`;
  - `cosigner_with_other_breakglass_inputs_refused`: a co-signer with another break-glass key,
    or without the flag, is refused with "refusing to sign a different bundle" and writes no
    signature; with the same inputs the signatures accumulate and trust verify `--prev` passes;
  - `v4_shape_successor`: 03-15's offline ceremony on a bundle without an installation ID, with
    new roots, `--installation-id new`, `--breakglass-key`, `--policy`, `--prev-sha256` and a
    ca-next in one successor, signed by the previous root and the new one and verified with
    trust verify `--prev`.
- TestCeremonyGolden (cmd/certlease/ceremony_golden_test.go) gains `genesis_breakglass` (seed 70,
  software; normalized as `genesis_pop` is) and `successor_breakglass_add`, `_replace` (seed 71,
  piv) and `_remove`, each for root sign and trust verify `--prev`: 8 new golden files, 282
  lines. Each leaf also asserts its break-glass line. They were written with `-update-golden`
  narrowed by `-run` to the four new groups, and git status showed only the 8 new files.

**RED** (724c3cb: the tests and goldens, root.go at the base). vet and gofmt were clean. All 10
TestRootSignBreakglass leaves and the 4 new golden groups failed on assertions (the flags were
not defined: exit 2 with another message). The 13 existing golden groups and every
TestCeremonyKeyLineInvariants leaf passed. No panic, skip or build failure.

**GREEN** (fdfabb1, root.go only, no test changed). The plan's B8 verify exited 0: vet, gofmt and
`go test -race -count=1 -timeout 15m ./cmd/certlease/` (319.4 s), then the existing-goldens check
`git diff --quiet 4620219 -- <every golden at the base>`, exit 0.

**Mutant 4.** One line on fdfabb1, never committed, run with `go vet` and `-timeout 5m`, restored
with `git checkout --`; root.go's sha256 was
`6578afd8b3e9b984e099d3eaa028507bab840db79e66ad30301a5afb84fe7a2a` before and after. The
both-flags check (root.go:460): `if *breakglassKey != "" && *breakglassRemove {` became
`if false && *breakglassKey != "" && *breakglassRemove {`. Killed by
TestRootSignBreakglass/both_flags_usage_error (root_test.go:2926): trust's `applyBreakglass`
refused the pair, but with exit 1 and its own message instead of the usage error.

**Hand-offs.**
- **B9 (P10):** a successor with `--breakglass-key` from `breakglass init`, installed and applied
  by the agent, against the real sshd.
- **B11 (P11):** break-glass.md's successor-signing sections and `successorSigningSections`
  (runbook_test.go), the ceremony checklist for the two flags, and the break-glass summary and
  change lines taken from this slice's goldens.

## P9: verification before the push (B5 and B8)

- Race runs (`go test -race -count=1 -timeout 15m`, one package per run, on fdfabb1):
  ./internal/breakglass/ passed in 33.7 s, ./internal/cert/ in 9.1 s, ./internal/rootceremony/
  in 24.1 s and ./cmd/certlease/ in 335.3 s.
- `bash scripts/capslock-check.sh` exited 0 with no new pair. It checks the signer, the agent
  and agent-fetch, none of which reaches internal/breakglass. It still lists the signer's two
  pairs that capslock no longer reports, as in B7.
- golangci-lint v2.14.0 over ./internal/breakglass/, ./internal/cert/ and ./cmd/certlease/ for
  GOOS=linux, windows and darwin: 0 issues each.

**Staged diffs.** Every staged file was read in full with `git diff --cached`, one file per call,
after its last edit and before each commit:
- breakglass_test.go and the stubs keyfile.go and sign.go in internal/breakglass, the stub
  breakglass.go and breakglass_test.go in cmd/certlease, and signcert_guard_test.go for adbc65b;
- keyfile.go, sign.go, breakglass.go and breakglassinit.go for 6da3333;
- root_test.go, ceremony_golden_test.go and the 8 new goldens for 724c3cb;
- root.go for fdfabb1;
- 03-14-SUMMARY.md, ROADMAP.md and STATE.md for this record.

The staged scan exited 0 before every commit.

**Changed lines** against 4620219, without `.planning`: 18 files, 2081 insertions and 14
deletions.

## B9: TestBreakglassMatch, BREAK-01 end to end on both builds (P10, #189)

Base: `9c477dae5a23d7df60664f278939f1108bb9cf2e` (main after #188). Branch `p03/14-p10-e2e`,
shared with B10. Light slice: the test and the workflow change in one commit (9b9e3c8). No
product code changed.

**What changed.**
- test/e2e/breakglass_test.go (tag `e2e`) gains TestBreakglassMatch and its `bg` helpers,
  built on B1's and on the e2e harness's signer, agent and root sign helpers. Each host runs a
  non-root sshd that reads the agent's real drop-in through an `Include`, as distribution
  configs include sshd_config.d. Its globals set `AuthorizedKeysFile <dir>/%u` (a plain key
  for the runner), `AuthorizedKeysCommand /bin/false`, password and keyboard-interactive off,
  and `LoginGraceTime 3`.
  - Host A's agent runs with `--breakglass-account <runner>` (configuration A; owner decision
    Q1, since a non-root sshd logs in only as its runner). Its passwd and shadow list the
    runner with a shell and a password hash.
  - Host B's agent runs with `--breakglass-account certlease-breakglass`, which the runner is
    not (configuration B). Its passwd lists that account without a password.
- The steps, all in the parent body, so each leaf passes or fails alone:
  1. the signer, the two hosts, and a directory that maps `role:ops` to a managed account on
     A and to the runner on B;
  2. `breakglass init` (a software key), then a root ceremony that adds it in successor v2
     (`--breakglass-key`; the ADDED line is checked). The signer installs v2 and both agents
     spool it;
  3. the first applies, with the signer stopped: exit 0, self-test pass, nothing withheld;
  4. offline, with the signer and the server stopped: `breakglass sign --key` issues the
     certificate, and every login below uses it;
  5. the replacement (v3, the CHANGED line checked): an ed25519-sk key held by sk-dummy in
     ssh-agent, custody fido, its certificate signed with `breakglass sign --agent-key`. A's
     apply goes through the intermediate generation and the widening wait;
  6. the removal (v4, `--breakglass-remove`, the REMOVED line checked), applied at once.
- .github/workflows/e2e.yml: B1's PASS-line loop now also lists TestBreakglassMatch, so each
  matrix entry fails unless its log holds `--- PASS: TestBreakglassMatch (`.

**Tests.** 22 leaves:
- `sshd_t_account_breakglass_paths_and_q3_lines`: for the runner on A, the real sshd's
  `sshd -T -C` shows the three break-glass paths under `current` and the block's three login
  lines (`AuthenticationMethods publickey`, `AuthorizedKeysFile none`,
  `AuthorizedKeysCommand none`). `sshd_t_other_account_main_paths_no_q3_lines`: for another
  account, the main paths and the globals. This is the proof B6b's fake sshd cannot give.
- `dropin_match_block_names_the_flag_account`, `main_ca_list_never_lists_breakglass` (A and
  B), `block_files_are_the_agents` (the block's CA list holds the v2 key, and the principals
  file ends with `breakglass`).
- Configuration A: `a_breakglass_logs_in` (sshd logs `Accepted certificate ID "<kbg1 ID>"`),
  `a_user_ca_refused`, `a_plain_key_refused`, `a_main_files_corrupt_breakglass_logs_in` (A's
  main KRL and CA list corrupted in place), `a_block_principals_missing_refuses` (it logs in
  again once the file is restored), and `a_check_reports_usable`. Every break-glass login runs
  against the `breakglass.krl` the agent rendered, so both builds accept it; from the review
  fix round `block_files_are_the_agents` also checks that it is B6a's zero-byte form.
- Configuration B: `b_main_files_corrupt_user_ca_refused` (the control),
  `b_check_reports_configured` (`break-glass: configured: NOT USABLE
  (breakglass_password_unusable), account certlease-breakglass`), `b_user_ca_logs_in`,
  `b_plain_key_logs_in`, and `b_breakglass_refused`, with `breakglass` in the runner's
  principals file meanwhile, so that only the CA list refuses it.
- The replacement: `intermediate_block_ca_list_empty` (while A holds the intermediate, the
  block's CA list lists no key and both certificates are refused), `a_new_fido_key_logs_in`,
  `a_old_key_refused_after_replacement`.
- The removal: `removal_drops_block_and_files`, `removed_key_refused`,
  `removal_check_reports_none` (`break-glass: -`).

**FACT lines.** Local runs on 50dc0d6 (the branch head; B9's files are unchanged since
9b9e3c8), with the two OpenSSH builds from the local cache:

```
FACT B9 AuthorizedKeysCommand OpenSSH_9.5p1: sshd -t (in the agent's apply) accepts AuthorizedKeysCommand none in the agent's Match block: yes; sshd -T -C user=<the block's account>: authorizedkeyscommand "none"; for another account: "/bin/false" (the global is "/bin/false")
FACT B9 AuthorizedKeysCommand OpenSSH_10.5p1: sshd -t (in the agent's apply) accepts AuthorizedKeysCommand none in the agent's Match block: yes; sshd -T -C user=<the block's account>: authorizedkeyscommand "none"; for another account: "/bin/false" (the global is "/bin/false")
```

"yes" is not a guess: the agent's apply runs `sshd -t` and refuses a block that `sshd -T -C`
does not show in force (B6b's `dropin_not_effective`), so a build that refused or did not
report the line would fail the first apply. The global `/bin/false` makes `none` in the block
tell apart from the default. This closes the owner decision's UNVERIFIED line of 2026-12-22.

**Readings.**
- The apply reports: both first applies `generation=1 intermediate=0 waited_ms=0`; the
  replacement `generation=2 intermediate=3 reloaded=false waited_ms=33003` on both builds
  (LoginGraceTime 3 plus 30 s); the removal `generation=4 intermediate=0 waited_ms=0`.
- The first applies are first installs, so the addition of the key here waits nothing. The
  addition's widening wait on a host with a generation in force (B6b) is not run end to end;
  the replacement's is.

**Verify.** The plan's B9 verify, with the prefix of deviation 1, exited 0 on 50dc0d6: go vet
with `-tags e2e` clean; per build one `--- PASS: TestBreakglassSSHDFacts` and one
`--- PASS: TestBreakglassMatch` with 22 passing leaves, no FAIL or SKIP:
- 9.5p1: TestBreakglassSSHDFacts 6.49 s, TestBreakglassMatch 39.94 s, package 50.747 s;
- 10.5p1: 4.54 s, 39.37 s, package 48.162 s.

An earlier run of the same verify, before the FACT line's wording was settled, gave the same
readings (TestBreakglassMatch 39.91 s and 39.52 s).

**Lane time.** The main e2e lane runs the whole e2e package under `go test -timeout 20m`. On
main at 9c477da the package took 783.8 s (9.5p1) and 780.5 s (10.5p1), and the jobs about
14 min and 13 min 44 s. CI on this pull request:

| Commit | Build | TestBreakglassMatch | e2e package | Job |
|---|---|---|---|---|
| a486f33 | 9.5p1 | 37.55 s | 827.4 s | 14 min 38 s |
| a486f33 | 10.5p1 | 36.76 s | 826.0 s | 14 min 36 s |
| 49ec26d | 9.5p1 | 37.70 s | 832.7 s | 14 min 45 s |
| 49ec26d | 10.5p1 | 36.91 s | 826.4 s | 14 min 44 s |

The package stays under 14 minutes against its 20-minute timeout, and each job stays under
the plan's 15-minute stop line, by 15 s at the closest. Both FACT B9 lines in CI read as the
local ones above. The review fix round's run is not in this record.

**Mutants**, one line each (1b two), never committed, run on 9.5p1 with `-timeout 12m` and
restored with `git checkout --`:
1. The Match block omitted: apply.go:2657 `if s.Breakglass != "" {` became
   `if false && s.Breakglass != "" {` (sha256
   `b2aee863c49f2532ec0137bf013b535c1316aac592c5f3ba5d5017fa6a96adaa` before and after).
   TestBreakglassMatch failed at step 3, "host A's first apply" (breakglass_test.go:1114):
   the agent's own check refused with `dropin_not_effective` (`sshd -T -C user=<runner>`
   reports the main CA list, want the break-glass list). It fails before the login the plan
   names, because the agent refuses that drop-in first.

   1b. To reach the login, a second run also bypassed that check: apply.go:3130
   `if spec.Breakglass != "" {` became `if false && spec.Breakglass != "" {`, beside mutant 1's
   line (two lines; the same sha256 before and after). Both applies passed and 9 leaves failed,
   among them `sshd_t_account_breakglass_paths_and_q3_lines` (breakglass_test.go:1145: the
   main paths and the globals for the block's account), `a_breakglass_logs_in`
   (breakglass_test.go:1229: refused, want accepted), `a_plain_key_refused`,
   `a_main_files_corrupt_breakglass_logs_in`, `a_new_fido_key_logs_in` and both check leaves
   (`breakglass_config_not_effective`). The FACT line's "yes" is derived from the apply's check,
   so with the check bypassed it still read "yes", while its measured value read
   `"/bin/false"`; the leaf above asserts the value.
2. The break-glass CA added to the main CA list: render.go:350 also appended the key to
   `g.Files[CAFile]` (sha256
   `52c939e7fd512d0eb4d9fc9985d342505b6d51bc35b8e2de994794f39c290396` before and after).
   Killed by `main_ca_list_never_lists_breakglass` (breakglass_test.go:1206, for A and B) and
   by `b_breakglass_refused` (breakglass_test.go:1385: configuration B accepted the
   certificate for the runner).

**Deviations.**
1. As in B1, `CERTLEASE_OPENSSH_PREFIX` named the local cache made before the rename, not the
   plan's `$HOME/.cache/certlease/openssh-$v`. CI builds into the plan's path. The runs did
   not use B1's namespace wrapper and needed none.
2. Beyond the plan's list: the global `AuthorizedKeysCommand` for the FACT, the plain key on
   both configurations, `a_block_principals_missing_refuses` and
   `intermediate_block_ca_list_empty` (B6b's hand-off), and the check line after the removal.

**Hand-offs followed** where they are newer than the plan: B6b's two e2e leaves (an empty
block CA list, through the replacement's intermediate, and a missing block principals file);
the owner decision of 2026-12-22 (the FACT above); B5's FIDO path through `--agent-key`; B8's
successor with `--breakglass-key` from `breakglass init`, installed and applied by the agent.

## B10: TestDistroBreakglass on the seven images, the account script and its runbook (P10, #189)

Base and branch as B9's. Light slice: the test, script and workflow in one commit (68d370d),
the runbook section and its test in another (50dc0d6). No product code changed.

**What changed.**
- test/distro/breakglass-account.sh (new): creates `certlease-breakglass` per family (debian,
  rhel, alpine, arch). Each arm checks for the login shell, sudo and the sudoers.d include,
  creates the account (`useradd --create-home --shell /bin/bash`, Alpine `adduser -D -s
  /bin/sh`), reads the password from stdin and sets it with `chpasswd`, then writes the
  sudoers line `certlease-breakglass ALL=(ALL) ALL` to a temporary file, checks it with
  `visudo -cf`, sets 0440 and moves it into place.
- test/distro/breakglass_test.go (new, tag `e2edistro`): TestDistroBreakglass, as root with the
  distribution's own sshd and the agent's real drop-in. The genesis bundle carries a key from
  internal/breakglass, the test runs the script and the agent applies with its default
  account. It asserts:
  - the apply passes with nothing withheld, and `sshd -T -C user=certlease-breakglass` shows
    the three break-glass paths and the three Q3 lines;
  - the break-glass certificate logs in, sshd logs its kbg1 key ID, `sudo -n true` fails in
    the session and `sudo -S true` with the password succeeds;
  - the certificate is refused as root and as the managed account, with `breakglass` in that
    account's principals file meanwhile;
  - a certificate under the break-glass profile for `breakglass`, signed by the user CA, is
    refused for the account; a user-CA certificate logs in as the managed account (the
    control);
  - with the main KRL corrupted the break-glass login works and a user-CA certificate is
    refused (the control);
  - a password, keyboard-interactive and a plain key in the account's authorized_keys are
    refused; the same key logs in as the managed account (owner decision Q3);
  - check reports `usable`, `breakglass_account_locked` after `passwd -l`, and `usable` after
    `passwd -u` (T-03-91).

  It records `FACT breakglass image=<image> sshd=<version> usepam=... authenticationmethods=...
  authorizedkeysfile=... authorizedkeyscommand=...` per image.
- test/distro/run-in.sh: each family also installs sudo, and the rhel family `passwd`.
- .github/workflows/e2e-distro.yml: the test step keeps its output in a file (`set -o
  pipefail`, `tee`), and a new step fails unless it holds `--- PASS: TestDistroBreakglass (`.
- docs/runbooks/host-setup.md: a section "The break-glass account" between "Manual recovery"
  and "Removing a host". It covers why the account exists, what it must be, creating it per
  family (the same four blocks as the script), another account name, and each check code with
  its fix. It says what the CI run covers and what stays UNVERIFIED.
- cmd/certlease/breakglassaccount_runbook_test.go (new): TestBreakglassAccountRunbook, 12
  subtests. They check the section's place, that the four command blocks equal the script's
  arms, every code in `heartbeat.BreakglassProblems` and every check line in
  `heartbeat.BreakglassText`, the block's lines, the account rules, the password on stdin, the
  sudo install, the other-name advice, the CI labels, no address but loopback, and that the
  tests it cites exist.

**Verify.** The plan's B10 verify exited 0 on 50dc0d6: go vet with `-tags e2edistro`,
TestBreakglassAccountRunbook with `-race` (12 subtests), `bash -n` on both scripts, and the
workflow grep. The static distro test binary (`CGO_ENABLED=0`, `-tags e2edistro`) also built
on test/distro as committed in 68d370d. A sanity mutant of the runbook
(Alpine's `/bin/sh` written as `/bin/ash` in the doc's block) failed `commands_match_ci` and
was restored. TestDistroBreakglass itself runs only in CI, in the seven e2e-distro jobs.

**CI, first push (a486f33).** All seven e2e-distro jobs failed in TestDistroBreakglass alone,
at breakglass_test.go:304: `cert: invalid key ID: the kbg1 issuance time X is not the
request's X-60`. The test backdated the user-CA certificate's `Now` by a minute but not its
kbg1 time, which cert.Build requires to be `Now`. Every step before that line passed on all
seven: the account script, the apply, the `sshd -T -C` lines, the login with its kbg1 ID in
sshd's log, both sudo checks, and the refusals as root and as the managed account. The fix,
49ec26d, changes only the test (both times from one backdated `now`), after gofmt, vet, lint
and the static build with `-tags e2edistro`.

**CI, 49ec26d.** All seven jobs passed, each with `--- PASS: TestDistroBreakglass (` and no
FAIL. Alpine's SKIP of `TestDistroProbe/usepam_no` was there before this slice. The FACT
lines read `authenticationmethods="publickey" authorizedkeysfile="none"
authorizedkeyscommand="none"` on every image, and `usepam="yes"` everywhere but Alpine
(`""`, an sshd without PAM):

| Image | OpenSSH | Job (30-minute timeout) |
|---|---|---|
| debian:12 | OpenSSH_9.2 | 4 min 23 s |
| debian:13 | OpenSSH_10.0p2 | 6 min 22 s |
| ubuntu:24.04 | OpenSSH_9.6p1 | 4 min 20 s |
| ubuntu:26.04 | OpenSSH_10.2p1 | 6 min 27 s |
| almalinux:9 | OpenSSH_9.9p1 | 6 min 29 s |
| alpine | OpenSSH_10.3p1 | 5 min 48 s |
| archlinux | OpenSSH_10.6p1 | 7 min 15 s |

No job came near 25 minutes, and no image needed a PAM setting for the login.

**Deviations.**
1. The test embeds breakglass-account.sh (`//go:embed`) and writes it to a temporary
   directory, instead of a copy by run.sh, which is not on the plan's file list.
2. run-in.sh also installs `passwd` on the rhel family, for `passwd -l` and `-u`. Its comment
   says the image lacks it; that is UNVERIFIED, since no local run had docker. On an image that
   has it the install does nothing.
3. The test runs `sudo -S true` without `-p ''`, so that it holds for sudo builds that treat an
   empty prompt differently.
4. The runbook section sits after "Manual recovery", not beside "The probe account", because
   TestProbeAccountRunbook requires the probe section to end where "Manual recovery" starts.
5. The user-CA certificate under the break-glass profile is built with `cert.Build`, the only
   allowed signing site, not with `SignCert` (forbidigo).

**UNVERIFIED** (named in the runbook section too): PAM faillock on the account, SSSD or LDAP
and `AllowGroups`, the service managers, and every host outside CI until the drill in 03-16.
The script and the runbook name no PAM setting, since no image needed one.

**Hand-offs to B11.**
- break-glass.md points to host-setup.md's "The break-glass account" for the host side, and
  names PAM faillock as UNVERIFIED.
- REQUIREMENTS marks BREAK-01 complete once this pull request's e2e-keyrotation and
  e2e-distro checks have passed (the e2e-keyrotation job since the move below; the main e2e
  lane before it).
- Still in the backlog (B7): sudoers is not read by the account check.

## P10 (#189): review fix round (orchestrator decision 2026-12-24)

One reviewer read 49ec26d and found no high and three mediums. All three are fixed, with no
product code and the same file list.

1. **The account blocks fail closed outside CI** (ef3038f: host-setup.md,
   breakglass-account.sh, TestBreakglassAccountRunbook).
   - The guards stopped anything only under the script's `set -eu`, which a block pasted into
     a root shell lacks. Pasted that way, a sudoers file visudo refused still landed, an empty
     password went to chpasswd, and `read` could take the next pasted line.
   - Chosen design: the runbook says to save the block as `breakglass-account.sh` and run
     `sh -eu breakglass-account.sh` as root, and says not to paste it. Every step that can
     fail ends in `|| exit 1`, and the sudoers file moves in only through
     `visudo -cf ... && chmod 0440 ... && mv ... || exit 1`. The password is read, and an empty
     one refused, before the account is created.
   - On a terminal the block prompts with echo off (`if [ -t 0 ]; then ... stty -echo; fi`,
     and `stty echo` after `IFS= read -r password || :`), so piped stdin in CI is unchanged.
     The terminal path is labelled UNVERIFIED in the runbook.
   - The arms and the blocks are still equal line for line. TestBreakglassAccountRunbook gains
     `invocation` (the fenced `sh -eu breakglass-account.sh` and the do-not-paste sentence)
     and `fail_closed` (every line's `|| exit 1`, the visudo chain, the empty-password stop).
     Two sanity mutants of the doc, restored by `cmp`, each failed its subtest: the
     invocation without `-eu`, and one visudo line without `|| exit 1` in the doc and the
     script.
   - The read lines were run from a pipe under dash and bash: a line, and a last line
     without a newline, were read; empty input and a blank line exited 1 under `-eu`, and
     empty input also exited 1 without it.
   - The fix for `breakglass_account_locked` now says what to do when `passwd -u` refuses (a
     bare `!` or `!!` field): set the password with the block's `chpasswd` line.
2. **`removed_key_refused` can fail** (11c925f, test/e2e). Host A's runner had no main
   principals file, so any certificate was refused once the block was gone. The reviewer
   appended the FIDO key to A's main CA list before that login, and all 22 leaves still
   passed.
   - Before the login after the removal, the runner now gets a main principals file that
     lists `breakglass`. A user-CA certificate that carries `breakglass` logs in through it
     (the control), so the refusal of the removed key comes from the CA lists alone.
   - `main_ca_list_never_lists_breakglass` reads both main CA lists after the first applies,
     after the replacement and after the removal, for the v2 and the FIDO key.
   - `block_files_are_the_agents` also checks that the break-glass KRL is zero bytes.
   - The reviewer's mutant, rerun on 9.5p1 (`-timeout 12m`, test-only, the file restored from
     a copy, sha256 `7550e594ce74e437b2261631f8c29899b46bbf62a5499b5a549cd5f867bda2d1` before
     and after): the FIDO key's line appended to A's main CA list after the removal's CA
     snapshot, before the login. Killed by `removed_key_refused` (breakglass_test.go:1452 with
     the mutant line in place: "the removed key's certificate, with breakglass in the runner's
     main principals file: accepted, want refused").
   - Mutants 1 and 2 above were not rerun.
3. **The Q3 password refusal has a control** (808689d, test/distro). Several images' packaged
   globals already set `KbdInteractiveAuthentication no`, so the refusal could pass without
   Q3.
   - The test's sshd_config now starts with `PasswordAuthentication yes` and
     `KbdInteractiveAuthentication yes`, ahead of every packaged line (sshd takes the first
     value), so `sshd -T -C user=deploy` reports both as yes on every image. That an image's
     sshd then also answers each method is not shown by it: on Alpine, an sshd without PAM,
     keyboard-interactive failed the control (see the next section). What the run after the
     next section's push must show is listed there.
   - The FACT line adds `passwordauthentication` and `kbdinteractiveauthentication` from
     `sshd -T -C user=deploy`. A second line, `FACT breakglass Q3`, records the methods
     x/crypto/ssh tried, and the client tries only the methods sshd offers.
   - The step now asserts that the break-glass account was refused with neither method
     tried, and that the managed account was offered at least one (the control).
   - What CI shows per image is not in this record.

Local runs on this round's commits:
- The plan's B9 verify exited 0 on 11c925f: 9.5p1 TestBreakglassSSHDFacts 6.38 s,
  TestBreakglassMatch 40.69 s, package 52.797 s; 10.5p1 4.62 s, 39.82 s, 48.620 s; 22 passing
  leaves per build.
- The B10 verify exited 0 on ef3038f, and TestBreakglassAccountRunbook passed its 14
  subtests with `-race`. `go test -race -count=1 -timeout 15m ./cmd/certlease/` passed in
  370.5 s on ef3038f.
- gofmt and vet with `-tags e2e` and `-tags e2edistro` were clean. golangci-lint for linux,
  windows and darwin over ./cmd/certlease/, ./test/e2e/... and ./test/distro/... reported 0
  issues, and so did `--build-tags e2edistro` over test/distro. With `--build-tags e2e` it
  reports nothing in breakglass_test.go.

## P10 (#189): CI on the review fix round, and the move to the e2e-keyrotation job (owner decision 2026-12-24)

**CI on 3622829.**
- Main e2e lane, 9.5p1: the job took 15 min 6 s, 6 s over the plan's 15-minute stop line
  (the e2e package 850.4 s, the suite step 14 min 44 s; TestBreakglassSSHDFacts 6.27 s,
  TestBreakglassMatch 37.61 s). 10.5p1: 14 min 3 s (package 802.8 s; 3.96 s and 36.26 s).
  The two break-glass tests take 40 to 44 s per build. The package took between 803 and
  850 s over this pull request's six runs, both builds counted.
- e2e-keyrotation: 3 min 3 s (9.5p1) and 3 min 1 s (10.5p1).
- e2e-distro: six images passed. Alpine failed in TestDistroBreakglass at
  breakglass_test.go:378, the Q3 control: `login: ssh: handshake failed: ssh: unexpected
  message type 51 (expected 60)`. The one attempt with a password and keyboard-interactive
  for `deploy` ended in that error, not in a refusal, so the control saw no method tried.
  The steps after it on Alpine passed.

The Q3 readings on 3622829 (one attempt with both methods; `sshd -T -C user=deploy` gave
`passwordauthentication="yes" kbdinteractiveauthentication="yes"` on every image):

| Image | OpenSSH | Tried for certlease-breakglass | Tried for deploy | Job |
|---|---|---|---|---|
| debian:12 | OpenSSH_9.2 | none | none password keyboard-interactive | pass, 4 min 20 s |
| debian:13 | OpenSSH_10.0p2 | none | none password keyboard-interactive | pass, 6 min 34 s |
| ubuntu:24.04 | OpenSSH_9.6p1 | none | none password keyboard-interactive | pass, 4 min 33 s |
| ubuntu:26.04 | OpenSSH_10.2p1 | none | none password keyboard-interactive | pass, 6 min 37 s |
| almalinux:9 | OpenSSH_9.9p1 | none | none password keyboard-interactive | pass, 6 min 40 s |
| archlinux | OpenSSH_10.6p1 | none | none password keyboard-interactive | pass, 6 min 40 s |
| alpine | OpenSSH_10.3p1 | none | nothing (the error above) | fail, 5 min 49 s |

**The fix, 32f5ff7** (test/distro only). Each method is tried alone, for both accounts. The
step asserts that the break-glass account was refused with only `none` tried, once with a
password and once with keyboard-interactive, and that `deploy` was refused after the
password was tried (the control). The `FACT breakglass Q3` line records all four outcomes;
keyboard-interactive for `deploy` is recorded, not asserted. gofmt, vet and golangci-lint with
`-tags e2edistro` were clean, and the static test binary built. TestDistroBreakglass runs only
in CI.

**What the run on this push must show**, to be recorded after it: `--- PASS:
TestDistroBreakglass (` in all seven e2e-distro jobs; on every image, both break-glass
attempts refused after `[none]` and the `deploy` password attempt refused after a list that
holds `password`. Q3 on Alpine is only what that run shows; this record has no Alpine reading
of 32f5ff7.

**Owner decision and the move (ee83a13).** After the 15 min 6 s, the owner chose on
2026-12-24 to move the break-glass e2e tests out of the main e2e lane into the existing
e2e-keyrotation job: no new job, no new required check, job names unchanged.
- test/e2e/breakglass_test.go takes the build tag `e2e && e2ebreakglass`, as
  key_rotation_test.go has `e2e && e2ekeyrotation`. No other file in test/e2e uses a name it
  defines (each checked by name), so the main lane's suite compiles without it.
- e2e.yml: the main lane's break-glass PASS step is gone, since its loop would be empty. The
  e2e-keyrotation job runs `-tags "e2e e2ekeyrotation e2ebreakglass"` with
  TestBreakglassSSHDFacts and TestBreakglassMatch in its `-run` pattern and in its PASS loop,
  so both must pass on both builds. Its 30-minute timeout is unchanged.
- host-setup.md names the e2e-keyrotation job as where TestBreakglassMatch runs.

**Deviation, by owner decision.** The plan's CI text (B1, B9, the must_haves link and the
success line) says the break-glass tests run in the main e2e lane and that it requires their
PASS lines. Since ee83a13 B1's and B9's tests run in the e2e-keyrotation job, whose PASS loop
requires them; the plan's "main e2e lane" wording no longer matches. B1's section above
describes the step as P1 added it.

**Backlog.**
- The main e2e lane stays near its line: without the break-glass tests its package is about
  760 to 810 s by this pull request's readings, and its jobs about 14 min. Splitting it is
  backlog.
- CONTRIBUTING.md's e2e-keyrotation row names only TestEmergencyCARotation and the tags
  `e2e e2ekeyrotation`. The file is not on this slice's list, so the row is left for a later
  change.

**Local runs on ee83a13.**
- gofmt clean. go vet clean with `-tags "e2e e2ebreakglass"`, with plain `-tags e2e` and with
  `-tags "e2e e2ekeyrotation e2ebreakglass"`; `go test -tags e2e -list .` on test/e2e lists
  no break-glass test.
- The plan's B9 verify with the new tags and deviation 1's prefix exited 0:
  `go vet -tags "e2e e2ebreakglass" ./test/e2e/ && for v in 9.5p1 10.5p1; do
  CERTLEASE_OPENSSH_PREFIX="$HOME/.cache/keyroster/openssh-$v" go test -tags "e2e e2ebreakglass"
  -run "^(TestBreakglassSSHDFacts|TestBreakglassMatch)$" -count=1 -timeout 15m -v ./test/e2e/...
  || exit 1; done && grep -q 'TestBreakglassMatch' .github/workflows/e2e.yml`. 9.5p1:
  TestBreakglassSSHDFacts 6.95 s, TestBreakglassMatch 41.40 s, package 53.214 s; 10.5p1:
  4.61 s, 39.71 s, 48.851 s; no FAIL or SKIP.
- The same two tests with `-race -tags "e2e e2ebreakglass"`: 6.78 s and 40.22 s on 9.5p1,
  4.58 s and 39.49 s on 10.5p1. `go test -race -count=1 -timeout 15m ./cmd/certlease/` passed
  in 333.9 s.
- golangci-lint for linux, windows and darwin over ./cmd/certlease/, ./test/e2e/... and
  ./test/distro/...: 0 issues each. With `--build-tags e2e,e2ebreakglass` and with
  `--build-tags e2e` it reports the same 18 linux issues in other e2e files, none in
  breakglass_test.go.

## P10 (#189): verification before the push (B9 and B10)

- Race runs (`go test -race -count=1 -timeout 15m`): ./cmd/certlease/ passed in 358.4 s, and
  TestBreakglassAccountRunbook, TestProbeAccountRunbook and TestHostTrustRunbooks again after
  the last runbook edit (6.1 s). TestBreakglassSSHDFacts and TestBreakglassMatch passed with
  `-race -tags e2e` on 50dc0d6: 6.38 s and 46.69 s on 9.5p1, 4.64 s and 46.86 s on 10.5p1.
  test/distro runs only in the e2e-distro containers.
- golangci-lint v2.14.0 for GOOS=linux, windows and darwin over ./cmd/certlease/: 0 issues
  each. As CI runs it (no build tags) it compiles no file in test/e2e or test/distro. With
  `--build-tags e2edistro` it reports 0 issues in test/distro for linux, and with
  `--build-tags e2e` nothing in breakglass_test.go (the 18 linux issues in other e2e files
  predate this slice). With the tags, windows and darwin fail to typecheck those packages
  before this slice too.

**Staged diffs.** Every staged file was read in full with `git diff --cached`, one file per call,
after its last edit and before each commit:
- breakglass_test.go and e2e.yml for 9b9e3c8;
- breakglass-account.sh, breakglass_test.go, run-in.sh and e2e-distro.yml for 68d370d;
- host-setup.md and breakglassaccount_runbook_test.go for 50dc0d6;
- 03-14-SUMMARY.md, ROADMAP.md and STATE.md for a486f33;
- breakglass_test.go (test/distro) for 49ec26d and 808689d, and breakglass_test.go
  (test/e2e) for 11c925f;
- host-setup.md, breakglass-account.sh and breakglassaccount_runbook_test.go for ef3038f;
- 03-14-SUMMARY.md for the review fix round's record;
- breakglass_test.go (test/distro) for 32f5ff7;
- breakglass_test.go (test/e2e), e2e.yml and host-setup.md for ee83a13;
- 03-14-SUMMARY.md for the record of the move.

The staged scan exited 0 before every commit.

**Changed lines** against 9c477da, without `.planning`: 8 files, 1747 insertions and 15
deletions after the move (1718 and 7 after the review fix round, 1595 and 7 before the distro
fix). The eight new deletions are the main lane's break-glass PASS step (six lines, which P1
added) and the e2e-keyrotation job's two changed lines.

## B11: the break-glass runbook and completion (P11)

Base: `9e29daa59ed49a053dc8723aef35d274c159728c` (main after #189). Branch `p03/14-p11-docs`.
Light slice: docs and pins only, in three commits and a record, then a correction of the storage rule and its record. No production Go code
changes; the one Go file outside the tests is a package comment.

**What changed.**
- docs/runbooks/break-glass.md (new), the operator's procedure from start to end:
  - how it works, and what CI runs (TestBreakglassSSHDFacts, TestBreakglassMatch,
    TestDistroBreakglass, TestCeremonyGolden, TestRootCeremonyPolicyChecks);
  - before the first break-glass bundle: every signer, server, agent with its fetcher and
    CLI on a build that contains 9e29daa, upgraded signer and server first, then agents with
    their fetchers, then CLIs, and how to check each component's build (below);
  - creating the key: `certlease breakglass init` (software custody, age-encrypted file and
    `breakglass.pub`), or a FIDO (`ed25519-sk`) or PIV key used through ssh-agent, with the
    custody each takes;
  - storing it: the key file and its passphrase offline, never on a networked machine or
    in a repository; the account's sudo password stored only offline with the kit, typed
    only on the host (at the account's creation and into `sudo`), and never stored on a
    networked machine or in a repository (T-03-522);
  - adding, replacing and removing the key, each a successor-signing section: `root sign`
    with `--breakglass-key` or `--breakglass-remove`, 03-14b's checklist with the
    break-glass change line and the summary's key line verbatim from B8's goldens, the
    transcript row, `trust verify --prev` and the install;
  - the host side: host-setup.md's "The break-glass account", the agent's
    `--breakglass-account`, and the check line and host status note to read;
  - using it: an operator key, `certlease breakglass sign` with `--key` or `--agent-key`,
    its printed fields and its refusal codes, `ssh` with the certificate, then `sudo`;
  - the paper log: who, when, which host, key ID, serial, and the CA fingerprint from sshd's
    `Accepted publickey` line;
  - limits: a leaked key is stopped only by a root ceremony (the signer refuses to revoke it,
    `key_is_ca_of_this_installation`); removing the agent's state directory removes
    break-glass (T-03-88's residual); no online record in Phase 3 (BREAK-02, Phase 5);
    sudoers is not read (B7's backlog); one principal for every host; and the UNVERIFIED
    list below.
- docs/runbooks/root-ceremony.md: genesis step 4 compares the break-glass line with the
  fingerprint on paper; the rotation and policy-change step 3 checklists gain "The
  break-glass line" (`Break-glass key change: unchanged`, the summary's key line as at the
  previous ceremony).
- docs/runbooks/ceremony-transcript-template.md: the break-glass key row (the fingerprint
  on paper, the change line and the summary's key line, compared by a second person).
- cmd/certlease/runbook_test.go: seven `successorSigningSections` entries and seven
  `policyCheckPrefixes` (below).
- docs/cli-reference.md: `breakglass init` and `breakglass sign` (both key kinds,
  `--agent-key`, every flag as `-h` prints it); root sign's `--breakglass-key` and
  `--breakglass-remove`; trust verify's break-glass lines; host status's note and alert;
  the agent's `--breakglass-account` on run, apply, preflight and check, and the preflight
  and check line.
- docs/format-registry.md: break-glass in the intro, and `certlease-breakglass` among the
  reserved names (`account_reserved`, `breakglass_account_mapped`).
- docs/security/custody.md: "Break-glass key (03-14)", the custody rule, the software
  banners, `breakglass_custody_mismatch`, and the key never online.
- ADR 0013's "Built today" now says the break-glass CA is built; ADR 0009's break-glass
  clause says what the agent renders. The rest of ADR 0009's sentence (the log-key and
  ops-key rotations "still open") is not this slice's and is unchanged, although both
  rotations exist since 03-13b and 03-13c.
- CONTRIBUTING.md's two e2e-keyrotation rows: the five tests and the tags
  `e2e e2ekeyrotation e2ebreakglass` (P10's backlog item).
- internal/agent/heartbeat/heartbeat.go: the package comment no longer reads
  "03-14 adds"; it says that breakglass follows probe_detail's rule.

**Version check, per component**, as the runbook gives it. `certlease version` and
`certlease-signer version` print the module version, the revision and its time
(cmd/certlease/version.go, cmd/certlease-signer/commands.go); `certlease-agent version`
prints the module version and the revision (cmd/certlease-agent/commands.go); host status's
AGENT column is the heartbeat's `agent_version` with no revision
(internal/agent/apply/status.go). certlease-server and certlease-agent-fetch have no
version command and report no version: the runbook says so and has the operator compare
`sha256sum` with the recorded `SHA256SUMS` (signer-install.md). The revision is tested with
`git merge-base --is-ancestor 9e29daa <revision>`. No test runs the check (UNVERIFIED).

**Pins.** `successorSigningSections` gains `genesis_step_4_breakglass`,
`rotation_step_3_breakglass`, `change_the_policy_breakglass_item`,
`transcript_template_breakglass`, `breakglass_add_sign`, `breakglass_replace_sign` and
`breakglass_remove_sign` (the last three with 03-14b's checks through `caChecks`).
`policyCheckPrefixes` gains the four `Break-glass key change:` forms, `Break-glass key:
none`, `Break-glass key: SHA256:` and the software warning, so each must be quoted by a
pinned section and by a golden. Each pin was checked by deleting its text locally, running
TestRootCeremonyPolicyChecks, and restoring the file (sha256 equal before and after; never
committed):
- the genesis paragraph: `--- FAIL: TestRootCeremonyPolicyChecks/genesis_step_4_breakglass`,
  missing `Break-glass key: none`;
- the rotation bullet: `rotation_step_3_breakglass`, missing
  `Break-glass key change: unchanged`;
- the policy bullet: `change_the_policy_breakglass_item`, marker
  `- **The break-glass line.**` occurs 0 times, want 1;
- the transcript row: `transcript_template_breakglass`, missing
  `` Break-glass key: the fingerprint `breakglass init` printed ``;
- the add, replace and remove sections' change lines: `breakglass_add_sign`,
  `breakglass_replace_sign` and `breakglass_remove_sign` each missing its line, and
  `output_prefixes`: no section quotes `Break-glass key change: ADDED SHA256:`,
  `... CHANGED SHA256:` or `... REMOVED SHA256:`;
- both root-ceremony bullets: `output_prefixes`: no section quotes
  `Break-glass key change: unchanged`;
- the warning line: `breakglass_add_sign` missing it, and `output_prefixes`: no section
  quotes `WARNING: SOFTWARE BREAK-GLASS KEY - this key is not hardware-protected; keep it on
  offline media`.

The first run of the policy bullet's entry failed on the test's own setup (no end line after
the marker, since the bullet is the window's last); the entry runs to the end of step 3.

**Hand-offs**, where they are newer than the plan's B11 text:
- e2e-keyrotation (owner decision 2026-12-24): the runbook and CONTRIBUTING.md name that job
  for TestBreakglassSSHDFacts and TestBreakglassMatch, not the main e2e lane.
- B6b: preflight and check take `--breakglass-account` too, and the block has three login
  lines (`AuthenticationMethods publickey`, `AuthorizedKeysFile none`,
  `AuthorizedKeysCommand none`).
- B7: the texts are `break-glass: -`, `break-glass: usable, account <a>` and
  `break-glass: configured: NOT USABLE (<codes>), account <a>`; host status prints
  `<host>: break-glass: <text>` and the alert `break-glass: not usable`.
- B5 and B8: `root sign` has no account flag (the account is the agent's, owner decision Q1);
  the summary and change lines are B8's goldens.
- The brief: the paper log carries the CA fingerprint as well as the plan's five fields; the
  upgrade order is signer and server, then agents with their fetchers, then CLIs, a finer
  form of the plan's "servers before agents".

**Deviations.** Two files outside the plan's list, both named by the brief: CONTRIBUTING.md
(its e2e-keyrotation rows only) and heartbeat.go (its comment only).

**What stays open.**
- The real-host drill (03-16): break-glass on real hosts with the server down, a real
  offline machine, and real FIDO and PIV keys.
- UNVERIFIED in the runbook: PAM faillock and other lockout modules on the account; sudo
  through LDAP, SSSD or PAM sudo modules; sshd under an enforcing SELinux policy; OpenSSH
  versions outside CI; the version check on a real installation; where each real host keeps
  sshd's log; the removal of a state directory (not run by a test); every step on a real
  host and offline machine.
- Backlog: sudoers is not read (B7); the main e2e lane's length (P10).

**Verify.** The plan's B11 verify, run as written, exited 0:
`go test -race -count=1 -timeout 15m ./cmd/certlease/` passed in 466.2 s, and no doc,
comment or test under internal, cmd or docs matches the four patterns. TestBreakglassAccountRunbook
runs in that package. `go vet ./internal/agent/heartbeat/` was clean and gofmt listed nothing.
Race runs: ./internal/agent/heartbeat/ (1.1 s), ./internal/tlog/ (TestFormatRegistry, 4.3 s),
./internal/custodytext/ (custody.md, 1.0 s), ./internal/cert/ (9.7 s) and ./internal/wire/
(9.8 s), the last two because they walk the module's Go files, passed. ./internal/agent/apply/
(host-setup.md, unchanged) timed out at 15 min on its first run, which ran beside the
./cmd/certlease/ run (in TestSpoolWindow, not a break-glass test), and passed alone in 760.2 s
on its one rerun. golangci-lint v2.14.0 for GOOS=linux, windows and darwin over ./cmd/certlease/ and
./internal/agent/heartbeat/: 0 issues each.

**Staged diffs.** Every staged file was read in full with `git diff --cached`, one file per call,
after its last edit and before each commit:
- break-glass.md, root-ceremony.md, ceremony-transcript-template.md and runbook_test.go for
  7677900;
- cli-reference.md, format-registry.md and custody.md for 1891fee;
- CONTRIBUTING.md, heartbeat.go, ADR 0013 and ADR 0009 for b82bb78;
- 03-14-SUMMARY.md, ROADMAP.md, STATE.md and REQUIREMENTS.md for ffdd81d;
- break-glass.md for the storage rule's correction, and 03-14-SUMMARY.md for its record.

The staged scan exited 0 before every commit.

**The storage rule's correction.** The first text said the sudo password never touches a
networked machine. It does: it is typed on the host when the account is created and into
`sudo` in a break-glass session, and TestDistroBreakglass sends it over the ssh session.
"Store it offline" now says that the key and its passphrase never touch a networked machine,
and that the sudo password is stored only offline with the kit, typed only on the host, and
never stored on a networked machine or in the repository. No procedure step was added.

**Changed lines** against 9e29daa, without `.planning`: 11 files, 629 insertions and 19
deletions.

## Completion of 03-14

**CI on #189's merged head (21329db), recorded here** because P10's record ends before it:
all 33 checks passed. e2e-keyrotation printed `--- PASS:` for TestBreakglassSSHDFacts (6.00 s
and 3.97 s), TestBreakglassMatch (39.10 s and 37.72 s), TestEmergencyCARotation,
TestLogKeyRotation and TestOpsKeyRotation on 9.5p1 and 10.5p1. All seven e2e-distro jobs
printed `--- PASS: TestDistroBreakglass (`. On Alpine the Q3 line read: a password and
keyboard-interactive for certlease-breakglass refused after `[none]`, for deploy a password
refused after `[none password]`, and keyboard-interactive for deploy ended in `ssh: unexpected
message type 51 (expected 60)`, which the step records and does not assert.

**The must_haves truths, and where each is proven.** "build-test" is CI's unit-test job.
1. Planned out on 2026-12-19 against 4599195, with D-13, BREAK-01, the intersection rule
   and the swap timing unchanged: the plan itself; B6a's intersection tests
   (TestIntermediate, TestRollbackBreakglass) and B9 keep the swap timing (build-test,
   e2e-keyrotation).
2. With the server and signer down, a break-glass certificate logs in to the emergency
   account on both builds and the seven images, and is refused for every other account; a
   user-CA certificate is refused for the account: TestBreakglassMatch (configurations A and
   B) and TestBreakglassSSHDFacts in e2e-keyrotation (9.5p1, 10.5p1), TestDistroBreakglass in
   all seven e2e-distro jobs.
3. A corrupt or missing main KRL or a bad main CA line does not lock the account out, and
   the main CA list never holds the break-glass CA: TestBreakglassSSHDFacts and
   TestBreakglassMatch (e2e-keyrotation), TestDistroBreakglass (e2e-distro), and
   TestRenderBreakglass (build-test).
4. Only a root-signed bundle adds, replaces or removes the CA; one account, never uid 0, the
   probe account or a directory-granted one, certificate only; the key equals no other key
   and the signer refuses a bundle that says otherwise: TestBundleBreakglass,
   TestBuildSuccessorBreakglass and TestBreakglassAdminKeys (internal/trust),
   TestInstallBundleBreakglass, TestPolicyAdminsBreakglass, TestDirectoryReservedBreakglass and
   TestBreakglassHistory (internal/signer), TestInstallationKeysBreakglass (internal/krl),
   TestVerifyBreakglass (internal/audit), TestDropInBreakglass and TestApplyBreakglass with
   the account guard (internal/agent/apply), TestRootSignBreakglass (cmd/certlease), all in
   build-test; the Q3 lines in TestBreakglassMatch (e2e-keyrotation) and
   TestDistroBreakglass (e2e-distro).
5. The files change only through the two-step swap with the intersection rule, a widening
   waits LoginGraceTime plus 30 s, and no crash point leaves the drop-in naming a missing
   file: TestApplyBreakglass, TestIntermediate and TestRollbackBreakglass (build-test);
   the replacement's intermediate and wait in TestBreakglassMatch (e2e-keyrotation).
6. The agent reports configured or usable and omits the report without a CA, and host
   status shows each and `-`: TestBreakglassAccount, TestHeartbeatBreakglass,
   TestBreakglassLine and TestRenderHostsStatusBreakglass (build-test); check's line in
   TestBreakglassMatch (e2e-keyrotation); the codes on the seven images in
   TestDistroBreakglass (e2e-distro).
7. breakglass sign issues a kbg1 certificate with principal breakglass, permit-pty only and
   at most 1 h, only under the bundle's key and custody, and ParseKeyID refuses kbg1:
   TestBreakglassSign and TestBreakglassInit (cmd/certlease), TestBuildBreakglass,
   TestKeyIDBreakglass, TestBreakglassProfileGuard and TestBreakglassPrincipalReserved
   (internal/cert), all in build-test; `--agent-key` with an sk key in TestBreakglassMatch
   (e2e-keyrotation).
8. The owner's decisions of 2026-12-19 hold: the agent flag and its guard
   (TestBreakglassAccountFlag, TestDropInBreakglass, build-test), FIDO keys (Bsk's tests and
   the sk-dummy legs of TestBreakglassSSHDFacts and TestBreakglassMatch), the Q3 lines
   (TestBreakglassMatch, TestDistroBreakglass), and the full process for B4 and B6b (their
   sections above).

**Deviation, by owner decision 2026-12-24.** The plan's success line and CI text place the
break-glass e2e tests in the main e2e lane. They run in the e2e-keyrotation job (P10's move,
ee83a13), whose PASS loop requires TestBreakglassSSHDFacts and TestBreakglassMatch on both
builds; the success line is met there, by the readings above.

**Threat rows.** Mitigated, each by the slices the plan names: T-03-87 (truths 2 and 3),
T-03-88 (truth 3; residual, accepted: removing the agent's state directory, in the runbook's
limits), T-03-89 (offline custody, B5, Bsk and the runbook's storage section), T-03-90
(truth 4), T-03-91 (truth 6; residual: sudoers, backlog), T-03-260 (truth 5), T-03-516
(the custody rules, B2 and Bsk), T-03-517 (truth 7), T-03-518 (truth 4, B3), T-03-519 (truth
5, B6b), T-03-520 (the Q3 lines), T-03-522 (`breakglass init` and the runbook's storage
section), T-03-524 (the account guard), T-03-525 (strict decode and the runbook's upgrade
rule and version check), T-03-SC (go.mod and go.sum unchanged in every slice). Accepted:
T-03-521 (sshd's log and the paper log; BREAK-02 in Phase 5) and T-03-523 (the heartbeat is
the host's claim; 03-16's drill).

**UNVERIFIED** at completion: break-glass on real hosts with the server down, on a real
offline machine and with real FIDO and PIV keys (03-16's drill); PAM faillock and other
lockout modules; sudo through LDAP, SSSD or PAM modules; enforcing SELinux; OpenSSH versions
outside CI; the runbook's version check on a real installation.

BREAK-01 is complete, verified in CI; the real-host drill is in 03-16.
