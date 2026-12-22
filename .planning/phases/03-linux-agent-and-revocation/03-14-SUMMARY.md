---
phase: 03-linux-agent-and-revocation
plan: 14
subsystem: agent
tags: [break-glass, sshd, match-block, e2e]
status: in-progress
requires: [03-13c]
provides: [TestBreakglassSSHDFacts in the main e2e lane with its PASS check, B1's FACT lines for both OpenSSH builds, the bundle's optional breakglass field (B2), the break-glass key in the installation's key set and never online in the signer and audit (B3), the kbg1 key ID and the break-glass profile (B4), sk (FIDO) break-glass keys signed only under the break-glass profile and proven with sk-dummy on both OpenSSH builds (Bsk), trust.SigningIdentity and every key comparison of trust, the signer, krl and audit taking an sk key as the plain key over its point (Bsk fix round), audit's install and generation checks matching the signer's and cert.CheckSubjectKey and the probe key's checks by signing identity (Bsk review fix round), the three break-glass files in every rendered generation with their classes, intersection and rollback (B6a)]
affects: [03-15, 03-16]
requirements-completed: []
actuals:
  tasks: 6         # B1, B2, B3, B4 and B6a merged (#175, #177, #178, #176, #179); Bsk in P5, open
  commits: 22      # P1's 6, counted as P1 recorded them, P6's 7 (B6a RED, B6a GREEN, the lint fix, the first record, and the fix round's test, fix and record), and P5's 9 (Bsk RED, Bsk GREEN, the first record, the fix round's test, fix and record, and the review fix round's test, fix and record); P2's, P3's and P4's commits were squash-merged before their sections were recorded and are not counted here
plan_head_before: 459919579922c980e08297251e20115e86b1fcdd
---

# Phase 03 Plan 14: the break-glass CA Summary

The plan runs in twelve slices in eleven pull requests, merged in the order P1 to P11 (see
the plan's "Slices and order"). 03-14 stays open until B11 (P11), which completes BREAK-01.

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

## Bsk: sk (FIDO) break-glass keys, proven with sk-dummy (P5)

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
    force; audit's `keyChange`, generation-row, log-key and ops-key matches.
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
