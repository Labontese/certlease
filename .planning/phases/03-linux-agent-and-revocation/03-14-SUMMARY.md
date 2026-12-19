---
phase: 03-linux-agent-and-revocation
plan: 14
subsystem: agent
tags: [break-glass, sshd, match-block, e2e]
status: in-progress
requires: [03-13c]
provides: [TestBreakglassSSHDFacts in the main e2e lane with its PASS check, B1's FACT lines for both OpenSSH builds]
affects: [03-15, 03-16]
requirements-completed: []
actuals:
  tasks: 1         # B1 of 12
  commits: 6       # this plan's own non-merge commits, git rev-list --count --no-merges HEAD ^origin/main with this record: the plan, B1's test, its record, the CI record, the fix round's test commit and this record; the merge of main into the branch and main's own commits are not counted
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

## B1: sshd facts for a break-glass Match block (P1)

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
