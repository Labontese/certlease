---
phase: 03-linux-agent-and-revocation
plan: 13r
subsystem: product rename (test and CI variables, tracking, the plan)
tags: [rename, ci, tracking]
status: in progress (slice A0 of 11)
requirements-completed: []
---

# Phase 3 Plan 13r: Rename the product to certlease

03-13r is cut into slices A0, A, B, C1 to C6, D and E. This file gets one section per slice, in the same push as the slice. Only A0 is written so far.

## A0: the test and CI variables, the plan and the ROADMAP waves

Base: origin/main 6581ac2 (the merge of the age 1.4.0 update, #132). The branch started from 874d967 and merged 6581ac2 before the final proofs; the checker, the set comparison and the line counts below use 6581ac2.

### What A0 does

- Adds `03-13r-PLAN.md`. The plan's gate block was corrected once before this slice landed (see "Deviations").
- Renames every `KEYROSTER_` variable prefix to `CERTLEASE_`, on the setting side and the reading side, in one commit: 40 files, 159 lines changed, workflows, scripts, tests, two runbooks, one security note, one ADR, CONTRIBUTING and one systemd unit. That unit, `keyroster-tailscale-cert.service`, reads `CERTLEASE_TLS_NAME` in its `ExecStart`: an operator variable, not a test one, which `server-install.md` tells the operator to write to `tailscale-cert.env`. An install that takes the new unit must write the new name there. The substitution is a plain regular expression, `KEYROSTER_` not followed by `BOT_GH_CONFIG`, applied by hand-written script and not by the checker's own apply mode, so the checker stays an independent check.
- `KEYROSTER_BOT_GH_CONFIG` stays in `scripts/gh-as-bot.sh` (2 occurrences) and `scripts/merge-gate.sh` (6), as the plan's keep list says.
- `scripts/linux.sh` now reads `CERTLEASE_WSL_DISTRO`. Nothing set the old name.
- ROADMAP lists 03-13r as wave 43 before 03-13c; 03-13c, 03-13d, 03-14, 03-15 and 03-16 move to waves 44 to 48, in their ROADMAP entries and in their own frontmatter; 03-13c's `depends_on` is `["03-13r"]`. The Phase 3 line reads 43/49 plans in 48 waves, and the progress table 43/49. STATE: `stopped_at`, `last_updated`, `total_plans` and `Plan: 43 of 49`.
- No Go source outside `_test.go` files changed, so every binary is the same as at the base (see proof 4 and 5).

### The two checkers

Both are kept outside the repository. Pinned for every later slice:

| tool | sha256 |
|---|---|
| reverse-substitution check | a0625551a9dec4c3ffc6e4e2a97d110a539d2f7303bf6023f26f36cea5653640 |
| Go residue check, binary | 67843b9d52a4346d9e74a65ce8fb860beac1abfd2507f67b6c282e1cd2d63adb |
| Go residue check, source (main.go) | 0d86f63d808aef52f4c97787452d906c9a356734b6a4308c95623865fde84df8 |

The checker was changed once after its first runs: its A0 rows were widened so that they accept the five moved ROADMAP entries and the two-line frontmatter hunk of 03-13c. The earlier hash was 78235529bfcc1f4e721d0e890e234dcc6628a2273fedfff92ce6186c18fb51a4. Every control below was run again with the new hash and gave the same result as before. Four further bad cases were run on top of this slice's branch and each was refused with "unlisted difference": a changed frontmatter line and an extra body line in 03-13c, a changed `depends_on` in 03-13d, and a changed row of another phase in ROADMAP. The Go residue check is unchanged.

R0 controls (the base then was 51e0d6b; each run reports every failing step):

| case | checked as | result |
|---|---|---|
| base against base | A0 | exit 0 |
| `r0-extra-token` (one command name renamed in one file) | A0 | exit 1, "token outside the slice" |
| `r0-kept-name` (the bot's name renamed in the merge gate script) | A0 | exit 1, "kept name count" |
| `r0-case-form` (a header changed to the upper-case form) | B | exit 1, "unlisted difference" |
| an unlisted added file, an unlisted deleted file, and one changed byte in a hex vector | A | exit 1 each, "unlisted difference" |
| the variables and the module path applied mechanically | A0 and A | exit 0 each |
| the module path with one repository URL also renamed | A | exit 1, "kept name count" |
| one variable left behind | A0 | exit 1, "residue" |

Go residue check: 2 lines on the seeded string literal and identifier, none on the seeded comment, 3125 lines on the R0 base. On this slice's HEAD it prints 3065 lines (a later base, so the two counts are not compared).

### Reverse-substitution report for this slice

The checker ran as `--step7 6581ac2 HEAD A0` with the pinned hash and exited 0. Exceptions used, and nothing else:

- ROADMAP progress lines (2 hunks, 4 changed lines);
- ROADMAP wave block, entries move between waves (5 hunks, 11 changed lines);
- 03-13c: wave and `depends_on` lines (1 hunk, 4 changed lines);
- 03-13d, 03-14, 03-15, 03-16: the wave line (1 hunk, 2 changed lines each);
- 03-13r-PLAN.md, new.

The checker cannot see whether a moved ROADMAP entry kept its text. Checked by hand: the five entry lines of 03-13c, 03-13d, 03-14, 03-15 and 03-16, sorted, are byte-equal in the base and in this slice (same sha256, 7aa7f44d...).

### Gate proofs

The gate block of the plan ran from the plan file inside Linux and exited 0, on the head before the merge and again on the merged head.

- Skip-instead-of-fail variables: with the tool hidden from PATH and the new variable set to 1, `TestOracleSSHKeygenKRL`, `TestAgentLifetime`, and the swtpm tests of `internal/keystore/tpm` and `cmd/keyroster-signer` fail with their gate's message. With only the old name set, the oracle, ssh-agent and swtpm tests skip.
- Threshold defaults: each of the four assignment lines (one in `smoke.sh` without a prefix before `THRESHOLD`, one more there with `AGENT_`, and `FETCH_` and `APPLY_` in `agent-smoke.sh`) yields the sentinel under the new name and its default under the old name.
- Set comparison: every `CERTLEASE_` name that a workflow or script sets is read somewhere. The setter list at the base, mapped to the new prefix, equals the slice's.
- The inbox ssh.exe gate (`CERTLEASE_REQUIRE_INBOX_SSH`) is UNVERIFIED as a forced failure. `TestInboxSSHOffersAgentCert` looks for ssh.exe at a fixed inbox path, not on PATH, so reducing PATH cannot hide it, and the file exists on the machine used. The set comparison still proves the name on both sides.

### Proofs on the merged head

All run on the commit before this docs commit (the code, workflows and scripts are the same in the final commit).

| proof | command and result |
|---|---|
| verify | the plan's A0 verify: no `KEYROSTER_` outside `.planning` apart from the bot variable, then the gate block, then `go test -race -count=1 -timeout 15m ./...` run in Linux: exit 0, 36 packages ok |
| 1 | `gofmt -l .` empty, `go mod verify` exit 0, and the full test run above |
| 2 | `go build` and `go vet` with CGO_ENABLED=0 for linux, windows and darwin, and the CLI for freebsd: all exit 0. Tag sets `e2e`, `e2e,e2erotation`, `e2e,e2ekeyrotation`, `e2e,e2emachine`, `e2e,e2eprobe`, `e2e,systemdsmoke`, `e2e_pkcs11`, `e2e_tpm`, `e2edistro`, `keyroster_e2e`: `go vet` and `go test -run '^$'` exit 0 for all but `e2edistro` (see "Deviations"). `go list -deps -tags piv` and `-tags piv,pivfake` exit 0. `bash -n` on both smoke scripts exit 0; every build loop word names a directory under `cmd/`. golangci-lint 2.14.0 for GOOS linux, windows and darwin: 0 issues, exit 0 each |
| 3 | the checker, above |
| 4 | every command built with `-trimpath -buildvcs=false` for linux, windows and darwin from the base tree and from HEAD: the 15 binaries are byte-identical, so their help texts are |
| 5 | `go list -deps ./cmd/...` for the three systems, default and `-tags piv`: the six lists are identical to the base's. With identical binaries the capslock result is the same; the capslock script was not run |
| 6 | no `go install`/`go get` of the module and no proxy URL outside `.planning` and `.claude`; `go.mod` and `go.sum` unchanged against the base; `tools/go.mod` only names its own module |

### Deviations and plan corrections

- The plan's gate block failed on its first run, on two lines, and was corrected before this slice landed. The threshold loop's pattern `^[A-Z_]+THRESHOLD=` missed the unprefixed `THRESHOLD=` line of `smoke.sh` (3 lines found, 4 expected); it is now `^[A-Z_]*THRESHOLD=`. The set comparison's reader pattern missed `CERTLEASE_SO_PIN` and `CERTLEASE_USER_PIN`, which `softhsm-setup.sh` sets and reads only as `env:NAME`; the reader pattern now accepts `env:`. Both would fail the same way at the base with the old prefix.
- Proof 2 for the `e2edistro` tag: `go test -run '^$' -tags e2edistro ./...` exits 1 on `test/distro`, whose `TestMain` exits unless it runs as root inside a distribution container. This is a runtime guard, not a build error; by reading it is the same at the base (not run there). The compile check used instead is `go test -c -tags e2edistro ./test/distro/`, exit 0; every other package of that run passed.
- The first full run of the verify command failed in one test, `TestStartRefusedOnLogMismatch/issuance_row_deleted` in `internal/signer` ("unavailable: clock_regression"; the log shows the clock about 60 s behind the fixture's high-water mark during a loaded run). Run alone, with -race, it passed; the full command was run again once and passed (36 packages ok), and was run once more on the merged head, and passed. The test does not touch anything this slice changes.

### What stays UNVERIFIED

- The forced failure of the inbox ssh.exe gate (above).
- The CI lanes: the pull request's own run is the first run of the changed workflows (`e2e`, `e2e-tpm`, `e2e-pkcs11`, `systemd`, `ci`) and of the distro scripts. Locally only their compile or syntax was checked, and the gate block exercised the shared variable names.
- `scripts/softhsm-setup.sh`, `scripts/swtpm-setup.sh` and `test/distro/*.sh` were renamed without a run.
- The capslock script was not run; the identical binaries stand in for it.
