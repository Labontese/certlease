---
phase: 03-linux-agent-and-revocation
plan: 13r
subsystem: product rename (test and CI variables, tracking, the plan, the module path, the signed and stored formats, the agent, the signer, the server, the CLI's directory and files, the bare name in code and comments, the prose docs and the living planning files, the repository URLs)
tags: [rename, ci, tracking, module-path, formats, agent, signer, server, cli, comments, docs, urls]
status: complete
requirements-completed: []
---

# Phase 3 Plan 13r: Rename the product to certlease

03-13r is cut into slices A0, A, B, C1 to C6, D and E. This file gets one section per slice, in the same push as the slice. All eleven are written; the plan is complete.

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

## A: the module path

Base: origin/main 76abf81 (A0 merged, #148). The code commit is d441b2f; every proof below ran on it, and the docs commit that carries this section changes only this file and STATE.

### What A does

- `github.com/Labontese/keyroster` becomes `github.com/Labontese/certlease` wherever it is a module or package path: the module line of `go.mod` and of `tools/go.mod` (`.../tools`), every import and every package-path string in Go files, the keys of the three capslock baselines under `test/capslock/`, and the two scripts that name packages by path (`scripts/capslock-check.sh`, `scripts/testonly-firewall.sh`). 387 files, 1,410 lines added and 1,410 removed (2,820 changed lines; the plan estimated 2,800 to 2,900). No Go identifier, string, command directory or file name changed beyond the path. `go.sum` is unchanged.
- Kept for E: the 16 repository-URL lines (`https://`, `projects/` and `uri=` forms in the README, SECURITY.md, the issue forms, five systemd unit files, and the two `Documentation=` lines that `internal/agent/apply/units.go` writes into the agent's units), and the two `repo=Labontese/keyroster` lines of the apply scripts.
- The substitution is a hand-written Perl script, `github.com/Labontese/keyroster` not preceded by `https://`, `projects/` or `uri=`, applied to the 387 files that match. The checker's own apply mode was not used, so the checker stays an independent check.
- There are no `-ldflags -X` targets in the repository, no module path in `.golangci.yml`, workflows, JSON other than the three baselines, or YAML, and no string that is built from pieces of the module path. The other `Labontese` strings are the owner's handle in CODEOWNERS, the code of conduct and CONTRIBUTING.
- gofmt reports nothing: the renamed import lines keep their sort order, because only the segment after `Labontese/` differs between neighbours.

### How the diff was read

- All 387 files, by the distinct-line method: every distinct added line and every distinct removed line of the staged diff with its count. There are 86 distinct lines each way (imports with and without aliases or `_`, the capslock keys, four path strings in code and two scripts, and the two module lines). The two lists are equal once `certlease` is mapped back to `keyroster`, and the lists read from the staged diff are byte-equal to the ones read before staging.
- File by file: the staged blob of each of the 387 files, with the module path mapped back, has the same SHA-256 as the base's blob (387 of 387; none differs).
- The seven files that are not Go (`go.mod`, `tools/go.mod`, the three baselines, the two scripts) were read as one diff per call. No file has a carriage return.

### The checker

Tool: the reverse-substitution check, now sha256 8b870516f1cca70513a99894019238aeb17cb8ee3a9d64c52621a15069742ddc. This hash replaces the one A0 pinned, for this slice and the later ones. The Go residue check is unchanged and is not a gate for this slice.

On the code commit the check ran with A0's hash (a0625551...): `--step7 76abf81 d441b2f A` exited 0, twice (quiet and verbose), and no exception was used. Step 7: 5 binaries built from both trees, 84 help texts, 1,974 `go list -deps` lines and 157 capslock pairs, all equal after the reverse map.

On the docs commit it then exited 1, "unlisted difference": its rule for this file allowed added lines only, while every slice also updates the `subsystem`, `tags` and `status` lines and the sentence that lists the written slices. One exception was added for exactly those four lines (at most 8 changed lines). Because the tool changed, every R0 control ran again and the result table is identical to A0's. Two more bad cases on top of this branch, a changed line in A0's section and a changed `plan:` line in the frontmatter, are each refused with "unlisted difference". With the new hash the slice passes with `--step7`; the exceptions used are the STATE progress lines, those lines of this file, and this section.

### Proofs on the code commit

| proof | command and result |
|---|---|
| verify | the plan's A: no old module path left (the regular expression with the three lookbehinds finds nothing); 16 repository-URL lines; both TESTONLY entries resolve with `go list`; `scripts/testonly-firewall.sh` clean (6 GOOS and tag combinations); then a scratch command in `cmd/zzscratch` that imports `webauthntest` makes the script report `TEST-ONLY` for all 6 combinations and exit non-zero; the scratch directory is removed (`cmd/` holds the five command directories again); `scripts/capslock-check.sh` passes (signer 97 pairs, agent 37, fetcher 23, each equal to its baseline; agent EXEC leaves the module only through `internal/agent/execsite`, 2 edges); `go test -race -count=1 -timeout 15m ./...`. First run: exit 1 on one package (see "Deviations"). Second run of the whole command: exit 0, 36 packages ok |
| TESTONLY row | as in the first row: the scratch command is picked up by the script's `./cmd/...` scan, so nothing needed to move |
| 1 | `gofmt -l .` empty; `go mod verify` all modules verified; the test half is the second verify run above |
| 2 | `go build` and `go vet` with CGO_ENABLED=0 for linux, windows and darwin, and the CLI for freebsd: exit 0 each. Tag sets `e2e`, `e2e,e2erotation`, `e2e,e2ekeyrotation`, `e2e,e2emachine`, `e2e,e2eprobe`, `e2e,systemdsmoke`, `e2e_pkcs11`, `e2e_tpm`, `keyroster_e2e` (the agent's tag keeps its name until C1): `go vet` and `go test -count=1 -run '^$'` exit 0. `e2edistro`: `go vet` exit 0, `go test -c -tags e2edistro -o /dev/null ./test/distro/` exit 0, and `-run '^$'` for every other package exit 0 (as in A0, `TestMain` of `test/distro` cannot run outside a container). `go list -deps -tags piv` and `-tags piv,pivfake` exit 0. `bash -n` on both smoke scripts exit 0; every build loop word names a directory under `cmd/`. 39 checks in the driver, all ok. golangci-lint 2.14.0 for GOOS linux, windows and darwin: 0 issues, exit 0 each |
| 3 | the checker, above |
| 4 | covered by the checker's step 7: base and slice binaries print 84 help texts, and the slice's, mapped back, equal the base's. The binaries embed the module path, so they are not byte-identical to the base's (they were in A0) |
| 5 | step 7's `go list -deps` and capslock output, mapped back, equal the base's; `scripts/capslock-check.sh` ran for real (baselines changed with the path) and passes |
| 6 | no `go install` or `go get` of the module and no proxy URL outside `.planning` and `.claude`; `go.sum` unchanged against the base; `tools/go.mod` names only its own module, and it requires nothing of the main module |

### Deviations

- The first run of the verify command failed in `internal/agent/apply`: `panic: test timed out after 15m0s`, with `TestStatus` and two of its subtests running when the alarm fired. Every other package of that run passed. No other command was running in the Linux environment at the time. The package alone, with `-race` and the same 15 minute limit, passed in 570 s (`ok`, exit 0), and the whole verify command run again once passed. This package is known to take most of its 900 s limit and to fail under load from the packages that run beside it; its code is not touched by this slice apart from import lines. Both results are recorded here; no limit was raised.
- Proof 2 for the `e2edistro` tag follows A0's correction (a test binary compile instead of `-run '^$'` on `test/distro`).
- The 380 Go files were read by the distinct-line method above, not one diff per call; the carriage-return check was run once over all 387 files in one loop, not one call per file.

### What stays UNVERIFIED

- The CI lanes: this pull request's own run is the first run of this change on Windows, macOS, the OpenSSH end-to-end lanes, the distribution matrix, piv and systemd. Locally those were only compiled or syntax-checked.
- Nothing under `test/e2e` ran; the compile checks above are all there is locally.
- That nothing outside this repository reads the module path. By reading, nothing does: there is no `go install` or `go get` of it anywhere, and no release configuration.

## B: the formats

Base: origin/main fd84a17 (A merged, #149). Three code commits: 28e82ba (the tests, RED), 01f9fbe (the rename, GREEN) and f6cca62 (one line of an existing test, see "Deviations"). The proofs below ran on f6cca62 unless they name another commit, and the docs commit that carries this section changes only this file and STATE.

### What B does

- Every tag that starts with the old product name and a slash now starts with `certlease/`: the 18 versioned domain tags and SSHSIG namespaces, the checkpoint origin prefix `certlease/log/`, and the tags that only tests use. Both names have nine letters, so no length field and no layout changes.
- The other format strings: `certlease tpm key probe`, the probe account `certlease-probe` and its principal prefix with the near misses in the tests, the `denyusers` glob `certlease-*`, the `Certlease-Admin-*` and `Certlease-Custody` headers, the Windows pipe prefix `\\.\pipe\certlease-agent-`, and the example hosts `certlease.example`, `.example.org`, `.example.com` and `.localhost`, with the absence check in `cmd/keyroster/user_test.go` that belongs to one of them.
- Clean break: no verifier accepts an old tag. Each tag is one constant and only its value changed. No production code gained a branch, a list or a comment about the old name.
- `internal/trust/helpers_test.go` keeps the text of the P-256 test seed and says why, so no test key and no key fingerprint in a fixture changes.
- `docs/format-registry.md` lists the new tags and reserved names and records the owner's exception to its rule that a tag never changes. The comment on the golden rule in `cmd/keyroster/ceremony_golden_test.go` records the owner's exception for the ceremony goldens.
- The substitution is a hand-written Perl script, 434 replacements in 114 files. The checker's own apply mode was not used, so the checker stays an independent check. The slice's code is 171 files, 818 lines added and 516 removed (1,334 changed lines, 278 of them in the 51 fixtures; the plan estimated 1,550 to 1,800 plus fixtures).

### How the diff was read

- RED, f6cca62, and in GREEN `wire_test.go`, `helpers_test.go`, `ceremony_golden_test.go`, `format-registry.md` and every fixture: one diff per call. The fixtures are 21 hex vectors, two checkpoint goldens, two bundle vectors, 22 ceremony goldens and four summary goldens.
- The rest of GREEN, by the distinct-line method: every distinct added and removed line of the staged diff with its count, 363 distinct removed and 376 distinct added. Mapped back to the old name, the only lines without a partner are the hash in `wire_test.go`, its comment, the seed comment, the comment on the golden rule and the registry's paragraph. No file has a carriage return.

### RED and GREEN

`TestOldNameRefused` in five packages has 14 subtests: seven refusals, and seven twins that differ from them in the tag alone. Each test derives the old tag from the constant, so before the rename the "old" tag was the current one.

RED (28e82ba): the seven twins pass and the seven refusals fail on their own assertions.

| leaf | the failing assertion before the rename |
|---|---|
| trust `bundle_old_namespace_refused` | `oldname_test.go:81: VerifyGenesisBundle, bundle signed under keyroster/trust-bundle/v1: <nil>, want "trust: root threshold not met: bundle signed by 0 of 2 roots, need 1"`; the same for `VerifySelfSigned` and `VerifySuccessor` |
| trust `policy_old_namespace_refused` | `oldname_test.go:88: VerifyGenesisBundle, policy signed under keyroster/policy/v1: <nil>, want "trust: root threshold not met: policy signed by 0 of 2 roots, need 1"`; the same for the other two verifiers |
| trust `bundle_old_log_origin_refused` | `oldname_test.go:111: bundle with the log origin keyroster/log/7d58328f490e72a5: <nil>, want "bundle: trust: log origin does not match the log key: ..."` |
| krl `manifest_old_namespace_refused` | `oldname_test.go:29: VerifyManifest of a signature under keyroster/krl/v1 = <nil>, want ErrSignature for the namespace` |
| tlog `leaf_old_domain_refused` | `oldname_test.go:32: DecodeLeaf of a leaf under keyroster/log-leaf/v1 = {Index:7 ...}, <nil>; want ErrMalformedLeaf` |
| signer `revoke_request_old_namespace_refused` | `oldname_test.go:19: revoke: &{...}, <nil>; want the refusal evidence_wrong_namespace` |
| adminauth `admin_request_old_namespace_refused` | `oldname_test.go:53: Verify of a request signed under keyroster/admin-api/v1 = <nil>, want ErrNamespace` |

How each refusal is tied to the tag:

- Bundle and policy: the exact error text, which names the document and counts 0 signatures, from all three verifiers of root signatures. The same kind of signature counts as one signer when it is checked under its own namespace.
- Log origin: `ErrLogOrigin` with the exact text, both origins quoted.
- Manifest and admin request: the package's sentinel, `sshsig.ErrNamespace` under it, and the text that names both namespaces.
- Revoke request: the refusal code `evidence_wrong_namespace`, for a request that differs from the twin in the namespace alone, and for one whose signing bytes also start with the old tag, as an older client makes it.
- Log leaf: `DecodeLeaf` has one sentinel for every malformed leaf. The test writes the old tag over the encoded leaf's tag, so the input differs from the twin in those bytes alone, and the twin decodes.

GREEN: 14 of 14 pass.

### Mutants

Each changes one line on an exported copy of f6cca62; the file was restored and its SHA-256 compared. The six unmutated test runs pass. In every mutant the named leaf is the only subtest that fails.

| mutant | killed by, with the failing line |
|---|---|
| the bundle verifier also accepts the old namespace, in `VerifyGenesisBundle`, `VerifySelfSigned` and `VerifySuccessor` (three runs) | `bundle_old_namespace_refused`: `oldname_test.go:81: <verifier>, bundle signed under keyroster/trust-bundle/v1: <nil>, want "... signed by 0 of ..."` |
| the policy verifier likewise (three runs) | `policy_old_namespace_refused`: `oldname_test.go:88: <verifier>, policy signed under keyroster/policy/v1: <nil>, want "... signed by 0 of ..."` |
| `Bundle.Validate` accepts the old origin prefix | `bundle_old_log_origin_refused`: `oldname_test.go:111: bundle with the log origin keyroster/log/7d58328f490e72a5: <nil>, want "... want \"certlease/log/7d58328f490e72a5\""` |
| `DecodeLeaf` accepts the old domain | `leaf_old_domain_refused`: `oldname_test.go:32: DecodeLeaf of a leaf under keyroster/log-leaf/v1 = {Index:7 ...}, <nil>; want ErrMalformedLeaf` |
| `VerifyManifest` accepts the old namespace | `manifest_old_namespace_refused`: `oldname_test.go:29: VerifyManifest of a signature under keyroster/krl/v1 = <nil>, want ErrSignature for the namespace: signed under "keyroster/krl/v1", want "certlease/krl/v1"` |
| `verifyRevokeEvidence` accepts the old namespace | `revoke_request_old_namespace_refused`: `oldname_test.go:19: revoke: &{...}, <nil>; want the refusal evidence_wrong_namespace` |
| `adminauth.Verify` accepts the old namespace over the old message | `admin_request_old_namespace_refused`: `oldname_test.go:53: Verify of a request signed under keyroster/admin-api/v1 = <nil>, want ErrNamespace: signed under "keyroster/admin-api/v1", want "certlease/admin-api/v1"` |
| one row dropped from `bindTags` (`certlease/krl/v1`) | `TestSignedRequestsBindInstallation/tags`: `installation_test.go:172: unclassified tag certlease/krl/v1 (krl, internal/krl/manifest.go:15:19)` |

### Fixture evidence

Before any change, every regeneration command of the plan ran twice on the base. Two files change on every run:

- `test/vectors/checkpoint_ecdsa_p256.golden`, as the plan says: the signature is randomized.
- `internal/krl/testdata/fuzz/FuzzParseKRL/sshkeygen_bitmap`, which the plan does not name. `TestOracleReverse` with `-update` writes this fuzz seed from the output of `ssh-keygen -k`, and only bytes 24 to 27 of its 176 differ, inside the KRL's `generated_date` field. It does not hold the product name and is not part of this slice; it was restored after every run. Its own check without `-update`, `CERTLEASE_REQUIRE_ORACLE=1 go test -run '^TestOracleReverse$' ./internal/krl/`, passes.

After the rename every fixture but `issue_request_signing_v2.hex` (see "Deviations") was regenerated by its own test in the plan's order, and a second full round changed only those two files. Compared with the base, with the name mapped back, byte by byte:

| fixture | result |
|---|---|
| `bundle_genesis_v1.json`, `bundle_rotation_v1.json` | equal |
| 20 of the 21 hex vectors | same size, equal. The name stands at offset 0 (signing vectors) or 1 (leaves), and again where a leaf holds a request or the passkey's origin. The certificates in the host, machine and recovery vectors do not hold the name, so their signatures are unchanged |
| `leaf_probe_issue_v1.hex`, 969 bytes | same size; one span differs, bytes 804 to 868. Parsed, it is the 64-byte signature blob of the certificate in the leaf. The name stands in the leaf's tag, in the embedded request and in the certificate's principal `certlease-probe:web1`, which is why the signature changes. The certificate's signature verifies in both trees |
| `checkpoint_ed25519.golden` | the signature line: the key hash, which the note format computes over the origin, and the 64 signature bytes |
| `checkpoint_ecdsa_p256.golden` | the signature line: the signature alone |
| the 22 ceremony and four summary goldens | 72 lines, each with a SHA-256 of a bundle or a policy: "Successor of trust bundle", `prev`, "Bundle SHA-256", `policy sha256` and "Successor policy" |

The goldens hold 17 distinct changed hashes, 14 of bundles and three of policies with an example host. Each one is the SHA-256 of the base's document with the name, and the hashes of other documents in it, replaced.

The pinned hash in `TestIssueRequestBytesUnchanged` was computed outside the code under test. The base's code wrote the signing bytes of the test's request to a file: 133 bytes, the old tag once, at offset 0.

| input | SHA-256 |
|---|---|
| the base's bytes, `sha256sum` | 1156dfdbebdacbbbd273d9a8545ba53ec571cf8bb70749e42548c8dd535a3c20, the old constant |
| the same file through `sed 's/keyroster/certlease/g'`, `sha256sum` | ea5d606c61c722658fa92881b7c450f0aab1c13868d3410f9c4a93e83c131903, the new constant |

The body hash (d730e405...) covers no tag and is unchanged.

### Other forms of the old tags, and lines that no test reads

- The 747 tracked files outside `.planning` were searched for the old name as hex, escaped bytes, a byte slice, decimal bytes, runes, base64 (every base64 run was also decoded), a literal split by `+` or `%s`, an escape inside it, and reversed. No tag is written in any of these forms. Each pattern was first shown to match a seeded example. `internal/serverclient/client_test.go` uses the hyphenated host `key-roster.example` as a foreign host; it is another name and stays.
- `deploy/`, `.github/`, `scripts/` and the web assets hold no tag, header, probe name, pipe name or example host.
- The slice changes 27 lines in docs (apart from the registry, which `internal/tlog` pins) and in shell files. The old name was put back in all 27 at once, and then in one line at a time, on a copy, with every package's tests run without a build tag. The control run, with nothing put back, passed. Only `TestProbeAccountRunbook` notices, for nine lines: `host-setup.md` 1881, 1890, 1899, 1909 and 2055, and `test/distro/probe-account.sh` 23, 29, 35 and 42.
- No local test reads the other 18: `docs/adr/0009-signed-documents-and-pull-only-agents.md` 13; `docs/cli-reference.md` 60 and 913; `ca-rotation.md` 1240; `enroll-user.md` 116; `host-setup.md` 1863, 1866, 2002 and 2030; `revoke.md` 96, 100 and 679; `root-ceremony.md` 623 and 626; `server-install.md` 19; `docs/security/needs-hardware.md` 295; and the comments on line 13 of `probe-account.sh` and line 22 of `test/systemd/agent-smoke.sh`. They were read against the constants, not run.

### The checker

Tool: the reverse-substitution check, now sha256 b348055c62175c6095b34a67fbc8bbc78c7c9f8c0ee51bb3af813ba5d87c5b79. This hash replaces the one A recorded, for this slice and the later ones. The Go residue check is unchanged and is not a gate for this slice.

On 01f9fbe the check ran with A's hash (8b870516...): `--step7 fd84a17 01f9fbe B` reported nothing in steps 1 to 6 and exited 1 in step 7, "go list -deps differs" for the six system and tag combinations and "capslock output differs" for the three baseline targets. Step 7 mapped only the slice's output back to the old name, and since A the base's output holds the new module path too. It now maps both sides back. One exception was added, for exactly the one old line and the one new line of `internal/agent/apply/probe_test.go` that f6cca62 changes. Because the tool changed, every earlier control ran again and gave the same result. Three more bad cases against the base fd84a17, a weakened form of that assertion, a new dependency and a changed help text, are each refused.

With the new hash the slice passes with `--step7` on f6cca62, exit 0. The exceptions used are the hash lines of the goldens, the signature lines of the two checkpoint goldens, the bytes 804 to 868 of `leaf_probe_issue_v1.hex`, the hash and the comment in `wire_test.go`, the seed comment, the comment on the golden rule, the registry's paragraph, the line of `probe_test.go`, and the five new files.

Independent of the checker, `go list -deps ./cmd/...` for linux, windows and darwin, default and `-tags piv`, prints the same lists on the base and on the slice without any mapping.

### Proofs on the last code commit

| proof | command and result |
|---|---|
| verify | the plan's B, exit 0 for every part: the regeneration commands leave every committed fixture unchanged (the ECDSA golden and `sshkeygen_bitmap` restored); `TestCheckpointGolden` passes on the committed ECDSA golden; 14 clean-break subtests pass; `TestSignedRequestsBindInstallation` passes; no old format string, probe form, glob, example host or hex form of the name outside the five `oldname_test.go` files; the trust test seed is kept (2 occurrences). The test run that ends the command is in row 1 |
| walker row | the two-way comparison passes; non-test Go holds 19 distinct `certlease/` literals and `bindTags` has 19 rows; a dropped row fails the test (see "Mutants"); no `keyroster/` tag is left in non-test Go |
| 1 | `gofmt -l .` empty, `go mod verify` all modules verified, `go test -race -count=1 -timeout 15m ./...`. First run on f6cca62: exit 1 on one test (see "Deviations"). Second run of the whole command: exit 0, 36 packages ok |
| 2 | `go build` and `go vet` with CGO_ENABLED=0 for linux, windows and darwin, and the CLI for freebsd: exit 0 each. Tag sets `e2e`, `e2e,e2erotation`, `e2e,e2ekeyrotation`, `e2e,e2emachine`, `e2e,e2eprobe`, `e2e,systemdsmoke`, `e2e_pkcs11`, `e2e_tpm` and `keyroster_e2e`: `go vet` and `go test -count=1 -run '^$'` exit 0. `e2edistro`: `go vet`, `go test -c -tags e2edistro -o /dev/null ./test/distro/` and `-run '^$'` for every other package exit 0. `go list -deps -tags piv` and `-tags piv,pivfake` exit 0. `bash -n` on both smoke scripts exit 0; every build loop word names a directory under `cmd/`. golangci-lint for GOOS linux, windows and darwin: exit 0 each |
| 3 | the checker, above |
| 4 | covered by the checker's step 7: the help texts of both trees, mapped back, are equal |
| 5 | covered by the checker's step 7; in addition the unmapped `go list -deps` lists are equal, and `scripts/capslock-check.sh`, `scripts/dep-firewall.sh` and `scripts/testonly-firewall.sh` exit 0 with unchanged baselines |
| 6 | no `go install` or `go get` of the module and no proxy URL outside `.planning` and `.claude`; `go.mod`, `go.sum` and `tools/` unchanged against the base; `tools/go.mod` requires nothing of the main module |

### Deviations and plan corrections

- The plan missed a test that depends on where the name sorts. `TestRenderProbeFile/bytes_identical_with_probes_off` in `internal/agent/apply` expected the probe account's file last in a sorted directory listing. `keyroster-probe` sorts after `deploy`, and `certlease-probe` sorts before it, so the test failed on 01f9fbe. f6cca62 sorts the expected list; it still names exactly the same files, and nothing else in that test changed. The plan allows no test change in GREEN beyond the substitution, so this is a deviation and has its own commit. The order matters to no production code: by reading, the agent builds the file set as a sorted union and looks the probe account up by name.
- The first full run on 01f9fbe also hit the 15 minute limit in `internal/agent/apply`. The package alone, with `-race` and the same limit, finished in 684 s with the failure above as its only one. In the two full runs on f6cca62 it passed in 719 s and 618 s. No limit was raised.
- The first full run on f6cca62 failed in one test, `TestSignerRestore/restore_older_db` in `internal/signer` ("signer unavailable: clock_regression"); every other package passed. The whole command was run again once and passed, 36 packages ok. During an earlier run without `-race`, `TestStartRefusedOnLogMismatch` failed once; its output was not kept. That test was then run 20 times with `-race` on f6cca62 and 20 times on the base, in a separate clone each: 20 passes and no failure on both.
- A regeneration always dirties two files, not one: `sshkeygen_bitmap` joins the ECDSA golden, because `ssh-keygen -k` writes the time of the run into the KRL (see "Fixture evidence"). The plan's verify command does not restore it, so it was restored by hand after each run.
- The plan says that `leaf_login_issue_v1.hex` carries the name under a signature. It does not: the passkey assertion in that vector has the fixed text "signature (test vector)" as its signature, so the file maps back exactly, the origin in `clientDataJSON` included. One vector, not two, differs after mapping back.
- The plan counts `issue_request_signing_v2.hex` among the vectors that `-update` writes. No test writes it: `TestIssueRequestSigningVector` derives it from the v1 vector by a fixed rule and compares. It was made by that rule outside the code (the v2 tag, two length bytes, the 32 ASCII bytes of the installation ID, the rest of v1), and the test passes on it.
- In the first regeneration after the substitution two tests failed: `TestIssueRequestSigningVector`, for the reason above, and `TestInstallationIDFormat`, which reads a bundle vector before the same `-update` run rewrites it. The second full round passed.
- The bundle and policy leaves also cover `VerifySelfSigned` and `VerifySuccessor`, not only the genesis verifier, so that every verifier of root signatures has a test; the mutants cover all three.

### What stays UNVERIFIED

- The CI lanes: this pull request's own run is the first run of this change on Windows, macOS, the OpenSSH end-to-end lanes, the distribution matrix, TPM, PKCS#11, piv and systemd. Locally those were only compiled or syntax-checked. The pipe name on Windows, the probe account's scripts and probe certificates against a real sshd are exercised only there.
- The 18 lines in docs and comments that no test reads, listed above.
- That no test in those lanes depends on where the new name sorts. By reading, none does.
- That nothing outside the owner's test hosts holds an artifact under an old tag. There is no released version.

## C1: the agent

Base: origin/main 093167f (B merged, #150). The code commit is f4db1e4; every proof below ran on its tree, and the docs commit that carries this section changes only this file and STATE.

### What C1 does

- The agent's tokens are renamed: `keyroster-agent` (which covers `keyroster-agent-fetch`, the two systemd units, the two OpenRC scripts, the system user, `/var/lib/certlease-agent*`, `/etc/certlease-agent`, the version prefix, the mTLS client name and the capslock baseline names), `etc/ssh/keyroster` when not followed by `_` (with or without the leading slash, and the `"ssh", "keyroster"` path join), `Include keyroster-test` in the distro tests, `00-keyroster.conf`, `KeyrosterDir` and `applierKeyrosterDir`, `keyroster-selftest`, and the build tag `keyroster_e2e` with the split string `"keyroster_" + "e2e"`.
- Two directories and two files are renamed: `cmd/certlease-agent`, `cmd/certlease-agent-fetch` and the two baselines `test/capslock/certlease-agent.json` and `test/capslock/certlease-agent-fetch.json` (21 renames in all).
- `/var/spool/certlease-agent` is the distro tests' own path (a constant in `test/distro/distro_test.go`), not an agent directory: the product's spool is `/var/lib/certlease-agent/spool`.
- Both names have nine letters. No production code gained a branch, a list or a comment about the old name, and no behaviour changed.
- Kept: `50-keyroster.conf` and `/etc/ssh/keyroster_user_ca.pub`, and everything that belongs to C2 to C6 (the signer, the server, the CLI's own directory and files, the bare name).
- The substitution is a hand-written Perl script, 844 replacements in 101 files. The checker's own apply mode was not used. 101 files, 727 lines added and 726 removed (1,453 changed lines; the plan estimated 1,400 to 1,550). The same numbers as a trial of the substitution, apart from the three lines of the heartbeat hash and its comment.

### Why adoption of a Phase 2 host still works

`Layout.Phase2DropIn` and `Layout.Phase2CAFile` (internal/agent/paths) join the literals `50-keyroster.conf` and `etc/ssh/keyroster_user_ca.pub`, and `adopt.go` holds the runbook's two drop-in lines, which name `/etc/ssh/keyroster_user_ca.pub`, as literals. None of these is touched: the `_` after `keyroster` keeps `etc/ssh/keyroster_user_ca.pub` out of the path token, and `50-` keeps `50-keyroster.conf` out of the `00-` token. The agent's own drop-in is `00-certlease.conf` (`paths.DropInName`) in the same directory. The code that reads both (`drift.go`, `preflight.go`, `adopt.go`) names the Phase 2 file by `Phase2DropIn()` and the agent's by `DropIn()`, so the pair is told apart by name exactly as before. `adopt_test.go` writes and reads the old names and passes, with only the agent's tokens changed. `test/distro/refusals_test.go` does the same against a real sshd; it was read and compiled, and first runs in CI.

### How the diff was read

- Every distinct added line and every distinct removed line of the staged diff, with its count: 707 distinct added, 705 distinct removed. The added list was read in full. Mapped back to the old name (and with the lines that begin with `-` and `+` handled), the removed list equals it line for line. The only lines that are not a pure substitution are the heartbeat hash and its comment.
- `heartbeat_test.go` was read as one diff. No file has a carriage return.

### The heartbeat hash

`statusSHA256Pre0312c` hashes the canonical JSON of the fixture, which holds the agent's version string and three `/etc/ssh/keyroster/current/...` paths. It was computed outside the code under test: a scratch test, since removed, wrote the base's 1,554 bytes of `trust.CanonicalJSON(full())` to a file.

| input | SHA-256 |
|---|---|
| the base's bytes, `sha256sum` | ace03ad4dfd6d96c8b0dded8646a0b815a71cf7108a5382dcb8754827a14a90c, the old constant |
| the same file through `sed 's/keyroster/certlease/g'`, `sha256sum` | f67cd7043fb92b52558124d6cab4ffad22d84440346b98a49215a71131c25a6c, the new constant |

The bytes hold exactly four occurrences of the old name, all agent tokens, so the sed and the slice's own rules give the same file.

### The checker

Tool: the reverse-substitution check, sha256 010777f5904599ca12d4999bc5596589c0573c09353657e415ddf813736afcaf. This hash replaces the one B recorded, for this slice and the later ones. It changed since B only in the names of two scratch files, so that the printed counts are right; its controls were rerun with the same results.

On the code commit f4db1e4, `--step7 093167f HEAD C1`, verbose: exit 0, `rename-check: PASS slice=C1`. The one exception used is the hash and its comment in `heartbeat_test.go` (one hunk, 5 changed lines). Steps 1 to 6 are ok. Step 7: 5 binaries built from both trees, 84 help texts, 1,715 `go list -deps` lines and 157 capslock pairs, all equal after the reverse map.

### Proofs on the code commit

| proof | command and result |
|---|---|
| plan's verify | the old-token grep finds nothing and no tracked file name holds `keyroster-agent`; `go list -tags certlease_e2e` lists `probeoff_e2e.go` in `cmd/certlease-agent` and `internal/agent/apply`; without the tag `cmd/certlease-agent` lists `probeoff.go`; `scripts/capslock-check.sh` and `scripts/dep-firewall.sh` pass (agent 37 pairs, fetcher 23, equal to the baselines); then the full test run, exit 0 |
| 1 | `gofmt -l .` empty, `go mod verify` all modules verified, `go test -race -count=1 -timeout 15m ./...` exit 0, 36 packages ok, on the tree that became f4db1e4 (the staged tree is that tree). `internal/agent/apply` took 622 s. No order-dependent test failed, so there is no test-order commit; no `clock_regression` flake |
| 2 | `go build` and `go vet` with CGO_ENABLED=0 for linux, windows and darwin, and the CLI for freebsd: exit 0 each. Tag sets `e2e`, `e2e,e2erotation`, `e2e,e2ekeyrotation`, `e2e,e2emachine`, `e2e,e2eprobe`, `e2e,systemdsmoke`, `e2e_pkcs11`, `e2e_tpm` and `certlease_e2e`: `go vet` and `go test -count=1 -run '^$'` exit 0. `e2edistro`: `go vet` and `go test -c -tags e2edistro -o /dev/null ./test/distro/` exit 0. `go list -deps -tags piv` and `-tags piv,pivfake` exit 0. `bash -n` on both smoke scripts exit 0. golangci-lint 2.14.0 for GOOS linux, windows and darwin: 0 issues, exit 0 each |
| 3 | the checker, above |
| 4, 5 | covered by the checker's step 7 |
| 6 | no `go install` or `go get` of the module and no proxy URL outside `.planning` and `.claude`; `go.mod`, `go.sum` and `tools/` unchanged; `tools/go.mod` names only its own module |

### Gate proofs

- **Depguard agent rules** (`agent-apply-no-http`, `agent-exec-only-in-execsite`): both non-negated globs match Go files (`**/internal/agent/**`: 86, `**/cmd/certlease-agent/**`: 17). On a clean tree golangci-lint passes for `cmd/certlease-agent`. A scratch file there that imports `net/http` fails with depguard (`agent-apply-no-http`), and one that imports `os/exec` fails with depguard (`agent-exec-only-in-execsite`). The scratch files were removed and the tree was clean. `cmd/certlease-agent-fetch` is matched by neither rule, at the base as now: the globs name `cmd/certlease-agent/`, and the rules exclude the fetcher on purpose; the same two scratch files there pass lint, and `scripts/dep-firewall.sh` keeps `os/exec` out of its graph.
- **Agent e2e build tag**: as in the plan row. The old tag `keyroster_e2e` selects no file. The split string in `cmd/keyroster/probeaccount_runbook_test.go` assembles `certlease_e2e`, the tag `test/distro/run.sh` and `test/e2e/agent_apply_test.go` pass.
- **Build loops**: the three loop lines name `keyroster`, `keyroster-signer` (piv.yml and smoke.sh) and `certlease-agent certlease-agent-fetch` (agent-smoke.sh); each word is a directory under `cmd/`.
- **Capslock, dependency firewall, test-only firewall**: pass; the agent's baselines changed names only.

### Pairs read by hand

The distro tests, `test/systemd/agent-smoke.sh`, the OpenRC and systemd units that `internal/agent/apply/units.go` writes, and `docs/runbooks/host-setup.md` were read after the substitution. Where one file writes and another reads:

- `test/distro/refusals_test.go` writes `/etc/ssh/certlease-test/*` and its `Include certlease-test/...` lines read the same relative path; the fixtures' absolute file names agree.
- `distro_test.go` and `refusals_test.go` agree with `paths.DropInName` (`00-certlease.conf`) and the agent's directory `/etc/ssh/certlease`; `Phase2DropIn` stays `50-keyroster.conf`.
- `run.sh` builds `certlease-agent` with `-tags certlease_e2e` and copies it to `$work`; `run-in.sh` exports `CERTLEASE_AGENT=/k/certlease-agent`; `distro_test.go` reads `CERTLEASE_AGENT`.
- `agent-smoke.sh` creates the user `certlease-agent`, installs both binaries and compares `systemctl show` values (`User`, `ReadWritePaths`) with the units `units.go` writes: `/var/lib/certlease-agent-fetch /var/lib/certlease-agent/spool` and `/etc/ssh/certlease /etc/ssh/sshd_config.d /var/lib/certlease-agent`.
- The two OpenRC scripts in `units.go` use `command_user="certlease-agent"` and `/var/log/${RC_SVCNAME}.log`; `units_test.go` and `host-setup.md` name the same scripts, user and log.
- `host-setup.md`'s table of units, users and directories, its `systemctl`, `rc-service` and `useradd` lines, and the drop-in name agree with `units.go` and `paths.go`.

### Other forms of the old tokens

The tracked files outside `.planning` were searched for the agent's tokens split, escaped and globbed: concatenations, `%s` and shell-variable forms (`keyroster-$x`), `*` and `[...]` globs, `"keyroster"` as a path element, and the tag in `-tags` lists. Nothing is left. What remains is the bare name in prose and the names of C2 to C6 (`keyroster-signer`, `keyroster-admin`, the CLI's files and the like).

### Deviations

- Four existing lines that the rename re-adds with only the agent's name changed (one in `host-setup.md`, one each in `adopt_test.go`, `preflight.go` and `run.go`) were not reworded.
- The plan allows a separate test-order commit for C1 if a test had written down an order; none did, so there is none.

### What stays UNVERIFIED

- The CI lanes: this pull request's own run is the first run of this change on Windows, macOS, the OpenSSH end-to-end lanes, the distribution matrix, TPM, PKCS#11, piv and systemd. Locally those were only compiled or syntax-checked; the distro tests and the systemd smoke script run only in CI and were read, not run.
- Nothing under `test/e2e` ran.
- That nothing outside the owner's test hosts holds an agent installed under the old names. There is no released version.

## C2: the signer

Base: origin/main e140f87 (C1 merged, #151). Three commits: d824faf (commit 0, the preparatory test change, on the old names), c19551a (the substitution) and the docs commit that carries this section. Every proof below ran on the tree of c19551a; the docs commit changes only this file and STATE.

### What C2 does

- The signer's tokens are renamed: `keyroster-signer` (which covers `keyroster-signer-agent` and `-piv`, the two systemd units and the drop-in directory, the system user and group, `/var/lib/certlease-signer`, `/etc/certlease-signer`, `/run/certlease-signer` and `/run/certlease-signer-agent`, the journal identifier, the retire-key proof text and the second loop word in `piv.yml` and `smoke.sh`), `keyroster-admin` (the socket group), `keyroster-software-passphrase` (the systemd credential name), `keyroster-pcscd` (the polkit rule file name in `docs/backends/piv.md`), and the SoftHSM test token labels `keyroster-ca` and `keyroster-root` (in `scripts/softhsm-setup.sh`; also the FIDO application label `ssh:keyroster-root-a` in `docs/runbooks/root-ceremony.md`).
- Twenty-four renames: the 20 files of `cmd/certlease-signer`, `test/capslock/certlease-signer.json`, `deploy/systemd/certlease-signer.service`, `deploy/systemd/certlease-signer-agent.service` and `deploy/systemd/certlease-signer.service.d/tpm.conf`.
- The socket defaults follow the units' runtime directories: `/run/certlease-signer/signer.sock` is the default of `certlease-signer serve --socket`, of `keyroster ca issue --socket` and of `keyroster-server --signer-socket`.
- Both names have nine letters. No production code gained a branch, a list or a comment about the old name, and no behaviour changed: the modes, owners, groups, restart policy and sandbox lines of the two units are the same bytes apart from names (the staged diff of the units was read as part of the added and removed lists below).
- Kept, because they belong to C3 to C6: the server and its units (`keyroster-server`, `keyroster-tailscale-cert`, `/etc/keyroster`), `deploy/sysusers.d/keyroster.conf` as a file name (its signer, admin-group and `m` lines changed, the server's did not), the CLI's directory and files, and the bare name, among them the sysusers comment text `"keyroster signer"` and the unit descriptions that say `keyroster signer`.
- The substitution is a hand-written script (Perl, 969 replacements in 107 files, then `git mv` of the 24 paths), not the checker's apply mode. Against the commit before it, 118 files, 778 lines added and 778 removed; against e140f87 (with commit 0), 785 added and 780 removed. The plan estimated 1,500 to 1,600 changed lines; the slice has 1,556 against the base of commit 0. A trial of the substitution gave 783 and 780 against e140f87. The substitution commit alone is 778 and 778, so the net of 5 against e140f87 comes from commit 0 (9 added, 4 removed); the trial's net of 3 means its commit 0 was two added lines shorter. The file count (118) and the removed lines (780) are the trial's, and so are the 24 renames.

### Commit 0

d824faf, `test(03-13r): name the binary each install runbook checks, and mark the credential name`, on the old names, 2 files, 9 lines added and 4 removed. Two places where the substitution alone was not enough:

- `cmd/keyroster/runbook_test.go`, `TestRunbookGoToolchain`, wanted a line that starts `go version keyroster` in both install runbooks, and `signer-install.md`'s line starts with the signer's name after C2. The test now holds a table of runbook and binary (`signer-install.md` with the signer, `server-install.md` with the server) and requires that exact word after `go version `, followed by white space or the end of the line. That is stricter than before. Shown to fail: with the signer runbook's line changed to `go version keyroster keyroster-signer`, the test fails with "signer-install.md does not check the built binaries with go version keyroster-signer"; with the server runbook's line changed to `go version keyroster`, it fails with the same message for `server-install.md` and `keyroster-server`. Both files were restored (sha256 equal again).
- `internal/keystore/software/software.go`, `credentialName`: gosec G101 reports the new value (`certlease-software-passphrase`) as a possible hardcoded credential; the old value did not trip it. It is the credential's name, not a secret. The line carries `//nolint:gosec // G101: the name of a systemd credential, not the passphrase`, on that line only, no configuration change. Shown on the committed tree: with that comment removed, golangci-lint reports `G101: Potential hardcoded credentials (gosec)` at that line; with it, 0 issues.

Nothing else is in commit 0; lint and the tests showed no third place.

### How the diff was read

- Every distinct added line and every distinct removed line of the staged diff of c19551a, with its count: 687 distinct added, 686 distinct removed. The added list was read in full. The removed list was not read separately: it was mapped through the slice's own tokens by a script and compared with the added list, and the two are equal line for line with the same counts (one removed line, a comment in `internal/signerdb/migrations/0006_ca_generations.sql` that starts with two dashes, is dropped by the list's own `---` header filter and was checked by hand: it is the same comment with the signer's name changed). So no line is more than a substitution of the six tokens. The two unit files and the drop-in are among the files in those lists.
- No file has a carriage return.
- The full suite ran before the commit, on the staged tree (36 packages ok, exit 0). No test failed on an order, so there is no test-order commit. Whether a test in a CI-only lane writes down an order is not known (see UNVERIFIED).

### The checker

Tool: the reverse-substitution check, sha256 010777f5904599ca12d4999bc5596589c0573c09353657e415ddf813736afcaf (the same as C1 recorded).

- On c19551a with commit 0 (d824faf) as the base, `-v --step7`, exit 0, `rename-check: PASS slice=C2`. Steps 1 to 6 are ok, with no exception. Step 7: 5 binaries built from both trees, 84 help texts, 1,715 `go list -deps` lines and 157 capslock pairs, all equal after the reverse map (54 s).
- The base is commit 0 because the checker accepts nothing but the slice's substitution and the SUMMARY and tracking lines; commit 0 is the one change that is not a substitution.
- Against e140f87 as the base the checker refuses exactly the two files of commit 0, in step 3 ("unlisted difference": `cmd/keyroster/runbook_test.go`, `internal/keystore/software/software.go`) and step 4 ("not the slice's substitution", the same two files), and steps 1, 2, 5 and 6 are ok.
- This run is on c19551a, the commit before the docs commit; it was run again on the final HEAD, which the report gives.

### Proofs on the code commit

| proof | command and result |
|---|---|
| plan's verify | the grep for the signer's tokens finds nothing and no tracked file name holds `keyroster-signer`; `scripts/capslock-check.sh` exit 0 (signer 97 pairs, baseline 97; agent 37 and 37; fetcher 23 and 23); `scripts/dep-firewall.sh` exit 0 (signer default 247 packages and piv 251, each with only the documented `os/exec` exception of `modernc.org/libc`). The verify command's last part, the full test run, ran as its own command (row 1) on the staged tree that became c19551a, before the commit; the grep, capslock and firewall parts ran on the committed tree, with the exit codes above |
| 1 | `gofmt -l .` empty, `go mod verify`, `go test -race -count=1 -timeout 15m ./...` exit 0, 36 packages ok, on the tree that became c19551a. `internal/agent/apply` took 736 s of the 900 s limit, `cmd/keyroster` 384 s. No `clock_regression` failure, no rerun |
| 2 | `go build` and `go vet` with CGO_ENABLED=0 for linux, windows and darwin, and the CLI for freebsd: exit 0 each. Tag sets `e2e`, `e2e,e2erotation`, `e2e,e2ekeyrotation`, `e2e,e2emachine`, `e2e,e2eprobe`, `e2e,systemdsmoke`, `e2e_pkcs11`, `e2e_tpm` and `certlease_e2e`: `go vet` and `go test -count=1 -run '^$'` exit 0. `e2edistro`: `go vet` and `go test -c -tags e2edistro -o /dev/null ./test/distro/` exit 0. `go list -deps -tags piv` and `-tags piv,pivfake` exit 0. `bash -n` on both smoke scripts exit 0. golangci-lint 2.14.0 for GOOS linux, windows and darwin: 0 issues, exit 0 each |
| 3 | the checker, above |
| 4, 5 | covered by the checker's step 7 |
| 6 | no `go install` or `go get` of the module and no proxy URL outside `.planning` and `.claude`; `go.mod`, `go.sum` and `tools/` unchanged against e140f87; `tools/go.mod` names only its own module. `scripts/testonly-firewall.sh` exit 0 (6 GOOS and tag combinations) |

### Gate proofs

- **Depguard `signer-no-network`**: each non-negated `files:` glob matches Go files: `**/internal/signer/**` 59, `**/internal/keystore/**` 20, `**/internal/cert/**` 11, `**/internal/certprofile/**` 1, `**/internal/serial/**` 2, `**/internal/signerdb/**` 8, `**/internal/wire/**` 18, `**/cmd/certlease-signer/**` 20, `**/internal/doctor/**` 2, `**/internal/webauthn/**` 5, `**/internal/directory/**` 15, `**/internal/krl/**` 10 (counts of tracked `.go` files under each directory, tests included). The old directory holds no tracked file. Clean baselines first: golangci-lint on `./cmd/certlease-signer/...` with default tags, and as `piv.yml` runs it (`CGO_ENABLED=1`, `--build-tags piv,pivfake`, `./internal/keystore/piv/... ./cmd/certlease-signer/...`): 0 issues, exit 0 each. A scratch file `cmd/certlease-signer/zz_scratch_depguard.go` that imports `net/http` then fails, exit 1, with "import 'net/http' is not allowed from list 'signer-no-network': the signer is network-less (KEY-01) (depguard)"; the same scratch file with the `piv` build tag, linted as `piv.yml` does, fails the same way. The scratch files were removed and the tree was clean.
- **Build loops**: the loop words of `piv.yml`, `smoke.sh` and `agent-smoke.sh` are `keyroster certlease-signer`, `keyroster certlease-signer` and `certlease-agent certlease-agent-fetch`; each names an existing directory under `cmd/`.
- **Capslock, dependency firewall**: both pass and name `certlease-signer` with the pair counts of the renamed baseline (above).

### Pairs read by hand

`test/systemd/smoke.sh`, the two signer units with the drop-in, `deploy/sysusers.d/keyroster.conf`, `scripts/softhsm-setup.sh`, `systemd.yml`, `piv.yml` and `e2e-tpm.yml` were read after the substitution. Where one file writes a name and another reads it:

- Socket defaults: `RuntimeDirectory=certlease-signer` and `--socket /run/certlease-signer/signer.sock` in the signer unit, the `--socket` default in `cmd/certlease-signer/serve.go` and in `cmd/keyroster/ca.go`, `--signer-socket` in `keyroster-server.service` and the default in `cmd/keyroster-server/serve.go`, `SIGNER_SOCK` in `smoke.sh`, and the three rows of `docs/cli-reference.md`. The agent socket: `RuntimeDirectory=certlease-signer-agent` and `ssh-agent -a /run/certlease-signer-agent/agent.sock` in the agent unit, `AGENT_SOCK` in `smoke.sh`, `docs/backends/pkcs11.md` and the strings `cmd/keyroster/runbook_test.go` compares them with.
- Credential name: `credentialName` in `internal/keystore/software/software.go` and its comments, against `LoadCredential=certlease-software-passphrase:PATH` and `$CREDENTIALS_DIRECTORY/certlease-software-passphrase` in `docs/security/custody.md`.
- Users and groups: `u certlease-signer`, `g certlease-admin` and `m keyroster-server certlease-admin` in the sysusers file, against `User=`, `Group=`, `SupplementaryGroups=certlease-admin` and `--allow-group certlease-admin` in the signer unit, `SupplementaryGroups=certlease-admin` in `keyroster-server.service`, `getent passwd certlease-signer`, `getent group certlease-admin` and `useradd --groups certlease-admin kradmin` in `smoke.sh`, and the polkit rule's `subject.user == "certlease-signer"` and file name `50-certlease-pcscd.rules` in `docs/backends/piv.md`. The sysusers home `/var/lib/certlease-signer` is the unit's `StateDirectory=certlease-signer`.
- `smoke.sh` against the units: it builds `./cmd/certlease-signer` into `$bin/certlease-signer`, installs it in `/usr/local/bin` where `ExecStart=` runs it, installs the sysusers file as `/etc/sysusers.d/keyroster.conf` (the file keeps its name) and the two unit files by their new names, and compares `systemctl show` values (`User=certlease-signer`, restart policy) with the unit text.
- Runbook blocks that tests run or compare: the hold and release blocks of `signer-install.md` start `bash -eu -s keyroster-server certlease-signer`, which is also `restoreHoldUnits` in `test/e2e/restore_test.go` and the two heredocs in `smoke.sh`; `S=/var/lib/certlease-signer` is the runbook's, the test's and the script's; the `runuser -u certlease-signer` forms are matched by the regular expressions in `cmd/keyroster/runbook_test.go` (`runuserScript`, `sudoRunuserScript`, `signerStateCommand`, `installCopy`), which run in the unit tests and passed.
- Workflows: `systemd.yml` reads the journals with `-u certlease-signer -u certlease-signer-agent` (the unit names) and sets the two `CERTLEASE_*SECURITY_THRESHOLD` variables that `smoke.sh` reads; `piv.yml`'s `-run '^TestSignerRestartMixedBundle$/^piv$' ./cmd/certlease-signer/` and `e2e-tpm.yml`'s `.../^tpm$` name `func TestSignerRestartMixedBundle(` (`cmd/certlease-signer/rotate_test.go:530`) and its subtests `t.Run("piv"` (line 702, which calls `pivRestartLeg`, set in `rotate_piv_test.go`) and `t.Run("tpm"` (line 613), in a directory that exists; `piv.yml`'s `bin` and `-o` names agree with each other and with its `go version -m` lines; its lint step names `./cmd/certlease-signer/...`.
- `scripts/softhsm-setup.sh` passes the token labels only to `pkcs11-tool --token-label` inside the script and in its own header; no test reads a label by name (`test/e2e/pkcs11_test.go` names them in two comments).

### Other forms of the old tokens

The tracked files outside `.planning` were searched, after the substitution and in the base too, for the signer's tokens split, escaped and globbed: `keyroster-` followed by a prefix of `signer`, `admin`, `pcscd`, `software`, `ca` or `root` or by `*`, `?`, `[`, `{`, `%` or `$`; `"keyroster" +` and `+ "-signer"` concatenations; `%s-signer` and `%s-admin`; `keyroster\-`; and workflow, script and deploy lines with `-u keyroster`, `journalctl` or `systemctl` and the old name. In the base none of those forms builds one of the signer's names; after the substitution nothing is left. What remains is the server's and the tailscale unit's names (C3), a Windows test script's `keyroster-9.5p2` temporary names, and the bare name.

### Deviations

- Commit 0 is a deviation from "the substitution alone" and was planned by the dispatch; the checker's base for this slice is commit 0.
- Existing lines that the rename re-adds with only the signer's name changed were not reworded.
- There is no test-order commit; no test failed on the order of the two names in the local run.
- The substitution commit was staged with `git add -A` limited to the directories and files of the 118 changed paths, not path by path. The staged set was checked afterwards: 118 files and 24 renames, and the only untracked files were the ones that were there before.
- The "other forms" search was given a positive control: strings of the forms it looks for (a concatenation, `keyroster-%s`, `keyroster-$x`, `keyroster-sig*`, a `journalctl -u` line) were run through the same patterns and are caught.

### What stays UNVERIFIED

- The CI lanes: this pull request's own run is the first run of this change on the systemd, piv, e2e-tpm and e2e-pkcs11 lanes, on the OpenSSH end-to-end lanes and on Windows and macOS. Locally those were compiled, vetted or read; `test/systemd/smoke.sh` ran only through `bash -n`.
- Nothing under `test/e2e` ran.
- That no test in those lanes writes down where the new name sorts against the old one: by reading, none does, but those lanes did not run.
- That nothing outside the owner's test hosts holds a signer installed under the old names. There is no released version.

## C3: the server

Base: origin/main 582d7bb (C2 merged, #154, then the dependency updates #153 and #152). Three commits: 507467e (commit 0, on the old names), 94219ab (the substitution; tree 44a3228e87cf07fcc8dc722b152c0ff5446906f0) and the docs commit that carries this section, which changes only this file and STATE. Every proof below ran on the tree of 94219ab.

### What C3 does

- Tokens renamed: `keyroster-server` (the command directory, the unit, the system user and group, `/var/lib/certlease-server`, the `--state-dir` default), `keyroster-tailscale-cert` (the certificate service and timer), `/etc/keyroster` not followed by a word character or `-` (now `/etc/certlease/tls` and `/etc/certlease/tailscale-cert.env`), `sysusers.d/keyroster` (the file is now `deploy/sysusers.d/certlease.conf`) and `__Host-keyroster-session`.
- Seven renames: the three files of `cmd/certlease-server`, the service, the certificate service, its timer and the sysusers file.
- No production code gained a branch, a list or a comment about the old name, and no behaviour changed: the cookie keeps its `__Host-` prefix and attributes, and the modes, owners, groups, restart policy and sandbox lines of the units are the same bytes apart from names (no mode change in the diff).
- Kept: the CLI's directory, files and binary, the bare name (unit descriptions, the sysusers comment and GECOS strings, `Labontese/keyroster` in `Documentation=`) and `50-keyroster.conf`.
- A hand-written Perl substitution, not the checker's apply mode: 87 files, 364 lines added and 364 removed (the plan estimated 700 to 800), then `git mv` of the 7 paths.

### Commit 0

507467e, `test(03-13r): name the sysusers file with its directory in two places`, 2 files, 2 lines each way. `cmd/keyroster/runbook_test.go` (`TestCARotationBackendSteps`) built the path from the elements `"sysusers.d"` and `"keyroster.conf"`; it is now one slash path through `filepath.FromSlash`. `docs/runbooks/signer-install.md` said `keyroster.conf` under the install block; it now says `sysusers.d/keyroster.conf`. Afterwards `git grep -nE 'keyroster\.conf' -- ':!.planning'` lists only `50-keyroster.conf`; no third place showed.

### How the diff was read

All 348 distinct added and 347 distinct removed lines of the staged diff were read. The base holds none of the new tokens, so the reverse map is exact: the added list mapped back equals the removed list with the same counts (the one removed line that starts with two dashes, a SQL comment, was checked by hand). Nothing is more than a substitution. No file has a carriage return. The full suite ran on the staged tree before the commit; no test failed on an order, so there is no test-order commit.

### The checker

Tool: the reverse-substitution check, sha256 010777f5904599ca12d4999bc5596589c0573c09353657e415ddf813736afcaf (as in C1 and C2). The base is commit 0 because the checker accepts nothing but the substitution and the SUMMARY and tracking lines.

- 94219ab against 507467e, `-v --step7`: exit 0, `PASS slice=C3`; steps 1 to 6 ok with no exception; step 7: 5 binaries, 84 help texts, 1,721 `go list -deps` lines and 157 capslock pairs, equal after the reverse map.
- Against 582d7bb it refuses exactly the two files of commit 0 (step 3 "unlisted difference", step 4 "token outside the slice"); steps 1, 2, 5 and 6 are ok.
- Run on 94219ab, the commit before the docs commit, and again on the final HEAD, which the pull request records.

### Proofs on the code commit

| proof | command and result |
|---|---|
| plan's verify | the grep for the server's tokens and the file-name check find nothing; `scripts/dep-firewall.sh` exit 0; the full test run, row 1 |
| 1 | `gofmt -l .` empty, `go mod verify`, `go test -race -count=1 -timeout 15m ./...` exit 0, 36 packages ok (`internal/agent/apply` 734 s of 900 s, `cmd/keyroster` 393 s); no `clock_regression` failure |
| 2 | `go build` and `go vet` (CGO_ENABLED=0) for linux, windows, darwin and the CLI for freebsd; `go vet` and `go test -run '^$'` for the nine tag sets (`certlease_e2e` included); `e2edistro` through `go vet` and `go test -c -o /dev/null`; `go list -deps -tags piv` and `piv,pivfake`; `bash -n` on both smoke scripts; every build-loop word names a `cmd/` directory: 32 commands, exit 0 each. golangci-lint 2.14.0 for linux, windows, darwin: 0 issues |
| 3, 4, 5 | the checker; steps 4 and 5 are its step 7 |
| 6 | no `go install`, `go get` or proxy URL outside `.planning` and `.claude`; `go.mod`, `go.sum` and `tools/` unchanged |
| firewalls | `testonly-firewall.sh` exit 0 (6 combinations; both entries resolve, `internal/server/servertest` among them); `dep-firewall.sh` exit 0; `capslock-check.sh` exit 0 (97, 37 and 23 pairs, equal to the baselines). No firewall target or lint glob names `cmd/certlease-server`; only two comment lines name the server |

### Pairs read by hand

The three units, the sysusers file, `smoke.sh`, `server-install.md` (whole), the restore parts of `signer-install.md`, `restore_test.go` and `recovery_test.go`:

- TLS directory: `ReadOnlyPaths=`, `--tls-cert` and `--tls-key` in the server unit, `--cert-file`, `--key-file` and `ReadWritePaths=` in the certificate service, and the runbook's `install -d -o root -g certlease-server -m 0750`, the modes 0644 and 0640 of the two files, the drop-in `ExecStart`, the `openssl` and `grep -c` lines; the service's `chgrp certlease-server` and `chmod 0640` match.
- Environment file: `EnvironmentFile=/etc/certlease/tailscale-cert.env` and its header (`root:root 0644`) against the runbook's `install -d ... -m 0755 /etc/certlease`, `chown` and `chmod 0644`; both use `CERTLEASE_TLS_NAME`.
- User, group, state: `User=`, `Group=`, `SupplementaryGroups=certlease-admin` and `StateDirectory=certlease-server` (0700) against the sysusers `u` and `m` lines and home, the default `--state-dir`, `docs/cli-reference.md`, `id certlease-server` in the runbook and the `install -d -o certlease-server` and `srv_state` lines of `smoke.sh`. The runbook's 14-line capture block appears line for line in `restore_test.go` and `smoke.sh`; the hold block is the same in the runbook, `restoreHoldUnits` and `smoke.sh`.
- Sysusers file: the install lines of both runbooks and `smoke.sh`, the unit headers and the test that reads the file all name `certlease.conf`.
- Cookie: `session.go` and `websignin_test.go` name `__Host-certlease-session`; the server's own tests use the constant; no doc names it.
- `/etc/certlease` cannot collide with the signer's, the agent's or the CLI's directories: those are `/etc/certlease-signer`, `/etc/certlease-agent`, `/etc/ssh/certlease` and the user's config directory.

### Other forms of the old tokens

Searched in the base and after, with a positive control for each pattern: the cookie name with `-`, `_` or `.`; `"__Host-" +`; `keyroster-` followed by a glob character, a format verb, a shell variable or a prefix of `server` and a glob; `"keyroster-" +`; `%s-server`; `-u`, `chgrp`, `chown`, `systemctl`, `journalctl`, `runuser` and `id` lines with the name; `"etc", "keyroster"`; `keyroster/tls`; `var/lib/keyroster`; escaped and bracketed forms. In the base the matches are the tokens above; after the substitution nothing is left.

### Deviations

- Commit 0 is the one change that is not a substitution.
- Existing lines that the rename re-adds with only the server's name changed were not reworded; there is no test-order commit.

### What stays UNVERIFIED

- The CI lanes: this is the first run of the change on the systemd lane (`smoke.sh` ran locally only through `bash -n`), the OpenSSH end-to-end lanes, Windows and macOS.
- Nothing under `test/e2e` ran; the restore and recovery tests were compiled and read.
- That no test in those lanes writes down where `certlease-server` sorts against the other names: by reading, none does.
- That nothing outside the owner's test hosts holds a server under the old names. There is no released version; a host that installed `/etc/sysusers.d/keyroster.conf` should remove it.

## C4: the CLI's directory and files

Base: origin/main 77bf6a8 (C3 merged, #155). Two commits: 80905c9 (the substitution; tree d38ddf6b789d2f9af42958eb07f333cb85bdfeb2) and the docs commit that carries this section, which changes only this file and STATE. There is no commit 0 and no test-order commit. Every proof ran on 80905c9's tree.

### What C4 does

- Tokens renamed: `cmd/keyroster` not followed by `-` (now `cmd/certlease`, with its `testdata`), `keyroster.exe`, `keyroster_known_hosts`, `keyroster_revoked_hosts.krl` and `keyroster_ssh_config` (with the `Include` line that names the last), `keyroster-tls-root`, `keyroster-directory-v<N>`, `.keyroster-` (the temporary certificate and the OpenSSH build stamp), `.cache/keyroster`, and the config directory in every form: `certlease/config.json` and `certlease/host-trust.json` under the user config directory (Linux, macOS and Windows), including the path-join forms in `config.go` and the tests. Harness names: `runCertlease`, `certleaseBin`, `certleaseExe`, `certleaseWith*`.
- Where a script builds the binary from its directory: the loop word in `piv.yml` and `smoke.sh`, `"$bin/certlease"` in the install line and the command word of the four calls in `smoke.sh`.
- Gates that match by path: the forbidigo exception in `.golangci.yml`, `.gitignore`, the package lists of the Windows and macOS jobs in `ci.yml`, `piv.yml`'s `go list -deps` line, and the cache path of 6 steps in `e2e.yml`, `e2e-pkcs11.yml` and `e2e-tpm.yml`.
- 106 renames (the 22 goldens and 2 corpus files among them); 157 files, 242 lines added and 242 removed (planned 450 to 550 changed lines; 484). The diff of `testdata` is 0 added and 0 removed.
- Kept for C5: the CLI's name in help, messages and runbook command lines, the `-o keyroster` build lines, the e2e harness's built file name and its `env.keyroster` method, temporary names such as `keyroster-smoke`, `rpDisplayName` and the `# keyroster:` header of the managed files. No production code gained a branch, a list or a comment about the old name.
- A hand-written Perl substitution, not the checker's apply mode: 267 replacements in 69 files, then `git mv`.

### How the diff was read

242 added and 242 removed lines, 218 distinct each. Before the commit the added list was read cut at 230 characters, the removed lines as their 38 distinct tokens, and a script compared the pairs hunk by hunk (219 hunks, 242 pairs; equal once both names are blanked). After it the whole removed list and the 9 added lines the cut shortened were read uncut; all are substitutions. No file has a carriage return. The full suite ran on the staged tree before the commit; no test failed on the order of the names.

### The checker

Tool: the reverse-substitution check, sha256 010777f5904599ca12d4999bc5596589c0573c09353657e415ddf813736afcaf (as in C1 to C3). `-v --step7`, base 77bf6a8, head 80905c9: exit 0, `PASS slice=C4`; steps 1 to 6 ok with no exception; step 7: 5 binaries, 84 help texts, 1,721 `go list -deps` lines and 157 capslock pairs, equal after the reverse map. It was run again on the final HEAD, which the pull request records.

### Proofs on the code commit

| proof | command and result |
|---|---|
| plan's verify | no tracked file or directory name outside `.planning` holds the old name; the greps for the CLI's tokens and for the loop word, install line and command words find nothing; `bash -n test/systemd/smoke.sh` exit 0; the full test run, row 1 |
| 1 | `gofmt -l .` empty, `go mod verify`, `go test -race -count=1 -timeout 15m ./...` exit 0, 36 packages ok (`internal/agent/apply` 595 s, `internal/signer` 511 s, `cmd/certlease` 343 s); no `clock_regression` failure |
| 2 | `go build` and `go vet` (CGO_ENABLED=0) for linux, windows, darwin, the CLI for freebsd; `go vet` and `go test -run '^$'` for the nine tag sets (`certlease_e2e` included); `e2edistro` through `go vet` and `go test -c -o /dev/null`; `go list -deps -tags piv` and `piv,pivfake`; `bash -n` on both smoke scripts; every build-loop word names a `cmd/` directory: 36 commands, exit 0 each. golangci-lint 2.14.0 for linux, windows, darwin: 0 issues |
| 3, 4, 5 | the checker; steps 4 and 5 are its step 7 |
| 6 | no `go install`, `go get` or proxy URL outside `.planning` and `.claude`; `go.mod`, `go.sum` and `tools/` unchanged |
| firewalls | `testonly-firewall.sh`, `dep-firewall.sh`, `capslock-check.sh`: exit 0 each |

### Gate proofs

- **Forbidigo**: the exception's pattern matches exactly three of the four `browser_*.go` files, the three that call `exec.Command`. golangci-lint on `./cmd/certlease/...` is clean; a scratch file in `cmd/certlease` that calls `exec.Command` fails it with "forbidden ... (forbidigo)", exit 1. It was removed; `git status` shows no trace.
- **`.gitignore`**: `go build -o certlease ./cmd/certlease` and the same with `GOOS=windows -o certlease.exe`, in the repository root, leave `git status --short` unchanged; `git check-ignore -v` names lines 5 and 6.
- **Build loops** (both files read whole): the words are `certlease certlease-signer` in `piv.yml` and `smoke.sh` and `certlease-agent certlease-agent-fetch` in `agent-smoke.sh`; each names a `cmd/` directory. In `smoke.sh` the loop builds `$bin/certlease`, the install line puts it in `/usr/local/bin`, and the four calls of the CLI (lines 180, 189, 230, 247) name `certlease`; no other line names the old binary but the temporary directory prefix. `piv.yml`'s echo line still says `default keyroster and certlease-signer`: it names the CLI by its help-text name, true until C5.

### Pairs read by hand

- Config directory: `configPath` and `hostTrustStatePath` against `useConfigDir` in `init_test.go`, `configFile` and the two `host-trust.json` paths in `test/e2e`, `docs/cli-reference.md`, `server-install.md` (Linux, macOS, Windows) and `enroll-user.md`.
- The three files in `~/.ssh` and the `Include` line: the constants and `hostTrustBlockOptions` in `knownhosts.go` and the files that use them, against `test/e2e/hosttrust_test.go`, the runbooks that name them, `docs/cli-reference.md` and the runbook tests' expected strings.
- `tlsRootFileName` in `user.go` against `enroll-user.md`, `user_test.go` and `test/e2e/enroll_test.go`; `certlease-directory-v<N>` in `dirpipe.go` against `test/e2e/approve_test.go`.
- `.cache/certlease/openssh-VERSION` and `CERTLEASE_OPENSSH_PREFIX` in the 6 workflow steps against the default prefix and the `.certlease-build` stamp in `scripts/build-openssh.sh` and `opensshPrefix` in `test/e2e/harness_test.go`.
- `certleaseBin` and `certleaseExe`: set in `harness_test.go` and `winagent_windows_test.go`; all uses compile.

### Other forms of the old tokens

Searched in the base and on HEAD, each pattern with a positive control: path separators, quoted path elements, concatenations, format verbs, shell variables, globs, escaped dots, file-name and identifier tails, hidden prefixes, `cmd` paths, mixed case. On HEAD none builds one of C4's names; what remains is the bare name.

### Deviations

- None from the plan; the checker's base is origin/main. The removed list and the cut lines were read after the commit, not before.
- `.gitignore` no longer lists `/keyroster`, so a binary of that name from an older build shows as untracked; the `-o keyroster` build lines write that name until C5.

### What stays UNVERIFIED

- The CI lanes (`cli-windows`, `cli-macos`, the OpenSSH end-to-end lanes with the new cache path, distro, TPM, PKCS#11, piv, systemd): locally compiled, vetted or read; `smoke.sh` ran only through `bash -n`.
- Nothing under `test/e2e` ran; the Windows-only tests were vetted for windows, not run.
- That no test in those lanes writes down where `certlease` sorts against the other names: by reading, none does.
- The config directory on macOS and Windows: the code builds it from `os.UserConfigDir` and a fixed name; neither system ran here.
- That nothing outside the owner's test hosts holds a CLI config under the old names; there is no released version.

## C5: the bare name in code, tests and the docs that tests read

Base: origin/main 2271765 (C4 merged, #156). Two commits: ddce3e9 (the substitution; tree 11b1e8fa6b4f323a81d94886952f63f1291b10ea) and the docs commit that carries this section, which changes only this file and STATE. There is no commit 0 and no test-order commit. Every proof ran on ddce3e9's tree.

### What C5 does

- The bare name becomes `certlease` (all four case forms) in every place outside Go comments, SQL comments and the keep list: Go string literals and identifiers (help, messages and advice; `rpDisplayName`; the key comments `certlease user CA (bundle vN)` and `certlease host CA generation N`; the harness's `env.certlease`, built file name and temporary names); the `# certlease:` header of the managed files, with the code that reads it; the web templates and `app.js` (`kr-*` unchanged); shell, YAML, PowerShell and unit-file text, comments included (workflows, `test/systemd`, the Windows manual script, `deploy/`, `scripts/softhsm-setup.sh`); `docs/runbooks`, `docs/security`, `docs/backends` and `docs/format-registry.md`.
- 172 files modified, no rename; 1,308 lines added and 1,308 removed (planned 2,650 to 2,800 changed).
- Not touched: Go and SQL comments (C6); `README.md`, `CONTRIBUTING.md`, `SECURITY.md`, `docs/cli-reference.md`, `docs/adr`, `.github/ISSUE_TEMPLATE`, `test/manual/README.md` (D). Kept, with their base counts: `keyroster-bot`, `gh-keyroster-bot`, `KEYROSTER_BOT_GH_CONFIG`, `Labontese/keyroster`, `50-keyroster.conf`, `keyroster_user_ca.pub`, `keyroster-test-p256`, and the `"keyroster"` literal of each `oldname_test.go` (those files are unchanged). No production code gained a branch, a list or a comment about the old name.
- A Go program (go/scanner finds the comments, so a `//` inside a string literal is substituted, as in `//./pipe/certlease-agent-`), not the checker's apply mode: 1,389 replacements in 172 files.
- One slice, because the text is pinned in pairs: `cmd/certlease/hoststatus_test.go` (`TestHostForgetHostGone`) reads a runbook and also compares the host command's own refusal text, and `cmd/certlease/probeaccount_runbook_test.go` (`TestProbeAccountRunbook`) expects `certlease audit verify` in a runbook.

### How the diff was read

The 1,204 distinct added and 1,204 distinct removed lines (1,308 each in all) were listed with their counts and both lists read before the commit. A Perl map, written apart from the Go program, applied the substitution to the removed list and compared it with the added list: same lines, same counts, 0 mismatches, so nothing is more than a substitution. No added line is a Go comment line; no file has a carriage return. The full suite ran on the staged tree before the commit (36 packages ok); no test failed on the order of the names.

### The checkers

- Reverse-substitution check, sha256 010777f5904599ca12d4999bc5596589c0573c09353657e415ddf813736afcaf (as in C1 to C4). `-v --step7`, base 2271765, head ddce3e9: exit 0, `PASS slice=C5`; steps 1 to 6 ok with no exception; step 7: 5 binaries, 84 help texts, 1,721 `go list -deps` lines and 157 capslock pairs, equal after the reverse map. It was run again on the final HEAD, which the pull request records.
- Go residue check, sha256 67843b9d52a4346d9e74a65ce8fb860beac1abfd2507f67b6c282e1cd2d63adb, from the repository root in Linux: nothing on HEAD (exit 0); 708 lines on 2271765 (exit 1).

### Proofs on the code commit

| proof | command and result |
|---|---|
| plan's verify | run as written with `GO_RESIDUE` exported: `go test -race -count=1 -timeout 15m ./...` exit 0 (36 packages ok; `internal/agent/apply` 654 s); the residue clause exit 0; the last clause exit 1, see Deviations |
| 1 | `gofmt -l .` empty, `go mod verify`, the full test run on the staged and on the committed tree, exit 0; no `clock_regression` failure |
| 2 | `go build` and `go vet` (CGO_ENABLED=0) for linux, windows, darwin, the CLI for freebsd; `go vet` and `go test -run '^$'` for the nine tag sets (`certlease_e2e` included); `e2edistro` through `go vet` and `go test -c -o /dev/null ./test/distro/`; `go list -deps -tags piv` and `piv,pivfake`; `bash -n` on both smoke scripts; the 6 build-loop words name `cmd/` directories: 31 steps, exit 0. golangci-lint 2.14.0 (`env -u GOFLAGS`) for linux, windows, darwin: 0 issues |
| 3, 4, 5 | the checker; steps 4 and 5 are its step 7 |
| 6 | no `go install`, `go get` or proxy URL outside `.planning` and `.claude`; `go.mod`, `go.sum` and `tools/` unchanged |
| firewalls | `testonly-firewall.sh` (6 combinations), `dep-firewall.sh`, `capslock-check.sh`: exit 0 each |

### Pairs read by hand

- Managed-file headers: `hostTrustHeader` (written twice in `knownhosts.go`) with `htKnownHostsHead`; `dropInHeader` and `trialHeader` with their writers in `apply.go` and `preflight.go`; `probeFileHeader` and `intermediateHeader`, which `probe.go` reads with `bytes.CutPrefix`; the principals header in `internal/directory/render.go` and in `probe.go`, with `renderHeader` in the tests.
- Command lines: the runbooks against the tests that compare them (`htrbWant`, the `restore*` constants, `TestProbeAccountRunbook`, the three heading anchors of `revoke.md` against their links in three runbooks), the CLI's refusal and advice texts against `cmd/certlease` and `test/e2e`, the `-o certlease` lines of the runbooks.
- The key comments: writers in `cmd/certlease` and the runbooks against the CLI, e2e and agent tests. The harness: `certleaseBin` and `certlease-e2e-bin` in `harness_test.go`, `env.certlease` and its callers, the `# certlease-e2e cause` marker in `probe_selftest_test.go`.
- Web: `rpDisplayName`, the templates and `app.js` read whole once; no sentence breaks (the name takes no article).
- `test/manual/windows-openssh-9.5p2.ps1` (changed here) and `test/manual/README.md` (changes in D) both hold: the reject principal (`certlease-reject-test` in the script, `keyroster-reject-test` in the README, lines 42 and 73; the script never compares it), the `keyroster ca issue` command line (README line 69), and the prose "keyroster certificates" (README line 8). They disagree until D.

### Other forms of the old name

Searched on 2271765 and HEAD, each pattern matching a seeded control line: the name split by quotes, `+`, spaces or dots; globs; `key`, `-`, `_` or space before `roster`; hex; `key` then `${`, `$`, `%s` or `(` then `roster`; a lone `roster`. No split, glob, hex or variable form occurs on either side. The one hyphen hit, `https://key-roster.example` (`client_test.go:833` of `internal/serverclient`), is a different host name and was left. The plain name left on HEAD is the keep list, trailing Go comments and SQL comments.

### Deviations

- The last clause of the plan's verify exits 1 on four tokens `KEYROSTER_BOT_GH_CONFIG:-`, in `scripts/gh-as-bot.sh` and `scripts/merge-gate.sh`. The pattern's character class takes the `:-` of `${KEYROSTER_BOT_GH_CONFIG:-...}`, so the exclusion of the bare name does not match. The same four tokens are in 2271765 (kept files, unchanged); nothing else is left. The pattern was not changed; D's verify has the same class.
- A correction to C4's section, which says that the `-o keyroster` build lines write that name until C5: that holds for the runbooks' lines; the one in `README.md` stays until D.

### What stays UNVERIFIED

- The CI lanes (OpenSSH end to end on both builds, rotation, distro, systemd, Windows, macOS, PKCS#11, TPM, PIV): compiled, vetted or read; the smoke scripts ran only through `bash -n`. Nothing under `test/e2e` ran.
- `test/manual/windows-openssh-9.5p2.ps1` was changed without a run.
- A Phase 2 host whose principals files an older CLI rendered under the old header: `Adopt` compares each principals file byte for byte with a fresh render, header line included, and the CA file by its key only (`internal/agent/apply/adopt.go`). Such a file now differs in its first line; the diff message already says to re-render with `certlease host principals`. The adopt and distro tests build only new-header hosts, so none shows this.
- The web pages were read, not rendered in a browser. That no test in those lanes writes down where `certlease` sorts against the other names: by reading, none does.

## C6: the bare name in Go and SQL comments

Base: origin/main 273ba2e (C5 merged, #157). Two commits: a1fee81 (the substitution; tree 8970b0b241106a7ac09a6cd39de62157f5c0ba07) and the docs commit that carries this section, which changes only this file and STATE. Every proof ran on a1fee81's tree.

### What C6 does

- The bare name becomes `certlease` (four case forms) in Go comments (line, trailing, block) and the `--` comments of five server migrations: 439 replacements, 160 files, 426 lines added and 426 removed (planned 800 to 900 changed; 852). No Go token and no SQL outside a comment changed, no `//go:` line changed, and the two `//nolint:gosec` comments that name the product keep their directive and change only the reason.
- Kept in comments, with their base counts: `50-keyroster.conf`, `keyroster_user_ca.pub`, `Labontese/keyroster`, `keyroster-bot`, the trust test seed's formula. The five `oldname_test.go` files are not edited. A Go program, not the checker's apply mode.

### The checkers and the diff

- Reverse-substitution check, sha256 010777f5904599ca12d4999bc5596589c0573c09353657e415ddf813736afcaf (as in C1 to C5), `-v --step7`, base 273ba2e, head a1fee81: exit 0, `PASS slice=C6`; steps 1 to 6 ok with no exception; step 7 equal after the reverse map (5 binaries, 84 help texts, 1,721 `go list -deps` lines, 157 capslock pairs). Run again on the final HEAD, which the pull request records. Go residue check, sha256 67843b9d52a4346d9e74a65ce8fb860beac1abfd2507f67b6c282e1cd2d63adb: nothing on HEAD.
- The 422 distinct added and removed lines were listed with their counts; a separate Perl map of the removed list equals the added list. The removed list was read before the commit, the added list after it. No carriage returns.

### Proofs on the code commit

- The plan's verify as written, and proof 1 (`gofmt -l .`, `go mod verify`, `go test -race -count=1 -timeout 15m ./...`): exit 0, 36 packages ok (`internal/agent/apply` 658 s), no `clock_regression`. Proof 2 (build and vet for linux, windows, darwin, the CLI for freebsd, nine tag sets, `e2edistro`, piv `go list -deps`, `bash -n`, loop words): 37 steps, exit 0. golangci-lint 2.14.0 for linux, windows, darwin: 0 issues. Proof 6 and the three firewalls: clean.
- Tokens: every non-comment token with line and column (1,946,680 in 549 Go files), the position and length of 36,500 comments, the 1,377 directive heads, each file's bytes with comments blanked, and the 13 SQL files with comments blanked: equal on 273ba2e and on a1fee81 (printed from `git archive`). Both scripts reported a seeded change first.

### Comments read against the code

The version line, invite line, status footer, usage texts, origin prefix, config path, CA key comment and the e2e method comments are true as they stand; no comment explains the old name or the rename. The changed SQL comments precede statements and none sits inside one; the two `sqlite_master` reads list table names only.

### Deviations, and what stays UNVERIFIED

None from the plan; the added list was read after the commit, not before it. Nothing under `test/e2e` ran, and the Windows-only files were vetted and linted, not run.

## D: the prose docs and the living planning files

Base: origin/main 95229a3 (C6 merged, #158). Three commits: 2a83d92 (the post-quantum todo and its STATE line; tree ff92264a8b9883deb60ffc2d9043e790f8d16a64), ab23bd7 (the substitution; tree 336906c4402dea575d26d5fb3ba882e1afd62bc4) and the docs commit that carries this section; it changes only this file and STATE. The checker ran on ab23bd7 against 2a83d92. No Go file, script, workflow or deploy file changes.

- Commit 0 adds the pending todo for post-quantum SSH keys (byte for byte the owner's text) and its line at the end of STATE's Pending Todos. The ten files it lists exist. Its statement holds on this tree: no list of allowed key types names `ssh-mldsa44-ed25519` (`internal/cert/validate.go`, the three wire issue types, `internal/directory/hosts.go`, the trust bundle and policy, `internal/sshsig`), the host key reader skips it (tested), and `go.mod` has `go 1.26.0` and `golang.org/x/crypto v0.61.0`.
- The bare name becomes `certlease` in its four case forms outside the keep list: 40 files, 469 replacements, 327 lines each way (planned 650 to 800 changed lines, so 654 here), plus the three name lines (`# certlease` in PROJECT.md, `# Requirements: certlease`, `**certlease** (first working name: ssh-cert-manager)` in `.claude/CLAUDE.md`): 43 files, 330 lines each way. Files: README, SECURITY, CONTRIBUTING, `docs/cli-reference.md` (162 lines), 11 files under `docs/adr`, two issue forms, `test/manual/README.md`, the plans 03-13c, 03-14, 03-15 and 03-16 (03-13d holds no old name) and 18 pending todos. My own Perl substitution, not the checker's apply mode.
- Unchanged: ROADMAP.md (its open entries hold no old name), the dated lines, todo index and quick tasks of STATE, every finished plan and summary, the `Labontese/keyroster` URLs and README's `cd keyroster` (both wait for E), and the keep list. STATE gets `stopped_at`, `last_updated`, C6 as merged (#158) and one dated note. 27 `.planning` files differ from 95229a3 once this summary is in, all in the living set, none of them ROADMAP.md.
- Reverse-substitution check, sha256 010777f5904599ca12d4999bc5596589c0573c09353657e415ddf813736afcaf (as in C1 to C6), `-v --step7`, base 2a83d92, head ab23bd7: exit 0, `PASS slice=D`. Steps 1 to 6 ok with three exceptions used (the three name lines, one hunk and two changed lines each). Step 7: 5 binaries, 84 help texts, 1,721 `go list -deps` lines and 157 capslock pairs, equal after the reverse map. Not run on the final HEAD, see Deviations.
- The 311 distinct added and 312 distinct removed lines were listed with counts before the commit. The removed list was read in full; the added list was read with long lines cut, and a Perl map of the removed list onto the added list proves them equal apart from the three name lines. No carriage returns.

### Proofs

- The plan's verify, corrected (see Deviations), and `go test -count=1 -timeout 15m ./...`: the corrected verify prints verify-ok and exits 0, and `go test` printed 36 ok lines and exit 0 on the first run (no `clock_regression` failure). No Go file changes, so no lint, build matrix or `-race` run.
- Docs against the code: all 187 distinct flag name and help pairs of `docs/cli-reference.md` equal the flag definitions of the five binaries (the code side parsed by script; types were not compared, non-zero defaults equal the `-h` output of the built binaries); the command lists, version lines, config path, pipe name, unit users and drop-in name equal the code. CONTRIBUTING's 32 required checks equal `main-integrity.json`. Every relative link of the seven docs resolves, and every file, test and identifier that README, the ADRs, the issue forms and `test/manual/README.md` name exists; that README's parameters and exit codes equal the script. In the open plans every repository path exists or is a file the plan creates (break-glass files in 03-14, `test/e2e/v4_rehearsal_test.go` in 03-15); `CERTLEASE_V4_SHAPE` is read only by that new test.

### Deviations

- The verify's name-token clause, uncorrected, also prints the four `KEYROSTER_BOT_GH_CONFIG:-` tokens of `scripts/gh-as-bot.sh` and `scripts/merge-gate.sh` (the token class takes the `:-`). With the exclusion `KEYROSTER_BOT_GH_CONFIG(:-)?` it exits 0; the two forms differ by exactly those four tokens.
- The checker was not run on the final HEAD, because STATE.md keeps its dated lines under the old name. Instead `git diff --stat` from ab23bd7 to the docs commit names only STATE.md and this file, and the full diff of both was read.
- The status, subsystem, tags and intro lines at the top of this file had stopped at C4; they now name A0 to C6 and D. C5's open item (manual README against its script) is closed: the README names `certlease-reject-test` and `certlease ca issue` as the script does. Two helper scripts were written with shell heredocs, not the Write tool.

### What stays UNVERIFIED

- 03-15 and 03-16 now name `$HOME/certlease-ceremony/...` and the SSH alias `certlease-signer-vm`. 03-15 copies `phase2/guard-literals.txt` from a folder that exists on the owner's machine under the old name, and the alias is the owner's ssh configuration; both need renaming there before those plans run. Not checkable from the repository.
- Wrong for another reason than the name, left as written: 03-16 puts the agent in `/usr/local/sbin` and the fetcher in `/usr/local/bin` while `install` runs both from one `--bin-dir` (default `/usr/local/bin`); CONTRIBUTING's rows for `e2e-probe` and `e2e-keyrotation` list fewer tests and tags than the workflow runs; README's Status paragraph still calls the trust core the current work; SECURITY.md says custody documentation will come (`docs/security/custody.md` exists) and names only the CLI and the signer in its scope. Nothing under `test/e2e` ran.

## E: the repository URLs

Base: origin/main 7d312ed (D merged, #159). The owner had renamed the GitHub repository to `Labontese/certlease` and `origin` names it. Two commits: 20e45e9 (the substitution; tree 8275bc6f5c4e675a8e2facba2056404da6317e37) and the docs commit that carries this section; it changes only this file, ROADMAP.md and STATE.md. No Go logic, script logic or workflow changes.

- `Labontese/keyroster` becomes `Labontese/certlease` outside `.planning`, and README's `cd keyroster` becomes `cd certlease`: 13 files, 19 lines each way. They are README (three badges, the Scorecard viewer link, the clone URL, the Issues link), SECURITY.md, the three issue forms (the advisory link), the five unit files under `deploy/systemd/`, the two `Documentation=` strings in `internal/agent/apply/units.go`, and `repo=` in `scripts/apply-rulesets.sh` and `scripts/apply-security-settings.sh`. Neither script was run and no GitHub setting changed. Every other byte of those lines is unchanged; no carriage returns.
- Finished `.planning` files keep the old URL. ROADMAP marks 03-13r `[x]` in the form 03-13b's entry used, and the Phase 3 counts go to 44/49. STATE: `stopped_at`, `last_updated`, `completed_plans` 79 and `Plan: 44 of 49`; the next plan is 03-13c. No older section of this file is edited.

### Proofs

- `git grep 'Labontese/keyroster' -- ':!.planning'` finds nothing, and `git grep 'cd keyroster'` finds only `.planning` files.
- `gofmt`, `go mod verify` and `go test -race -count=1 -timeout 15m ./...`: exit 0 on the first run, 36 ok lines, no `clock_regression` failure. golangci-lint for linux, windows and darwin: 0 issues each.
- Reverse-substitution check, sha256 010777f5904599ca12d4999bc5596589c0573c09353657e415ddf813736afcaf (as in C1 to D), `-v --step7`, base 7d312ed, head 20e45e9: exit 0, `PASS slice=E`. Steps 1 to 6 ok; step 7: 5 binaries, 84 help texts, 1,721 `go list -deps` lines and 157 capslock pairs, equal after the reverse map. Not run on the final HEAD: `git diff --stat 20e45e9 HEAD` names only ROADMAP.md, STATE.md and this file.
- Anonymous requests to the changed URLs: the repository, its clone URL, both workflow badges and workflow pages, the issues page and the three runbook blobs answer 200.

### What stays UNVERIFIED

- Scorecard: the badge URL redirects to a badge that reads "invalid repo path", the API answers 404 for the renamed repository, and the viewer answers 200 with a page that proves nothing about a result. It needs a Scorecard run on main, and the owner step of re-registering the project is still open.
- `security/advisories/new` redirects an anonymous request to the sign-in page; it was not followed.
- An agent installed before E keeps the old URL in its unit files until it is reinstalled; GitHub redirects it. Nothing under `test/e2e` ran, and the CI lanes show on the pull request.
