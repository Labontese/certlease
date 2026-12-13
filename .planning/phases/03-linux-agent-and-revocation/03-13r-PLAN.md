---
phase: 03-linux-agent-and-revocation
plan: 13r
type: execute
wave: 43
depends_on: ["03-13b"]
files_modified:
  - "every tracked file outside .planning/ that names the old product name (about 590 files at the base; each slice's residue grep lists its own)"
  - "file and directory renames: cmd/keyroster, cmd/keyroster-agent, cmd/keyroster-agent-fetch, cmd/keyroster-signer, cmd/keyroster-server, deploy/systemd/keyroster-*, deploy/sysusers.d/keyroster.conf, test/capslock/keyroster-*.json"
  - test/vectors/*.hex (the 21 vectors that carry the name)
  - test/vectors/checkpoint_ed25519.golden
  - test/vectors/checkpoint_ecdsa_p256.golden
  - test/vectors/bundle_genesis_v1.json
  - test/vectors/bundle_rotation_v1.json
  - cmd/keyroster/testdata/ceremony/*.golden
  - internal/rootceremony/testdata/summary/*.golden
  - internal/trust/oldname_test.go
  - internal/trust/helpers_test.go
  - internal/krl/oldname_test.go
  - internal/tlog/oldname_test.go
  - internal/signer/oldname_test.go
  - internal/adminauth/oldname_test.go
  - docs/format-registry.md
  - .golangci.yml
  - scripts/testonly-firewall.sh
  - scripts/capslock-check.sh
  - .github/workflows/*.yml
  - test/systemd/smoke.sh
  - .planning/phases/03-linux-agent-and-revocation/03-13r-PLAN.md
  - .planning/phases/03-linux-agent-and-revocation/03-13c-PLAN.md
  - .planning/phases/03-linux-agent-and-revocation/03-13d-PLAN.md
  - .planning/phases/03-linux-agent-and-revocation/03-14-PLAN.md
  - .planning/phases/03-linux-agent-and-revocation/03-15-PLAN.md
  - .planning/phases/03-linux-agent-and-revocation/03-16-PLAN.md
  - .planning/todos/pending/*.md
  - .planning/ROADMAP.md
  - .planning/STATE.md
  - .planning/PROJECT.md
  - .planning/REQUIREMENTS.md
  - .claude/CLAUDE.md
autonomous: false
requirements: []

must_haves:
  truths:
    - "Owner decisions (2026-12-12): the product is certlease; the rename is a clean break in every signed and stored format, with no dual acceptance; it runs before 03-13c; the kept names stay as listed"
    - "After D, the old name occurs outside .planning/ only as a kept name (the bot identity, repository URLs until E, the Phase 2 legacy file names, the trust test seed) or in the five oldname_test.go files; no file or directory name carries it; no vector carries it in hex"
    - "An artifact under an old tag is refused: a trust bundle, a policy, a KRL manifest, a log leaf, a bundle whose log origin has the old prefix, a signed revoke request and a signed admin API request, each beside a twin under the new tag that is accepted"
    - "The two checkers the slices rely on were shown, before A0, to pass a clean case and to fail each seeded bad case; every slice runs the checker whose hash A0's SUMMARY pins"
    - "Every mechanical slice passes the reverse-substitution check: both trees, mapped back to the old name, are equal apart from the slice's listed exceptions, and every kept name has the same count before and after"
    - "Every silent gate is shown to run after the slice that renames its pair: TESTONLY entries, depguard globs, the skip-instead-of-fail variables, the threshold defaults, the agent's e2e build tag, the build loops and the tag walker of TestSignedRequestsBindInstallation"
    - "Builds, vet and test compilation pass for GOOS linux, windows and darwin and every build tag; help texts, go list -deps and capslock output are equal to the base apart from the renamed names"
  artifacts:
    - path: "docs/format-registry.md"
      provides: "the recorded owner exception to read-forever for the 03-13r clean break"
      contains: "03-13r"
    - path: "internal/tlog/oldname_test.go"
      provides: "a leaf under the old domain is refused"
      contains: "func TestOldNameRefused("
    - path: "internal/trust/oldname_test.go"
      provides: "a bundle and a policy signed under the old namespaces, and a bundle with the old log origin prefix, are refused"
      contains: "func TestOldNameRefused("
    - path: "internal/adminauth/oldname_test.go"
      provides: "an admin API request signed under the old namespace is refused"
      contains: "func TestOldNameRefused("
  key_links:
    - from: "internal/wire/installation_test.go"
      to: "internal/wire, internal/tlog, internal/trust, internal/krl, internal/directory, internal/adminauth, internal/agent/enroll, internal/serverclient"
      via: "the walker's prefix and its table change in B with the constants, and its two-way compare fails if either is stale"
    - from: ".golangci.yml"
      to: "cmd/certlease-signer, cmd/certlease-agent"
      via: "the depguard files: globs change in the slice that renames each directory, and a deliberate violation proves the rule still applies"
    - from: ".github/workflows/*.yml"
      to: "the tests and scripts that read CERTLEASE_* variables"
      via: "A0 renames both sides; a scripted set comparison and forced failures prove each gate still reads its variable"
---

<objective>
Rename the product from keyroster to certlease, before 03-13c and so before the 03-15 ceremony.

The rename is a substitution of an equal-length name (9 ASCII bytes in every case form), so length prefixes, column alignment and the key ID budget do not move. It is cut into slices that each leave main building and green. Each mechanical slice is proven by a reverse substitution: map both trees back to the old name and compare. Only B changes signed or stored formats, and only B gets the full review process.

Threat-model note. The clean break means an artifact signed or stored under an old tag is refused by every new verifier: bundles and policies the root signed, the signer's log, KRL manifests, directories, requests and the agents' state. No verifier accepts both names. B proves the refusal for the trust bundle, the policy, the KRL manifest, a log leaf, the log origin in a bundle, a signed revoke request and a signed admin API request, and that each twin under the new tag is accepted. The lab installs are wiped and reinstalled by the owner after C6, the last slice that changes a runtime name. E changes only the repository URL that the agent writes into its units.

Non-goals:
- the short forms: the key ID versions `kr1/`, `kr2/`, `kr3/`, the join prefix `kr-join-v1:` and the `kr-*` CSS classes and DOM ids;
- `.planning` history: finished plans, summaries, reviews, quick tasks and completed todos;
- the bot identity: the account `keyroster-bot`, its gh config directory `gh-keyroster-bot` and `KEYROSTER_BOT_GH_CONFIG` in scripts/gh-as-bot.sh and scripts/merge-gate.sh;
- `Labontese/keyroster` repository URLs, badges, the Scorecard link and `repo=` in the apply scripts, until the owner renames the GitHub repository (slice E);
- the Phase 2 legacy layout names `50-keyroster.conf` and `/etc/ssh/keyroster_user_ca.pub` (planner decision "The Phase 2 layout keeps its names");
- the trust test seed `keyroster-test-p256` (planner decision "The trust test seed keeps its text");
- the older working name `ssh-cert-manager` outside PROJECT.md, REQUIREMENTS.md and .claude/CLAUDE.md (D), and the local checkout's directory name.
</objective>

<execution_context>
@~/.claude/gsd-core/workflows/execute-plan.md
@~/.claude/gsd-core/templates/summary.md
</execution_context>

<context>
@.planning/phases/03-linux-agent-and-revocation/03-13b-PLAN.md
@docs/format-registry.md

03-13b's delivery protocol holds with this plan's names. What differs:
- **One pull request per slice**, branched from origin/main once the slice before it has merged; each records its base SHA. Each merge leaves main building and green.
- **Tracking.** This plan lands with A0. A0 also lists 03-13r on ROADMAP.md as wave 43, before 03-13c, moves 03-13c to 03-16 one wave on (44 to 48), and sets 03-13c's `depends_on` to `["03-13r"]`. Each slice updates ROADMAP and STATE as the protocol requires; 03-13r becomes `[x]` in E. `03-13r-SUMMARY.md` gains one section per slice, in the same push as the slice.
- **Lean process (owner, 2026-12-09).** Only B gets the full process (a Codex lens at high and up to two skeptics). Every other slice gets a lean review. Results of medium and above are fixed before merge; lows go to the backlog. One CI round.
- **Lint before push.** The executor runs golangci-lint locally for GOOS linux, windows and darwin before each push.
- **Run commands in Linux.** Every verify line runs inside `bash scripts/linux.sh` or a Linux shell. Git Bash rewrites arguments that look like paths before a native program sees them (`https://github\.com/x` reaches git as `https://github/.com/x`), so a grep run there can match nothing. Patterns use `[.]` where they sit outside linux.sh. The checker variables (`RENAME_CHECK`, `GO_RESIDUE`, `BASE`, `R0DIR`) are set in the Linux shell; from Windows, WSLENV passes them through.
- **Substring, not word.** Substitutions match the name as a substring, never with a word boundary: the name occurs inside identifiers (`KeyrosterDir`, `runKeyroster`), after escapes (`\x1b[2Kkeyroster`, `\nkeyroster`) and after format verbs (`%skeyroster-agent`). Within a slice's tokens, longer tokens are replaced first.
- **Case.** The four case forms map as `keyroster` to `certlease`, `KEYROSTER` to `CERTLEASE`, `Keyroster` to `Certlease` and `KeyRoster` to `CertLease`. The owner confirmed this style (open point 1).
- **Scope.** Slices A0 to C6 change no file under `.planning/` except this plan, its SUMMARY, ROADMAP.md and STATE.md. D changes the living planning files and nothing in `.planning` history.
- **Stop rule.** Stop and report if a slice's diff changes a token outside its list, shows an exception the reverse-substitution check does not list for it, touches a kept name, or passes its estimate by more than about a fifth.
- **Between slices.** main is consistent at every merge, but a binary built from one slice does not talk to one built before it. Nobody upgrades a lab install during 03-13r.
- **Local push checks.** Every slice re-adds existing lines with only the name changed, and a renamed file shows every line as added. Before each push the executor runs the local push checks' scan without pushing and lists to the owner each existing line it flags; narrow per-slice allow entries, which the owner approved, cover them and are removed after the merge.
- Comments that need a plan reference cite `(03-13r)`.
</context>

## Owner decisions (final; do not ask again)

Daniel, 2026-12-12: "certlease, kör", then "kör" on the proposal this plan follows.

- **The name is certlease.** The substitution preserves case as stated in the context. The style of the mixed forms is the one point left open to the owner.
- **Clean break.** The 20 strings of the format registry's tag table become `certlease/...`: the 18 versioned tags, the log origin prefix `keyroster/log/` and the probe principal prefix `keyroster-probe:`. No verifier accepts both names. The owner wipes and reinstalls the lab.
- **Two recorded exceptions.** docs/format-registry.md records an owner exception to "read forever" for this break. The rule "a regenerated golden must show only added lines" (cmd/keyroster/ceremony_golden_test.go:23) records an owner exception that covers every 03-13r pull request that touches a golden, not only the formats slice.
- **Before 03-13c.** 03-13r is listed on ROADMAP.md before 03-13c and runs before the 03-15 ceremony.
- **Kept names.** As listed in the objective's non-goals. scripts/merge-gate.sh checks the bot's login by name, so renaming it would refuse every merge.
- **Process.** Slices of about 1,500 changed lines at most; full review only for the slice that touches internal/trust, the signer, audit or krl in substance (B); one CI round; SUMMARY in the same push.
- **Push checks.** Narrow allow entries per slice for existing lines that a rename re-adds, listed to the owner before each push and removed after the merge.

## Planner decisions

- **How lines are counted.** The estimates count git's insertions plus deletions, as 03-13b's stop rule does. A substituted line counts twice.
- **Slices above about 1,500 lines, on purpose.**
  - A changes the module path. Go needs every import to name the module path in go.mod, so a partial change does not compile. It cannot be split.
  - B may reach about 1,800: one regeneration of the fixtures, one full review. A split would regenerate the same fixtures twice, and the clean-break tests are red until the tags change.
  - C5 (about 2,700) changes the bare name in code, tests, scripts, workflows, deploy files, web assets and the docs that tests read. The CLI's text is pinned three ways: by its own tests, by the e2e tests and by the runbook tests that compare docs with it. cmd/keyroster and test/e2e hold about 630 of the roughly 730 Go lines in C5. A cut by pairs (docs and the tests that read them against the rest) or by directory puts a producer and a pinning test on different sides, by reading. C5 is therefore one slice. The executor tries a cut on a scratch branch (task C5); it is taken only if the first half alone passes every lane locally, the e2e tags included (open point 2).
  - All of them are mechanical. The reverse-substitution check reduces their review to its exception list, which is empty for A and C5 apart from the SUMMARY and tracking lines.
- **Uniform tokens.** Each slice applies its own tokens to every file in scope at once: code, tests, docs, scripts, workflows, deploy files. A test literal and the text it pins therefore always change together.
- **Cross-token lines.** Where one name reaches another slice's name through a glob, a relative path, a near miss or a loop word, the slice that renames the target also takes that form:
  - B takes `keyroster-*` (the `denyusers` glob that must match the probe account, internal/agent/apply/account_test.go:378) and `keyroster-prob` (which covers the account, the prefix and the near-miss inputs `keyroster-prob:a` and `keyroster-prob:web1` in internal/cert/builder_test.go:696 and internal/agent/apply/probegate_test.go:362).
  - C1 takes `Include keyroster-test` (the relative sshd Include in test/distro/refusals_test.go:119-133, whose files C1's path token moves) and the agent's path without its leading slash, `etc/ssh/keyroster` (cmd/keyroster-agent/units_test.go:92-123 joins it under a test root).
  - C4 takes the CLI's binary name where a script builds it from its directory name: the loop word in `for cmd in keyroster ` (.github/workflows/piv.yml:124, test/systemd/smoke.sh:134), the install line's `"$bin/keyroster"` (smoke.sh:137) and the command word of the four CLI calls that use the installed binary (smoke.sh:180, 189, 230, 247).
- **Where the unsigned wire strings go.**
  - The `Keyroster-Admin-*` headers and `Keyroster-Custody` go to B. The CLI, the server and the fetcher must agree on them, no single component owns them, and they are the only users of the `Keyroster-` case form.
  - The Windows pipe prefix `\\.\pipe\keyroster-agent-` (and its `//./pipe/keyroster-agent-` form) goes to B. Windows OpenSSH reads it from the user's ssh config, so it is a counterpart's name. Its token also contains `keyroster-agent`; renaming it first lets C1 rename `keyroster-agent` everywhere without a carve-out.
  - The session cookie `__Host-keyroster-session` goes to C3: the server writes and reads it, and no other binary does.
  - The Unix socket defaults `/run/keyroster-signer/signer.sock` and `/run/keyroster-signer-agent/agent.sock` go to C2. They follow the signer units' runtime directories, and C2's token rule changes the server and CLI defaults with them.
  - The systemd credential name `keyroster-software-passphrase` goes to C2 with the signer's units.
- **Example host names go to B.** `keyroster.example`, `keyroster.example.org`, `keyroster.example.com` and `keyroster.localhost`, in any case, sit inside signed and hashed fixtures: the policy's RP ID and origins in ceremony goldens, and the passkey's clientDataJSON origin in `leaf_login_issue_v1.hex`. Renaming them in B keeps every fixture regeneration in one slice. The absence check in cmd/keyroster/user_test.go:489 (`"KeyRoster"`) moves with its host on line 487; split from it, the check would pass without testing anything.
- **The probe account goes with its prefix.** `keyroster-probe` (the account) and `keyroster-probe:` (the principal prefix) are defined side by side (internal/cert/builder.go:44-45) and listed together in the registry's reserved names. Both go to B.
- **The trust test seed keeps its text.** internal/trust/helpers_test.go:31 derives the P-256 test key from `SHA-256("keyroster-test-p256" || n)`. Every test key of goldenBundle, the bundle vectors' log origin and the fingerprints in 26 ceremony and summary goldens come from it. Renamed, every one of them would change in a slice that should change none. The literal stays; B adds a comment beside it that says why, without naming the product. It is on the keep list, and C5, C6 and D skip it.
- **The heartbeat hash goes to C1.** `statusSHA256Pre0312c` (internal/agent/heartbeat/heartbeat_test.go:390) hashes a fixture that holds the agent's version string and `/etc/ssh/keyroster` paths. Those are agent names, so C1 recomputes it. The signing-bytes hash of TestIssueRequestBytesUnchanged (internal/wire/wire_test.go:653) covers a tag, so B recomputes it. The body hash on line 656 holds no tag and does not change.
- **Recomputed hashes are checked from outside.** Each recomputed constant must equal SHA-256 of the base's bytes with the substitution applied. The executor computes that from the base's output, not from the code under test, and records both values in the SUMMARY.
- **The randomized golden.** TestCheckpointGolden signs `checkpoint_ecdsa_p256.golden` with crypto/rand (internal/tlog/notesig_test.go:160-161, 246), so every `-update` writes new signature bytes. B regenerates it once. B's rerun check restores it before it compares and then runs TestCheckpointGolden without `-update`, which verifies the committed note with two verifiers.
- **The Phase 2 layout keeps its names.** `50-keyroster.conf` and `/etc/ssh/keyroster_user_ca.pub` name files that the Phase 2 runbook wrote by hand on real hosts. The agent recognises them to take such a host over (internal/agent/apply/adopt.go:49-55), and 03-16 takes over the 02-14 hosts that way. Renamed, the agent would no longer see those files. They stay, in code, tests and the runbook section that describes the old layout (open point 4).
- **Old-name tests derive the old tag.** Each oldname_test.go builds the old tag as `strings.Replace(<constant>, "certlease", "keyroster", 1)`. Before B the replace changes nothing, so the refusal leaf fails on an assertion: a proper RED. These five files are the only code that may name the old product after D, apart from the kept names.
- **The checkers are tested first.** The reverse-substitution check and the Go residue check are written before A0 and shown to pass a clean case and to fail seeded bad cases (R0). A0's SUMMARY records the runs and pins both tools' hashes.
- **Variables first.** A0 renames every `KEYROSTER_*` variable except `KEYROSTER_BOT_GH_CONFIG`, on both sides at once. All skip-instead-of-fail gates are in that one slice, with scripted proofs.
- **No module fetch in the window.** From A until E the module path says certlease and the GitHub repository still says keyroster. Nothing fetches the module by path: there is no `go install` or `go get` of it in docs, workflows or scripts, tools/go.mod does not require it, there is no release configuration, and dependabot reads go.mod only. CI builds from the checkout. Each slice re-checks this (common proof 6).
- **Waves.** 03-13r takes wave 43; 03-13c, 03-13d, 03-14, 03-15 and 03-16 move to waves 44 to 48.

## The keep list

After D, `git grep -i keyroster` outside `.planning/` finds only these tokens, and each slice keeps their count equal to its base:
- `keyroster-bot`, `gh-keyroster-bot`, `KEYROSTER_BOT_GH_CONFIG`;
- `Labontese/keyroster` in repository URLs, and README.md's `cd keyroster` line, the directory that cloning the old URL gives (until E);
- `50-keyroster.conf`, `keyroster_user_ca.pub`;
- `keyroster-test-p256` in internal/trust/helpers_test.go (two at the base: the literal and the comment that states the formula);
- the single literal `"keyroster"` in each of the five `oldname_test.go` files (none at the base; B adds them).

Also unchanged, and checked: `kr1/`, `kr2/`, `kr3/`, `kr-join-v1:`, the `kr-*` classes and ids, and every `.planning` file outside the living set.

## Silent gates

Each pair changes in one slice, and that slice proves the gate ran.

| Gate | Pair | Slice | Proof that it ran |
|---|---|---|---|
| TESTONLY list (scripts/testonly-firewall.sh) | module path, entries `.../internal/webauthn/webauthntest`, `.../internal/server/servertest` | A | each entry resolves with `go list`; a scratch command (never committed) that imports `webauthntest` makes the script exit non-zero (A's verify) |
| skip-instead-of-fail variables | `*_REQUIRE_ORACLE`, `*_REQUIRE_SSH_AGENT`, `*_REQUIRE_INBOX_SSH`, `*_TPM_REQUIRE` in workflows and in the tests that read them | A0 | scripted (A0 gate block): with the tool hidden from PATH and the new variable set to 1, each gated test fails with its gate's message; with only the old name set, it skips. Oracle: internal/krl `TestOracleSSHKeygenKRL`; ssh-agent: cmd/keyroster `TestAgentLifetime`; swtpm: internal/keystore/tpm and cmd/keyroster-signer; inbox ssh.exe: internal/winagent `TestInboxSSHOffersAgentCert`, on Windows |
| systemd threshold defaults | `${KEYROSTER_*SECURITY_THRESHOLD:-N}` in test/systemd/smoke.sh:67-68 and agent-smoke.sh:42-43, and the values systemd.yml sets | A0 | scripted: each of the four assignment lines, run with only the new name set to a sentinel, yields the sentinel; with only the old name set, it does not |
| every `CERTLEASE_*` name | workflows and scripts that set one, tests and scripts that read one | A0 | scripted: the set of names that workflows and scripts set is contained in the set that code and scripts read |
| tag walker (internal/wire/installation_test.go:316) | its literal prefix, its table (lines 71-89) and the constants | B | the two-way compare passes and names exactly the 19 `certlease/` literals; dropping one table row fails it; no `keyroster/` tag literal is left in non-test Go |
| depguard `signer-no-network` (.golangci.yml:48) | `cmd/keyroster-signer` and its glob | C2 | each non-negated `files:` glob matches at least one Go file; a scratch file in the renamed signer directory that imports `net/http` fails golangci-lint with depguard |
| depguard agent rules (.golangci.yml:81, 97) | `cmd/keyroster-agent` and its globs | C1 | as above, with `net/http` and `os/exec` in the renamed agent directory |
| agent e2e build tag | `keyroster_e2e` in four `//go:build` lines, the `-tags` call sites (test/distro/run.sh, test/e2e/agent_apply_test.go) and the split string in cmd/keyroster/probeaccount_runbook_test.go:155 | C1 | `go list -tags certlease_e2e` lists both `probeoff_e2e.go` files and no `probeoff.go`; without the tag it lists `probeoff.go`; the split string assembles the tag the call sites pass |
| build loops | the loop words in .github/workflows/piv.yml:124, test/systemd/smoke.sh:134 and agent-smoke.sh:118, each built from `./cmd/$cmd` | C1, C2, C4 | common proof 2: every loop word names an existing directory under cmd/ |
| forbidigo path (.golangci.yml:127) | `cmd/keyroster/browser_*.go` | C4 | fails loudly when stale; golangci-lint passes on linux, windows and darwin |
| capslock baselines, dep-firewall targets, TestPaths | module path and command directories | A, C1, C2, C3 | fail loudly when stale; scripts/capslock-check.sh and scripts/dep-firewall.sh pass locally |

## Proofs every slice gives

1. **Tests.** `bash scripts/linux.sh 'exec 2>&1; test -z "$(gofmt -l .)" && go mod verify && go test -race -count=1 -timeout 15m ./...'`.
2. **The build matrix.** `go build ./...` and `go vet ./...` with CGO_ENABLED=0 for GOOS linux, windows and darwin; the CLI for GOOS freebsd, as ci.yml does. On linux, for each tag set `e2e`, `e2e,e2erotation`, `e2e,e2ekeyrotation`, `e2e,e2emachine`, `e2e,e2eprobe`, `e2e,systemdsmoke`, `e2e_pkcs11`, `e2e_tpm`, `e2edistro` and the agent's e2e tag (`keyroster_e2e` before C1, `certlease_e2e` from C1): `go vet -tags T ./...` and `go test -count=1 -run '^$' -tags T ./...`. `go list -deps -tags piv` and `-tags piv,pivfake` succeed; the piv lane compiles them with cgo. golangci-lint for linux, windows and darwin. `bash -n` passes on test/systemd/smoke.sh and agent-smoke.sh, and every build loop's words name existing directories: `for w in $(grep -hoP 'for cmd in \K[^;]+' .github/workflows/piv.yml test/systemd/smoke.sh test/systemd/agent-smoke.sh); do test -d "cmd/$w" || exit 1; done`.
3. **The reverse-substitution check** (kept outside the repo; each dispatch names it; its hash equals the one A0's SUMMARY pins). It maps both trees back to the old name, in all four case forms, in file contents, in hex inside `.hex` files and in file and directory names, and compares them. The trees must be equal apart from the slice's listed exceptions. It also checks that every added token belongs to the slice's token list, that the slice's old tokens are gone outside the keep list, and that every kept name has its base count. Its report goes into the SUMMARY.
4. **Help texts.** Base and slice binaries print every usage text: each binary with no argument, with `-h`, and each subcommand its dispatcher lists with `-h`. The slice's output, mapped back, equals the base's.
5. **Graphs.** `go list -deps ./cmd/...` for GOOS linux, windows and darwin, default and `-tags piv`, and the capslock output for the three baseline targets, mapped back, equal the base's.
6. **No module fetch.** `git grep -nE 'go (install|get) [^ ]*Labontese|proxy[.]golang[.]org' -- ':!.planning' ':!.claude'` finds nothing (.claude/CLAUDE.md cites the proxy as a research source), go.sum is unchanged, and tools/go.mod requires nothing of the main module.
7. **CI.** Every lane of the pull request is green: build-test, lint, cli-windows, cli-macos, the firewalls and capslock, codeql, workflow-lint, pr-title, e2e on both OpenSSH builds, e2e-rotation, e2e-keyrotation, the distro matrix, e2e-pkcs11, e2e-tpm, piv and systemd. The e2e-tpm and piv lanes show their `--- PASS:` lines. Lanes that local checks only compile (Windows, macOS, e2e, distro, piv, systemd) are why the cross-token forms above are planned, not found in CI.

## Slices and order

R0 runs first and opens no pull request. Merge order **A0, A, B, C1, C2, C3, C4, C5, C6, D**, then the owner renames the GitHub repository, then **E**. Each slice depends on the one before it. B follows A so that its full review reads stable import lines. C1 to C5 go from the longest tokens to the bare name. The owner wipes and reinstalls the lab after C6.

| id | goal | review | substituted lines | est. changed lines |
|---|---|---|---|---|
| R0 | the two checkers, with clean and seeded bad runs; no pull request | none | 0 | 0 in the repo |
| A0 | every `KEYROSTER_*` variable but the bot's; this plan; ROADMAP waves | lean | ~160 | 900-1,100 (about 600 are this plan) |
| A | the module path | lean | ~1,410 | 2,800-2,900, atomic |
| B | the 20 format strings, the wire headers, the pipe prefix, the example hosts, the probe glob and near misses; regenerated vectors and goldens; the clean-break tests; the registry exception | full | ~420, plus 49 fixtures | 1,550-1,800 |
| C1 | the agent: `keyroster-agent` (and `-fetch`), `/etc/ssh/keyroster` with and without its leading slash, `Include keyroster-test`, `00-keyroster.conf`, its user, units, build tag; heartbeat hash | lean | ~720, 21 renames | 1,400-1,550 |
| C2 | the signer: `keyroster-signer` (and `-agent`, `-piv`), `keyroster-admin`, the credential name, token labels, units | lean | ~780, 24 renames | 1,500-1,600 |
| C3 | the server: `keyroster-server`, the tailscale cert unit, `/etc/keyroster`, sysusers file, the cookie | lean | ~360, 7 renames | 700-800 |
| C4 | the CLI's directory and files: `cmd/keyroster`, `keyroster.exe`, the user config and ssh files, the build cache path, the test harness names, the binary name in the build loops and smoke.sh | lean | ~240, 106 renames | 450-550 |
| C5 | the bare name in code, tests, scripts, workflows, deploy, web assets and docs/runbooks, docs/security, docs/backends, docs/format-registry.md | lean | ~1,350 | 2,650-2,800, coupled |
| C6 | the bare name in Go comments and SQL migration comments | lean | ~430 | 800-900 |
| D | the docs no test reads (cli-reference, ADRs, README, SECURITY, CONTRIBUTING, issue forms, test/manual/README.md) and the living planning files | lean | ~340 | 650-800 |
| E | repository URLs, badges, the Scorecard link, `repo=` in the apply scripts, after the owner's GitHub rename | lean | ~20 | 40-60 |

Renames count no lines when git detects them; the slice's files keep their content apart from its tokens.

<tasks>

<task type="auto">
  <name>R0: Controls on the two checkers (before A0; no pull request)</name>
  <files>none in the repo; scratch branches from the base that are never pushed</files>
  <behavior>
    - The reverse-substitution check passes on the base against itself and fails on each of three seeded bad diffs, each at the step that should catch it.
    - The Go residue check reports a seeded string literal and a seeded identifier that hold the name, and does not report a comment.
  </behavior>
  <action>
The reverse-substitution check (`$RENAME_CHECK BASE HEAD SLICE`) is described in common proof 3. It reports every failing step, not only the first. The Go residue check (`$GO_RESIDUE [dir ...]`) parses each `.go` file with go/scanner in comment mode and prints `file:line:col token` for every STRING, CHAR and IDENT token that holds the name in any case, apart from the keep list. With no argument it reads the tracked `.go` files. Both live outside the repo; the dispatch names them.

On scratch branches from the base, each one commit:
- `r0-extra-token`: `keyroster-signer` renamed in one file; checked as slice A0. It must fail with "token outside the slice".
- `r0-kept-name`: `keyroster-bot` renamed in scripts/merge-gate.sh; checked as slice A0. It must fail with "kept name count".
- `r0-case-form`: `Keyroster-Custody` changed to `CERTLEASE-Custody` in one file; checked as slice B. It must fail with "unlisted difference".

`$R0DIR` is an absolute scratch directory outside the repo; the reports go there. `$R0DIR/seed` holds one Go file with `var _ = "x-keyroster"` and `var keyrosterX int`; `$R0DIR/comment` holds one with only `// keyroster`.

Record in A0's SUMMARY: each command, its exit code and the step its report names; the count the Go residue check prints on the base; and the SHA-256 of both tools. Each later slice records the hashes it ran. If a tool changes, its R0 runs are repeated and recorded in that slice.
  </action>
  <verify>
    <automated>bash scripts/linux.sh 'exec 2>&1; set -u; bad() { if "$RENAME_CHECK" "$BASE" "$1" "$2" >"$R0DIR/$1.txt" 2>&1; then return 1; fi; grep -q "$3" "$R0DIR/$1.txt"; }; "$RENAME_CHECK" "$BASE" "$BASE" A0 && bad r0-extra-token A0 "token outside the slice" && bad r0-kept-name A0 "kept name count" && bad r0-case-form B "unlisted difference" && test "$("$GO_RESIDUE" "$R0DIR/seed" | wc -l)" -eq 2 && test -z "$("$GO_RESIDUE" "$R0DIR/comment")" && test -n "$("$GO_RESIDUE")" && test -z "$(git status --porcelain --untracked-files=all | grep -v "^?? AGENTS.md$" | grep -v " [.]planning/")"'</automated>
    <fails_when>non-zero exit: the clean run fails, a seeded bad diff passes or fails at another step, the Go residue check misses a seeded token or reports a comment, or it reports nothing on the base</fails_when>
  </verify>
  <done>Both checkers have been seen to pass a clean case and to fail every seeded bad case; their hashes are pinned for the slices.</done>
</task>

<task type="auto">
  <name>A0: Test and CI variables, this plan and the ROADMAP</name>
  <files>every file that names a `KEYROSTER_*` variable other than `KEYROSTER_BOT_GH_CONFIG` (about 42 files: .github/workflows, scripts, test/, cmd/, internal/, docs/, CONTRIBUTING.md, deploy/systemd/keyroster-tailscale-cert.service); .planning/phases/03-linux-agent-and-revocation/03-13r-PLAN.md (new); 03-13c, 03-13d, 03-14, 03-15 and 03-16 PLAN.md (wave and 03-13c's depends_on only); .planning/ROADMAP.md; .planning/STATE.md</files>
  <behavior>
    - Every `KEYROSTER_` prefix of a variable name becomes `CERTLEASE_`, on the setting and the reading side, in one commit; `KEYROSTER_BOT_GH_CONFIG` stays.
    - ROADMAP lists 03-13r as wave 43 before 03-13c; the five open plans move one wave on.
  </behavior>
  <action>
Before the slice, the executor checks that T-03-500 to T-03-506 have no definition row in `.planning`, and runs the gate block's set comparison on the base with `KEYROSTER_` in place of `CERTLEASE_` (bot variable excluded). Its setter list, mapped, must equal the slice's.

The gate block below lands with this plan; the verify runs it from the plan file inside Linux. Each line must succeed.

```bash
# A0-GATES-BEGIN
set -euo pipefail
export CGO_ENABLED=0
unset CERTLEASE_SWTPM CERTLEASE_REQUIRE_ORACLE CERTLEASE_REQUIRE_SSH_AGENT CERTLEASE_TPM_REQUIRE
d=$(mktemp -d); ln -s "$(command -v go)" "$d/go"
run() { env PATH="$d" "$1=1" go test -count=1 -v -run "$2" "$3" 2>&1 || true; }
run CERTLEASE_REQUIRE_ORACLE '^TestOracleSSHKeygenKRL$' ./internal/krl/ | grep -q -- '--- FAIL: TestOracleSSHKeygenKRL'
run KEYROSTER_REQUIRE_ORACLE '^TestOracleSSHKeygenKRL$' ./internal/krl/ | grep -q -- '--- SKIP: TestOracleSSHKeygenKRL'
run CERTLEASE_REQUIRE_SSH_AGENT '^TestAgentLifetime$' ./cmd/keyroster/ | grep -q -- '--- FAIL: TestAgentLifetime'
run KEYROSTER_REQUIRE_SSH_AGENT '^TestAgentLifetime$' ./cmd/keyroster/ | grep -q -- '--- SKIP: TestAgentLifetime'
run CERTLEASE_TPM_REQUIRE . ./internal/keystore/tpm/ | grep -q 'swtpm not found and CERTLEASE_TPM_REQUIRE=1'
run CERTLEASE_TPM_REQUIRE . ./cmd/keyroster-signer/ | grep -q 'swtpm not found and CERTLEASE_TPM_REQUIRE=1'
run KEYROSTER_TPM_REQUIRE . ./internal/keystore/tpm/ | grep -q -- '--- SKIP'
n=0
while IFS= read -r l; do
  v=${l%%=*}; e=$(printf '%s\n' "$l" | grep -oE 'CERTLEASE_[A-Z_]+')
  test "$(env "$e=777" bash -c "$l; printf %s \"\$$v\"")" = 777
  test "$(env "KEYROSTER_${e#CERTLEASE_}=777" bash -c "$l; printf %s \"\$$v\"")" != 777
  n=$((n+1))
done < <(grep -hE '^[A-Z_]*THRESHOLD=' test/systemd/smoke.sh test/systemd/agent-smoke.sh)
test "$n" -eq 4
setters=$( { git grep -ohE 'CERTLEASE_[A-Z0-9_]+:' -- .github/workflows; git grep -ohE '(^|[[:space:];(])(export )?CERTLEASE_[A-Z0-9_]+=' -- '*.sh' '*.yml' '*.ps1'; } | grep -oE 'CERTLEASE_[A-Z0-9_]+' | sort -u)
readers=$( { git grep -ohE 'CERTLEASE_[A-Z0-9_]+' -- '*.go' '*.ps1'; git grep -ohE '([$][{]?|env:)CERTLEASE_[A-Z0-9_]+' -- '*.sh' '*.yml'; } | grep -oE 'CERTLEASE_[A-Z0-9_]+' | sort -u)
test -n "$setters"
test -z "$(comm -23 <(printf '%s\n' "$setters") <(printf '%s\n' "$readers"))"
# A0-GATES-END
```

The inbox ssh.exe gate runs on Windows: with `CERTLEASE_REQUIRE_INBOX_SSH=1` and PATH reduced to Go's directory, `go test -v -run '^TestInboxSSHOffersAgentCert$' ./internal/winagent/` must print "inbox ssh.exe not found and CERTLEASE_REQUIRE_INBOX_SSH=1". If the test finds ssh.exe by a fixed path, the SUMMARY says so and the forced failure stays UNVERIFIED; the set comparison still proves the name.

Required proofs: the four rows of the silent-gates table marked A0; R0's records and the tools' hashes; common proofs 1 to 7. Reverse-check exceptions: this plan file, the SUMMARY, the ROADMAP and STATE edits, and the five frontmatter edits.
  </action>
  <verify>
    <automated>test -z "$(git grep -nE 'KEYROSTER_' -- ':!.planning' | grep -v 'KEYROSTER_BOT_GH_CONFIG')" && bash scripts/linux.sh 'exec 2>&1; sed -n "/^# A0-GATES-BEGIN/,/^# A0-GATES-END/p" .planning/phases/03-linux-agent-and-revocation/03-13r-PLAN.md | bash -s && go test -race -count=1 -timeout 15m ./...'</automated>
    <fails_when>non-zero exit: a variable keeps the old prefix; a gated test does not fail with its gate's message under the new name, or does not skip under the old one; a threshold line ignores the new name or still reads the old one; a name that a workflow or script sets is read nowhere; or a test fails</fails_when>
  </verify>
  <done>Every test and CI variable has the new prefix on both sides, and each gate is shown to read it.</done>
</task>

<task type="auto">
  <name>A: The module path</name>
  <files>go.mod, tools/go.mod, every Go file that imports or names a package of the module (about 381 files), test/capslock/*.json, scripts/capslock-check.sh, scripts/testonly-firewall.sh</files>
  <behavior>
    - `github.com/Labontese/keyroster` becomes `github.com/Labontese/certlease` wherever it is a module or package path. Where it follows `https://`, `projects/` or `uri=` it is a repository URL and stays for E; that includes the two `Documentation=` lines that internal/agent/apply/units.go writes into the agent's units.
    - The command directories keep their names (C1 to C4).
  </behavior>
  <action>
Required proofs: the TESTONLY row of the silent-gates table; `scripts/capslock-check.sh` passes; common proofs 1 to 7, with proof 5's graphs equal once the module path is mapped back. If testonly-firewall.sh does not scan a new directory under cmd/, the executor puts the scratch command where it scans and says so in the SUMMARY. Reverse-check exceptions: none beyond the SUMMARY and tracking lines.
  </action>
  <verify>
    <automated>bash scripts/linux.sh 'exec 2>&1; set -e; test -z "$(git grep -nP "(?<!https://|projects/|uri=)github[.]com/Labontese/keyroster" -- ":!.planning")"; test "$(git grep -nE "(https://|projects/|uri=)github[.]com/Labontese/keyroster" -- ":!.planning" | wc -l)" -eq 16; for p in $(sed -n "/^TESTONLY=(/,/^)/p" scripts/testonly-firewall.sh | grep -o "github.com/[^ ]*"); do go list "$p" >/dev/null; done; bash scripts/testonly-firewall.sh; mkdir cmd/zzscratch; printf "package main\n\nimport _ \"github.com/Labontese/certlease/internal/webauthn/webauthntest\"\n\nfunc main() {}\n" >cmd/zzscratch/main.go; if bash scripts/testonly-firewall.sh; then rm -rf cmd/zzscratch; exit 1; fi; rm -rf cmd/zzscratch; bash scripts/capslock-check.sh; go test -race -count=1 -timeout 15m ./...'</automated>
    <fails_when>non-zero exit: an old module path is left, a repository URL changed, a TESTONLY entry does not resolve, the firewall passes a command that imports a test-only package, a firewall or capslock check fails, or a test fails</fails_when>
  </verify>
  <done>The module is github.com/Labontese/certlease; nothing else changed.</done>
</task>

<task type="auto" tdd="true">
  <name>B: Formats: the clean break</name>
  <files>the constants and every use of: the 18 versioned tags, `keyroster/log/` (tlog.OriginPrefix, trust.LogOriginPrefix), `keyroster tpm key probe`, `keyroster-prob` (the probe account, its prefix and the near-miss inputs), `keyroster-*`, the `Keyroster-Admin-*` and `Keyroster-Custody` headers, the Windows pipe prefix, the example host names; internal/wire/installation_test.go; internal/wire/wire_test.go; internal/trust/helpers_test.go (comment only); cmd/keyroster/ceremony_golden_test.go; docs/format-registry.md; the 21 hex vectors, the 2 checkpoint goldens, the 2 bundle JSON vectors, the 22 ceremony goldens and the 4 summary goldens; internal/trust/oldname_test.go, internal/krl/oldname_test.go, internal/tlog/oldname_test.go, internal/signer/oldname_test.go, internal/adminauth/oldname_test.go (new)</files>
  <read_first>`TestSignedRequestsBindInstallation` and `bindTagLiterals` (internal/wire/installation_test.go); `DecodeLeaf` (internal/tlog/leaf.go:220); `Bundle.Validate`'s origin check (internal/trust/bundle.go:261) and `requireSigners` (verify.go); `VerifyManifest` (internal/krl/manifest.go); the signer's check of a revoke request's evidence; `adminauth.Verify` and `ErrNamespace` (internal/adminauth/adminauth.go:94, 156-215); `TestCheckpointGolden` (internal/tlog/notesig_test.go:235); the registry's tag table and reserved names.</read_first>
  <behavior>
    - **Tags.** Every `keyroster/` that starts a tag becomes `certlease/`: an occurrence not preceded by `/`, `\`, `.`, `-` or a word character. That covers the 18 versioned tags, the origin prefix, and test-only tags such as `keyroster/x/v1`, `keyroster/other/v1` and `keyroster/test/v1`. It does not cover paths such as `cmd/keyroster/`, `/etc/ssh/keyroster/` or `keyroster/config.json` (C1, C4).
    - **Other strings.** `keyroster tpm key probe`; `keyroster-prob` (which covers `keyroster-probe`, `keyroster-probe:` and the near misses `keyroster-prob:a`, `keyroster-probex:a`, `xkeyroster-probe:a`, `keyroster-prob:web1`); `keyroster-*` (the `denyusers` glob); the `Keyroster-` header prefix; `\\.\pipe\keyroster-agent-` and `//./pipe/keyroster-agent-`; and the example hosts in any case, with user_test.go:489's `"KeyRoster"`.
    - **The trust test seed** `keyroster-test-p256` stays. B adds one comment line beside helpers_test.go:31: the seed keeps its pre-03-13r text so that the derived test keys, the bundle vectors and every fingerprint in the goldens stay the same.
    - **Regeneration**, in this order: `go test -count=1 ./internal/wire/ -update`, then `./internal/tlog/ -update` (its leaf tests read the wire vectors; it also rewrites the checkpoint goldens), then `./internal/trust/ -update`, then `./internal/directory/ ./internal/krl/ -update` (no change expected), then `go test -count=1 -run '^TestCeremonyGolden$' ./cmd/keyroster/ -update-golden` and `go test -count=1 ./internal/rootceremony/ -update-golden`. A hex substitution of a vector is no regeneration: two leaves carry the name under a signature (the passkey assertion in `leaf_login_issue_v1.hex`, the CA-signed probe certificate in `leaf_probe_issue_v1.hex`).
    - **Hand-pinned hash.** wire_test.go:653 is recomputed and checked from outside (planner decision); its comment says that 03-13r renamed the tag.
    - **Registry.** docs/format-registry.md records the owner exception: in 03-13r every tag in the table was renamed from the old product name's prefix to `certlease/`, as a clean break; no reader accepts the old tags; lab installs were wiped. The tag table, the reserved names and the paragraph on the tag walker use the new names. The exception names no old tag.
    - **Golden rule.** ceremony_golden_test.go's comment records the owner exception for 03-13r (2026-12-12): every 03-13r pull request may change golden lines; only B changes their bytes, and C4 moves them unchanged.
    - **Clean break.** TestOldNameRefused, one per package, each refusal leaf and each twin its own subtest at one level, seven pairs: internal/trust `bundle_old_namespace_refused`, `policy_old_namespace_refused`, `bundle_old_log_origin_refused`; internal/krl `manifest_old_namespace_refused`; internal/tlog `leaf_old_domain_refused`; internal/signer `revoke_request_old_namespace_refused`; internal/adminauth `admin_request_old_namespace_refused` (a request signed under the old namespace over a message that starts with it is refused with `ErrNamespace`). Each twin under the new tag is accepted.
  </behavior>
  <action>
Before any change, on the base: run each regeneration command twice and record which files change. The ECDSA checkpoint golden is expected to change on every run (randomized signature). Any other file that changes is named in the SUMMARY, joins the verify's restore-and-exclude list below, and gets its own check without `-update`, as the ECDSA golden does.

RED commit: the five oldname_test.go files. Each refusal leaf fails on an assertion, because before the rename the derived old tag is the current tag; each twin passes. GREEN commit: the substitution, the regeneration, the hash, the seed comment, the registry and the golden-rule comment; no test changes in GREEN except by the substitution.

Reverse-check exceptions, and nothing else:
- the 21 hex vectors: equal size, and after mapping back they differ only inside signature, assertion and certificate spans, which the SUMMARY lists per file;
- `checkpoint_ed25519.golden`: only the signature line; `checkpoint_ecdsa_p256.golden`: the signature line;
- the ceremony and summary goldens: only lines that carry a SHA-256 of a bundle (all bundles carry the origin) or of a policy that holds an example host;
- wire_test.go:653 and its comment; the seed comment in helpers_test.go; the registry exception; the golden-rule comment; the five new files.
The two bundle JSON vectors are not exceptions: mapped back, they must equal the base byte for byte.

Mutants (single lines on GREEN, never committed; each killed by the named leaf): the bundle verifier accepting the old namespace too (`bundle_old_namespace_refused`); the policy verifier likewise (`policy_old_namespace_refused`); the origin check accepting the old prefix (`bundle_old_log_origin_refused`); `DecodeLeaf` accepting the old domain (`leaf_old_domain_refused`); `VerifyManifest` accepting the old namespace (`manifest_old_namespace_refused`); the signer accepting the old revoke namespace (`revoke_request_old_namespace_refused`); `adminauth.Verify` accepting the old namespace (`admin_request_old_namespace_refused`); one row dropped from `bindTags` (TestSignedRequestsBindInstallation).

Required proofs: the walker row of the silent-gates table; common proofs 1 to 7.
  </action>
  <verify>
    <automated>bash scripts/linux.sh 'exec 2>&1; set -e; go test -count=1 ./internal/wire/ -update; go test -count=1 ./internal/tlog/ -update; go test -count=1 ./internal/trust/ -update; go test -count=1 ./internal/directory/ ./internal/krl/ -update; go test -count=1 -run "^TestCeremonyGolden$" ./cmd/keyroster/ -update-golden; go test -count=1 ./internal/rootceremony/ -update-golden; git checkout -- test/vectors/checkpoint_ecdsa_p256.golden; git diff --exit-code -- test/vectors cmd/keyroster/testdata internal/rootceremony/testdata; go test -count=1 -run "^TestCheckpointGolden$" ./internal/tlog/; n=$(go test -race -count=1 -v -run "^TestOldNameRefused$" ./internal/trust/ ./internal/krl/ ./internal/tlog/ ./internal/signer/ ./internal/adminauth/ | grep -c -- "--- PASS: TestOldNameRefused/"); test "$n" -eq 14; go test -race -count=1 -v -run "^TestSignedRequestsBindInstallation$" ./internal/wire/; go test -race -count=1 -timeout 15m ./...; test -z "$(git grep -nP "(?<![/\\\\.\\w-])keyroster/(?!config[.]json)|keyroster tpm key probe|keyroster-prob|keyroster-[*]|Keyroster-|pipe.{1,2}keyroster-agent" -- ":!.planning" ":!**/oldname_test.go")"; test -z "$(git grep -niE "keyroster[.](example|localhost)" -- ":!.planning")"; test -z "$(git grep -li 6b6579726f73746572 -- ":!.planning")"; test "$(git grep -c keyroster-test-p256 -- internal/trust/helpers_test.go | cut -d: -f2)" -eq 2'</automated>
    <fails_when>non-zero exit: a deterministic regeneration changes a committed file; the restored ECDSA golden no longer verifies; fewer or more than 14 clean-break subtests pass (seven leaves and seven twins); the walker test fails; a test fails; an old format string, probe form, glob, example host or hex form of the name is left; or the trust test seed changed</fails_when>
  </verify>
  <done>Every signed and stored format uses certlease tags; an artifact under an old tag is refused and its twin accepted; the registry and the golden rule record the owner's exceptions; the trust test keys are unchanged.</done>
</task>

<task type="auto">
  <name>C1: The agent</name>
  <files>cmd/keyroster-agent (to cmd/certlease-agent), cmd/keyroster-agent-fetch (to cmd/certlease-agent-fetch), test/capslock/keyroster-agent*.json (renamed), internal/agent/**, internal/agent/heartbeat/heartbeat_test.go, test/distro/refusals_test.go, .golangci.yml, scripts, workflows, test/, docs and other files that name the agent's tokens</files>
  <behavior>
    - Tokens: `keyroster-agent` (which covers `keyroster-agent-fetch`, the units, the `keyroster-agent` user, `/var/lib/keyroster-agent*`, `/etc/keyroster-agent`, the OpenRC scripts, the capslock baseline names, the version prefix and the mTLS client name); `etc/ssh/keyroster` when not followed by `_`, with or without its leading slash (which covers `/etc/ssh/keyroster-test/...` in the distro tests and the slashless joins in cmd/keyroster-agent/units_test.go), and its `"ssh", "keyroster"` path-join form; `Include keyroster-test` (the relative sshd Include in test/distro/refusals_test.go); `00-keyroster.conf`; `KeyrosterDir` and `applierKeyrosterDir`; `keyroster-selftest`; `keyroster_e2e` and the split string `"keyroster_" + "e2e"`.
    - Kept: `50-keyroster.conf` and `/etc/ssh/keyroster_user_ca.pub`.
    - heartbeat_test.go:390 is recomputed and checked from outside; its comment says that 03-13r renamed the fixture.
  </behavior>
  <action>
Required proofs: the depguard agent row, the build-tag row and the build-loop row of the silent-gates table; capslock and dep-firewall pass; common proofs 1 to 7, including the e2e-distro lane. Reverse-check exceptions: heartbeat_test.go:390 and its comment.
  </action>
  <verify>
    <automated>bash scripts/linux.sh 'exec 2>&1; set -e; test -z "$(git grep -nP "keyroster-agent|etc/ssh/keyroster(?!_)|\"ssh\", \"keyroster\"|Include keyroster-test|00-keyroster[.]conf|KeyrosterDir|keyroster-selftest|keyroster_e2e|\"keyroster_\" [+] \"e2e\"" -- ":!.planning")"; test "$(git ls-files | grep -c keyroster-agent)" -eq 0; go list -tags certlease_e2e -f "{{.GoFiles}}" ./cmd/certlease-agent ./internal/agent/apply | grep -c probeoff_e2e.go | grep -qx 2; go list -f "{{.GoFiles}}" ./cmd/certlease-agent | grep -q "probeoff.go"; bash scripts/capslock-check.sh; bash scripts/dep-firewall.sh; go test -race -count=1 -timeout 15m ./...'</automated>
    <fails_when>non-zero exit: an agent token or file name is left, the e2e tag does not select its files, a firewall or capslock check fails, or a test fails</fails_when>
  </verify>
  <done>The agent, its files, units, user and build tag carry the new name; the distro tests' Include paths match their files; the Phase 2 legacy names still match real hosts.</done>
</task>

<task type="auto">
  <name>C2: The signer</name>
  <files>cmd/keyroster-signer (to cmd/certlease-signer), deploy/systemd/keyroster-signer.service, keyroster-signer-agent.service and keyroster-signer.service.d/ (renamed), test/capslock/keyroster-signer.json (renamed), internal/keystore/**, .golangci.yml, scripts/softhsm-setup.sh, workflows, test/, docs and other files that name the signer's tokens</files>
  <behavior>
    - Tokens: `keyroster-signer` (which covers `-agent`, `-piv`, `/var/lib/keyroster-signer`, `/etc/keyroster-signer`, `/run/keyroster-signer*`, the units, the journal identifier, the retire-key proof text and the second loop word in piv.yml and smoke.sh), `keyroster-admin`, `keyroster-software-passphrase`, `keyroster-pcscd`, and the PKCS#11 token labels `keyroster-ca` and `keyroster-root` (also the runbook's FIDO application label).
  </behavior>
  <action>
Required proofs: the depguard `signer-no-network` row and the build-loop row of the silent-gates table; capslock and dep-firewall pass; the systemd lane passes with its thresholds; common proofs 1 to 7. Reverse-check exceptions: none beyond the SUMMARY and tracking lines.
  </action>
  <verify>
    <automated>bash scripts/linux.sh 'exec 2>&1; set -e; test -z "$(git grep -nP "keyroster-(signer|admin|software-passphrase|pcscd)|keyroster-(ca|root)\b" -- ":!.planning")"; test "$(git ls-files | grep -c keyroster-signer)" -eq 0; bash scripts/capslock-check.sh; bash scripts/dep-firewall.sh; go test -race -count=1 -timeout 15m ./...'</automated>
    <fails_when>non-zero exit: a signer token or file name is left, a firewall or capslock check fails, or a test fails</fails_when>
  </verify>
  <done>The signer, its units, users, paths and sockets carry the new name, and the signer's lint rule still applies to it.</done>
</task>

<task type="auto">
  <name>C3: The server</name>
  <files>cmd/keyroster-server (to cmd/certlease-server), deploy/systemd/keyroster-server.service, keyroster-tailscale-cert.service and .timer, deploy/sysusers.d/keyroster.conf (renamed), internal/server/session.go, workflows, test/, docs and other files that name the server's tokens</files>
  <behavior>
    - Tokens: `keyroster-server` (with `/var/lib/keyroster-server`), `keyroster-tailscale-cert`, `/etc/keyroster` when not followed by a word character or `-` (the server's TLS directory, with or without a trailing slash, as in docs/runbooks/server-install.md:189), `sysusers.d/keyroster` (the file name), `__Host-keyroster-session`.
  </behavior>
  <action>
Required proofs: dep-firewall passes; the systemd lane passes; common proofs 1 to 7. Reverse-check exceptions: none beyond the SUMMARY and tracking lines.
  </action>
  <verify>
    <automated>bash scripts/linux.sh 'exec 2>&1; set -e; test -z "$(git grep -nP "keyroster-server|keyroster-tailscale|/etc/keyroster(?![\\w-])|sysusers[.]d/keyroster|__Host-keyroster" -- ":!.planning")"; test "$(git ls-files | grep -cE "keyroster-server|keyroster-tailscale|sysusers[.]d/keyroster")" -eq 0; bash scripts/dep-firewall.sh; go test -race -count=1 -timeout 15m ./...'</automated>
    <fails_when>non-zero exit: a server token or file name is left, or a test fails</fails_when>
  </verify>
  <done>The server, its units, its TLS directory and its cookie carry the new name.</done>
</task>

<task type="auto">
  <name>C4: The CLI's directory and files</name>
  <files>cmd/keyroster (to cmd/certlease, with its testdata), .gitignore, .golangci.yml, cmd/certlease/config.go, knownhosts.go, user.go, dirpipe.go, machinerenew.go, scripts/build-openssh.sh, .github/workflows/piv.yml, test/systemd/smoke.sh, workflows, test/e2e harness files, docs and other files that name the CLI's tokens</files>
  <behavior>
    - Tokens: `cmd/keyroster` not followed by `-`; `/keyroster` and `/keyroster.exe` in .gitignore; `keyroster.exe`; `keyroster_known_hosts`, `keyroster_revoked_hosts`, `keyroster_ssh_config`; `keyroster-tls-root`; `keyroster-directory-v`; `.keyroster-` (the temporary certificate and the build stamp); `.cache/keyroster`; the CLI's config directory element in every form (`.config/keyroster`, the Windows and macOS config directories, `<user config dir>/keyroster`, `keyroster/config.json`, `keyroster/host-trust.json` and the path-join forms `"keyroster", "config.json"` and `configHome, "keyroster"`); the test harness names `runKeyroster`, `keyrosterBin`, `keyrosterExe`, `keyrosterWith*`.
    - **The binary name where a script builds it from its directory.** In .github/workflows/piv.yml and test/systemd/smoke.sh only: the loop word `for cmd in keyroster `, the install line's `"$bin/keyroster"`, and the command word of `keyroster root` and `keyroster ca` (smoke.sh:180, 189, 230, 247), which call the binary the install line puts on PATH. Their prose (comments, the piv echo line) stays for C5.
    - The goldens under cmd/keyroster/testdata move unchanged (the golden-rule exception covers the move).
  </behavior>
  <action>
Required proofs: golangci-lint passes on linux, windows and darwin (the forbidigo path); the build-loop row of the silent-gates table; the cli-windows, cli-macos, piv and systemd lanes pass; common proofs 1 to 7. Reverse-check exceptions: none beyond the SUMMARY and tracking lines; no golden's bytes change.
  </action>
  <verify>
    <automated>bash scripts/linux.sh 'exec 2>&1; set -e; test "$(git ls-files | grep -v "^[.]planning/" | grep -ci keyroster)" -eq 0; test -z "$(git grep -nP "cmd/keyroster(?!-)|keyroster[.]exe|keyroster_(known|revoked|ssh)|keyroster-tls-root|keyroster-directory-v|[.]keyroster-|[.]cache/keyroster|[.]config/keyroster|runKeyroster|keyroster(Bin|Exe|With)" -- ":!.planning")"; test -z "$(git grep -nP "for cmd in keyroster |[$]bin/keyroster\"|(^|[\\s(])keyroster (root|ca) " -- test/systemd/smoke.sh .github/workflows/piv.yml)"; bash -n test/systemd/smoke.sh; for w in $(grep -hoP "for cmd in \\K[^;]+" .github/workflows/piv.yml test/systemd/smoke.sh test/systemd/agent-smoke.sh); do test -d "cmd/$w"; done; go test -race -count=1 -timeout 15m ./...'</automated>
    <fails_when>non-zero exit: a file or directory name outside .planning still carries the name, a CLI token is left, a build loop names a missing directory, smoke.sh calls a binary under the old name, or a test fails</fails_when>
  </verify>
  <done>No tracked file or directory outside .planning carries the old name; the CLI's files on a user machine have the new name; every build loop builds an existing directory.</done>
</task>

<task type="auto">
  <name>C5: The bare name in code, tests and the docs that tests read</name>
  <files>every Go file (string literals and identifiers, not comments); the web templates and assets; scripts; workflows; deploy files; test/ shell and PowerShell files; docs/runbooks, docs/security, docs/backends and docs/format-registry.md</files>
  <behavior>
    - Every remaining occurrence in those files, outside Go comments and the keep list: the CLI's name in command lines and help, the e2e harness's binary name, page titles, the passkey RP display name (`rpDisplayName`), messages, test expectations, workflow steps and runbook prose.
    - The substitution tool skips Go comments, the keep list, the `"keyroster"` literal in each oldname_test.go and the trust test seed.
  </behavior>
  <action>
Optional cut, tried before the pull request only if the executor expects it to hold. On a scratch branch, apply the first half of a candidate cut alone and run common proofs 1 and 2 and every e2e tag set locally in WSL, with the namespace wrapper and the OpenSSH prefix, as 03-13b S8 did. Candidate: docs/runbooks, docs/security, docs/backends, docs/format-registry.md, the 27 test files that read them (`git grep -lE 'docs/(runbooks|security|backends|format-registry)' -- '*_test.go'`), internal/custodytext, internal/doctor and all of test/e2e as the second half. By reading it likely fails: the e2e tests pin text that cmd/keyroster and internal/server produce (for example test/e2e/agent_forget_test.go:124), and root_test.go and init_test.go run the CLI and read docs. If every run passes, the halves are two pull requests with this task's verify split by file set. Otherwise C5 is one slice, and the SUMMARY names the first failing pair.

Required proofs: common proofs 1 to 7, with proof 4 covering every help text. Reverse-check exceptions: none beyond the SUMMARY and tracking lines.
  </action>
  <verify>
    <automated>bash scripts/linux.sh 'exec 2>&1; set -e; go test -race -count=1 -timeout 15m ./...; test -z "$("$GO_RESIDUE")"; test -z "$(git grep -ohiP "[\\w./:-]*keyroster[\\w./:-]*" -- docs/runbooks docs/security docs/backends docs/format-registry.md scripts .github/workflows deploy internal/server/web "test/*.sh" "test/*.ps1" | grep -viE "^(.*keyroster-bot.*|KEYROSTER_BOT_GH_CONFIG|.*Labontese/keyroster.*|.*50-keyroster[.]conf.*|.*keyroster_user_ca[.]pub.*)$")"'</automated>
    <fails_when>non-zero exit: a test fails, the Go residue check reports a literal or identifier that holds the name outside the keep list, or a covered non-Go file holds a name token outside the keep list</fails_when>
  </verify>
  <done>Every name a user, an operator or a test sees in code, scripts, CI and the pinned docs is certlease.</done>
</task>

<task type="auto">
  <name>C6: The bare name in Go and SQL comments</name>
  <files>every Go file whose comments still name the product; internal/serverdb/migrations/*.sql and internal/signerdb/migrations/*.sql</files>
  <behavior>
    - Every remaining occurrence in a Go comment, outside the keep list. The comment that states the trust test seed's formula (internal/trust/helpers_test.go:28) keeps the seed's text.
    - Every remaining occurrence in a migration's `--` comments. The migrations are embedded and applied by version, not by hash (internal/serverdb/migrate.go:13-24); a fresh install after the wipe applies the new text.
  </behavior>
  <action>
Required proofs: common proofs 1 to 3; gofmt unchanged. Reverse-check exceptions: none beyond the SUMMARY and tracking lines. After C6 merges the owner may wipe and reinstall the lab: no later slice changes a runtime name. E changes only the repository URL in the agent's generated unit text, so an agent installed before E writes the old URL there until it is reinstalled.
  </action>
  <verify>
    <automated>bash scripts/linux.sh 'exec 2>&1; set -e; test -z "$(git grep -ohiP "[\\w./-]*keyroster[\\w./-]*" -- "*.go" "*.sql" ":!**/oldname_test.go" | grep -viE "^(.*keyroster-bot.*|KEYROSTER_BOT_GH_CONFIG|.*Labontese/keyroster.*|.*50-keyroster[.]conf.*|.*keyroster_user_ca[.]pub.*|.*keyroster-test-p256.*)$")"; go vet ./...; go test -count=1 ./...'</automated>
    <fails_when>non-zero exit: a Go file names the product outside the keep list, or vet or a test fails</fails_when>
  </verify>
  <done>No Go file names the old product outside the keep list.</done>
</task>

<task type="auto">
  <name>D: Prose docs and living planning files</name>
  <files>docs/cli-reference.md, docs/adr/*.md, README.md, SECURITY.md, CONTRIBUTING.md, .github/ISSUE_TEMPLATE/*.yml, test/manual/README.md; .planning/ROADMAP.md (open entries), .planning/STATE.md (current position and one dated note), .planning/PROJECT.md, .planning/REQUIREMENTS.md, the open plans 03-13c, 03-13d, 03-14, 03-15 and 03-16, .planning/todos/pending/*.md; .claude/CLAUDE.md (the project name in its project section)</files>
  <behavior>
    - The docs: every remaining occurrence outside the keep list. CONTRIBUTING's bot section keeps the bot's names.
    - The living planning files: every token class, as the slices before applied it, outside the keep list; 03-14's planned break-glass account and command take the new name.
    - ROADMAP's finished entries, STATE's dated decision lines and every other `.planning` file keep their text. STATE gains one dated note: the product is certlease since 03-13r; history before it uses the old name.
    - PROJECT.md, REQUIREMENTS.md and the project section of .claude/CLAUDE.md name the product certlease where they use the working name.
  </behavior>
  <action>
Required proofs: common proof 3, which for D also shows that no `.planning` file outside the living set changed. Reverse-check exceptions: the STATE note, the PROJECT and REQUIREMENTS title lines and the name line of .claude/CLAUDE.md.
  </action>
  <verify>
    <automated>bash scripts/linux.sh 'exec 2>&1; set -e; test -z "$(git grep -ohiP "[\\w./:-]*keyroster[\\w./:-]*" -- ":!.planning" ":!**/oldname_test.go" ":!README.md" | grep -viE "^(.*keyroster-bot.*|KEYROSTER_BOT_GH_CONFIG|.*Labontese/keyroster.*|.*50-keyroster[.]conf.*|.*keyroster_user_ca[.]pub.*|.*keyroster-test-p256.*)$")"; test "$(grep -v "Labontese/keyroster" README.md | grep -i keyroster)" = "cd keyroster"; test -z "$(git ls-files | grep -v "^[.]planning/" | grep -i keyroster)"'</automated>
    <fails_when>non-zero exit: the old name is left outside .planning and the keep list</fails_when>
  </verify>
  <done>Outside .planning history and the keep list, the repository names only certlease.</done>
</task>

<task type="checkpoint:human-action">
  <name>Owner: rename the GitHub repository</name>
  <action>After D merges, the owner renames the repository to `Labontese/certlease` in GitHub's settings. Then the owner checks that the bot still pushes and merges (scripts/merge-gate.sh), that `gh api repos/Labontese/certlease` answers, and whether the Scorecard project needs to be registered again.</action>
  <done>The repository is Labontese/certlease and the bot works on it.</done>
</task>

<task type="auto">
  <name>E: Repository URLs</name>
  <files>README.md, SECURITY.md, .github/ISSUE_TEMPLATE/*.yml, deploy/systemd/*.service and *.timer, internal/agent/apply/units.go and its tests, scripts/apply-rulesets.sh, scripts/apply-security-settings.sh, .planning/ROADMAP.md, .planning/STATE.md</files>
  <behavior>
    - `Labontese/keyroster` becomes `Labontese/certlease` in URLs, badges, the Scorecard link, `repo=` and the README's clone directory.
    - 03-13r becomes `[x]` on ROADMAP.
  </behavior>
  <action>
Required proofs: common proofs 1, 3 and 7; scripts/apply-rulesets.sh is not run by the executor (the owner's standing OK covers it after "mergad").
  </action>
  <verify>
    <automated>test -z "$(git grep -n 'Labontese/keyroster' -- ':!.planning')" && bash scripts/linux.sh 'exec 2>&1; go test -race -count=1 -timeout 15m ./...'</automated>
    <fails_when>non-zero exit: an old repository URL is left, or a test fails</fails_when>
  </verify>
  <done>Every link points at the renamed repository.</done>
</task>

</tasks>

<threat_model>
## Trust Boundaries

| Boundary | Description |
|----------|-------------|
| old installs → new verifiers | every artifact written under an old tag meets code that knows only the new tags |
| repository → CI gates | lint rules, firewalls and gated tests find their targets by name |
| mechanical diff → reviewer | a reviewer of a large substitution sees only what the reverse-substitution check reports |

## STRIDE Threat Register

Threat IDs are unique within the phase; 03-13b's highest is T-03-498.

| Threat ID | Category | Component | Severity | Disposition | Mitigation Plan |
|-----------|----------|-----------|----------|-------------|-----------------|
| T-03-500 | Spoofing | a verifier left accepting an old tag beside the new one | high | mitigate | B renames each constant, so no code path holds both; TestOldNameRefused with seven leaves, their twins and one mutant per verifier, including the admin API (B); the residue greps of B and D |
| T-03-501 | Elevation of privilege | a lint rule, firewall or gated test that silently stops applying after a rename (the signer's no-network rule, the agent's exec rule, the test-only firewall, the skip-instead-of-fail gates, the agent's e2e build, the build loops) | high | mitigate | each pair changes in one slice, and that slice proves the gate ran (silent-gates table: A0, A, B, C1, C2, C4) |
| T-03-502 | Tampering | a substantive change hidden in a large mechanical diff | high | mitigate | the reverse-substitution check with an enumerated exception list per slice, the scope check on added tokens and the kept-name counts (every slice); the checker's own clean and seeded bad runs, and its pinned hash (R0); the Go residue check (C5); an unlisted exception in internal/trust, internal/signer, internal/audit or internal/krl moves that slice to the full process |
| T-03-503 | Repudiation | audit exports and logs written before the rename cannot be verified by renamed binaries | medium | accept | owner decision (clean break); before the wipe the owner keeps the last exports with a build of the last commit before B, which still verifies them |
| T-03-504 | Denial of service | old and new components in one lab refuse each other | low | accept | no lab upgrade during 03-13r; the owner wipes and reinstalls after C6 |
| T-03-505 | Tampering | the module path change opens a dependency or fetch path | low | mitigate | go.sum unchanged and no module added in every slice; nothing fetches the module by path (common proof 6) |
| T-03-506 | Elevation of privilege | after B the old probe prefix is no longer reserved, so a directory could carry a role principal with that prefix; a host still running an old agent would map it to its probe account | medium | mitigate | the owner removes the old agent, its probe account and its principals file on every host before installing the new agent (owner steps); residual: a host the owner misses. The owner declined a reserved old name (open point 5) |
</threat_model>

<verification>
Each slice's verify passes locally and its pull request's checks are green; R0's runs are recorded in A0's SUMMARY; B records its RED commit failing on the refusal leaves. After D every truth of `must_haves` holds on main except the URLs, which E completes.
</verification>

<success_criteria>
The repository, its formats and its binaries are certlease; 03-13c starts on the new names; the owner's lab runs a fresh certlease install before 03-15.
</success_criteria>

<output>
One section per slice in `.planning/phases/03-linux-agent-and-revocation/03-13r-SUMMARY.md`, each with the reverse-substitution report, the exception list, the checker hashes it ran and the gate proofs of that slice. A0's section also holds R0's runs.
</output>

## Owner steps

- **Before the first push of A0:** check the local push checks for patterns that name the old name or its paths, and for a scan of every added line. A substitution re-adds existing lines unchanged apart from the name, and a renamed file shows every line as added. Before each push the executor lists the existing lines the scan flags; narrow allow entries for that slice, approved by the owner, are added before the push and removed after the merge.
- **Domains and names:** decide on domains and other registrations for certlease. The product depends on none; tests use reserved example names.
- **After C6, the lab:** keep the last audit exports and a build of the last commit before B. Uninstall the old agent on every host: stop and disable its units, remove its probe account, its principals file, its managed tree and drop-in, its state and its user. Remove the old signer and server units, users, groups and state. Then reinstall: ceremony rehearsal, signer, server, one agent, one login, one revoke, audit verify. If a credential was encrypted under the old credential name, encrypt it again under the new one.
- **User machines:** re-run `certlease init`; replace the Windows `IdentityAgent` pipe line and the ssh config `Include` line that name the old files.
- **Passkeys:** if the lab's RP host name contains the old name, register the passkeys again under the new host name.
- **After D:** rename the GitHub repository (checkpoint before E).

## What stays UNVERIFIED

- The lab reinstall: no code test runs a real install; it is the owner's step after C6.
- The Windows inbox-ssh gate's forced failure runs only on Windows, and only if the test looks ssh.exe up on PATH.
- test/manual/windows-openssh-9.5p2.ps1 and README.md: renamed without a run; no lane runs them.
- Whether GitHub's redirect after the repository rename covers `gh api` writes in the apply scripts, and whether Scorecard keeps its history; E settles both.
- Which vector generators other than the ECDSA checkpoint are randomized: B's base run settles it.
- Whether any cut of C5 holds: only the optional scratch trial in task C5 can show it.
- None of this plan's verify lines has been run; each slice's first run is their first test. The two checkers' own correctness rests on R0's controls.

## Open points, decided by the owner (2026-12-13: "kör" on the recommendations)

1. **Case style.** `Certlease` and `CertLease`, as the substitution gives them: the headers `Certlease-Custody` and `Certlease-Admin-*`, the identifiers `CertleaseDir`.
2. **Size.** A (about 2,850 changed lines), B (up to about 1,800) and C5 (about 2,700) are accepted above the 1,500-line rule. C5 tries its cut on a scratch branch and takes it only if every lane passes locally.
3. **Working name.** D changes PROJECT.md, REQUIREMENTS.md and the project section of .claude/CLAUDE.md.
4. **Phase 2 legacy names.** They stay, so that 03-16 can take over the 02-14 hosts.
5. **The old probe name is not kept as a reserved name.** The lab is wiped, so no old agent survives (T-03-506 stays mitigated by the owner steps).

## Cross-plan notes

- **03-13c to 03-16** start on the new names. D rewrites their open text; their waves move by one.
- **03-15** runs its ceremony on the reinstalled lab, so no second ceremony is needed.
- **03-16** takes over the 02-14 hosts through the Phase 2 legacy names this plan keeps.
