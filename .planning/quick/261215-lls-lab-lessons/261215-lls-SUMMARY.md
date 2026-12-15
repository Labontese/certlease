---
phase: quick-261215-lls
plan: 01
subsystem: runbooks-deploy
tags: [runbooks, deploy, systemd, lab, todos]
status: complete
requires: []
provides: ["a server-install order that no longer fails the certificate unit's first run", "runbook lessons from the 2026-12-15 lab install", "four code todos"]
affects: []
key-files:
  modified:
    - deploy/systemd/certlease-tailscale-cert.service
    - docs/runbooks/signer-install.md
    - docs/runbooks/server-install.md
    - docs/runbooks/host-setup.md
    - docs/runbooks/enroll-user.md
    - docs/runbooks/root-ceremony.md
    - docs/runbooks/revoke.md
  created:
    - .planning/todos/pending/2026-12-15-server-version-subcommand.md
    - .planning/todos/pending/2026-12-15-root-sign-prompt-names-the-hash.md
    - .planning/todos/pending/2026-12-15-cli-subcommand-help.md
    - .planning/todos/pending/2026-12-15-host-pending-sshd-version-unknown.md
decisions:
  - "The server's unit file goes in with the certificate and timer units (step 3, item 2 of the Tailscale path), before the certificate unit's first start. The unit's ExecStartPost line is unchanged: no '-' prefix, so a real reload error still fails the unit."
  - "'Run in the lab' notes name only what the plan's Evidence section lists. Every other label stays UNVERIFIED. The one label removed is 'the Windows path in which certlease login itself starts certlease agent', which the lab ran."
requirements: []
metrics:
  completed: 2026-12-15
actuals:
  tasks: 2
plan_head_before: f89b52ba09702a10ac8e9120e89b310a7b2588a6
---

# Quick 261215-lls Plan 01: lab lessons carried into the runbooks, and the cert unit's first-run order fixed

Deploy comment and runbook text, plus four todo files. No product code (no `.go` file).

The commits are made by the orchestrator, so `actuals.commits` and `plan_head_after` are not recorded here.

## The defect (L18)

`certlease-tailscale-cert.service` ends with `systemctl try-reload-or-restart certlease-server.service`. server-install step 3 started the unit before step 4 installed the server's unit file. With no unit file the line exits with status 5 (not installed) and fails the oneshot, although the certificate files are written.

Fix:

- server-install step 3 (Tailscale path), item 2, now installs `certlease-server.service` together with the certificate service and timer and runs `daemon-reload`. The server is not enabled or started. The intro of the path names the new order: server unit file, certificate unit, timer, server.
- Step 4 keeps its `install` line (it is the only install on the path without Tailscale) and says that on the Tailscale path the file is in place already.
- The unit file's "Order on a new host" comment names the new order and the status 5 failure. The two UNVERIFIED comments are replaced by what the lab ran: (a) status 5 with no server unit installed, (b) `Result=success` with the unit installed and the server stopped, (c) `Result=success` and `tls certificate loaded` with trigger `sighup` with the server running, and the sandbox lines letting `tailscale cert` write and the reload call work. Still UNVERIFIED, in the sandbox comment: a renewal that replaces files already in place.

## Lessons

| Lesson | Outcome | Where / reason |
|---|---|---|
| L1 | fixed | signer-install intro and "What you need" name Ubuntu 26.04 (26.04.1 in the lab) |
| L2 | fixed | signer-install: the vTPM box covers any virtual TPM; VirtualBox 7's TPM setting (System, Motherboard) set to 2.0; VirtualBox vTPM reported IBM and custody vtpm. The UI path is the lab notes' word; no file in the repository shows it |
| L3 | fixed | host-setup "Enrolling a host" step 2: build lines for `certlease-agent` and `certlease-agent-fetch`, install to `/usr/local/bin` (`DefaultBinDir`, `--bin-dir` in `cmd/certlease-agent/install.go`; the unit templates in `internal/agent/apply/units.go` use it) |
| L4 | fixed | server-install step 1 build line has `GOOS=linux GOARCH=amd64` |
| L4b | todo | `2026-12-15-server-version-subcommand.md`. Code confirms it: `run` in `cmd/certlease-server/main.go` accepts only `serve` |
| L5 | fixed | signer-install step 3 and server-install step 2. `deploy/sysusers.d/certlease.conf` creates `certlease-server` and the line `m certlease-server certlease-admin`, as the lab said |
| L6 | fixed | signer-install step 3: 0.7 SAFE with the `tpm.conf` drop-in, systemd 259, run in the lab |
| L7 | fixed | root-ceremony step 2.2 (note after the genesis command) and a pointer in signer-install step 5. See the disagreement below |
| L8 | fixed | host-setup: a `probe_account` row in the preflight table, a "Before you start" bullet in "Enrolling a host" that says to create the account before approving the host |
| L9 | fixed | host-setup preflight intro: the un-enrolled branch ran in the lab (Ubuntu 26.04.1, socket-activated sshd, exit 0, nothing left behind). The installed-host branch and the owner's hosts stay UNVERIFIED until 03-16. The blanket "UNVERIFIED on a real host until 03-16" is replaced by this |
| L10 | fixed | signer-install step 4: `/media/transfer` stands for any carrier, the files are public, they may go over the network between the signer host and the admin's machine with a SHA-256 compare at both ends, the offline ceremony machine still gets them on USB, `chmod 0644` for the copy. Written as guidance, not as a lab claim: the evidence does not say how the lab moved the files |
| L11 | fixed | signer-install step 2: the build needs the module cache or network; a second build on one machine is a smoke test, not the reproducibility check |
| L12 | fixed | signer-install step 2: `sha256sum ... \| tee SHA256SUMS` and `sha256sum -c SHA256SUMS`, with the caveat that it catches a damaged copy and the recorded values catch a swapped binary |
| L13 | fixed | signer-install step 3: `systemd-sysusers` prints `Creating ...` on stderr and exits 0 |
| L14 | not in the plan | the plan's lesson list has no L14; nothing to do |
| L15 | fixed | root-ceremony step 2.2 and signer-install step 5: `genesis-policy` has no `--pop-hosts`; a deployment with host agents needs a successor with `--pop-hosts` in the same sitting or a later ceremony; the lab did genesis (v1) plus the successor (v2) in one sitting. The Change-the-policy section and host-setup already said that `pop.hosts` needs a successor, but root-ceremony step 2 and the signer runbook did not |
| L16 | todo | `2026-12-15-root-sign-prompt-names-the-hash.md`. Prompt text confirmed in `cmd/certlease/root.go` |
| L17 | todo | `2026-12-15-cli-subcommand-help.md`. The `host` dispatcher's `default` case refuses `-h` as an unknown subcommand, as the lab said; the other half (flags then the top-level list) was not read in code |
| L18 | fixed | see above |
| L19 | fixed | server-install, agent listener: drop-in file `/etc/systemd/system/certlease-server.service.d/agent-listen.conf` written with a heredoc, then `daemon-reload` and `restart`; says `systemctl edit` writes `override.conf` and the name is free. The label now says the server started with the drop-in in the lab; the scripted sequence with its restart, and the firewall rule, stay UNVERIFIED (narrowed after review: the evidence lists a start with the drop-in, not a restart) |
| L20 | todo | `2026-12-15-host-pending-sshd-version-unknown.md`. The CLI prints `unknown` when the host's `sshd_version` fact is empty; `sshdVersion` in `internal/agent/apply/sshd.go` returns empty unless an output line starts with `OpenSSH`. What `sshd -V` prints on 10.2p1 was not checked |
| L21 | fixed | host-setup step 4: wait for the fetcher's `pending approval` journal line before `host pending`; a newly approved host applies within about the poll interval (60 s by default, `fetch.DefaultPoll`) |
| Recorded runs | fixed | host-setup "Enrolling a host": run-in-the-lab note for steps 1 to 4. enroll-user "Logging in": first admin, directory v1 to v4, login starting certlease agent, certificate-only ssh accepted. server-install: a short lab note. root-ceremony: the genesis plus successor sitting. The Windows-agent item left the UNVERIFIED list |

## Where the code differs from the lab notes, or the notes needed care

- **L7, "the RP ID is fixed at genesis".** `certlease root genesis-policy` takes an optional `--webauthn-rp-id`, and `root successor-policy` can add one later (and refuses only when the RP would not change). So the RP ID can be set at genesis or added in a successor; what is one-way is changing it once passkeys exist, as root-ceremony already says. The note says this and does not claim the lab chose either.
- **L9 and L8, "preflight clean".** `certlease-agent preflight` reports `probe_account` (report only) before enrollment too: the probe-account check in `internal/agent/apply/preflight.go` runs without a verified state, and its comment says an operator creates the account before enrolling. Exit status is 0 either way. The lab note therefore says "exited 0 and left nothing behind", not that the report was empty.
- **L21, "fetch interval".** The fetcher's flag is `--poll` (default 60 s, a 10 s jitter either way, `cmd/certlease-agent-fetch/main.go`); the text says poll interval.
- **L19.** `systemctl edit` writes `override.conf`; the scripted example uses another name, because the lab notes give none.
- **server-install 02-13 note.** It says the certificate unit ended `Result=success` before the server's first start. That fits (b) above, which needs the server's unit file in place; the note is left as it was and the new lab note says what the order defect was.

## Left out

- **`audit verify` evidence** (OK with the counts). The plan names no target runbook for it. The revocation evidence went into the opening box of `revoke.md` afterwards, by the orchestrator: the two hosts applied the KRL 11 s and 22 s after `revoke serial`, and sshd then refused the certificate.
- **A lab note in signer-install for steps 1 to 5 beyond L1, L2, L6 and L13.** The existing homelab note (01-14, Ubuntu 26.04, steps 1 to 9) already covers the run; the new facts are placed where they belong.
- **Machine names, addresses and the tailnet name.** None enters the repository; the unit file's example keeps its `<server>.<tailnet>.ts.net` placeholder.

## Gates

- `go test ./cmd/certlease/` passes (146 s), including the runbook tests (`TestRunbookGoToolchain`, the host-setup section tests and the probe-account block gate). The server runbook still sets `GOTOOLCHAIN` from `go.mod` and checks the build with `go version certlease-server`.
- Anchors added: `server-install.md#what-you-need`, `signer-install.md#2-verify-and-install-the-binaries`, `host-setup.md#the-probe-account`, and the root-ceremony step 2 and "Change the policy" anchors; each matches an existing heading.
- The diff has no private address, no tailnet name other than the placeholder, no lab machine name, and none of the refused words (grep over the added lines and the four todo files).
- Carriage returns: 0 in every changed and created file.
- Not run: the units under systemd (no CI job runs them), `markdownlint`, and any host. No `scripts/` link checker exists in this repository.

## UNVERIFIED

- That the new order (server unit file before the certificate unit's first start) works on a clean host. The lab saw the defect and the three outcomes (a) to (c); it did not rerun the corrected sequence from the start.
- VirtualBox's setting path for the TPM, as named in signer-install.
- The `useradd` and `addgroup` lines of host-setup step 2 keep their label: the lab's evidence does not list them.
- The build lines in host-setup step 2 follow signer-install's flags; the lab inferred the install path from `DefaultBinDir` and installed the units from there.

## Not changed here

No ROADMAP, STATE, config or review-diagnostics file. No `.go` file.
