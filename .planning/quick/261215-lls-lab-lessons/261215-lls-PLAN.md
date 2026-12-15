---
phase: quick-261215-lls
plan: 01
type: execute
wave: 1
depends_on: []
files_modified:
  - deploy/systemd/certlease-tailscale-cert.service
  - docs/runbooks/signer-install.md
  - docs/runbooks/server-install.md
  - docs/runbooks/host-setup.md
  - docs/runbooks/enroll-user.md
  - docs/runbooks/root-ceremony.md
  - .planning/todos/pending/
autonomous: true
requirements: []
must_haves:
  truths:
    - "A fresh install that follows server-install in order no longer fails the first run of certlease-tailscale-cert.service: the server's unit file is in place (daemon-reload, not started) before the cert unit's first start. The unit's ExecStartPost line keeps failing loudly on a real reload error (no '-' prefix)."
    - "Every runbook lesson below is either fixed in the named runbook or deliberately left out with a reason in the SUMMARY."
    - "Every new 'Run in the lab' statement names only what ran (see Evidence); everything else keeps its UNVERIFIED label. No label is removed for a path the lab did not run."
    - "No product code changes. Code-level lessons become todos in .planning/todos/pending/, not code."
    - "Repo text has no private IP addresses, no tailnet name, no lab machine names, and none of the words the pre-push hook refuses."
---

<objective>
The owner installed certlease from main (f89b52b) on three Ubuntu 26.04.1 VMs in a
VirtualBox lab on 2026-12-15, following the runbooks as written. The install doubled as a
runbook test. Fix the one deploy defect it showed, carry the runbook lessons into the
runbooks, and record what the lab ran.
</objective>

<context>
Lab setup (for wording; do not copy machine names or addresses into the repo):
- VirtualBox 7.2.16 on Windows 11 (Hyper-V backend), VMs with a VirtualBox vTPM 2.0.
- Ubuntu 26.04.1 cloud image; OpenSSH 1:10.2p1-2ubuntu3.8 (ssh.socket activation); systemd 259.
- One VM ran certlease-signer (TPM backend, vTPM) and certlease-server (Tailscale cert, RP ID =
  the machine's ts.net name, agent listener :8443); two VMs ran certlease-agent + fetcher.
- Root ceremony with two TEST/lab software roots (threshold 1 of 2): genesis plus a successor
  policy with pop.hosts in the same sitting.
- The admin workstation was Windows 11 with the Windows certlease.exe.
</context>

<evidence>
Everything below ran in the lab on 2026-12-15. Use it for "Run in the lab" notes; anything not
listed did not run.
- signer-install steps 1–5: build, sysusers, units, ca-init in the vTPM (doctor: custody IBM →
  vtpm, WARN vtpm_custody and software_root; no FAIL), bundles v1 then successor v2, signer
  started (socket certlease-signer:certlease-admin 0660; netns lo only; CapEff 0, NoNewPrivs 1,
  Seccomp 2). systemd-analyze security certlease-signer: 0.7 SAFE with the tpm.conf drop-in.
- server-install steps 1–5: tailscale cert (Let's Encrypt), timer enabled, server started with
  the agent listener as a drop-in file, systemd-analyze security 2.1 OK, /healthz ok;
  `certlease init` on Windows with both ISRG root pins (computed independently on the server
  host) and both trust-root pins.
- certlease-tailscale-cert.service: (a) first run before the server's unit file existed:
  ExecStartPost `systemctl try-reload-or-restart certlease-server.service` failed with status 5
  (NOTINSTALLED), the certificate files were written fine; (b) server unit installed but stopped:
  Result=success, nothing started; (c) server running: Result=success and the server logged
  "tls certificate loaded" with trigger sighup. The sandbox lines did not block tailscale's write
  or the reload call.
- enroll-user: first admin (user add, passkey registered in Chrome on Windows with a synced
  passkey, user pending, user approve → directory v1); directory v2–v4 (role, host group, account
  mapping) signed and installed.
- host-setup: preflight on two hosts before enrollment, clean, exit 0 (un-enrolled branch only;
  the installed-host branch did not run); "Enrolling a host" steps 1–4 for two hosts: join tokens
  minted on Windows (warned about the missing 0600 mode), copied, `certlease-agent install`, units
  enabled; fetchers logged "enrolled as host <name>, pending approval"; `host pending` matched
  `certlease-agent identity` (agent identity and both host keys) on each host; `host approve
  --yes` with every host key; both agents applied the directory within about a minute
  (self_test pass, sshd reloaded, no rollback; sshd -T points at
  /etc/ssh/certlease/current/{user_ca_keys,revoked.krl,principals/%u}).
- Login: `certlease login --role ops --ttl 30m` on Windows; login itself started certlease agent;
  host trust files refreshed; ssh to a managed account on both hosts through the agent pipe with
  cert-only algorithms and no password fallback: accepted as ED25519-CERT by the user CA.
  The host-trust files (no TOFU) were NOT used: the lab reached the hosts through port forwards
  with its own known_hosts file.
- Revocation: `certlease revoke serial` → new KRL verified by the CLI; the agents applied it after
  11 s and 22 s (host1 probes pass; host2 probes skipped:budget); the same ssh was then refused
  "revoked by file /etc/ssh/certlease/current/revoked.krl" on both hosts.
- audit verify on Windows on an export from the signer host, pinned to both roots, threshold 1,
  installation id: OK, login certificates 1, directory installs 6, host certificates 4, probe
  certificates 4.
</evidence>

<lessons>
Check every claim against the code and the deploy files before writing it; the lab notes may be
imprecise. Goal per lesson, not wording.

Deploy defect
- L18 server-install step 3 starts certlease-tailscale-cert before step 4 installs the server's
  unit, so the first run always fails (evidence (a)). Fix the order: put the server's unit file in
  place and daemon-reload before the cert unit's first start (do not enable or start the server
  yet). Update the unit file's comment ("Order on a new host") and replace its two UNVERIFIED
  comments with what the lab ran ((a)–(c)), keeping anything that did not run UNVERIFIED.

signer-install
- L1 "What you need" names Debian 13 / Ubuntu 24.04 only; Ubuntu 26.04.1 ran steps 1–5.
- L2 the vTPM box covers Proxmox only; a VirtualBox vTPM 2.0 also reports manufacturer IBM →
  custody vtpm. Generalise; name VirtualBox's TPM setting.
- L5 step 3's sysusers file also creates certlease-server in certlease-admin, so server-install
  step 2 is a no-op on the signer's host. Say so in both runbooks (verify in deploy/).
- L6 0.7 SAFE also with the tpm.conf drop-in (systemd 259).
- L10 step 4 is written for /media/transfer; the files it carries are public. Say they may travel
  over the network with a hash compare, and the mode for the receiving user.
- L11 step 2: the build needs the module cache or network; a double build on one machine is a
  smoke test only, not the reproducibility check.
- L12 step 2: no copy/verify command; suggest SHA256SUMS + `sha256sum -c`.
- L13 step 3: systemd-sysusers prints "Creating …" on stderr with exit 0 (some shells show it as
  an error). Mention it.

Ordering traps
- L7 the RP ID is fixed at genesis (signer step 5 / root-ceremony), but it is chosen in
  server-install step 3 and named only in server-install "What you need". Add a note where the
  genesis policy is made.
- L15 genesis-policy has no --pop-hosts, so a deployment with host agents needs genesis plus a
  successor policy with --pop-hosts in the same sitting (or a later ceremony). Say so where the
  ceremony is planned (root-ceremony and/or signer-install step 5), if not already said.

server-install
- L4 step 1's build line lacks GOOS=linux GOARCH=amd64 (a non-Linux builder builds the wrong
  OS); use the same flags as signer-install.
- L19 the agent listener step uses interactive `systemctl edit`; give the drop-in path and
  content for scripted installs.

host-setup
- L3 no text on building and installing certlease-agent and certlease-agent-fetch (the lab
  inferred the path from DefaultBinDir). Add a build/install line pointing at signer-install's
  build step, with the install path the units expect.
- L8 the preflight table has no row for `probe_account`; its fix is far below, and "Enrolling a
  host" does not say when to create the probe account. Add the row and a pointer.
- L9 the preflight intro says UNVERIFIED on a real host until 03-16: record that the un-enrolled
  branch ran (Ubuntu 26.04.1, socket-activated sshd, exit 0, nothing left behind); the
  installed-host branch stays UNVERIFIED.
- L21 step 4: the first `host pending` ran about 35 s before the fetchers enrolled and printed
  "No host is waiting for approval". Say to wait for the fetcher's "pending approval" journal
  line, and that a newly approved host applies within about the fetch interval.

Recorded runs
- host-setup "Enrolling a host" and enroll-user "Logging in": add short "Run in the lab
  (2026-12-15)" notes from the evidence; the Windows path in which `certlease login` starts
  certlease agent ran. Keep "UNVERIFIED until 03-16" for what did not run (host trust files /
  no TOFU, installed-host preflight, the owner's own hosts). 03-16 stays the homelab dogfood.

Todos (code, not this PR's code) — one file each in .planning/todos/pending/, matching the format
of the existing files there; first check none exists already:
- L4b `certlease-server version` prints usage while the other binaries print a version.
- L16 `certlease root sign`: the prompt "Type the first 8 hex digits of the bundle SHA-256 to
  sign with SHA256:<root>" was misread twice (the root fingerprint's first characters were typed
  once, the previous bundle's hash once; the successor output prints that hash first). Nothing
  was signed. Make clear which hash is meant.
- L17 `certlease <cmd> <sub> -h` prints the subcommand's flags and then the whole top-level
  command list; and `certlease host -h` reports `unknown subcommand "-h"`.
- L20 `host pending` facts show "sshd unknown" on Ubuntu 26.04.1 (OpenSSH 10.2p1, socket
  activation) although sshd -T works.
</lessons>

<tasks>
<task type="auto">
  <name>Task 1: deploy defect and runbook lessons</name>
  <files>deploy/systemd/certlease-tailscale-cert.service, docs/runbooks/*.md</files>
  <action>Apply L18 and the runbook lessons above. Keep the house style (short sentences, UNVERIFIED labels, "Run in CI" notes). Keep each change as small as the goal allows.</action>
  <verify><automated>git diff --stat origin/main; markdown links still resolve (scripts/ checks if present); grep the diff for private addresses, the tailnet name and refused words</automated></verify>
</task>
<task type="auto">
  <name>Task 2: todos and SUMMARY</name>
  <files>.planning/todos/pending/*.md, .planning/quick/261215-lls-lab-lessons/261215-lls-SUMMARY.md</files>
  <action>Write the four todos, then the SUMMARY listing each lesson with fixed / todo / left out (reason).</action>
  <verify><automated>LF only (count CR bytes per changed file)</automated></verify>
</task>
</tasks>
