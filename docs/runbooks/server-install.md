# Runbook: install certlease-server

This runbook takes an admin from a host that already runs `certlease-signer`
to a running, sandboxed `certlease-server` in front of it, and then sets up
the first admin's `certlease` client with `certlease init`.

`certlease-server` is the untrusted web front: it proposes, and the signer
decides. It has no configuration for its own identity. The WebAuthn relying
party (RP ID and origins) and every custody fact come from the signer's
Status, that is, from the root-signed policy and the signer's own key
report. The server refuses to start when the policy has no WebAuthn RP,
when its certificate does not cover the RP ID, or when the certificate has
expired.

> **What CI covers and what it does not.** The e2e suite
> (`TestServerInitEndToEnd`, `TestServerRefusesStart` and
> `TestServerSIGHUPDuringStartup` in `test/e2e/server_test.go`) runs the real
> `certlease-server` binary against a real signer. It uses a test CA and the
> name `certlease.localhost`, and runs `certlease init` against it. Those
> tests cover the start-up refusals, the headers, the banner, the JSON log
> lines and a SIGHUP reload. **No CI job runs the systemd units below.**
> `systemd-analyze verify` passed on them on the development workstation.
>
> **Run on the homelab in 02-13.** Steps 1 to 5 ran, with Tailscale, on
> the homelab signer VM (Ubuntu 26.04, systemd 259, vTPM signer, bundle v3
> signed by a TEST root on a networked workstation), and step 5 ran from
> the Windows `certlease.exe`. Two things differed from the text:
>
> - The Tailscale prerequisites in [What you need](#what-you-need) were
>   met out of band before step 1, not by a step of this runbook.
> - In step 5.4 the `--root-pin` values came from the fingerprints
>   `root init` printed for the TEST roots, not from a paper record. Init
>   ran with `--force`, which replaces an existing config, and with
>   `--user` and `--admin-key` as in step 5.4.
>
> What was checked:
>
> - `id certlease-server` listed `certlease-admin`;
> - the certificate unit ended `Result=success` before the server's first
>   start, with `key.pem` `root certlease-server` mode `-rw-r-----`;
> - the timer was active;
> - the server logged `tls certificate loaded` (trigger `start`) and
>   `serving` with `policy_version` 2 and `bundle_version` 3;
> - `/healthz` answered `{"status":"ok"}` over the tailnet from a Windows
>   client with the system trust store;
> - `systemd-analyze security certlease-server.service` printed 2.1 OK on
>   the host.
>
> Only these units, on this one host, have run. Other distributions, and
> any path without Tailscale, remain **UNVERIFIED**.
>
> **Run in the lab (2026-12-15).** Steps 1 to 5 ran again on an
> Ubuntu 26.04.1 VM (systemd 259) that also ran the signer: `tailscale cert`
> (Let's Encrypt), the timer, the server with the agent listener as a
> drop-in file, `/healthz` ok, and `systemd-analyze security` 2.1 OK. In
> step 5 the Windows `certlease init` ran with both ISRG root pins, computed
> independently on the server host, and both trust-root pins. That run found
> the order defect fixed in step 3: the certificate unit's first start came
> before the server's unit file existed, and its last line failed with
> status 5.

## What you need

- A signer installed per [signer-install.md](signer-install.md), on the same
  host, whose root-signed **policy carries the WebAuthn RP**. A genesis
  policy made without `--webauthn-rp-id` has none. Add it with a successor
  policy as described in
  [root-ceremony.md, "Change the policy: successor policy"](root-ceremony.md#change-the-policy-successor-policy-for-example-add-the-webauthn-rp).
- The `certlease-server` binary for linux/amd64, built from the same
  reviewed commit as the signer, and this repository at that commit (for
  `deploy/`).
- A TLS certificate and key for the RP ID (next sections).
- For the **With Tailscale** path of step 3: `tailscaled` installed on the
  host and joined to the tailnet, with **MagicDNS** and **HTTPS
  Certificates** enabled in the tailnet's admin console. Without them the
  machine has no MagicDNS name to use as the RP ID, and `tailscale cert`
  fails. Enabling HTTPS Certificates publishes the name in Certificate
  Transparency logs (see the warning below). This runbook does not install
  Tailscale.

> **Warning: the RP ID and hostname are a one-way choice (D-09).**
>
> - The RP ID is the server's **exact full hostname**, for example
>   `<server>.<tailnet>.ts.net`. IP addresses are refused, because WebAuthn
>   rejects IP origins.
> - On Tailscale, use the **machine's full name, never the tailnet domain**.
>   `ts.net` is on the **Public Suffix List**, so `<tailnet>.ts.net` is a
>   registrable domain. An RP ID of `<tailnet>.ts.net` would let any machine
>   in the tailnet that can get a certificate act as the relying party for
>   these passkeys. The policy refuses such an RP ID.
> - Passkeys are bound to the RP ID. **Renaming the machine or the tailnet
>   later invalidates every enrolled passkey.** Every user would have to
>   enroll again.
> - The name is public. Every publicly trusted certificate, `tailscale cert`
>   included, is published in **Certificate Transparency** logs, so the
>   machine name and tailnet name become visible to anyone.

## TLS certificate

`certlease-server` serves HTTPS (TLS 1.3 only) from an operator-provided
certificate file (leaf first, then the intermediates) and key file. It does
no ACME itself. Use one of:

- `tailscale cert` (the homelab deployment, D-11), with the timer below;
- an internal CA;
- your own ACME client.

The certificate must be trusted by your users' **browsers**: browsers refuse
WebAuthn on a certificate error. **A self-signed certificate is not
supported.**

The server checks the files every 60 s and on SIGHUP. It swaps in new files
only when they are a matching pair, the leaf covers the RP ID, and the leaf
is valid now. Otherwise it keeps the last good certificate, logs
`tls certificate reload refused`, and tries the files again every 60 s
until they load (so fixing only the key's group or mode is picked up too). Every successful load is logged as
`tls certificate loaded` (see "Logs" below). When less than 14 days of
validity remain, it logs `tls certificate expires soon` once a day.

### Tailscale certificates: what the timer is for

- A `tailscale cert` certificate is valid for **90 days**.
  `tailscale cert` renews it once **two thirds** of that lifetime have
  passed, and otherwise keeps the files it has.
- Each renewal creates a **new key**. That is why `certlease init` pins the
  CA's **root**, not the leaf (RESEARCH Q1).
- The files on disk change only when `tailscale cert` runs.
  `deploy/systemd/certlease-tailscale-cert.timer` runs it daily through
  `certlease-tailscale-cert.service`. That oneshot unit:
  1. writes `/etc/certlease/tls/fullchain.pem` and `key.pem`;
  2. gives the key to group `certlease-server` with mode 0640;
  3. runs `systemctl try-reload-or-restart certlease-server.service`.

## 1. Install the binary

Build it on a trusted machine from the reviewed commit (there are no signed
releases before Phase 6), with the Go toolchain in `go.mod`'s `toolchain`
line. A local Go of an older version would otherwise build it too, with a
standard library whose fixed vulnerabilities this network-facing server
reaches:

```
export GOTOOLCHAIN=$(awk '$1 == "toolchain" {print $2}' go.mod)
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o certlease-server ./cmd/certlease-server
go version certlease-server      # must print the toolchain line's version
```

Copy it to the server host and install it:

```
install -o root -g root -m 0755 certlease-server /usr/local/bin/certlease-server
```

## 2. System user

```
install -o root -g root -m 0644 deploy/sysusers.d/certlease.conf /etc/sysusers.d/certlease.conf
systemd-sysusers
id certlease-server
```

`id` must list group `certlease-admin`. That membership lets the server
connect to the signer socket (group `certlease-admin`, mode 0660). It grants
access to the socket only: the signer still requires admin signatures or
passkey evidence for everything it signs.

On the signer's host this step is a no-op. The same `certlease.conf` that
signer-install.md step 3 installed also creates `certlease-server` and its
membership in `certlease-admin`, so `id` already lists the group. Run the
step anyway to check.

## 3. TLS directory

```
install -d -o root -g certlease-server -m 0750 /etc/certlease/tls
```

The directory is `root:certlease-server 0750` and the key file
`root:certlease-server 0640`. The server reads them and cannot change them;
its unit mounts the directory read-only.

**Without Tailscale**, copy your certificate chain and key into place:

```
install -o root -g certlease-server -m 0644 fullchain.pem /etc/certlease/tls/fullchain.pem
install -o root -g certlease-server -m 0640 key.pem /etc/certlease/tls/key.pem
```

Then continue with step 4. When you replace the files later, while the
server runs, use the same two `install` lines and then run
`systemctl reload certlease-server` so it loads them at once instead of
at the next 60 s check.

**With Tailscale**, do the following before the server is ever started.
Order matters: **server unit file (not started), certificate unit, timer,
server**. The server needs the certificate to start. The certificate unit's
last line does nothing while the server is stopped, but only when the
server's unit file is installed: without it the line fails the unit with
status 5.

1. Create the env file. `/etc/certlease/tailscale-cert.env` is
   **`root:root 0644`**. The name in it is public. Only root may write the
   file, because the unit that reads it runs as root.

   ```
   install -d -o root -g root -m 0755 /etc/certlease
   printf 'CERTLEASE_TLS_NAME=%s\n' '<server>.<tailnet>.ts.net' > /etc/certlease/tailscale-cert.env
   chown root:root /etc/certlease/tailscale-cert.env
   chmod 0644 /etc/certlease/tailscale-cert.env
   ```

2. Install the units, the server's too. Do not enable or start the server
   yet:

   ```
   install -o root -g root -m 0644 deploy/systemd/certlease-tailscale-cert.service deploy/systemd/certlease-tailscale-cert.timer deploy/systemd/certlease-server.service /etc/systemd/system/
   systemctl daemon-reload
   ```

3. Start the certificate unit once, then enable the timer:

   ```
   systemctl start certlease-tailscale-cert.service
   systemctl status certlease-tailscale-cert.service
   ls -l /etc/certlease/tls
   systemctl enable --now certlease-tailscale-cert.timer
   systemctl list-timers certlease-tailscale-cert.timer
   ```

   The unit must end with `status=0/SUCCESS`, and `key.pem` must be
   `root certlease-server` with mode `-rw-r-----`. **Run in the lab
   (2026-12-15):** with the server's unit file installed and the server
   stopped, the unit ended `Result=success` and started nothing.

## 4. Install and start the server unit

On the Tailscale path the unit file is in place since step 3, and the first
line repeats it without harm.

```
install -o root -g root -m 0644 deploy/systemd/certlease-server.service /etc/systemd/system/certlease-server.service
systemctl daemon-reload
systemctl enable --now certlease-server.service
journalctl -u certlease-server
```

The unit runs the server as `certlease-server` with only
`CAP_NET_BIND_SERVICE`. Everything else is read-only (`ProtectSystem=strict`,
`ReadOnlyPaths=/etc/certlease/tls`), except its state directory
`/var/lib/certlease-server` (`StateDirectory=`, mode 0700, `--state-dir`). That
directory holds `server.db`: pending accounts, invites (as SHA-256 only) and
used admin nonces. Nothing in it is authority; only the admin-signed directory
the signer installs binds a passkey to a user.

The directory also holds `krl-served.json`: the last KRL document the server
served, which it writes, verified against the signer's trust bundle, before it
serves it. Like the rest of the directory it is no authority, because every
reader verifies the KRL against its own root-pinned bundle. It is, however, the
restore source for revocations that a signer restore lost: the restore
procedure keeps a copy of it under the hold and imports it in step 2b (see
[signer-install.md](signer-install.md#a-restore-brings-back-the-older-trust-bundle-policy-and-directory)).
Never delete it, and back it up with the
directory. The server's KRL route answers 503, and logs why, rather than serve
a KRL it could not keep (`KRL not kept: ...`), one that does not verify (`KRL
not served: it does not verify ...`), one below the version it served
(`KRL not served: version X is below version Y this server served ...`), or no
KRL at all after it served one (`KRL not served: the signer has no KRL, but
this server served version V ...`). The copy read at start counts as the
version it served only once it verifies against the signer's trust bundle and
installation ID.

After an ops-key change, a restarted server holds a copy signed by the
previous ops key. That copy still counts as the version it served, because the
server also checks it against the earlier trust bundle its manifest names: the
server reads that bundle from the signer, and it must be an earlier version of
the same installation. The log then says once `KRL copy kept as the version
floor across an ops-key change: ...`, naming both bundle versions. The copy
stays the floor until the signer's KRL under the new ops key replaces it.

Between the new bundle and the first KRL under the new ops key, the KRL route
and the agents' state route answer 503 for a few seconds. The log names the
window with both bundle versions: `KRL not served: it does not verify against
the signer's trust bundle vN: ...; it names the later trust bundle vM ...` or
`...; it names the earlier trust bundle vM ...`. It ends without action once
this server reads the signer's status again (within 5 s) and the signer has
published under the new key. Do not move the copy for it.

A kept copy this server cannot use as the floor keeps the route at 503 with
`KRL not served: the copy ... this server kept (version V) does not verify
against the signer's trust bundle vS, so it is not used as the version floor:
...`. Do not delete the copy. What to do depends on the text after `version
floor:`, up to `. It was not written by this server`:

- The text is about the signer's answer for the earlier trust bundle vN that
  the copy names, and the copy has not yet been checked against that bundle's
  ops key. The text contains one of:
  - `, and the earlier trust bundle vN it names cannot be read from the
    signer: `
  - `, and the earlier trust bundle vN it names does not parse: `
  - `, and the signer answered version X, a bundle of version Y, for the
    earlier trust bundle vN it names`
  - `, and the earlier trust bundle vN it names is for installation "A", not
    "B"`

  Keep the copy where it is: it may be a genuine floor, and moving it would
  drop it. Check the signer instead:
  - Does it hold trust bundle vN for this installation?
  - Does it answer slowly? The read of vN gets only what is left of one 10 s
    signer call after the KRL read.

  The "cannot be read" case may end at a later refresh once the signer answers
  for vN; nothing makes sure it will. If a text persists, escalate.
- The copy was checked against the earlier bundle's ops key and failed (the
  text contains `, nor under the ops key of the earlier trust bundle vN it
  names: `), or the text names no earlier bundle. As the log line says, this
  server did not write that copy for this installation, or the trust bundle
  changed. Keep it as evidence and escalate.
  For these cases only, moving it out of the state directory and restarting
  the server ends the 503, but that remedy is UNVERIFIED. Hosts then keep
  their last KRL.

What CI runs, in the internal/server tests (03-06b; across an ops-key change
`TestKRLServedCopy` and `TestAgentState`, 03-13c), all against a test double
of the signer:
- The refusal for every text above except `does not parse`: 503, with the
  copy kept unchanged, and the log line's head up to `so it is not used as
  the version floor`. No test asserts the wording after `version floor:`, and
  none has the signer answer with an earlier bundle that does not parse.
- The "cannot be read" case with a test double that stops serving bundle vN
  and then serves it again: 503 while it does not serve it, and the KRL served
  once it does.

With a real signer all of this is UNVERIFIED.

When the copy was renamed into place but its directory could not be synced,
the route keeps answering 503 (signer unavailable) and logs `KRL not kept:
...` at every refresh until a write succeeds; each refresh rewrites the copy
in full. Only then is that version served. A failing disk therefore shows as
a steady 503, not a single one. A restart does not end it while the disk
still fails: the copy read at start counts as not yet durable, so every
start rewrites it once, in full, before it is served, and the route answers
503 until that write succeeds. Run in CI (`TestKRLServedCopy`, 03-08g), with
the failures injected in the test; UNVERIFIED on a real host.

Network access is limited to IPv4,
IPv6 and Unix sockets. At start the server asks the signer for its Status,
retrying for up to 30 s. It then exits non-zero if:

- the policy has no WebAuthn RP: `the installed policy has no WebAuthn RP;
  add it with certlease root successor-policy`;
- the certificate does not cover the RP ID: `the certificate does not cover
  the RP ID ...`;
- the certificate is not valid now: `the certificate is valid from ... to
  ..., not now`;
- `krl-served.json` exists but does not parse: `server:
  /var/lib/certlease-server/krl-served.json does not parse: ... keep it, do not
  delete it, and see docs/runbooks/server-install.md`. Do not delete the file,
  because it is the restore source for lost revocations. Put back the copy from
  the backup of the state directory. That remedy is UNVERIFIED; the refusal
  itself is run in CI (internal/server tests, 03-06b).

If the unit is not running, read `journalctl -u certlease-server` for one
of these lines.

### The agent listener (host agents, 03-07)

Host agents (`certlease-agent-fetch`) talk to the server on a listener of
their own, which only `--agent-listen ADDR` starts. Without it the server
serves no agent, and `certlease host join-token` is refused
(`the server has no agent listener`). Add it with a drop-in, for example on
port 8443, keeping the unit's other arguments as they are. Interactively,
`systemctl edit certlease-server.service` opens an editor on the drop-in
(`override.conf`). In a script, write the file yourself, and reload systemd
before the restart:

```
install -d -o root -g root -m 0755 /etc/systemd/system/certlease-server.service.d
cat > /etc/systemd/system/certlease-server.service.d/agent-listen.conf <<'UNIT'
[Service]
ExecStart=
ExecStart=/usr/local/bin/certlease-server serve --listen :443 --agent-listen :8443 --tls-cert /etc/certlease/tls/fullchain.pem --tls-key /etc/certlease/tls/key.pem --signer-socket /run/certlease-signer/signer.sock --state-dir /var/lib/certlease-server
UNIT
chmod 0644 /etc/systemd/system/certlease-server.service.d/agent-listen.conf
systemctl daemon-reload
systemctl restart certlease-server.service
journalctl -u certlease-server -n 5
```

The file name is free; the content is the same either way. The empty
`ExecStart=` clears the unit's own line, so the drop-in must carry every
argument.

The `serving` line then names `agent_listen`. The agent listener:

- uses the same certificate, and requires a client certificate at the TLS
  handshake: exactly one self-signed Ed25519 certificate, the agent's
  identity. There is no agent CA. A connection without one is refused
  before any request;
- serves only the two agent routes, enrollment and state, and no page or
  admin route. The main listener asks for no client certificate and serves
  no agent route, so browsers never see a certificate prompt and never use
  the agent port;
- names its port in every join token the server mints, on the server's host
  name from the admin's `certlease init` config.

**Firewall.** Open the agent port only to the hosts that run the agent: in
the homelab, to the tailnet only, never to the internet, and never to the
browsers' networks. For example with nftables, accept TCP port 8443 only
from the tailnet range on the tailnet interface. The rule depends on your
firewall, and this runbook does not install one. (UNVERIFIED: no test
applies a firewall rule.)

Run in CI e2e (`TestAgentEnrollEndToEnd`, 03-07), with a server started with
`--agent-listen` on loopback, and in the server's tests
(`TestAgentListenerRequiresClientCert`, `TestBrowserListenerUnchanged`). The
drop-in ran in the lab (2026-12-15: the server started with it, and hosts
enrolled through the agent port). The scripted sequence above, with its
restart of a running server, and the firewall rule on a real host are
UNVERIFIED until 03-16.

**Signer calls in flight.** The server keeps at most 12 signer calls in
flight, plus one read of the published KRL, which never waits for the
others. At most 6 of the 12 are calls made for host agents, such as reads of
older versions for hosts catching up, so logins and revocations always have
room. Run in CI (`TestSignerBudget`, `TestKRLDuringFullBudget`, 03-08g);
UNVERIFIED on a real host.

If the signer's key is on a hardware token that asks for a touch, calls that
need the signer's lock wait while it waits for the touch. Neither the KRL
read nor the signer's status is among them: the signer answers its status
from a snapshot without waiting for the lock (03-08i). So the KRL route and
the host routes keep answering during a long touch, for hosts at the current
versions. What still stops them:

- Calls that wait for the signer pile up during a signature: those that need
  its lock, and, while the signature runs inside the signer's database
  transaction (its audit-log and KRL signatures), the reads of older bundles
  and directories that hosts catching up need. When they fill the server's 12
  signer calls (as few as 6 interactive calls beside 6 such reads), or once
  the signer still holds connections of calls the server gave up on
  (signer-install.md, "During a slow signature"), the routes answer 503. A
  host catching up may get 503 until the signature ends. (The waiting
  catch-up reads are reasoned from the code; no test runs them. UNVERIFIED.)
- A server started or restarted during a signature now starts. Before
  03-08i, it exited if the signature lasted longer than its 30 s start-up
  wait. Its KRL route works at once. Its host routes answer 503 until the
  signature ends, because the server cannot fill its copy of the directory
  before that, and the same holds after an install that no request fetched
  before the signature began. (Reasoned from the code; no test starts a
  server, or meets a cold mirror, during a signature. UNVERIFIED.)
- /healthz shows only that the server can read the signer's status. It no
  longer shows that the signer is free to sign or that its main database
  connection is free (not held by a signature inside a transaction). Watch
  for timeouts or 503s on issuing, login and revocation calls. (Reasoned from
  the code; no test runs /healthz during a signature. UNVERIFIED.)

Hosts keep what they applied and ask again at their next poll. Run in CI
(03-08i): `TestStatusLockFree` and `TestStatusSnapshot` (the signer),
`TestRoutesPastStatusTTLWithHeldCall` (the server, against its test double),
and `TestDeliveryDuringHeldSignature` (e2e: a real server in front of the
real signer with one signature held). UNVERIFIED on a real host.

**Requests in flight per host.** One host agent may have at most 2 requests in
flight on the state and heartbeat routes together. A further one is answered
429 with `Retry-After: 1`, and the server logs `agent requests in flight` with
the route and the host's expected name. The fetcher sends one request at a
time. It meets this limit only while earlier requests of its own are still
being answered after it gave up on them, and it then continues at the next
poll. Run in CI (`TestAgentInFlight`, 03-08g, and for the fetcher's state
poll `TestFetch/rate_limited_continues_next_poll`; the heartbeat's 429 path
in the fetcher has no test of its own); UNVERIFIED on a real host.

## Logs

The server writes one JSON object per line on stderr, which journald
records. Lines to look for:

- `serving` with `listen`, `rp_id`, `origins`, `policy_version` and
  `bundle_version`;
- `tls certificate loaded` with `fingerprint`, `not_after` and `trigger`.
  The trigger is `start` for the load at start, `file_change` for a reload
  after the files changed, and `sighup` for a reload on SIGHUP (also when
  the files did not change). The fingerprint is the lowercase hex SHA-256
  of the leaf. It equals the output of
  `openssl x509 -noout -fingerprint -sha256 -in /etc/certlease/tls/fullchain.pem`
  with the colons removed and in lower case;
- `tls certificate reload refused`, with the reason, when new files were
  not swapped in;
- `tls certificate expires soon`, with `not_after`;
- `signer status refused; restart certlease-server to serve the new RP ID`,
  after a successor policy changed `rp_id` while the server ran. The server
  answers 503 until you install a certificate for the new hostname and run
  `systemctl restart certlease-server`;
- `signer status unavailable`. While the server cannot reach its signer,
  it answers every page and API call with 503 and shows no RP, policy,
  custody or directory data.

### What a Tailscale renewal looks like

- **The unit against a running server.** Run
  `systemctl start certlease-tailscale-cert.service` while the server runs.
  `journalctl -u certlease-server` then shows `tls certificate loaded` with
  the trigger `sighup`, the leaf's fingerprint and its not_after.
  **Run on the homelab in 02-13**, together with the first run before
  the server starts (step 3):
  - both runs ended `Result=success`;
  - the run against the running server logged `tls certificate loaded`
    with trigger `sighup` within a second;
  - that line's fingerprint equalled the `openssl` fingerprint of the
    certificate on disk;
  - `tailscale cert` printed `Public cert unchanged` and
    `Private key unchanged`, so no new key was loaded.
- **A stopped or failed server.** The unit does not start a server that is
  stopped or failed. Start it with
  `systemctl start certlease-server.service`.
- **A renewal started by the timer**, in which `tailscale cert` writes a
  new certificate and key, is **UNVERIFIED: 02-13 starts the unit by hand
  and checks only that the timer is active.** A renewal comes at about
  day 60 of a 90-day certificate, so no test has observed one.

## 5. First admin client: certlease init

`certlease init` pins two things:

- the **TLS root CA(s)** of the server's certificate;
- the **trust roots** (fingerprints and threshold) that must have signed
  the trust bundle the server serves.

After init, every `certlease` command that talks to the server trusts only
those pinned TLS roots. It never uses the system roots, and it never trusts
a bundle that the pinned roots did not sign.

1. **On the server host, compute the TLS root's pin.** `root.pem` is the
   root certificate of the CA that issued your certificate:
   - for an internal CA, its root file;
   - for a public CA (Let's Encrypt, which `tailscale cert` uses, or your
     ACME client), the root named as the issuer of the last certificate in
     `fullchain.pem`, from the host's trust store, for example
     `/etc/ssl/certs/ISRG_Root_X1.pem`.

   ```
   openssl x509 -noout -subject -in root.pem
   echo "sha256/$(openssl x509 -pubkey -noout -in root.pem | openssl pkey -pubin -outform der | openssl dgst -sha256 -binary | base64)"
   ```

   This prints the pin in the same `sha256/<base64>` form that
   `certlease init` uses. The pipeline was checked against the client's own
   pin function with OpenSSL 3.0.13. In 02-13, OpenSSL 3.5.5 on the
   homelab host printed the same ISRG Root X1 pin that `certlease init`
   printed on Windows.

2. **On the client, list the roots the server presents:**

   ```
   certlease init --server https://<server>.<tailnet>.ts.net
   ```

   Add `--tls-root-file root.pem` for a private CA, whose root is not in the
   system trust store. Init prints each root's subject and pin, then exits
   with status 2 and saves nothing.

3. **Compare the two pins out of band.** Pass a pin with `--tls-pin` only
   if it matches the one you computed on the server host. A pin taken only
   from init's own output is trust on first use, and **is not acceptable**.
   A public CA can chain to more than one root (for example ISRG Root X1,
   and X2 cross-signed by X1). Pin every root that you confirmed.

4. **Run init with both sets of pins:**

   ```
   certlease init --server https://<server>.<tailnet>.ts.net \
     --tls-pin sha256/<confirmed pin> \
     --root-pin SHA256:<root A> --root-pin SHA256:<root B> --threshold <n> \
     --user <your name> --admin-key SHA256:<your admin key>
   ```

   Take the `--root-pin` fingerprints and `--threshold` from the root
   ceremony's paper record, never from the server.

   For an admin, `--server` must be one of the policy's webauthn origins,
   the URL the login page is served from. Admin commands sign that origin,
   and the server refuses an admin request signed for any other origin
   with "admin authentication failed", so a signed request cannot be
   replayed against another deployment that trusts the same admin key.
   Init stores the URL in canonical form: a lowercase host, no trailing
   dot and no `:443`.

   Init checks two things:
   - the served trust bundle carries its own roots' signatures;
   - its root set is exactly your pins at exactly that threshold.

   It then prints the bundle version, the roots, each CA key with its
   custody, and the RP. When any key is in software custody, init prints
   the evaluation-only banner, and so does every later command against
   this server. Last, it saves the config, 0600 in a 0700 directory:
   - Linux: `$XDG_CONFIG_HOME/certlease/config.json` (default
     `~/.config/certlease/config.json`);
   - macOS: `~/Library/Application Support/certlease/config.json`;
   - Windows: `%AppData%\certlease\config.json`. File modes do not apply
     there; the file inherits the per-user profile's ACL.

   An existing config is replaced only with `--force`.

   Since 03-14c, init also saves the installation ID of the trust bundle
   it verified, and prints it (`installation id: <id> (saved with your
   pins; ...)`, or `installation id: none` while the bundle names none).
   Compare it with the ceremony transcript's Installation ID line. Every
   later command refuses a bundle of another installation, and refuses a
   bundle that names an ID while the config pins none (a config saved
   before 03-14c), until init is run again as
   `certlease init --force --server <URL> --tls-pin <pin> --root-pin <fp> [--root-pin ...] --threshold <n> --user <name> [--admin-key <your admin key>]`.
   (Run in CI: TestInit, TestInstallationPinned and TestClientTrust.
   UNVERIFIED on the homelab until its bundle names an installation at
   03-15.)

## TLS root changed

When a `certlease` command fails with "the server's TLS certificate does
not chain to a root you pinned", the server's chain does not end in a
pinned root.

**First rule out a server that is not sending its full chain.** That gives
the same error, because the client never sees the missing intermediate.
On the server host, run:

```
grep -c 'BEGIN CERTIFICATE' /etc/certlease/tls/fullchain.pem
```

It must print 2 or more when the CA issues through an intermediate. If it
prints 1 for such a CA, fix the certificate file and **do not re-pin**.
**Run on the homelab in 02-13.** A `tailscale cert` file printed **4**:
- the leaf;
- the Let's Encrypt intermediate;
- two cross-signed root certificates, the last one issued by ISRG Root X1.

Both the Windows client and the host's trust store ended the chain at
ISRG Root X1, and the pins matched.

Otherwise the CA has moved to a new root:

1. On the server host, compute the new root's pin with the openssl line
   from step 5.
2. On the client, run `certlease init --server <URL>` without `--tls-pin`
   to print the roots the server now presents. For a private or internal
   CA, whose new root is not in the system trust store, add
   `--tls-root-file <new root PEM>`. Without it, the chain cannot be
   verified and no pin is printed.
3. Compare the two out of band.
4. Re-run init with
   `--tls-pin <new pin> --root-pin ... --threshold ... --user <your name> [--admin-key SHA256:<your admin key>] --force`,
   plus the same `--tls-root-file` for a private CA. `--force` replaces
   the whole config, so pass `--user` and, for an admin, `--admin-key`
   again.

A new intermediate or a new leaf under the same root needs nothing: root
pins survive both (RESEARCH Q1). You cannot pin a future root in advance.
Init stores only roots it observed, because the client trusts stored root
certificates, not bare pins.

If the **trust roots** were rotated instead, commands fail with "the
server's trust bundle is signed by roots that do not match the --root-pin
set". Follow
[root-ceremony.md, "Rotate the roots", step 9](root-ceremony.md#rotate-the-roots-successor-bundle).

## Restoring an older signer state

The server shows whatever the signer reports. A restored older `signer.db`
brings back that state's policy, admins and directory. The server does not
notice and cannot prevent it (residual C-WR-01, Phase 4). See
[signer-install.md, "Snapshot restore"](signer-install.md#snapshot-restore-check-the-clock-first).
