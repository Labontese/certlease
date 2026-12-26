# Runbook: break-glass access

Break-glass access opens one local emergency account on every host when
the server, the signer or the network is gone (D-13, BREAK-01). An offline
break-glass key signs a short-lived certificate for it, and nothing online
is involved. This runbook covers creating and storing the key, adding,
replacing and removing it by root ceremony, the hosts' side, the upgrade
before the first break-glass bundle, using it, the paper log, and what it
does not protect against.

How it works:

- The break-glass key reaches hosts only in the root-signed trust bundle,
  as its `breakglass` field. Only a root ceremony adds, replaces or
  removes it. The signer, certlease-server and the admins cannot.
- Each agent writes three files for it into every generation (a CA list
  holding the one key, a principals file holding the one principal
  `breakglass`, and its own KRL, which is empty). Its sshd drop-in ends
  with a `Match User <account>` block that points the emergency account,
  and only that account, at those files. The block also sets
  `AuthenticationMethods publickey`, `AuthorizedKeysFile none` and
  `AuthorizedKeysCommand none`, so only a break-glass certificate opens
  the account. A broken main CA list or KRL does not lock it out, and the
  main CA list never holds the key.
- `certlease breakglass sign` issues the certificate offline: principal
  `breakglass`, extension `permit-pty` only, valid for at most 1 hour,
  with a `kbg1` key ID that names the operator. sshd logs that key ID
  and the serial for every login.
- The account's password is for `sudo` alone. It never logs in over ssh.

Run in CI (03-14): `TestBreakglassSSHDFacts` and `TestBreakglassMatch` on
both OpenSSH builds of the `e2e-keyrotation` job, with the signer and the
server stopped: a certificate from `breakglass sign` logs in to the
account the agent's `--breakglass-account` names and to no other, a
user-CA certificate and a plain key are refused for it, the main KRL and
CA list corrupted, a replacement by a FIDO key (sk-dummy) and the removal.
`TestDistroBreakglass` on the seven images of the `e2e-distro` job, with
the distribution's own sshd (see host-setup.md). The ceremony output is
pinned by `TestCeremonyGolden` and these sections by
`TestRootCeremonyPolicyChecks`. UNVERIFIED: every step on a real host and
a real offline machine, until the drill in 03-16.

## Before the first break-glass bundle: upgrade every component

The trust bundle is decoded strictly. A component built before the
`breakglass` field existed refuses every bundle that carries it and stays
on the bundle it has, and such a host may stop receiving KRLs that name
the newer bundle, so its revocations stop. The heartbeat's `breakglass`
object is decoded strictly too: a server or a fetcher built before it
refuses the heartbeats of a newer agent.

So before a ceremony adds the field, every component must run a build
from `main` that contains commit `9e29daa` (#189, the last code change of
plan 03-14): every signer, every certlease-server, every agent with its
fetcher, and every `certlease` CLI that verifies bundles, including the
ceremony machine's binary and every auditor's `audit verify`. Upgrade in
the usual order: the signer and the server first, then every agent
together with its fetcher, then the CLIs.

Check each component's build first. For a build from a git checkout, the
version line carries the commit (`vcs.revision`); test it in a clone of
the repository with
`git merge-base --is-ancestor 9e29daa <revision>`, which exits 0 when the
build contains the commit.

| Component | Where | Command | What reads the build |
|---|---|---|---|
| `certlease` | every admin, user and auditor machine, and the ceremony machine | `certlease version` | `certlease <module version> (<revision> <time>) <go version>` (cmd/certlease/version.go) |
| `certlease-signer` | the signer host | `certlease-signer version` | `certlease-signer <module version> (<revision> <time>) <go version>` (cmd/certlease-signer/commands.go) |
| `certlease-agent` | each host | `certlease-agent version` | `certlease-agent <module version> (<revision>) <go version>` (cmd/certlease-agent/commands.go) |
| `certlease-agent` | every host at once | `certlease host status`, the `AGENT` column | the heartbeat's `agent_version`, `certlease-agent <module version>`, with no revision (internal/agent/apply/status.go): use it to find a host whose agent differs from the others, then read the revision there |
| `certlease-server` | the server host | none | it has no version command and reports no version. Compare `sha256sum` of the installed binary with the `SHA256SUMS` you recorded for the build (signer-install.md, "Verify and install the binaries"); this is a hash check, not a version report |
| `certlease-agent-fetch` | each host | none | the same as the server: no version command, so compare its `sha256sum` with the recorded build's |

UNVERIFIED: this check on a real installation. No test runs it, and a
build without git information prints `unknown` as its revision; then
only the recorded hash identifies it. A host that was missed reports
`bundle_behind` in `certlease host status` once the newer bundle has been
named for 2 hours, until it is upgraded.

## Create the break-glass key

Create the key on the offline ceremony machine (root-ceremony.md, step 1:
the binary checked, only `lo` up), with its own medium, labelled. Its
public half goes into the bundle at the ceremony that adds it.

**A software key.**

```
/tmp/certlease breakglass init --out-dir /media/usbBG
```

It asks for a passphrase twice (at least 20 characters, as for a root)
and refuses if `breakglass.age` or `breakglass.pub` already exists. It
writes:

- `breakglass.age`: an Ed25519 key, age-encrypted with the passphrase
  (scrypt), armored, mode 0600. What it decrypts to differs from a root
  key file (its key comment is `certlease break-glass`): `root sign --key`
  refuses it, and `breakglass sign` refuses a root key file.
- `breakglass.pub`: the public key with the comment `custody=software`,
  the line `root sign --breakglass-key` reads.

It prints a `SOFTWARE BREAK-GLASS KEY:` notice on standard error and the
key's `SHA256:` fingerprint on standard output. **Write the fingerprint
on paper** as the break-glass key, and copy `breakglass.pub`, and only
that file, to the transfer medium.

**A FIDO or PIV key.** Create it as the hardware-root variant of
root-ceremony.md creates a root, on its own token:

```
ssh-keygen -t ed25519-sk -O resident -O verify-required -O application=ssh:certlease-breakglass -f /tmp/breakglass
```

for FIDO, or a PIV key generated on the card. Write `breakglass.pub` by
hand, one line with the matching custody, and note the fingerprint that
`ssh-add -l` shows for the key:

```
sk-ssh-ed25519@openssh.com AAAA... custody=fido
```

The bundle accepts Ed25519 and ECDSA P-256 keys with custody `software`,
`piv` or `pkcs11`, and `sk-ssh-ed25519@openssh.com` and
`sk-ecdsa-sha2-nistp256@openssh.com` keys with custody `fido` and only
that, as for roots. Run in CI with sk-dummy, not a token
(`TestBreakglassMatch`, `a_new_fido_key_logs_in`), and with an agent-held
software key standing in for PIV. UNVERIFIED: a real FIDO token and a
real PIV card, until 03-15 or 03-16.

The break-glass key must be no other key of the installation: the bundle
refuses one equal to a root, CA, ops or log key, or to any key of the
bundle before it; the signer refuses to install a bundle whose break-glass
key is one of its stored keys; and `root sign` refuses a policy admin
equal to it.

## Store it offline

The break-glass key and its passphrase never touch a networked machine or
the repository. The account's sudo password is stored only offline, with
the kit. It is typed only on the host: when the account is created
(host-setup.md's block) and into `sudo` in a break-glass session (step 4
of "Use it"). It is never stored on a networked machine or in the
repository.

- The medium with `breakglass.age` (or the token) is kept offline, in a
  different place from the root sticks.
- The passphrase is stored separately from the medium, as root
  passphrases are; never write it on the medium.
- The emergency account's sudo password is kept offline with the
  break-glass kit, on paper or offline media.
- The paper log (below) is kept with the kit.
- Only `breakglass.pub` crosses to the transfer medium. Before the
  transfer medium leaves the ceremony machine, `find /media/transfer -name '*.age'`
  must print nothing.

## Add the break-glass key (successor bundle)

A root ceremony adds the key in a successor of the bundle in force. A
genesis bundle can carry it from the start: give `--breakglass-key` to
root-ceremony.md's step 4, and its summary then shows the
`Break-glass key:` line with the key instead of `none`.

You need everything from root-ceremony.md's "Change the policy" except a
new policy: the `bundle.json` and `policy.json` in force with their
`.sigs` files in `/media/transfer/prev`, the SHA-256 of that
`bundle.json` from the transcript, the `roots.pub` of the bundle in force
and enough of those roots for its threshold, and `breakglass.pub` with
the fingerprint on paper. First do root-ceremony.md's step 1 and run
`date -u`, as there. Every component must already run a build that
knows the field (the upgrade section above).

Each root custodian runs the same command with their own key and the
same `--out-dir`:

```
/tmp/certlease root sign --prev /media/transfer/prev \
  --prev-sha256 <SHA-256 of the bundle in force, from the transcript> \
  --roots /media/transfer/roots.pub --threshold <N> \
  --policy /media/transfer/prev/policy.json \
  --out-dir /media/transfer/breakglass-add \
  --key /media/usbA/root-a.age \
  --breakglass-key /media/transfer/breakglass.pub
```

Use `--agent-key SHA256:<root>` instead of `--key` for a root in an
ssh-agent. `root sign` refuses, and writes nothing, an age file given as
`--breakglass-key`, a file with more than one key or without a
`custody=` comment, and the key in force given again. Run it without
`--confirm` and check, before you type the hash prefix, and answer no if
anything differs (run in CI by TestCeremonyGolden and
TestRootCeremonyPolicyChecks; UNVERIFIED in a real ceremony):

- **No `--confirm`.** Run `root sign` without `--confirm`: `--confirm`
  signs as soon as the prefix matches, so the summary is never read.
- **The CA-change section** after `Previous root keys` and
  `signatures needed:` reads `CA entries: unchanged`, then
  `Root set: unchanged`, `Log key change: unchanged` and
  `Ops key change: unchanged`.
- **The break-glass line:**
  `Break-glass key change: ADDED SHA256:<new> <alg> custody=<custody>`,
  whose fingerprint is the one on paper and whose algorithm and custody
  are the key's.
- **The summary's key line.** `Break-glass key: SHA256:<new>  <alg>  custody=<custody>`
  names the same key. A software key has
  `WARNING: SOFTWARE BREAK-GLASS KEY - this key is not hardware-protected; keep it on offline media`
  under it.
- **The roots.** The `Root keys (threshold t of n)` lines list exactly the
  keys of the `Previous root keys (threshold t of n)` lines, at the same
  threshold, and match the paper.
- **The policy block.** `Policy in force:` names the policy version you
  expect, and the next line reads
  `Successor policy: unchanged, every field carried over`, with no
  `WARNING: this successor changes` line.
- **The PoP and WebAuthn lines** read as in force: `pop hosts=` or
  `pop: none (`, and `webauthn rp_id ` with the origins in force.

The checks describe the output of this tool version; if `root sign`
prints something these checks do not name, do not apply there: stop and
answer no. A ceremony that also rotates the roots and changes the policy
in one sitting follows the section written for it
([root-ceremony.md, "Rotate the roots and change the policy in one ceremony"](root-ceremony.md#rotate-the-roots-and-change-the-policy-in-one-ceremony)),
with this section's break-glass items added.

Record the break-glass line in the transcript's `Break-glass key` row.
Then verify against the paper with `trust verify --prev`, as in
root-ceremony.md's "Change the policy" step 4, with
`--bundle /media/transfer/breakglass-add/bundle.json` and its policy: it
prints the same CA-change section and the same break-glass line, and must
end with `OK: successor of trust bundle vN: ...`.

Install it on the signer with the service stopped, as in signer-install.md,
"Install a successor bundle: stop, install, start". The signer refuses,
and writes nothing, a bundle whose break-glass key is one of its stored
keys or generations; such a successor cannot be installed on this signer:
destroy every copy and repeat the ceremony with the right public key. The
hosts take the bundle at their next poll; then follow "The host side".

## Replace the break-glass key (successor bundle)

Replace the key when it may be exposed, when its holder changes, or to
move it to hardware. First create the new key and store it as above, with
its fingerprint on paper. You need what the addition needs, with the new
key's `breakglass.pub`. Run the addition's command with the new file and
its own `--out-dir`:

```
/tmp/certlease root sign --prev /media/transfer/prev \
  --prev-sha256 <SHA-256 of the bundle in force, from the transcript> \
  --roots /media/transfer/roots.pub --threshold <N> \
  --policy /media/transfer/prev/policy.json \
  --out-dir /media/transfer/breakglass-replace \
  --key /media/usbA/root-a.age \
  --breakglass-key /media/transfer/breakglass-new.pub
```

Run it without `--confirm` and check, before you type the hash prefix,
and answer no if anything differs (run in CI by TestCeremonyGolden and
TestRootCeremonyPolicyChecks; UNVERIFIED in a real ceremony):

- **No `--confirm`.** Run `root sign` without `--confirm`.
- **The CA-change section** reads `CA entries: unchanged`, then
  `Root set: unchanged`, `Log key change: unchanged` and
  `Ops key change: unchanged`.
- **The break-glass line:**
  `Break-glass key change: CHANGED SHA256:<old> -> SHA256:<new>`: the old
  fingerprint is the key in force, from the paper of its ceremony, and the
  new one is the new key's paper fingerprint. The line names no algorithm
  or custody, so check them on the next line.
- **The summary's key line.** `Break-glass key: SHA256:<new>  <alg>  custody=<custody>`
  names the new key with its custody; a software key has the
  `WARNING: SOFTWARE BREAK-GLASS KEY` line under it.
- **The roots.** The `Root keys (threshold t of n)` lines list exactly the
  keys of the `Previous root keys (threshold t of n)` lines, at the same
  threshold, and match the paper.
- **The policy block.** `Policy in force:` names the policy version you
  expect, and the next line reads
  `Successor policy: unchanged, every field carried over`, with no
  `WARNING: this successor changes` line.
- **The PoP and WebAuthn lines** read as in force: `pop hosts=` or
  `pop: none (`, and `webauthn rp_id ` with the origins in force.

The checks describe the output of this tool version; if `root sign`
prints something these checks do not name, do not apply there: stop and
answer no.

Record the line in the transcript, verify with `trust verify --prev` and
install as for the addition. On each host the change passes through an
intermediate generation in which the break-glass CA list holds neither
key, so for a short while no break-glass certificate logs in; the new
key works once the widening has waited LoginGraceTime plus 30 seconds
(`TestBreakglassMatch`, `intermediate_block_ca_list_empty`). A
certificate the old key signed is refused from the intermediate on.
Then destroy every copy of the old key file and its passphrase; its
fingerprint stays in the paper log.

## Remove the break-glass key (successor bundle)

Removing the key closes break-glass on every host. You need what the
addition needs, without a public key file:

```
/tmp/certlease root sign --prev /media/transfer/prev \
  --prev-sha256 <SHA-256 of the bundle in force, from the transcript> \
  --roots /media/transfer/roots.pub --threshold <N> \
  --policy /media/transfer/prev/policy.json \
  --out-dir /media/transfer/breakglass-remove \
  --key /media/usbA/root-a.age \
  --breakglass-remove
```

`--breakglass-remove` needs `--prev` and cannot be combined with
`--breakglass-key`; a bundle in force without a break-glass key is
refused. Run it without `--confirm` and check, before you type the hash
prefix, and answer no if anything differs (run in CI by
TestCeremonyGolden and TestRootCeremonyPolicyChecks; UNVERIFIED in a real
ceremony):

- **No `--confirm`.** Run `root sign` without `--confirm`.
- **The CA-change section** reads `CA entries: unchanged`, then
  `Root set: unchanged`, `Log key change: unchanged` and
  `Ops key change: unchanged`.
- **The break-glass line:**
  `Break-glass key change: REMOVED SHA256:<old>`, whose fingerprint is
  the key in force, from the paper.
- **The summary's key line** reads `Break-glass key: none`.
- **The roots.** The `Root keys (threshold t of n)` lines list exactly the
  keys of the `Previous root keys (threshold t of n)` lines, at the same
  threshold, and match the paper.
- **The policy block.** `Policy in force:` names the policy version you
  expect, and the next line reads
  `Successor policy: unchanged, every field carried over`, with no
  `WARNING: this successor changes` line.
- **The PoP and WebAuthn lines** read as in force: `pop hosts=` or
  `pop: none (`, and `webauthn rp_id ` with the origins in force.

The checks describe the output of this tool version; if `root sign`
prints something these checks do not name, do not apply there: stop and
answer no.

Record the line in the transcript, verify with `trust verify --prev` and
install as for the addition. A removal is a narrowing: each host drops
the `Match` block and the three files at once when it applies the bundle,
and `certlease host status` then shows `break-glass: -` for it
(`TestBreakglassMatch`, `removal_drops_block_and_files`). Then destroy
every copy of the key file and its passphrase.

## The host side

Each host needs the emergency account before break-glass can work: a
local account with a login shell, a password for sudo and the sudoers
line, never root and never an account the directory maps on that host.
host-setup.md, "The break-glass account", creates it per distribution
family, says how to name another account with the agent's
`--breakglass-account`, and lists every problem code with its fix. PAM
faillock or a similar lockout module on the account is UNVERIFIED.

After a ceremony that adds or replaces the key, check every host:

- `certlease host status` prints one note per host,
  `<host>: break-glass: usable, account <account>`,
  `<host>: break-glass: NOT USABLE (<codes>), account <account>` or
  `<host>: break-glass: -`, and lists `break-glass: not usable` among the
  alerts of a host whose account is not usable. `-` means the host
  reports no break-glass state: its bundle names no break-glass key, its
  agent is older, or it sends no heartbeat.
- On the host, `certlease-agent check` and `certlease-agent preflight`
  print the same state on standard error:
  `break-glass: usable, account <account>`,
  `break-glass: configured: NOT USABLE (<codes>), account <account>` or
  `break-glass: -`.

Record, for every host, the account its agent serves, as host status
shows it. When break-glass is needed the server may be down, and
`breakglass sign` names only the default account, `certlease-breakglass`.

An addition is a widening: the agent holds it until its probe self-test
passes and waits LoginGraceTime plus 30 seconds after its last swap. A
removal is not held.

## Use it

When the server or the signer is down and a host must be reached:

1. **On the operator's machine**, create a fresh key for this use only,
   and carry its public half to the offline machine:

   ```
   ssh-keygen -t ed25519 -f ~/.ssh/breakglass-op
   ```

2. **On the offline machine** (step 1 of root-ceremony.md: the binary
   checked, only `lo` up), with the break-glass medium and the
   `bundle.json` in force. `breakglass sign` reads the bundle but does
   not verify its signatures, so first compare its `sha256sum` with the
   transcript. Then sign:

   ```
   /tmp/certlease breakglass sign --key /media/usbBG/breakglass.age \
     --bundle /media/transfer/bundle.json --pub /media/transfer/breakglass-op.pub \
     --operator <your name> --ttl 30m --out /media/transfer/breakglass-op-cert.pub
   ```

   For a FIDO or PIV key, load it into an offline ssh-agent and give
   `--agent-key SHA256:<break-glass key>` instead of `--key`. When the
   bundle says the key is held in hardware, `--key` is refused
   (`breakglass_custody_mismatch`) before it asks for the passphrase.
   It prints:

   ```
   certificate: <out file>
   key id: kbg1/sub=<operator>/at=<unix seconds>/ser=<serial>
   serial: <serial>
   principal: breakglass
   valid: <from> to <until>
   account: certlease-breakglass (the agent's default; a host whose agent sets --breakglass-account serves that account instead)
   break-glass key: SHA256:<key> (bundle v<N>, custody=<custody>)
   subject key: SHA256:<operator key>
   ```

   Write the key ID and the serial into the paper log. The validity
   starts 5 minutes before issuance and lasts at most 1 hour; the
   default is 1 hour. Refusals sign nothing: `no_breakglass_key` (the
   bundle names none), `breakglass_key_mismatch` (the signing key is not
   the bundle's), `breakglass_custody_mismatch`,
   `breakglass_ttl_too_long` and `breakglass_subject_key_in_bundle` (the
   operator's key is a key of the bundle), and an `--out` that exists.

3. **Log in**, from the operator's machine, with the certificate:

   ```
   ssh -i ~/.ssh/breakglass-op -o CertificateFile=<the certificate file> -o IdentitiesOnly=yes <account>@<host>
   ```

   The one certificate opens the emergency account on every host whose
   bundle names the key, until it expires.

4. **Become root** with `sudo`, which asks for the account's password
   from the offline kit. `sudo -n` fails: the password is always needed.

5. **Afterwards**, delete the operator key and the certificate, and
   complete the paper log from sshd's log.

## The paper log

Keep one entry per use, on paper with the kit:

- who used it (the operator), and who signed the certificate;
- when (UTC), and why;
- which host, and which account;
- the key ID and the serial that `breakglass sign` printed;
- the CA fingerprint from sshd's log on the host.

sshd writes one line per certificate login into its log on the host (the
journal, or the syslog file of the distribution), at the default log level:

```
Accepted publickey for <account> from <address> port <port> ssh2: <type> <fingerprint> ID <key ID> (serial <serial>) CA <CA type> <CA fingerprint>
```

Its CA fingerprint must be the break-glass key's. Run in CI: sshd's log
holds `ID <key ID> ` for the login on the seven images
(`TestDistroBreakglass`) and the key ID on both OpenSSH builds
(`TestBreakglassMatch`). The CA part of the line is OpenSSH's format
(format-registry.md, "Key ID budget"), not checked by a test. UNVERIFIED:
where each real host keeps that log.

## Limits

- **Only a root ceremony stops a leaked key.** The break-glass KRL is
  empty, and certlease's revocations do not reach the account: the
  signer refuses to revoke the break-glass key, as a key of the
  installation (`key_is_ca_of_this_installation`). Until a
  ceremony that replaces or removes the key has reached a host, the key
  opens the emergency account there, and a certificate it signed stays
  valid until it expires (at most 1 hour after issuance).
- **Removing the agent's state directory removes break-glass too.**
  Break-glass is part of what the agent renders from the verified bundle.
  Treat a host whose agent state directory was removed as having no
  break-glass access until it is enrolled again and its check line shows
  `usable`. Not run by a test.
- **No online record in Phase 3.** A break-glass login appears only in
  sshd's log and in the paper log; certlease's audit log does not record
  it. Recording break-glass use is BREAK-02 (Phase 5).
- **Sudoers is not read.** The account check does not read sudoers, so a
  host can show `usable` while the account has no sudo rule.
- **One account and one principal for every host.** The principal is
  always `breakglass`, and the certificate names no host: it opens the
  emergency account of every host that trusts the key.
- UNVERIFIED: PAM faillock or other lockout modules on the account; sudo
  through LDAP, SSSD or PAM sudo modules; sshd under an enforcing SELinux
  policy reading the break-glass files; OpenSSH versions outside CI
  (9.5p1, 10.5p1 and the seven images' own builds), against which the
  agent's `breakglass_config_not_effective` is the runtime guard; real
  FIDO and PIV keys; and use on real hosts with the server down, which
  is the drill in 03-16.
