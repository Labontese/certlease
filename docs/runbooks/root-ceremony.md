# Runbook: offline root ceremony

This runbook creates certlease's trust root and signs the genesis trust
bundle and policy. One admin can run it alone. Every host and signer trusts
the CA keys only because the root keys signed them, so the root keys never
touch a networked machine.

There are two variants:

- **Software roots (homelab, D-10).** Two independent Ed25519 root keys,
  each in an age-encrypted file on its own USB stick, each with its own
  passphrase. Root threshold 1-of-2: a bundle signed by either root is
  accepted.
- **Hardware roots (product path, D-11).** FIDO2 (`ed25519-sk`) or PIV keys
  that never leave their tokens, reached through an offline `ssh-agent`. See
  [Hardware-root variant](#hardware-root-variant).

> **The software root is a deliberate homelab deviation.** Success criterion 2
> asks for M-of-N *hardware* root keys. The homelab uses two software keys
> with a 1-of-2 threshold instead (D-10). This is the same M-of-N model as
> the hardware path (independent keys plus a threshold), so moving to
> YubiKeys later means a new ceremony and a re-signed bundle, not a format
> change. The deviation is visible everywhere: `certlease root init` and
> `certlease root sign` print a `SOFTWARE ROOT:` banner, the `.pub` file,
> `roots.pub`, the bundle and every ceremony summary label the key
> `custody=software`, and `certlease-signer doctor` prints `WARN software_root` for a
> software-held root (D-11).

## What you need

- A **ceremony machine**: any x86-64 computer you can boot from USB. Its
  disk is not used.
- A **live USB** with a Debian or Ubuntu live image, without persistence.
- **USB A** and **USB B**: two sticks for the two root keys (software
  variant). Label them.
- A **transfer USB** for public documents only: `ca-pubkeys.json`,
  `policy.json`, `roots.pub`, the bundle, the policy and their signatures.
- A **second machine** with Go to cross-check the `certlease` binary.
- Paper and pen for fingerprints, and the transcript template
  ([ceremony-transcript-template.md](ceremony-transcript-template.md)).
- Two passphrases of at least 20 characters (for example six or more
  diceware words), one per root. `certlease root init` refuses shorter
  ones.

Never type a passphrase on the command line or put it in an environment
variable. certlease reads it only from the terminal (with echo off) or from
an inherited file descriptor (`--passphrase-fd`, meant for automation and
tests).

## 1. Prepare the binary and the ceremony machine

1. On your normal machine, check out the `main` commit you will use and
   record its hash in the transcript. Build the CLI with a clean tree:

   ```
   git rev-parse HEAD
   CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o certlease ./cmd/certlease
   sha256sum certlease
   ```

2. On the **second machine**, check out the same commit, run the same build
   with the same Go toolchain version and compare the SHA-256. If the hashes
   differ, stop and find out why. Record the hash in the transcript.
   **UNVERIFIED:** that the two hashes are identical. Go builds with these
   flags are designed to be reproducible, but no certlease test or CI job
   builds the same commit on two machines and compares the hashes. A CI job
   that does, on two independent runners, would verify it (Phase 6,
   REPO-05).
3. Copy `certlease` to the transfer USB.
4. Boot the ceremony machine from the live USB. Unplug the network cable.
   Disable wireless before doing anything else:

   ```
   sudo rfkill block all
   sudo nmcli networking off    # if NetworkManager runs
   ip -br link
   ip -br addr
   ```

   `ip -br link` must show **only `lo`** as up (state `UNKNOWN` or `UP`);
   every other interface must be `DOWN`. `ip -br addr` must show only
   `127.0.0.1/8` and `::1/128`. If any other interface is up, stop: find
   the cause, or use a different machine.
5. Mount the transfer USB, copy `certlease` to `/tmp` (RAM on a live
   system), and check its hash against the transcript:

   ```
   cp /media/transfer/certlease /tmp/certlease && chmod +x /tmp/certlease
   sha256sum /tmp/certlease
   ```

   `/media/transfer`, `/media/usbA` and `/media/usbB` in this runbook stand
   for wherever the sticks are mounted. A live desktop session usually
   mounts them under `/media/<user>/<LABEL>`;
   `lsblk -o NAME,LABEL,MOUNTPOINT` shows the actual mount points.

## 2. Prepare the CA public keys and the genesis policy (signer host)

On the signer host, which has a network but no root key:

1. Initialise the CA keys. `ca-init` creates (or selects) the user, host,
   machine, ops and log keys in the signer's keystore and writes their
   public keys, algorithms and custody to `ca-pubkeys.json` in the state
   directory. It refuses a state directory that the calling user does not
   own, so it runs as the signer's user, on a directory that root creates.
   The lines are in section 4 of [signer-install.md](signer-install.md)
   for the TPM backend, in step 4 of [piv.md](../backends/piv.md) for a
   YubiKey and in step 5 of [pkcs11.md](../backends/pkcs11.md) for a
   PKCS#11 token. With another backend (a software key, see
   [custody.md](../security/custody.md), or plain keys in the signer's
   agent, for test and development only), use the lines of section 4 of
   signer-install.md with that backend's own `--backend`, `--backend-opt`
   and `--key` arguments in place of `--backend tpm`, and without the
   group options `-g certlease-signer -G tss`. Then copy `ca-pubkeys.json`
   to the transfer USB as the signer's user, with the `cat` line of
   section 4 of signer-install.md, in a root shell.

2. Write the genesis policy. Each `--admin` names an admin's SSH public key
   whose signature may authorize issuance. An admin key must not be a root
   key: a root only signs bundles and policies, so `root sign`,
   `trust verify` and `install-bundle` refuse a policy that lists a root as
   an admin.

   ```
   certlease root genesis-policy --admin alice=alice.pub --out /media/transfer/policy.json
   ```

   Two settings are easy to miss, because the later runbooks name them
   first:

   - **The WebAuthn RP ID.** Passkey logins and `certlease-server` need it
     in the root-signed policy, and it is one-way (see the note under
     "Change the policy"). It is the server's exact full host name, which
     [server-install.md](server-install.md#what-you-need) has you choose
     (step 3 of that runbook puts it in `tailscale-cert.env`). Decide it
     now and add `--webauthn-rp-id <host>` here, or add it later with a
     successor policy.
   - **`pop.hosts`.** `root genesis-policy` has no `--pop-hosts`. A
     deployment with host agents needs a successor policy made with
     `certlease root successor-policy --pop-hosts`
     ([Change the policy](#change-the-policy-successor-policy-for-example-add-the-webauthn-rp)),
     and `pop.hosts` can never be turned off again. Make that successor in
     the same sitting (the lab did this, 2026-12-15, with two software roots
     at threshold 1 of 2: bundle v1, then its successor v2), or plan a later
     ceremony. A successor can carry both the RP ID and
     `--pop-hosts`.

3. Record the SHA-256 of `ca-pubkeys.json` and `policy.json` in the
   transcript, then move the transfer USB to the ceremony machine.

## 3. Generate the two software roots (offline)

On the ceremony machine, with only USB A and the transfer USB inserted:

```
/tmp/certlease root init --out /media/usbA/root-a.age
```

`root init` asks for passphrase A twice, refuses passphrases shorter than 20
characters, and refuses to overwrite an existing `root-a.age` or
`root-a.age.pub`. It writes:

- `root-a.age`: the Ed25519 private key in OpenSSH format, encrypted with
  age (scrypt passphrase recipient, work factor 2^18), armored, mode 0600.
- `root-a.age.pub`: the public key with the comment `custody=software`.

It prints the `SOFTWARE ROOT:` banner and the key's `SHA256:` fingerprint.
**Write the fingerprint on paper** next to "root A".

Unmount and remove USB A. Insert USB B and repeat with a **different**
passphrase:

```
/tmp/certlease root init --out /media/usbB/root-b.age
```

Write fingerprint B on paper. Then build `roots.pub` from the two public key
files:

```
cat /media/usbA/root-a.age.pub /media/usbB/root-b.age.pub > /media/transfer/roots.pub
```

(Insert USB A again for this, or copy `root-a.age.pub` to the transfer USB
before removing USB A. The `.pub` files are public.)

## 4. Sign with root A, then with root B (offline)

Insert USB A. Sign the bundle and the policy with threshold 1:

```
/tmp/certlease root sign \
  --ca-pubkeys /media/transfer/ca-pubkeys.json \
  --policy /media/transfer/policy.json \
  --roots /media/transfer/roots.pub \
  --threshold 1 \
  --out-dir /media/transfer/ceremony \
  --key /media/usbA/root-a.age
```

`root sign`:

1. asks for passphrase A and decrypts the key in memory only;
2. refuses if `roots.pub` does not declare this root `custody=software`;
3. prints a summary of what the signature vouches for: every root, CA, ops
   and log key with fingerprint, role, algorithm and custody, the
   threshold, the admins and CA profiles, the WebAuthn RP, the PoP
   switches, and the bundle SHA-256;
4. asks you to type the first 8 hex digits of the bundle SHA-256.

Before typing, compare **both root fingerprints in the summary with the
paper**, and the CA fingerprints with `ca-init`'s output. Also check:

- **No `--confirm`.** Run `root sign` without `--confirm`. `--confirm`
  skips the prompt and signs as soon as the prefix matches, so the summary
  is never read before signing. Remove it from any command you were given.
- **The pop line.** A policy from `root genesis-policy` reads
  `pop: none (host agents and machine renewals are off)`. A policy that
  sets `pop.hosts` reads `pop hosts=true ...` followed by
  `pop.hosts is one-way: ...`: once a policy sets it, no later policy may
  clear it, so answer no unless the agreed policy sets it.

These two checks run in CI (TestCeremonyGolden, TestSummaryGolden and
TestRootCeremonyPolicyChecks, 03-14b; TestAuditLoginAcrossPolicyChange,
e2e, real binaries) and are UNVERIFIED in a real ceremony.

Also compare the break-glass line. It reads `Break-glass key: none`
unless the ceremony adds a break-glass key with `--breakglass-key`
([break-glass.md](break-glass.md)); then it names that key, whose
fingerprint must equal the one on paper from `breakglass init`. (Run in
CI: TestCeremonyGolden; UNVERIFIED in a real ceremony.)

Then type the hash
prefix. `root sign` prints the `SOFTWARE ROOT:` banner and appends the
signatures to `bundle.json.sigs` and `policy.json.sigs`. If it stops after
writing only one of them, run the same command again: it signs only the
document this root has not signed yet. Do not edit `.sigs` files by hand.

Record the installation id line that root sign prints in the
transcript's Installation ID line (03-14c): `installation id: <id>`,
with `(new in this version)` for a genesis or for a bundle that names an
ID for the first time. Every later `certlease init`, `certlease audit
verify --installation-id` and recovery compares against that record.
(Run in CI: TestCeremonyGolden; UNVERIFIED in a real ceremony.)

Remove USB A, insert USB B and run the same command with
`--key /media/usbB/root-b.age` and the same `--out-dir`. `root sign` refuses
if the bundle in `--out-dir` does not match the inputs, so both roots sign
exactly the same bundle. One signature is enough for threshold 1, but
signing with root B now proves that USB B and passphrase B work, before an
emergency depends on them.

## 5. Verify offline and copy the results

```
/tmp/certlease trust verify --pin SHA256:<A from paper> --pin SHA256:<B from paper> --threshold 1 \
  --bundle /media/transfer/ceremony/bundle.json --policy /media/transfer/ceremony/policy.json
```

It lists each root that signed both documents as `signed by root ...`, and
any root that signed only one as `root ... signed the bundle only` or
`... the policy only`. It must end with

```
OK: 2 of 2 pinned roots signed both documents (bundle 2, policy 2, threshold 1)
```

Record that line and the SHA-256 of `bundle.json` and `policy.json` in the
transcript.

trust verify prints the same installation id line as root sign, right
after the summary (03-14c); it must equal the recorded one. (Run in CI:
TestCeremonyGolden; UNVERIFIED in a real ceremony.)

The transfer USB now holds `roots.pub`, `ceremony/bundle.json`,
`ceremony/bundle.json.sigs`, `ceremony/policy.json` and
`ceremony/policy.json.sigs`: public documents only. Check that no `.age`
file is on it:

```
find /media/transfer -name '*.age'
```

must print nothing.

## 6. Install the bundle on the signer host

Move the transfer USB to the signer host and install the bundle, pinning the
root fingerprints **from the paper**, not from a file on the USB.
`install-bundle` refuses a state directory that the calling user does not
own, so it runs as the signer's user, on copies of the four files that this
user made: use the block of section 6 of
[signer-install.md](signer-install.md), in a root shell. Its last command
carries the group options `-g certlease-signer -G tss`, which are for the
TPM backend only: leave them out with another backend.

The signer verifies the bundle and policy against the pins and logs the
install as its first audit entry. Record the install time in the transcript.

## 7. Store and shut down

- Store USB A and USB B in **two different places**.
- Store passphrase A and passphrase B **separately from the sticks** and
  from each other (for example in two sealed envelopes or two password
  managers). Never write a passphrase on a stick.
- Shut down the ceremony machine. The live system has no persistence, so
  the decrypted keys and `/tmp/certlease` are gone. **Never connect the
  ceremony machine to a network** during the ceremony, and do not reuse its
  live session afterwards.
- Keep the filled-in transcript with your own records, away from the
  sticks. Do not commit it: it says where the root media and passphrases
  are kept. The public results (root fingerprints, bundle and policy
  SHA-256) are in the signed bundle and the signer's audit log anyway.

## Rotate the roots (successor bundle)

A rotation replaces the root set with a **successor bundle**: version N+1
of the bundle in force, naming the new roots. Rotate when you:

- replace TEST roots, or any roots that may be exposed, with roots from an
  offline ceremony;
- retire a lost or compromised root;
- move from software roots to hardware roots.

A rotation that also changes the policy, in one sitting, is
[written out for the lab installation](#rotate-the-roots-and-change-the-policy-in-one-ceremony).

**The rule.** The signer, `trust verify --prev` and `audit verify` all
apply the same rule (`trust.VerifySuccessor`):

- the successor is version N+1, and its `prev` is the SHA-256 of the bundle
  in force;
- a threshold of the **current** roots AND a threshold of the **new** roots
  must sign both the bundle and the policy. The two are counted
  independently, and a root in both sets counts toward both. A freshly
  listed new root cannot rotate trust without the current roots'
  threshold. **At threshold 1, though, any single current root can:** one
  stolen current root and a key the thief creates meet both thresholds.
  `root sign --prev` prints a warning when the bundle in force has root
  threshold 1;
- the ops and log keys are carried over unchanged, and so are the CA
  entries unless the successor adds a `next` CA, aborts one, or switches
  a role to its `next` CA, whose old key then drains until its
  `trusted_until` (docs/runbooks/ca-rotation.md);
- the policy is carried over unchanged, or advanced by exactly one version
  chained to the policy in force;
- no policy admin is a root, new or retired. `root sign --prev` and
  `trust verify --prev` hold only the bundle in force, so they check the
  new roots and the current ones. `install-bundle`, `serve`, `doctor` and
  `audit verify` hold every earlier bundle and also refuse a root that an
  earlier rotation retired. Never list a retired root key as an admin.

### What you need

- Everything from [What you need](#what-you-need), with one USB stick per
  new root.
- The `bundle.json` and `policy.json` in force **and their `.sigs` files**,
  copied to `/media/transfer/prev`. The ceremony directory they came from
  holds all four: `ceremony/` for the genesis bundle (step 5), `rotation/`
  for an earlier rotation.
- The SHA-256 of that `bundle.json` **from the transcript**, as recorded in
  [step 5](#5-verify-offline-and-copy-the-results) or in step 5 of the
  previous rotation. Never take it from `sha256sum` of the copy in
  `/media/transfer/prev`: that only checks the copy against itself.
  `root sign --prev` and `trust verify --prev` take it as `--prev-sha256`
  and refuse a `bundle.json` with any other hash before anything is
  written or reported. They also refuse a `bundle.json` or `policy.json`
  that its own roots' threshold has not signed. That second check cannot
  tell a forged root set from the real one; only the recorded hash can.
- The current roots, or enough of them to meet the current threshold.

### Steps

1. **Prepare.** Do [step 1](#1-prepare-the-binary-and-the-ceremony-machine),
   then run `date -u`. If the clock is earlier than the `issued_at` of the
   bundle in force, or clearly wrong, set it before signing:
   `root sign --prev` refuses a clock earlier than the previous bundle's.
2. **Generate the new roots offline**, as in
   [step 3](#3-generate-the-two-software-roots-offline), one stick per root
   and **each fingerprint on paper**:

   ```
   /tmp/certlease root init --out /media/usbC/root-c.age
   /tmp/certlease root init --out /media/usbD/root-d.age
   cat /media/usbC/root-c.age.pub /media/usbD/root-d.age.pub > /media/transfer/new-roots.pub
   ```

3. **Build the successor and sign it with a new root:**

   ```
   /tmp/certlease root sign --prev /media/transfer/prev \
     --prev-sha256 <SHA-256 of the bundle in force, from the transcript> \
     --roots /media/transfer/new-roots.pub --threshold 1 \
     --policy /media/transfer/prev/policy.json \
     --out-dir /media/transfer/rotation \
     --key /media/usbC/root-c.age
   ```

   It refuses, and writes nothing, if `prev/bundle.json` does not have
   exactly that SHA-256. Before you type the hash prefix, compare:
   - that you run `root sign` without `--confirm`: `--confirm` skips the
     prompt and signs as soon as the prefix matches, so the summary is
     never read. Remove it from any command you were given;
   - the `Successor of trust bundle vN, sha256 ...` line with the
     transcript once more;
   - the new root fingerprints with the paper;
   - the CA, ops and log fingerprints with the previous ceremony;
   - the policy block: with this section's command, which passes the
     policy in force as `--policy`, it reads `Policy in force: ...` and
     `Successor policy: unchanged, every field carried over`. Any other
     block means answer no.
   - **The CA-change section and the root-set line.** Right after the
     `signatures needed:` line, `CA entries: unchanged`, then
     `Root set: CHANGED (added N, removed M)` with the numbers of the
     agreed rotation. Any `CA <role> gen` line means the ceremony is not
     what was agreed: answer no (a CA rotation follows
     docs/runbooks/ca-rotation.md).
   - **The break-glass line.** After the log and ops key lines,
     `Break-glass key change: unchanged`, and the summary's
     `Break-glass key:` line names the key in force, or `none`, as at the
     previous ceremony. Any other break-glass line means answer no (a
     break-glass change follows [break-glass.md](break-glass.md)).

   A ceremony that both rotates the roots and changes the policy follows
   [the section written for it](#rotate-the-roots-and-change-the-policy-in-one-ceremony).
   That section compares the new roots with the paper, as this list does,
   and checks the policy items of the policy-change list: no `--confirm`,
   the policy in force, only the agreed change, the RP, the PoP switches and
   the hash. It expects the installation line its own checklist names, with
   no `(new in this version)`. The unchanged-block item of this list and the
   roots item of the policy-change list do not apply there.

   The `--confirm` and policy-block checks run in CI (TestCeremonyGolden
   and TestRootCeremonyPolicyChecks, 03-14b) and are UNVERIFIED in a real
   ceremony.

   Record the installation id line that root sign prints in the
   transcript's Installation ID line (03-14c): `installation id: <id>`,
   with `(new in this version)` for a genesis or for a bundle that names
   an ID for the first time. Every later `certlease init`, `certlease
   audit verify --installation-id` and recovery compares against that
   record. (Run in CI: TestCeremonyGolden; UNVERIFIED in a real
   ceremony.)

   The summary also prints `signatures needed: t1 of the n previous roots
   AND t2 of the m new roots, on both documents`. Then repeat the command
   with `--key /media/usbD/root-d.age` and the same `--out-dir`.
4. **Sign with a current root.** Run the same command with the current
   root's key and the same `--out-dir`. Use `--key` for a software root, or
   `--agent-key SHA256:<fingerprint>` for a root in an `ssh-agent`.
   Before you type the hash prefix, make the checks of step 3, the policy
   block included (run in CI by TestCeremonyGolden and
   TestRootCeremonyPolicyChecks, 03-14b; UNVERIFIED in a real ceremony).
   - A current root that is still offline signs offline, in the same way.
   - A current root that is already treated as exposed signs where it is
     kept, and is never brought to the ceremony machine. An example is the
     lab roots A and B, which were created on a networked machine. Its
     signature only authorizes the hand-over, so it adds
     nothing an attacker does not already have. The trust rests on the new
     roots' signatures, on the paper check in step 5, and on the recorded
     SHA-256 in `--prev-sha256`: the holder of an exposed root can sign a
     forged bundle in force as easily as the real one, so only that hash
     shows that the new roots sign a successor of the real one.
5. **Verify against the paper:**

   ```
   /tmp/certlease trust verify --prev /media/transfer/prev \
     --prev-sha256 <SHA-256 of the bundle in force, from the transcript> \
     --pin SHA256:<new root C from paper> --pin SHA256:<new root D from paper> --threshold 1 \
     --bundle /media/transfer/rotation/bundle.json --policy /media/transfer/rotation/policy.json
   ```

   It lists the signers as `signed by previous root ...` and
   `signed by new root ...`, after the summary and the same policy block
   as step 3 (`Successor policy: unchanged, every field carried over`;
   run in CI by TestCeremonyGolden, 03-14b; UNVERIFIED in a real
   ceremony). It refuses unless `prev/bundle.json` has the
   recorded SHA-256 and its own roots' signatures, both thresholds are met,
   and the new root set is exactly the pinned fingerprints. It must end with an
   `OK: successor of trust bundle v1: ...` line. In the shape of the lab's
   first rotation (two current roots at threshold 1, one of which signed,
   and both new roots signed) that line reads:

   ```
   OK: successor of trust bundle v1: previous roots 1 of 2 signed both documents (threshold 1); new roots 2 of 2 signed both documents (threshold 1, pinned)
   ```

   Record that line and the SHA-256 of `rotation/bundle.json`.

   trust verify prints the same installation id line as root sign, right
   after the summary (03-14c); it must equal the recorded one. (Run in
   CI: TestCeremonyGolden; UNVERIFIED in a real ceremony.)
6. **Install** with the signer stopped, as in
   [signer-install.md, "Install a successor bundle"](signer-install.md#install-a-successor-bundle-stop-install-start).
   A successor takes no `--pin`: `install-bundle` checks it against the
   installed bundle. Compare the SHA-256 that `install-bundle` prints with
   the one you recorded in step 5.

   **Enrolled hosts** take a successor that keeps the policy unchanged
   (`--policy prev/policy.json`) at their next poll. They verify it with
   the policy signatures delivered with that bundle, so new roots or a
   raised threshold need no new policy version. Check that
   `certlease host status` shows the new bundle version on every host.
   Until every host shows it, a retired root still anchors the hosts that
   have not taken it. Run in CI (`TestRootRotationUnchangedPolicy`,
   03-08f); UNVERIFIED on the lab installation until the combined ceremony
   below has run and both lab hosts have taken its bundle.
7. **Audit.** Export the log and verify it pinned to the **new** roots from
   the paper:

   ```
   certlease-signer export-log --state-dir /var/lib/certlease-signer --out /tmp/log.jsonl
   certlease audit verify --pin SHA256:<new root C from paper> --pin SHA256:<new root D from paper> --threshold 1 --installation-id <installation id> /tmp/log.jsonl
   ```

   It must print `anchored: the pinned roots are the root set of trust
   bundle v2`. The pins name the root set of one bundle in the log (the
   anchor). Every bundle before the anchor is authenticated by the prev-hash
   chain, and every bundle after it by the successor rule.

   **After a rotation away from exposed roots, auditors pin the NEW roots.**
   Pins of the old roots still verify the real log (anchored on v1). But
   they would also verify any forked log that the old roots could sign,
   because the old roots are the anchor of such a fork. Pins of the new
   roots refuse that fork with "not anchored in the pinned roots": no
   bundle in it has the new root set.

   `<installation id>` is the ID on the transcript's Installation ID
   line (03-14c). The lab installation's trust bundle has named its ID since
   the genesis bundle, so it is always given. On an installation whose
   trust bundle names no installation ID (created before D-04), leave out
   `--installation-id`, and audit verify prints `installation id: none`.
   (Run in CI: TestAuditVerifyInstallation; UNVERIFIED on a real
   installation without an ID.)
8. **Retire the old roots.** Once steps 6 and 7 pass, destroy every copy of
   the old root keys and their passphrases. The signer then accepts a
   further successor only with the new roots' signatures. The old roots'
   public fingerprints stay usable as audit pins.
9. **Re-pin every client.** Every admin and every user whose `certlease`
   config pins the old roots re-runs init with the new root fingerprints:

   ```
   certlease init --force --server <URL> --tls-pin <current TLS pin> \
     --root-pin SHA256:<new root C from paper> --root-pin SHA256:<new root D from paper> --threshold <n> \
     --user <your name> [--admin-key SHA256:<your admin key>]
   ```

   `init --force` replaces the whole config with what its flags say, so
   pass `--user` and, for an admin, `--admin-key` again; without them
   they are dropped from the config.

   For a private TLS CA, add the same `--tls-root-file` as at the first
   init. They take the new fingerprints and the threshold from the paper
   record of step 2, handed over out of band, **never from the server or
   from an error message**. Until they re-pin, their commands fail with
   "the server's trust bundle is signed by roots that do not match the
   --root-pin set" (`ErrTrustRootNotPinned`). That error never names the
   served roots.

   The error and init's refusal of a wrong `--root-pin` are unit-tested
   (`rotated_roots_error_names_reinit`, `refuses_wrong_root_pin`).
   Re-pinning real clients after a real rotation is **UNVERIFIED** until
   the next rotation that has `certlease` clients.

Steps 1 to 8 use only commands that `TestRootRotationLiveSigner` (e2e, real
binaries, real sshd) and the unit tests run: `root init`, `root sign --prev`
with `--key` and `--agent-key`, `trust verify --prev`, `install-bundle`
without `--pin`, `export-log`, and `audit verify` pinned to the new roots,
to the old root, and to a set that matches no bundle. The refusals and the
audit anchoring are covered there too. The tests pass passphrases with
`--passphrase-fd` and the hash prefix with `--confirm`; at a ceremony,
type them at the prompts.

> **Steps 6 and 8 run on the homelab, with TEST roots; the offline steps are UNVERIFIED.**
> The homelab named in these run records, and in the 02-13 record under
> "Change the policy", was retired, and the installation is now the lab; the
> records stay as they ran.
>
> Plan 01-20 ran step 6 (stop, `install-bundle` without `--pin`, start) on
> the homelab vTPM signer. This was a rehearsal rotation from the 01-14 TEST
> roots onto two new TEST roots, C and D. In that rehearsal, steps 1 to 5
> ran in WSL on a networked workstation, each `certlease` command under
> `unshare -r -n`. Directories stood in for the USB sticks, and the
> fingerprints printed by `root init` stood in for paper. The live USB, the
> separate physical sticks, the paper fingerprints and an offline machine
> therefore remain **UNVERIFIED**, and so does step 7 as written (pins from
> paper). The owner's real offline ceremony runs them in a later rotation.
> `--prev-sha256` was added after that rehearsal, which checked the bundle
> in force by comparing hashes by hand. The flag is exercised only by
> tests: `TestRootRotationLiveSigner` (real binaries) runs the accepted
> path and the wrong-hash refusal of both commands; the in-process unit
> tests also cover a foreign prev, a missing flag and a prev without its
> own roots' signatures.
>
> Plan 01-21 ran step 8 for TEST roots A and B only, which were held on a
> networked workstation: their WSL copies were removed with `shred -u` and
> checked, and the owner attested that no other copy exists. This is not a
> guaranteed erase, so A and B stay treated as exposed. Destroying roots
> held on offline media, like the offline steps, remains **UNVERIFIED** until
> the owner's real offline ceremony.

## Change the policy: successor policy (for example, add the WebAuthn RP)

The policy is root-signed, so changing it means a **successor bundle**
with the same roots, CAs, ops key and log key, and a successor policy:
version N+1 whose `prev` is the SHA-256 of the policy in force. The
signer, `trust verify --prev` and `audit verify` apply the same rule as
for a rotation (`trust.VerifySuccessor`).

`certlease root successor-policy` changes only the **WebAuthn relying
party** (`rp_id` and its origins), which passkey logins need, the
**PoP switches** (`--pop-hosts`, `--pop-machines`) and the **timelock**
(`--timelock`, a whole number of seconds, for example `24h`; it writes
`timelock_seconds` and nothing in the product reads that field yet), and
carries every other field over. `root sign --prev` signs any policy that
chains to the policy in force: a successor written by hand may change the
admins (for example, to remove a lost admin key,
[enroll-user.md](enroll-user.md)), the admin quorum or a CA profile, and
the chain rule accepts it. The policy block of `root sign --prev` is where
every custodian sees what changed: it prints a
`WARNING: this successor changes ...` line when the successor changes
`admin_quorum`, `admins`, `ca_profiles` or `timelock_seconds`. For the
first three the line adds that `root successor-policy` never writes them;
`timelock_seconds` has a line of its own, `WARNING: this successor
changes timelock_seconds`, because `--timelock` can write it. Two other
changes also come only from a hand-written successor: a removed `webauthn`
RP, and a cleared `pop.machines` (with `pop.hosts` off, that removes
`pop`). The block shows them as `CHANGED` with no WARNING, and step 3's
"Only the agreed change", RP and PoP items catch them (step 3; run in CI by TestCeremonyGolden and TestPolicyChangeFields, 03-14b; UNVERIFIED in a real ceremony). A
quorum-gated policy change comes in Phase 4 (AUTHZ-03).

> **`rp_id` is a one-way setting.** Every passkey enrolled under it works
> only for that exact hostname. Renaming the host or changing `rp_id`
> later makes every enrolled passkey unusable, and every user must enrol
> again. Choose the hostname users will reach certlease under for good,
> not an IP address or a tailnet domain (both are refused).

You need everything from [What you need](#what-you-need), plus:

- the `bundle.json` and `policy.json` in force and their `.sigs` files,
  copied to `/media/transfer/prev` (as for a rotation);
- the SHA-256 of that `bundle.json` from the transcript;
- the `roots.pub` of the bundle in force (the roots do not change), and
  enough of those roots to meet its threshold;
- **the agreed change**: which policy fields change, and to what. It is
  agreed before step 2. The transcript's `Agreed policy change` row
  records the field names and a reference to the record that holds the
  agreed values, written by someone other than the proposer, or by the
  owner on a single-owner installation. A custodian who was not part of
  the agreement takes it from that row and that record, never from the
  proposer's message or command (run in CI (TestCeremonyGolden, TestSummaryGolden and TestRootCeremonyPolicyChecks, 03-14b; TestAuditLoginAcrossPolicyChange, e2e, real binaries); UNVERIFIED in a real ceremony).

0. **Prepare.** Do [step 1](#1-prepare-the-binary-and-the-ceremony-machine)
   first: build the binary and compare its SHA-256 with a second machine's
   build, boot the live USB offline, and check that only `lo` is up. Then
   run `date -u`. If the clock is earlier than the `issued_at` of the
   bundle in force, or clearly wrong, set it before signing:
   `root sign --prev` refuses a clock earlier than the previous bundle's.
   Step 3 decrypts a root; never do that on a networked machine or with a
   binary whose hash you have not compared.
1. **Take the policy in force.** It is `/media/transfer/prev/policy.json`.
2. **Write the successor policy:**

   ```
   /tmp/certlease root successor-policy --prev /media/transfer/prev/policy.json \
     --webauthn-rp-id certlease.example.org --out /media/transfer/policy-next.json
   ```

   Add `--webauthn-origin https://certlease.example.org:8443` (repeatable)
   when the login page is served on another port; the default origin is
   `https://<rp-id>`. It prints the old and the new `rp_id` and origins,
   the new policy's SHA-256 and, on stderr:

   ```
   WARNING: rp_id is a one-way setting. Every passkey enrolled under it works only for that exact hostname; renaming the host or changing rp_id makes every enrolled passkey unusable.
   ```

   It refuses, and writes nothing, when `--out` exists, when `--prev` is
   not a canonical policy, when the RP would not change, and when the RP
   is not valid (an IP address, a tailnet domain, an origin with a path).
   The output is not signed; nothing trusts it until step 3.
3. **Sign the successor bundle** with the roots in force, as in
   [Rotate the roots](#rotate-the-roots-successor-bundle) step 3, but with
   the **same** roots file and threshold and the new policy:

   ```
   /tmp/certlease root sign --prev /media/transfer/prev \
     --prev-sha256 <SHA-256 of the bundle in force, from the transcript> \
     --roots /media/transfer/roots.pub --threshold 1 \
     --policy /media/transfer/policy-next.json \
     --out-dir /media/transfer/policy-change \
     --key /media/usbA/root-a.age
   ```

   Before you confirm, check the list below. Each further custodian runs
   the same command with their own key and the same `--out-dir`, and every
   root custodian who signs checks the whole list, including one who did
   not see step 2's output. The list is run in CI (TestCeremonyGolden, TestSummaryGolden and TestRootCeremonyPolicyChecks, 03-14b; TestAuditLoginAcrossPolicyChange, e2e, real binaries); UNVERIFIED in a real ceremony.

   - **No `--confirm`.** Run `root sign` without `--confirm`. If the
     command you were given carries it, remove it: `--confirm` signs as
     soon as the prefix matches, so the block is never read.
   - **The roots do not change.** With this section's command, which
     reuses the roots in force, the `Root keys (threshold t of n)` lines
     list exactly the keys of the `Previous root keys (threshold t of n)`
     lines, at the same threshold, and match the paper; and the summary
     shows no installation line marked `(new in this version)`. Otherwise
     answer no.
   - **The policy in force.** `Policy in force: vN, sha256 ...` names the
     policy version you expect. This is the version of the policy, which
     after a rotation is lower than the bundle version; for example, a
     rotation followed by one policy change gives bundle v3 and policy v2.
     `root sign` has already bound this policy to the bundle you pinned with
     `--prev-sha256`: it takes the
     `policy.json` that bundle names and refuses any other. Compare its
     SHA-256 with your transcript only where the transcript records that
     policy's SHA-256.
   - **Only the agreed change.** Under `Successor policy: vN+1, ...`, every
     field reads `carried over` except the fields the
     `Agreed policy change` row names. Take the field names from that row,
     and check every value against the record the row refers to: each `-`
     or `+` admin's name and SHA256 fingerprint, a `~` renamed key, the
     `admin_quorum` and `timelock_seconds` numbers, each changed CA profile
     sub-field, the RP and the pop switches. If any other field reads
     `CHANGED`, or a value differs from the record, answer no: nothing is
     signed. A `WARNING: this successor changes ...` line names which of
     `admin_quorum`, `admins`, `ca_profiles` and `timelock_seconds` changed;
     the first three are fields `root successor-policy` never writes, and a
     changed `timelock_seconds` has its own WARNING line. Sign only when the
     row names exactly those fields and the record holds exactly the values
     shown. A removed RP or a cleared `pop.machines` reads `CHANGED` with
     no WARNING; this item and the next two catch it.
   - **The RP.** `webauthn rp_id <hostname>  origins [...]` names exactly
     the hostname and origins in the record that the
     `Agreed policy change` row refers to. `rp_id` is one-way.
   - **The PoP switches.** The pop line,
     `pop: none (host agents and machine renewals are off)` or
     `pop hosts=<true|false> machines=<true|false>`, matches the agreed
     change. `pop.hosts` is one-way: once a policy sets it, no later policy
     may clear it, and the summary then prints
     `pop.hosts is one-way: ...` under the pop line. This line is as
     mandatory as the rp_id line.
   - **The hash, if you saw step 2.** `policy sha256:` equals the **last**
     `sha256:` line of step 2's output, which is the new policy's hash.
     The first line of that output (`successor of policy vN, sha256 ...`)
     is the hash of the previous policy.
   - **The CA-change section and the root-set line.** Right after the
     `signatures needed:` line, `CA entries: unchanged` and
     `Root set: unchanged`. Any `CA <role> gen` line means the ceremony is
     not what was agreed: answer no (a CA rotation follows
     docs/runbooks/ca-rotation.md).
   - **The break-glass line.** After the log and ops key lines,
     `Break-glass key change: unchanged`, and the summary's
     `Break-glass key:` line names the key in force, or `none`, as at the
     previous ceremony. Any other break-glass line means answer no (a
     break-glass change follows [break-glass.md](break-glass.md)).

   A ceremony that both rotates the roots and changes the policy follows
   [the section written for it](#rotate-the-roots-and-change-the-policy-in-one-ceremony).
   That section compares the new roots with the paper, as the rotation list
   does, and checks the policy items of this list: no `--confirm`, the
   policy in force, only the agreed change, the RP, the PoP switches and the
   hash. It expects the installation line its own checklist names, with no
   `(new in this version)`. The roots item of this list and the
   unchanged-block item of the rotation list do not apply there.

   A root in both the previous and the new root set counts toward both
   thresholds, so the roots' threshold of signatures is enough.

   Record the installation id line that root sign prints in the
   transcript's Installation ID line (03-14c): `installation id: <id>`,
   with `(new in this version)` for a genesis or for a bundle that names
   an ID for the first time. Every later `certlease init`, `certlease
   audit verify --installation-id` and recovery compares against that
   record. (Run in CI: TestCeremonyGolden; UNVERIFIED in a real
   ceremony.)
4. **Verify against the paper:**

   ```
   /tmp/certlease trust verify --prev /media/transfer/prev \
     --prev-sha256 <SHA-256 of the bundle in force, from the transcript> \
     --pin SHA256:<root A from paper> --pin SHA256:<root B from paper> --threshold 1 \
     --bundle /media/transfer/policy-change/bundle.json \
     --policy /media/transfer/policy-change/policy.json
   ```

   It must end with `OK: successor of trust bundle vN: ...`. Its summary
   must show the same `webauthn` and `pop` lines, and its policy block the
   same lines, that you checked in step 3 (run in CI (TestCeremonyGolden, TestSummaryGolden and TestRootCeremonyPolicyChecks, 03-14b; TestAuditLoginAcrossPolicyChange, e2e, real binaries); UNVERIFIED in a real ceremony).

   trust verify prints the same installation id line as root sign, right
   after the summary (03-14c); it must equal the recorded one. (Run in
   CI: TestCeremonyGolden; UNVERIFIED in a real ceremony.)
5. **Install** with the signer stopped:
   [signer-install.md, "Install a successor bundle"](signer-install.md#install-a-successor-bundle-stop-install-start).
   If `certlease-server` runs on the host and the `rp_id` changed, put a
   certificate for the new hostname in place and then **restart
   certlease-server** (`systemctl restart certlease-server`). It checks
   its certificate against the RP ID it started with, so until the
   restart every page, API call and `/healthz` answers 503 and it logs
   `restart certlease-server to serve the new RP ID`.
6. **Audit.** Export the log and run `certlease audit verify` pinned to the
   roots in force (from paper), with the commands of
   [Rotate the roots](#rotate-the-roots-successor-bundle) step 7. The
   expected output differs from that step's:

   - The `OK:` line names the new trust bundle and policy versions
     (`trust bundle vN+1, policy vN+1`) and counts
     `login certificates N, directory installs N`.
   - The `anchored:` line names the bundle where the current roots
     **first** appeared, not the new bundle: a policy change keeps the
     roots. On an installation whose roots were never rotated it prints
     `anchored: the pinned roots are the root set of trust bundle v1`;
     after one rotation, the rotation's bundle version.

**The trust bundle version goes up by one.** A policy change is a new
trust bundle, so record its version and SHA-256 in the transcript like a
rotation's (KEY-07 bookkeeping): the next rotation or policy change chains
to it with `--prev-sha256`.

**A directory installed before the change stays in force** if the new
policy still authorizes it (its admins signed it and its roles fit the
user CA profile). Adding the RP changes neither, so logins work under the
existing directory right after the restart, and `audit verify` accepts
logins under it (`pol=N+1`, `dir` unchanged). The unit tests
`TestDirectoryRestart/restart_under_rp_only_policy` (signer) and
`TestVerifyLoginTampering/login_directory_survives_rp_policy_change`
(audit) run exactly that; the e2e test below installs its directory after
the change.

> **Compatibility: update every `audit verify` binary.** From this change
> on, the log can hold `directory_install` and `login_issue` entries, and
> an `audit verify` binary older than plan 02-04 refuses every log that
> holds one. A Phase 1 binary stops at the first `bundle_install` whose
> policy names the WebAuthn RP, which is this procedure's successor
> bundle, before it reaches any login:
>
> ```
> audit: entry N: bundle_install is not a valid successor of trust bundle vN-1: policy: trust: document is not canonical JSON: json: unknown field "webauthn"
> ```
>
> This error does not mean the bundle was tampered with: a Phase 1
> binary does not know the policy's `webauthn` field. Update the binary.
> Only a log whose `directory_install` comes before any policy with the RP
> gives `tlog: malformed leaf: unknown kind 7` from a Phase 1 binary. A
> binary built between plans 02-01 and 02-04 reports
> `audit: entry N (directory_install): not verifiable by this version`.
> None of them ever reports such a log as verified, so auditors must
> update before they can verify it. These three messages come from
> Phase 1 (`c526edf`) and 02-03 (`d6f53b3`) builds run on exports from
> the audit test fixture, in this procedure's order and with the
> directory first; they were not run on a real signer's export.

> **What has run.** `TestAuditLoginAcrossPolicyChange` (e2e, real
> binaries, real sshd, in CI) runs steps 2 to 6 on the agent backend, with
> a root in an `ssh-agent` (`--agent-key`) instead of `--key`, the hash
> prefix passed with `--confirm`, and directories instead of USB sticks:
> successor-policy adds the RP to a signer whose genesis policy has none,
> `root sign --prev` and `trust verify --prev` accept the successor, the
> signer is stopped, the bundle installed and the signer restarted, a
> directory is installed and a login certificate is issued under policy
> v2 that sshd accepts, and the exported log verifies with
> `login certificates 1, directory installs 1`. The successor-policy
> refusals are unit-tested (`TestRootSuccessorPolicy`).
>
> **The step-3 checks (03-14b).** The policy block, the warning line and
> the pop line are pinned byte for byte through the real commands by
> `TestCeremonyGolden` and on the test vectors by `TestSummaryGolden`; every
> policy field has a single-field case in `TestPolicyChangeFields`;
> `TestRootCeremonyPolicyChecks` pins this list in the runbook; and
> `TestAuditLoginAcrossPolicyChange` checks the block and the pop line
> from the real binaries. They run in CI. Reading the block in a real
> ceremony is UNVERIFIED.
>
> **Run on the homelab in 02-13, as a rehearsal.** Steps 1 to 5 ran
> against the homelab vTPM signer, giving trust bundle v3 and policy v2.
>
> - Steps 2 to 4 ran in WSL on a networked workstation. Each `certlease`
>   command ran under `unshare -r -n`, with TEST root C (`--key`,
>   `--passphrase-fd`) and directories instead of USB sticks.
> - `--prev-sha256` was given the hash recorded when v2 was installed.
> - The pins came from the fingerprints `root init` printed, not from
>   paper.
> - Before signing, a script decoded both policies and confirmed that only
>   `version`, `prev` and `webauthn` differ.
> - In the dry run (no `--confirm`, stdin `/dev/null`), `root sign` wrote
>   the unsigned `bundle.json` and `policy.json` into `--out-dir` and then
>   stopped at the confirmation. The `--confirm` run reused that bundle,
>   so the hash prefix taken from the dry run matched.
> - With the roots unchanged, root C's one signature counted toward both
>   thresholds: `trust verify --prev` printed `previous roots 1 of 2` and
>   `new roots 1 of 2`.
> - Step 5 ran before `certlease-server` was installed, so no restart was
>   needed.
>
> - Step 6 ran after the first enrollment, before any login. On the signer
>   host, `export-log` ran with the `runuser` wrapper of
>   [signer-install.md](signer-install.md) and wrote to standard output
>   instead of `--out`. `certlease audit verify` ran on the admin's Windows
>   computer, on a copy of that export, pinned to TEST roots C and D (from
>   `root init` output, not paper) at threshold 1. The `OK:` line named
>   `trust bundle v3, policy v2` and counted `login certificates 0,
>   directory installs 5`. The `anchored:` line named trust bundle v2, where
>   C and D first became the root set, not v3: as this step predicts after
>   one rotation.
>
> Still **UNVERIFIED**: step 0 (live USB, offline machine, second-machine
> build) and paper fingerprints.

## Rotate the roots and change the policy in one ceremony

This is the ceremony of plan 03-15 for the lab installation: one sitting that
replaces lab root A and lab root B with three new software roots, adds a
software break-glass key and moves the policy forward, so that the lab's trust
rests on offline roots. It is written for that one shape, so its command lines
are literal. [Rotate the roots](#rotate-the-roots-successor-bundle) and
[Change the policy](#change-the-policy-successor-policy-for-example-add-the-webauthn-rp)
stay the reference for every other shape.

| | In force (trust bundle v2, policy v2) | After this ceremony (trust bundle v3, policy v3) |
|---|---|---|
| Roots | lab A and lab B, software, threshold 1 of 2 | three new software roots, threshold 2 of 3 |
| Break-glass key | none | one software key, on its own stick |
| `pop` | `hosts=true machines=false` | `hosts=true machines=true` |
| `timelock_seconds` | 0 | 86400 (24 h; nothing reads it yet) |
| Everything else | the CA, ops and log keys, the admins, the admin quorum, the CA profiles, the WebAuthn RP and the installation ID | carried over, unchanged |

The successor needs a threshold of the previous roots (one of lab A and lab B)
and a threshold of the new roots (two of the three), on both documents, as the
rule of [Rotate the roots](#rotate-the-roots-successor-bundle) says. All three
new roots sign on the offline machine. A lab root signs afterwards, where it
is kept, and never comes to the offline machine: it is treated as exposed, and
its signature only authorizes the hand-over. The trust rests on the new roots'
signatures, on the paper check of every fingerprint, and on the recorded
SHA-256 that you type as `--prev-sha256`.

> **UNVERIFIED until the owner's run.** What is pinned in CI: the summary and
> verify output of this exact shape (`successor_combined` in
> `TestCeremonyGolden`, 03-15 T1, and `TestPolicyChangeFields`), and the two
> command blocks below, which `TestCombinedSuccessorBlocks` checks without
> running them: the markers, every flag against the real flag sets, the closed
> set of fields, the flags this ceremony must not use, the three roots and the
> one break-glass key, and the names that cross from the offline machine. That
> static test checks flags and fields, not paths: the paths of the lines are
> checked when the rehearsal runs them. No test has run the command lines
> themselves yet: `TestSuccessorCeremonyRehearsal`
> (03-15, R2a and R2b) is planned to run every line except the owner-only ones,
> and nothing here depends on it until it exists and is green. The owner-only lines (the
> network check and the clock set) cannot run on a CI runner, so they stay
> UNVERIFIED until the owner's own run; so do the live USB, the media, the paper
> check, the WSL co-sign and the failure table below.

### What you bring

- The sticks, each labelled without a fingerprint: the live image; **root 1**,
  **root 2** and **root 3**, one per new root; **bg** for the break-glass key;
  and **transfer**, which holds public documents only (the list is under
  [What the transfer stick holds when you leave](#what-the-transfer-stick-holds-when-you-leave)).
- The **ceremony machine**, a spare x86-64 computer, started from the live
  image with the network cable out. Its firmware cannot disable the network
  adapters, so the network check below passes on their down state.
- **Four passphrases** of at least 20 characters, all different: one per new
  root and one for the break-glass key. Type them only at the prompts.
- **Paper** with the expected values, which the preparation gave you apart
  from the transfer stick and which you wrote down: the SHA-256 of bundle
  v2's `bundle.json`; the policy's `policy sha256:`; the unchanged CA, ops,
  log and admin fingerprints; the installation ID; bundle v2's `issued_at`;
  the ceremony binary's SHA-256; and, from your own records of the lab's
  first ceremony, which never passed through the preparation, the lab root
  fingerprints. Each new root's and the
  break-glass key's fingerprint you write on paper yourself, from what
  `root init` and `breakglass init` print.
- A **reference clock** that you can read during the ceremony: a phone on
  network time, or a radio or GPS clock.
- **Lab root A or lab root B**, where it is kept on the networked workstation,
  for the last signing.
- The second machine's build check of step 1 is not done: there is no second
  machine. **UNVERIFIED:** that the ceremony binary was built from the commit
  it names. Its SHA-256 on your paper is the one the preparation recorded, and
  nothing independent of the preparation proves it.

### The fields

The two blocks hold exactly six angle-bracket fields, which you fill in from
your paper and your own records. Nothing else in a block is yours to change.

| Field | What you type |
|---|---|
| `<prev-sha256>` | The SHA-256 of bundle v2's `bundle.json`, from your paper. Never the `sha256sum` of the copy in `/media/transfer/prev`: that only checks the copy against itself. |
| `<current-root-key>` | The path of the lab root's `.age` file on the networked workstation (the last signing only). |
| `<new-root-1-fp>`, `<new-root-2-fp>`, `<new-root-3-fp>` | The whole fingerprint of new root 1, 2 and 3 as `root init` printed it and as you wrote it on paper, with its `SHA256:` prefix. |
| `<reference-utc>` | The reference clock's reading in UTC, written without a space: `YYYY-MM-DDTHH:MM:SS`, for example `2026-12-28T14:03:00`. |

The paths stand for the following: `/media/root1`, `/media/root2`,
`/media/root3` and `/media/bg` are where the root and break-glass sticks are
mounted, `/media/transfer` where the transfer stick is mounted, and
`/tmp/certlease` is a work directory in the live system's RAM. Mount a stick at
the path its line uses (`lsblk -o NAME,LABEL,MOUNTPOINT` shows the devices;
`mkdir -p /media/root1 && mount /dev/<device> /media/root1` mounts one;
`umount /media/root1` unmounts it). The mount and `umount` commands are not
lines of the block, and they are the same for every stick. The lines are
written without `sudo`: the live system's user is not root, so open a
root shell first (`sudo -i`) and stay in it for the whole offline block.

### The clock window

The offline machine's clock sets `issued_at` for every signature of this
ceremony: `root sign` stores it with the bundle and every later signing reuses
it. It must be later than bundle v2's `issued_at` (`root sign --prev` refuses an
earlier clock), and the signer refuses to install a bundle issued more than 300
seconds ahead of its own clock (`bundle_issued_in_future`, signer-install.md).
So:

- Set the clock with `date -u -s <reference-utc>` from the reference clock,
  within 60 seconds of it and **never ahead of it**.
- Write the reference reading, and the reading of `date -u` that follows the
  clock set, into the transcript before the first signing.
- At the first `root sign`, before you type its hash prefix, check that
  `Trust bundle version 3, issued <time>` in its summary is later than bundle
  v2's `issued_at` on your paper and within a minute of the reference clock at
  that moment. `root sign` has already written `bundle.json` with this time
  when it prints the summary, and every later signing reuses it. If the time is
  wrong, answer no (nothing is signed), remove the written bundle with
  `rm -r /tmp/certlease/successor`, set the clock again with the owner-only
  clock line, and run the three `root sign` lines again from the first.
- The trap: a spare PC whose hardware clock keeps local time (the Windows
  default) shows that local time as UTC on a live system, so it is off by the
  UTC offset. Compare `date -u` with the reference before you set anything.

Before the install, the signer machine's `date -u` is compared with network
time, and the install waits if they differ by more than 60 seconds.

### The network check

The ceremony machine is offline with its cable out, but its adapters stay in
the system (a firmware limit, accepted on 2026-12-26). The first three lines of
the offline block therefore block every radio and show the interfaces. They
pass exactly when all of these hold:

- in `ip -br link`, `lo` has the flags `LOOPBACK` and `UP` (its state column may
  read `UNKNOWN`);
- every other interface's state column reads `DOWN` and its flags do not
  include `LOWER_UP` (a wired adapter with the cable out shows `NO-CARRIER`);
- in `rfkill list`, every device shows `Soft blocked: yes` or
  `Hard blocked: yes`. A machine without radios prints no device, and then there
  is nothing to block: write that in the transcript.

Any other output stops the block before a key exists: find the cause, or use a
different machine. Write both outputs, `ip -br link` and `rfkill list`, into
the transcript, beside your decision to accept the down state.

### The offline block

On the ceremony machine, in a root shell, with the transfer stick mounted. The
block's lines, in order:

1. The **owner-only lines** come first: `rfkill block all`, `ip -br link` and
   `rfkill list` (the network check) and `date -u -s <reference-utc>` (the clock
   set). **They are not run in CI** and stay UNVERIFIED until your own run. Do
   not go on if the check fails.
2. `date -u` reads the clock. The next lines copy the ceremony binary and its
   `SHA256SUMS` to the work directory, check the binary against them, print its
   SHA-256 (compare it with your paper: `sha256sum -c` alone only checks the
   binary against the file next to it) and print `certlease version`, which
   must name the commit on your paper. The transfer stick's `SHA256SUMS` holds
   exactly one line, for `certlease`, with no path in front of the name: a
   line for any other file, or for a name with a path, makes `sha256sum -c`
   fail on the ceremony machine before any key exists.
3. Each `root init` line creates one new root on its own stick. It asks for the
   stick's passphrase twice and prints the root's fingerprint: **write it on
   paper**. The `cp` line after it copies the public key to the work directory.
   Mount the stick of one root at a time. After its `cp` line, unmount it
   (`umount /media/root1`, and so on) before you pull it out.
4. `breakglass init --out-dir /media/bg` creates the break-glass key on the bg
   stick, with its own passphrase, and prints its fingerprint: **write it on
   paper**. After its `cp` line, run `umount /media/bg` before you pull the
   stick out.
5. `cat` builds `roots.pub` from the three public keys.
6. The three `root sign` lines are the same command with the same inputs, each
   with its own root's key: mount that root's stick again for its line and
   unmount it afterwards. Each asks for its passphrase, prints the summary
   and asks for the first 8 hex digits of the bundle SHA-256. **Go through
   [the summary checklist](#the-summary-checklist) before you type them.** None
   of the lines has `--confirm`. The first signing writes the bundle and its
   `issued_at` into `/tmp/certlease/successor`, and the two later ones add their
   signatures to the same bundle, so all three show the same bundle hash.
7. The copy-out copies exactly the public files that come from this machine to
   the transfer stick. `find /media/transfer -type f` lists the stick, which
   must hold exactly [the names listed below](#what-the-transfer-stick-holds-when-you-leave),
   and `find /media/transfer -name '*.age'` must print nothing: a `.age` file
   is a private key and never leaves this machine.

<!-- combined-successor-offline:begin -->
```
rfkill block all
ip -br link
rfkill list
date -u -s <reference-utc>
date -u
mkdir -p /tmp/certlease
cp /media/transfer/certlease /media/transfer/SHA256SUMS /tmp/certlease/
cd /tmp/certlease && sha256sum -c SHA256SUMS
sha256sum /tmp/certlease/certlease
chmod +x /tmp/certlease/certlease
/tmp/certlease/certlease version
/tmp/certlease/certlease root init --out /media/root1/root-1.age
cp /media/root1/root-1.age.pub /tmp/certlease/root-1.age.pub
/tmp/certlease/certlease root init --out /media/root2/root-2.age
cp /media/root2/root-2.age.pub /tmp/certlease/root-2.age.pub
/tmp/certlease/certlease root init --out /media/root3/root-3.age
cp /media/root3/root-3.age.pub /tmp/certlease/root-3.age.pub
/tmp/certlease/certlease breakglass init --out-dir /media/bg
cp /media/bg/breakglass.pub /tmp/certlease/breakglass.pub
cat /tmp/certlease/root-1.age.pub /tmp/certlease/root-2.age.pub /tmp/certlease/root-3.age.pub > /tmp/certlease/roots.pub
/tmp/certlease/certlease root sign --prev /media/transfer/prev \
  --prev-sha256 <prev-sha256> \
  --policy /media/transfer/policy-next.json \
  --roots /tmp/certlease/roots.pub --threshold 2 \
  --breakglass-key /tmp/certlease/breakglass.pub \
  --out-dir /tmp/certlease/successor \
  --key /media/root1/root-1.age
/tmp/certlease/certlease root sign --prev /media/transfer/prev \
  --prev-sha256 <prev-sha256> \
  --policy /media/transfer/policy-next.json \
  --roots /tmp/certlease/roots.pub --threshold 2 \
  --breakglass-key /tmp/certlease/breakglass.pub \
  --out-dir /tmp/certlease/successor \
  --key /media/root2/root-2.age
/tmp/certlease/certlease root sign --prev /media/transfer/prev \
  --prev-sha256 <prev-sha256> \
  --policy /media/transfer/policy-next.json \
  --roots /tmp/certlease/roots.pub --threshold 2 \
  --breakglass-key /tmp/certlease/breakglass.pub \
  --out-dir /tmp/certlease/successor \
  --key /media/root3/root-3.age
mkdir -p /media/transfer/successor
cp /tmp/certlease/successor/bundle.json /tmp/certlease/successor/bundle.json.sigs /tmp/certlease/successor/policy.json /tmp/certlease/successor/policy.json.sigs /media/transfer/successor/
cp /tmp/certlease/root-1.age.pub /tmp/certlease/root-2.age.pub /tmp/certlease/root-3.age.pub /tmp/certlease/roots.pub /tmp/certlease/breakglass.pub /media/transfer/
find /media/transfer -type f
find /media/transfer -name '*.age'
```
<!-- combined-successor-offline:end -->

Then unmount the transfer stick and shut the ceremony machine down. The live
system has no persistence, so the decrypted keys and `/tmp/certlease` are gone.
Never connect the ceremony machine to a network, and do not reuse its live
session. Store each root stick in its own place and each passphrase apart from
its stick and from the others, and keep the bg stick with its passphrase and,
later, the emergency account's sudo password together as the break-glass kit,
apart from the root media (the storage rows of the
[transcript](ceremony-transcript-template.md)). Losing one root stick leaves two
of three, which still meets the threshold; two sticks stored together with their
passphrases meet it too, so keep them apart.

### What the transfer stick holds when you leave

The stick holds exactly these names, no others. The first seven come from the
preparation, the other nine from the offline block. A `.age` file is never one
of them. `SHA256SUMS` holds exactly one line, for `certlease`, with no path in
front of the name.

- `prev/bundle.json`
- `prev/bundle.json.sigs`
- `prev/policy.json`
- `prev/policy.json.sigs`
- `policy-next.json`
- `certlease`
- `SHA256SUMS`
- `root-1.age.pub`
- `root-2.age.pub`
- `root-3.age.pub`
- `roots.pub`
- `breakglass.pub`
- `successor/bundle.json`
- `successor/bundle.json.sigs`
- `successor/policy.json`
- `successor/policy.json.sigs`

### The summary checklist

Every signer goes through this list at every `root sign` before typing the hash
prefix, the lab root's signing included, and compares each line with the paper
or with the expected value it names. Any difference: answer no, and nothing is
signed. The lines are quoted from the combined goldens of `TestCeremonyGolden`
(`successor_combined`, run in CI; reading them in a real ceremony is
UNVERIFIED). The summary comes first; the policy block follows it.

- **No `--confirm`.** None of the lines has it, and none you were given should:
  `--confirm` signs as soon as the prefix matches, so the summary is never read.
- **The bundle in force.** `Successor of trust bundle v2, sha256 ...` carries
  the bundle v2 SHA-256 of your paper, the one you typed as `--prev-sha256`.
- **The previous roots.** `Previous root keys (threshold 1 of 2):` lists lab A
  and lab B, with the fingerprints of your own records of the lab's first
  ceremony.
- **The signatures needed.** `signatures needed: 1 of the 2 previous roots AND 2
  of the 3 new roots, on both documents`. Any other numbers: answer no.
- **The threshold warning.** `root sign` also prints, on stderr,
  `WARNING: the bundle in force has root threshold 1.` and what it means. It is
  expected here, because lab A and lab B are at threshold 1; compare every new
  fingerprint with the paper. Its absence means the bundle in force is not the
  one you expect: answer no. No golden holds this line, because goldens pin
  stdout; it is UNVERIFIED in a real ceremony.
- **The CA, root, log and ops lines.** `CA entries: unchanged`, then
  `Root set: CHANGED (added 3, removed 2)`, then `Log key change: unchanged` and
  `Ops key change: unchanged`. Any `CA <role> gen` line, any other root-set
  numbers or a changed log or ops line means the ceremony is not the agreed one
  (a CA rotation follows [ca-rotation.md](ca-rotation.md)).
- **The break-glass key.** `Break-glass key change: ADDED SHA256:... ssh-ed25519
  custody=software` carries the fingerprint on your paper from `breakglass
  init`, and the summary's `Break-glass key:` line names the same key, with the
  `WARNING: SOFTWARE BREAK-GLASS KEY` line under it. Any other change word
  (`CHANGED`, `REMOVED`, `unchanged`) or fingerprint: answer no.
- **The bundle version and its time.** `Trust bundle version 3, issued <time>`:
  check it as [the clock window](#the-clock-window) says, at the first signing
  and before you type its prefix; its `policy sha256:` line equals the
  expected policy hash on your paper.
- **The new roots.** `Root keys (threshold 2 of 3):` lists exactly your three new
  fingerprints, each with the `SOFTWARE ROOT` warning, and no others. A threshold
  other than 2 of 3 or any other key: answer no.
- **The online keys.** The `CA keys:` lines for `user`, `host` and `machine`, the
  `Ops key (KRL authority):` line and the `Log key:` line show the fingerprints
  of your paper, the ones in force.
- **The installation line.** `installation id: <id>` equals the installation ID
  on your paper, and carries no `(new in this version)`: the ID has been bound
  since the genesis bundle, and `root sign` refuses `--installation-id new` once
  the bundle in force has one.
- **The policy.** `Policy in force: v2, sha256 ...` names policy v2 and
  `Successor policy: v3, sha256 ...` its successor. Then, line for line:
  `pop: CHANGED hosts=true machines=false -> hosts=true machines=true`;
  `timelock_seconds: CHANGED 0 (0s) -> 86400 (24h0m0s)` and, directly above the
  field lines, `WARNING: this successor changes timelock_seconds; sign only if
  the new value is part of the agreed change`; `webauthn: carried over`;
  `admins: carried over`; `admin_quorum: carried over`; and
  `ca_profiles user: carried over`, `ca_profiles host: carried over` and
  `ca_profiles machine: carried over`. No other `WARNING:` line and no other
  `CHANGED` in this policy block; the lines above it, which the items before
  name, carry their own `CHANGED`, `ADDED` and `WARNING:` words. A changed
  WebAuthn RP is one-way and prints no WARNING, so the
  `webauthn: carried over` line is the check that catches it.
- **The hash of the policy.** `policy sha256:` equals the expected policy hash
  on your paper.
- **Every later signing.** The `Bundle SHA-256:` line, and so the 8 hex digits
  you type, is the same at every signing. The lab root's signing in WSL, the
  last one, shows the same summary and the same hash.

### The networked block

On the networked workstation, with the lab root. The transfer stick's files are
copied to a folder, and `/media/transfer` stands for that folder here. Make it a
folder **you own**: `sudo install -d -o "$USER" /media/transfer`, or a link to a
folder of yours. Then copy the stick's files into it as yourself, without
`sudo`, so that the folder, its `successor` directory and the files in it are
writable by you. The co-sign runs as your user: `unshare -r -n` only cuts off
the network and maps your user to root inside the command, so a write into a
root-owned folder fails with a permission error after the lab root has been
decrypted. The stick's `SHA256SUMS` holds exactly one line, for `certlease`
and with no path, so that `sha256sum -c` finds the one file it names in
`/tmp/certlease`, which is a scratch directory. Every `certlease` line runs
under `unshare -r -n`, which gives the command no network, as in the rehearsal
of 01-20. The lab root's `root sign` goes through
[the summary checklist](#the-summary-checklist) first, with the same inputs and
the same `--out-dir` as the three offline signings, which puts a fourth
signature into the same bundle; `trust verify --prev` then checks the whole
chain against the paper.

<!-- combined-successor-networked:begin -->
```
mkdir -p /tmp/certlease
cp /media/transfer/certlease /media/transfer/SHA256SUMS /tmp/certlease/
cd /tmp/certlease && sha256sum -c SHA256SUMS
sha256sum /tmp/certlease/certlease
chmod +x /tmp/certlease/certlease
unshare -r -n /tmp/certlease/certlease root sign --prev /media/transfer/prev \
  --prev-sha256 <prev-sha256> \
  --policy /media/transfer/policy-next.json \
  --roots /media/transfer/roots.pub --threshold 2 \
  --breakglass-key /media/transfer/breakglass.pub \
  --out-dir /media/transfer/successor \
  --key <current-root-key>
unshare -r -n /tmp/certlease/certlease trust verify --prev /media/transfer/prev \
  --prev-sha256 <prev-sha256> \
  --pin <new-root-1-fp> --pin <new-root-2-fp> --pin <new-root-3-fp> --threshold 2 \
  --bundle /media/transfer/successor/bundle.json \
  --policy /media/transfer/successor/policy.json
```
<!-- combined-successor-networked:end -->

`sha256sum` prints the binary's SHA-256: compare it with your paper. `trust
verify --prev` repeats the summary, then lists
`signed by previous root SHA256:...` for the lab root and
`signed by new root SHA256:...` for each of the three new roots, and must end
with exactly this line, which you record in the transcript with the SHA-256 of
`successor/bundle.json`:

```
OK: successor of trust bundle v2: previous roots 1 of 2 signed both documents (threshold 1); new roots 3 of 3 signed both documents (threshold 2, pinned)
```

The OK line names no root fingerprint: it counts them, and the pins you typed
fix which three roots they are. The four files in the transfer folder's
`successor` directory now carry the lab root's signature as well. Mount the
transfer stick again and copy those four files from the folder
(`/media/transfer/successor` on the workstation) onto the stick's own
`successor` directory, replacing the three-signature files that are there. The
install uses the files of the stick's `successor` directory after this copy;
never install the earlier ones, which lack the lab root's signature. Then reply
with the first 8 hex digits of the bundle hash and the fingerprints from your
paper. Install is a step of its own and waits for your answer; see
[signer-install.md, "Install a successor bundle"](signer-install.md#install-a-successor-bundle-stop-install-start).

### If a step after signing fails

The lab roots still exist until the destruction, so a refused or wrong
successor is repaired by signing a corrected one, never by editing a file. Each
case below is described from the runbook or the test that covers it; the table
as a whole is UNVERIFIED in a real ceremony.

| What happens | What to do |
|---|---|
| `install-bundle` refuses the successor, for any reason | It writes nothing, and the signer is started again on bundle v2. The lab roots exist, so sign a corrected successor in a fresh `--out-dir` and destroy every copy of the refused one (the transfer stick, the transfer folder, the signer's incoming directory). Never install or keep a refused bundle: it is a valid successor for any component still on bundle v2. |
| `bundle_issued_in_future` | The bundle's `issued_at` is more than 300 seconds ahead of the signer's clock: the offline machine's clock ran ahead, or the signer's runs behind. The check of `issued` at the first signing, before its prefix, should have caught the first case. Compare both clocks with network time, [repeat the signing](#repeating-the-signing) with the clock set as [the clock window](#the-clock-window) says, and destroy the refused files (TestInstallIssuedAtAhead). |
| The break-glass key is one of the signer's stored keys | The signer refuses, and writes nothing, a bundle whose break-glass key is one of its stored keys or generations (usually the wrong `.pub` file). Such a successor cannot be installed on this signer: destroy every copy and [repeat the signing](#repeating-the-signing) with the right `breakglass.pub` (break-glass.md). |
| The signer does not start on bundle v3 | Fix forward: read the signer's log. Keep the pre-install copy of the state directory that the install step made, and do not restore it on your own: it brings back bundle v2, with the cost that signer-install.md's restore section describes, and is the owner's decision. |
| A lab host stays on bundle v2 | Its agent or fetcher is older than the break-glass field and refuses the bundle. Upgrade it as break-glass.md's "Before the first break-glass bundle" says; it takes bundle v3 at its next poll, and `certlease host status` shows `bundle_behind` for a host that has not after 2 hours. Do not destroy the lab roots until every host and every CLI is on bundle v3. |
| `certlease-server` needs a restart | It does not: the RP ID and the ops key are unchanged. |
| A CLI refuses after its re-init | The pins were typed wrong. Run the re-init of step 9 of [Rotate the roots](#rotate-the-roots-successor-bundle) again with the three new fingerprints from your paper as three `--root-pin` flags and `--threshold 2`, and with `--user` and `--admin-key`; never copy a pin from the server or from an error message. |

#### Repeating the signing

The roots and the break-glass key already exist on their sticks, and `root init`
refuses a stick that holds a key, so a repeat never runs the `init` lines. Boot
the live system again (its `/tmp/certlease` is then empty, so the signing starts
from a fresh output directory) and run these lines of
[the offline block](#the-offline-block), in order, with the same fields as
before: the owner-only lines, `date -u`, the lines from the first `mkdir` to
`certlease version`, the `cp` line of each public key from its mounted stick
(the three roots and `breakglass.pub`), the `cat` line, the three `root sign`
lines and the copy-out. Remove the refused `successor` directory from the
transfer stick first, and check the stick against
[the list of names](#what-the-transfer-stick-holds-when-you-leave) at the end.
Leaving out the `init` lines is the one change to a block that this section
allows; the other lines and the fields stay as they are. The networked block
is run again from its first line, with a fresh transfer folder.

### Roots and break-glass keys of other custody

The shape above is software roots and a software break-glass key. FIDO2 or PIV
roots, or a hardware break-glass key, take the commands of the
[Hardware-root variant](#hardware-root-variant) and of
[break-glass.md](break-glass.md) in place of the `root init` and `breakglass
init` lines and of the `--key` of the signing lines (`--agent-key`), and none of
that is in the blocks above or checked by `TestCombinedSuccessorBlocks`. What CI
proves: a FIDO genesis bundle on `sk-dummy` (`TestRootSK`) and a break-glass
replacement by a FIDO key on `sk-dummy`. A FIDO or PIV root signing a successor
is in no test: **UNVERIFIED**, as is a hardware break-glass key in a real
ceremony.

## Hardware-root variant

For the product path (D-11), replace steps 3 and 4 with hardware keys. The
rest of the ceremony is unchanged. The checks of the step being replaced
apply before each touch or confirmation, the policy block and the pop line
included (run in CI by TestCeremonyGolden and TestRootCeremonyPolicyChecks,
03-14b, with software keys; UNVERIFIED in a real ceremony).

**FIDO2 (`ed25519-sk`, custody `fido`).** On the ceremony machine, with
`libfido2` available, create one key per token:

```
ssh-keygen -t ed25519-sk -O resident -O verify-required -O application=ssh:certlease-root-a -f /tmp/root-a
```

The key is resident on the token, so a later ceremony recovers its handle
with `ssh-keygen -K` instead of keeping a handle file.

**PIV (custody `piv`).** Generate the key on the token (for example
`ykman piv keys generate` for slot 9c, Ed25519 on YubiKey firmware 5.7 or
later, otherwise P-256) and use the vendor's PKCS#11 module.

Then start an **offline** `ssh-agent` and load the keys:

```
eval "$(ssh-agent -s)"
ssh-add /tmp/root-a                          # FIDO2 key handle
ssh-add -s /usr/lib/x86_64-linux-gnu/libykcs11.so   # PIV through PKCS#11
ssh-add -l                                   # note the SHA256 fingerprints
```

Write `roots.pub` by hand with the matching custody:

```
sk-ssh-ed25519@openssh.com AAAA... custody=fido
ssh-ed25519 AAAA... custody=piv
```

and sign with each root through the agent instead of `--key`:

```
/tmp/certlease root sign ... --threshold <M> --agent-key SHA256:<fingerprint>
```

Touch the token when it blinks. `custody=fido` is accepted only for `sk-*`
keys, and `sk-*` keys only as `custody=fido`. `root sign --agent-key`
reaches the agent through `SSH_AUTH_SOCK` (a Unix socket), so this variant
runs on Linux. No `SOFTWARE ROOT:` banner appears unless `roots.pub`
declares a root `custody=software`.
