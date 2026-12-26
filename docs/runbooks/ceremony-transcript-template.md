# Root ceremony transcript

Copy this file, fill it in during the ceremony
([root-ceremony.md](root-ceremony.md)) and keep it with your own records.
Do not commit it: the storage section says where the root media and
passphrases are kept.

**Passphrases, key files and network details are never recorded here.**
Do not write a passphrase, a hint to a passphrase, the contents of an
`.age` file, a private key, an IP address or a hostname into this
transcript. Nothing below is secret, but the storage section is private.

## Ceremony

| Field | Value |
|---|---|
| Date (UTC) | |
| Operator | |
| Purpose | genesis / root rotation / policy change / re-sign / combined successor (root-ceremony.md, "Rotate the roots and change the policy in one ceremony") |
| Variant | software roots (D-10) / hardware roots (D-11) |
| Agreed policy change (the changed field names, and a reference to the record that holds the agreed values; no hostname or other value is written here; agreed before the successor policy is written, and recorded by someone other than its proposer, or by the owner on a single-owner installation) | |
| Purpose is a CA rotation: next CA fingerprint as read from the signer console by <name>, who did not run prepare | |
| CA switch: role, new active fingerprint, draining fingerprint, trusted until and install by as read by <name> from `root sign`; and the earliest trusted_until on doctor's pre-switch line for the same key, which the trusted until must be at or after | |
| CA emergency: role, the retired fingerprint and, for a prepared key, the new active fingerprint as read from the signer console by <name>, who did not run prepare | |
| Log key rotation: the new log key fingerprint as read from the signer console by <name>, who did not run prepare; and the old and new fingerprints and the new origin on the `Log key change: CHANGED` line of `root sign`, as read by <name> | |
| Ops key rotation: the new ops key fingerprint as read from the signer console by <name>, who did not run prepare; and the old and new fingerprints on the `Ops key change: CHANGED` line of `root sign`, as read by <name> | |
| Break-glass key: the fingerprint `breakglass init` printed (or `ssh-add -l` showed for a FIDO or PIV key), as written on paper by <name>; and the `Break-glass key change:` line of `root sign` (ADDED, CHANGED or REMOVED, with its fingerprints) and the summary's `Break-glass key:` line, as read by <name>, who compares them with the paper (break-glass.md) | |

For a policy change, every custodian takes the changed field names from the
`Agreed policy change` row and checks every value in the policy block of `root sign --prev`
against the record that row refers to (root-ceremony.md, "Change the policy", step 3). The row and that
check run in CI (TestCeremonyGolden, TestSummaryGolden and TestRootCeremonyPolicyChecks, 03-14b;
TestAuditLoginAcrossPolicyChange, e2e, real binaries) and are UNVERIFIED in a real ceremony.

## Software

| Field | Value |
|---|---|
| certlease commit (`main`) | |
| `certlease` binary SHA-256 (build 1) | |
| `certlease` binary SHA-256 (build 2, second machine) | |
| Live USB image name | |
| Live USB image SHA-256 | |
| `ip -br link` showed only `lo` up (the combined successor ceremony passes on the down state instead: see its section below) | yes / no |

## Roots

| Root | SHA256 fingerprint | Key type | Custody | Medium label |
|---|---|---|---|---|
| A | | | | |
| B | | | | |

Root threshold: ___ of ___

## Documents

| File | SHA-256 |
|---|---|
| `ca-pubkeys.json` | |
| `policy.json` | |
| `roots.pub` | |
| `bundle.json` | |
| `bundle.json.sigs` | |
| `policy.json.sigs` | |

Bundle SHA-256 prefix typed at each signing: `________`

Installation ID (root sign's `installation id:` line): `________________________________`

## Signatures

| Root | Signed bundle and policy | Time (UTC) |
|---|---|---|
| A | yes / no | |
| B | yes / no | |

`certlease trust verify` result (last line): ______________________

## Combined successor ceremony (three roots, threshold 2)

Fill this section in for root-ceremony.md, "Rotate the roots and change the
policy in one ceremony". Write the outputs as they appear; no passphrase and
no private key goes here.

| Network check (the owner-only lines of the offline block) | Value |
|---|---|
| `ip -br link` output | |
| `rfkill list` output | |
| The adapters cannot be disabled in the firmware, so the down state passes: your decision to accept it | yes / no |

| Clock window | Value |
|---|---|
| Reference clock reading (UTC), and the clock used | |
| `date -u` after the clock set | |
| Bundle v2's `issued_at`, from paper | |
| `Trust bundle version 3, issued <time>`, as the first `root sign` printed it | |
| That time is later than bundle v2's and within a minute of the reference clock | yes / no |

| Key | SHA256 fingerprint (from paper) | Medium label | Where stored (described, not an address) | Passphrase stored apart from the stick and from the others |
|---|---|---|---|---|
| New root 1 | | | | yes / no |
| New root 2 | | | | yes / no |
| New root 3 | | | | yes / no |
| Break-glass key | | | | yes / no |

| Policy and documents | Value |
|---|---|
| `timelock_seconds: CHANGED 0 (0s) -> 86400 (24h0m0s)` and its `WARNING: this successor changes timelock_seconds` line read at every signing | yes / no |
| SHA-256 of `roots.pub` | |
| SHA-256 of `policy-next.json` | |
| SHA-256 of `successor/bundle.json` (trust bundle v3) | |
| `trust verify --prev` last line (`OK: successor of trust bundle v2: ...`) | |

## Install

| Field | Value |
|---|---|
| `certlease-signer install-bundle` time (UTC) | |
| Pins used (from paper) | |
| Signer audit entry for the install | |

## Storage

| Item | Location (described, not an address) |
|---|---|
| USB A | |
| USB B | |
| Passphrase A | stored separately from USB A: yes / no |
| Passphrase B | stored separately from USB B: yes / no |

Ceremony machine shut down without a network connection: yes / no

Signed off by: ____________________
