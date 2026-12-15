---
created: 2026-12-14T12:00:00.000Z
title: Post-quantum SSH keys and certificates (ssh-mldsa44-ed25519)
area: auth
severity: minor
resolves_phase: 5
files:
  - internal/cert/validate.go
  - internal/wire/hostissue.go
  - internal/wire/machineissue.go
  - internal/wire/probeissue.go
  - internal/agent/apply/selftest.go
  - internal/agent/apply/hostcert.go
  - internal/agent/apply/enroll.go
  - internal/agent/enroll/pop.go
  - internal/agent/hostcert/hostcert.go
  - internal/serverclient/agent.go
  - internal/trust/bundle.go
  - internal/trust/policy.go
  - internal/signer/trust.go
  - internal/sshsig/sshsig.go
  - internal/tlog/notesig.go
  - internal/krl/krl.go
  - internal/directory/hosts.go
  - internal/keystore/
  - internal/doctor/doctor.go
  - cmd/certlease/machinekey.go
  - cmd/certlease/host.go
---

## Problem

OpenSSH has a hybrid post-quantum signature key, `ssh-mldsa44-ed25519` (ML-DSA-44 and Ed25519; both signatures must verify). OpenSSH 10.4 (2026-07-06) had it as an experimental, off-by-default type under an `@openssh.com` name. OpenSSH 10.6 (2026-10-06) enabled it under the plain name, with the certificate type `ssh-mldsa44-ed25519-cert`; keys made with 10.4 had to be made again. OpenSSH 10.6p2 (2026-11-05) allows it as a CA signature algorithm; its source lists both names in the default public key algorithms and the plain name in the allowed CA signature algorithms. The key types are compiled in only when the OpenSSH build defines `USE_MLDSA`; which distribution builds do is UNVERIFIED.

The format is an IETF working group draft (draft-ietf-sshm-composite-sigs-01, 2026-11-17), not yet an RFC; its certificate layout depends on a second draft, draft-ietf-sshm-cert-01. The public key is 1,344 bytes (ML-DSA-44 1,312 + Ed25519 32) and the signature 2,484 bytes (2,420 + 64). The draft also defines `ssh-mldsa87-p384`; whether OpenSSH ships it is UNVERIFIED.

golang.org/x/crypto/ssh v0.61.0 (2026-12-09) has `KeyAlgoMLDSA44Ed25519`, `CertAlgoMLDSA44Ed25519`, `CompositePublicKey` and `CompositePrivateKey`; `ParseCert` and `SignCert` accept the type, as subject and as CA. Its file carries `//go:build go1.27 && !fips140v1.0`, so a binary built with Go 1.26, or with the FIPS 140-3 v1.0.0 module, does not know the type. go.mod already pins `toolchain go1.27.5` and x/crypto v0.61.0 (the go directive stays 1.26). Whether earlier x/crypto versions had the type is UNVERIFIED.

The product refuses the type everywhere: each list of allowed key types is closed and does not name it.
- `internal/directory/hosts.go` (`IsHostKeyType`), `internal/agent/enroll/pop.go` and `internal/agent/apply/enroll.go`: a host whose only key has this type cannot be enrolled.
- `internal/agent/hostcert/hostcert.go` `CertAlgorithm` returns "" for it, so `internal/agent/apply/hostcert.go` skips that host key (it only lists the type as skipped) and the host gets no host certificate for it; `internal/agent/apply/selftest.go` `readableKeyTypes` does not list it.
- `internal/wire/{host,machine,probe}issue.go` and `internal/cert/validate.go`: no certificate for such a subject key; the CA algorithm stays Ed25519 or ECDSA P-256 (D-09).
- `cmd/certlease/machinekey.go`, `cmd/certlease/host.go`: key type switches.
- `internal/trust/bundle.go`, `internal/trust/policy.go`, `internal/signer/trust.go`, `internal/sshsig/sshsig.go`: roots, online keys and admin keys.
- `internal/tlog/notesig.go`: checkpoint signatures are Ed25519 or ECDSA P-256 only. The C2SP signed-note format has no algorithm id for this type; that a custom one would be needed is UNVERIFIED.
- `internal/keystore/` and `internal/doctor/doctor.go`: every backend's algorithm is fixed (software Ed25519, TPM P-256, PIV Ed25519 or P-256).

Size limits that the type reaches:
- `internal/agent/enroll/pop.go` `MaxRequestFile` and `MaxAcceptedFile`, and `internal/serverclient/agent.go` `MaxAgentIdentityBody`, are 4 KiB. A base64 public key (about 1.8 KB) plus a proof-of-possession signature (about 3.3 KB base64) can exceed that.
- `internal/krl/krl.go`: `MaxRevokedKeyBytes` (1 MiB) binds at about 760 such keys, before `MaxRevokedKeys` (1000); the comment that the count binds for every current type would no longer hold.
- The other limits checked (`wire.MaxSubjectKeyLen` 8 KiB, `tlog.MaxCert` 64 KiB, `hostcert.MaxRecord` and the agent host certificate body 16 KiB, `directory.MaxHostKeys` 8) have room.

Other clients: the newest Win32-OpenSSH release (10.4.0.0p1-Preview) does not mention ML-DSA, so Windows hosts stay on Ed25519 or ECDSA. Dropbear, PuTTY and libssh releases: nothing found (UNVERIFIED).

## Solution

In this order, each step useful without the next:

1. **Inventory (phase 5, INV-01, INV-02).** Possible now. A key of this type in an `authorized_keys` file is listed with its type and fingerprint, not classified as weak and not dropped as unreadable. No inventory parser exists yet, so the type goes into its type table from the start. A key our binary cannot parse is reported as an unknown type, never dropped.
2. **Subject keys.** Possible now. Users, machines and hosts may hold such a key; the CA stays Ed25519 or ECDSA, which every OpenSSH accepts. Allow the type in the subject lists, the host key reader, the host certificate algorithm map (`ssh-mldsa44-ed25519` → `ssh-mldsa44-ed25519-cert`) and the enrollment validators, and raise the 4 KiB limits first. The certificate works only where both ends run OpenSSH 10.6 or later built with `USE_MLDSA`, so it stays an explicit choice, never the default. Gate it on what sshd reports (`sshd -T`, `ssh -Q key`), not on the version number; the self-test's `host_cert_algorithm_disabled` already guards a host whose sshd leaves the algorithm out.
3. **CA keys, admin keys and roots.** Partly blocked. A certificate has one CA signature, and sshd before 10.6p2 refuses this one, so a mixed fleet needs a second CA for the hosts that can read it. Trust roots, admin keys and audit checkpoints are read by our own code only, not by sshd, so they can move before the user CA does; they are also the longest-lived keys. Each parser then needs the type, and the checkpoint note format needs an algorithm id.

Why it is not urgent: a signature cannot be forged afterwards, so recorded traffic is not at risk from the signature key (that is the key exchange's job, and OpenSSH has had a hybrid one by default since 9.0). Certificates here live for hours. The keys that live for years are the roots and the CA keys.

Open questions:
- Hardware: no backend of ours can hold such a key today, and no device holds the whole hybrid. TPM 2.0 Library Specification v1.85 (2026-03) adds ML-DSA, but the certification programme is not yet available, and TPMs have no Ed25519. YubiKey ML-DSA is in a beta of a next-generation key (from 2026-11-03), for PIV X.509 credentials. PKCS#11 3.2 HSMs hold ML-DSA alone. Until then a post-quantum CA key is a software key, which is weaker against a compromised server than today's hardware keys.
- Whether to wait for the RFC before a certificate type is offered. The experimental format of OpenSSH 10.4 was dropped in 10.6, and the draft can still change. Record the draft revision in the docs when the type is offered.
- Build check: a doctor line or start-up check that the binary knows the type, and a clear refusal when it does not (a Go 1.26 or FIPS v1.0 build).
- Revocation: PROTOCOL.krl is not tied to key types, so a KRL should carry such keys; untested. What an older sshd (9.x) does with a KRL whose explicit-key section holds a key it cannot parse (refuse the whole KRL or skip it) is UNVERIFIED and decides whether one such key may enter the KRL every host reads.
- Agents: whether OpenSSH's ssh-agent holds and uses the type is UNVERIFIED; certlease agent on Windows would need it too.
- Pure ML-DSA (`ssh-mldsa-44/65/87`, a separate informational draft; x/crypto has vendor-named certificates for it) is not what OpenSSH enabled. Do not offer it.
- The note that a distribution (Arch) already generates such a host key beside its Ed25519 key is UNVERIFIED.

Tests:
- a certificate for such a key, checked by ssh-keygen -L and by a real login against OpenSSH 10.6p2, and refused by 9.5p1;
- revocation by KRL of such a key and of a certificate under such a CA, checked with ssh-keygen -Q on 10.6p2, and the same KRL read by an older sshd;
- a certificate signed by such a CA is refused by a host that does not know the algorithm, and the agent reports why;
- an ssh-agent round trip with such a key;
- a binary that does not know the type refuses with a message that says why.

Sources: https://www.openssh.com/txt/release-10.4, https://www.openssh.com/txt/release-10.6, https://www.openssh.com/txt/release-10.6p2, https://raw.githubusercontent.com/openssh/openssh-portable/V_10_6_P2/myproposal.h, https://raw.githubusercontent.com/openssh/openssh-portable/V_10_6_P2/sshkey.c, https://github.com/openssh/openssh-portable/blob/master/PROTOCOL.krl, https://datatracker.ietf.org/doc/draft-ietf-sshm-composite-sigs/, https://go.googlesource.com/crypto/+/refs/tags/v0.61.0/ssh/mldsa.go, https://go.googlesource.com/crypto/+/refs/tags/v0.61.0/ssh/certs.go, https://pkg.go.dev/crypto/mldsa, https://github.com/PowerShell/Win32-OpenSSH/releases, https://trustedcomputinggroup.org/new-computing-specification-implements-pqc-measures-to-protect-users-from-quantum-attacks/, https://www.yubico.com/pqc-beta-program
