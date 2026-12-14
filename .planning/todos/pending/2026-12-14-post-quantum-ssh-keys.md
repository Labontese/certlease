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
  - internal/agent/hostcert/hostcert.go
  - internal/trust/bundle.go
  - internal/trust/policy.go
  - internal/sshsig/sshsig.go
  - internal/directory/hosts.go
---

## Problem

OpenSSH has a hybrid post-quantum signature key, `ssh-mldsa44-ed25519` (ML-DSA-44 and Ed25519; both signatures must verify). It is enabled by default since OpenSSH 10.6 (2026-10-06), with the certificate type `ssh-mldsa44-ed25519-cert`, and OpenSSH 10.6p2 (2026-11-05) allows it as a CA signature algorithm. golang.org/x/crypto/ssh reads, writes and signs with it since v0.61.0, when built with Go 1.27 or later. The format is an IETF working group draft (draft-ietf-sshm-composite-sigs-01, 2026-11-17), not yet an RFC. OpenSSH's development branch also has `ssh-mldsa87-p384`.

The product refuses the type everywhere: the lists of allowed key types do not name it. So a user or a machine with such a key gets no certificate, and such a host key gets no host certificate. The agent skips the host key when it reads a host's keys (Arch already generates one beside its Ed25519 key), and a host that has only that key cannot be enrolled.

## Solution

In this order, each step useful without the next:

1. **Inventory (phase 5, INV-01, INV-02).** A key of this type in an `authorized_keys` file is listed with its type and fingerprint, and not classified as weak or dropped as unreadable. A full picture of access needs this as soon as hosts can have such keys.
2. **Subject keys.** Users, machines and hosts may hold such a key; the CA stays Ed25519 or ECDSA. Allow the type in the subject lists, the host key reader and the host certificate algorithm map. The certificate works only where both ends run OpenSSH 10.6 or later, so it stays a choice, never the default.
3. **CA keys, admin keys and roots.** A certificate has one CA signature, and sshd before 10.6p2 refuses this one. So it needs a way to run a second CA for hosts that can read it. Trust roots and audit checkpoints are read by our own code only, not by sshd, so they can move before the user CA does; they are also the longest-lived keys.

Why it is not urgent: a signature cannot be forged afterwards, so recorded traffic is not at risk from the signature key (that is the key exchange's job, and OpenSSH has had a hybrid one by default since 9.0). Certificates here live for hours. The keys that live for years are the roots and the CA keys.

Open questions:
- Hardware: no TPM or YubiKey backend of ours can hold such a key today. The type needs both halves, so a device that only has ML-DSA is not enough by itself. Until then a post-quantum CA key is a software key, which is weaker against a compromised server than today's hardware keys.
- Whether to wait for the RFC before a certificate type is offered. The experimental format of OpenSSH 10.4 was dropped in 10.6, and keys had to be made again.
- Size: the public key is 1,344 bytes and the signature 2,484 bytes. Check our limits on requests, log leaves, the KRL and the host key file.
- The go directive is 1.26, and a binary built with Go 1.26 cannot read the type. Raise the directive, or refuse with a message that says so.

Tests:
- a certificate for such a key, checked by ssh-keygen -L and by a real login against OpenSSH 10.6p2, and refused by 9.5p1;
- revocation by KRL of such a key and certificate, checked with ssh-keygen -Q;
- a certificate signed by such a CA is refused by a host that does not know the algorithm, and the agent reports why.

Sources: https://www.openssh.com/txt/release-10.6, https://www.openssh.com/txt/release-10.6p2, https://datatracker.ietf.org/doc/draft-ietf-sshm-composite-sigs/
