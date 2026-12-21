package audit

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/Labontese/certlease/internal/cert"
	"github.com/Labontese/certlease/internal/directory"
	"github.com/Labontese/certlease/internal/tlog"
	"github.com/Labontese/certlease/internal/trust"
	"github.com/Labontese/certlease/internal/wire"
)

// breakglassEntry is the break-glass entry of k: its algorithm, custody
// software (03-14).
func breakglassEntry(k ssh.PublicKey) *trust.KeyEntry {
	return &trust.KeyEntry{Key: trust.FormatKey(k), Alg: k.Type(), Custody: "software"}
}

// breakglassLog is a revokeFixture whose genesis bundle, with
// auditInstallationID, carries bg as its break-glass key (nil: none), and
// the genesis documents (03-14).
func breakglassLog(t *testing.T, bg *trust.KeyEntry) (*revokeFixture, docs) {
	t.Helper()
	f := newBareFixture(t, "ed25519")
	g := f.genesis()
	g.InstallationID = auditInstallationID
	g.Breakglass = bg
	d := f.signDocs(g, f.policy(), f.root)
	f.addBundle(d)
	return &revokeFixture{fixture: f}, d
}

// TestVerifyBreakglass (03-14): audit verify follows bundles that add,
// replace and remove the break-glass key, as the signer installs them,
// and refuses a log that revokes the break-glass key as an explicit key,
// which the signer refuses key_is_ca_of_this_installation
// (krl.UnrevocableKeys).
func TestVerifyBreakglass(t *testing.T) {
	t.Run("export_with_breakglass_add_and_remove_verifies", func(t *testing.T) {
		rf, d1 := breakglassLog(t, nil)
		f := rf.fixture
		rf.issue()
		first, second := newSigner(t, "ed25519").PublicKey(), newSigner(t, "ed25519").PublicKey()
		// v2 adds the break-glass key, v3 replaces it and v4 removes it,
		// each chained on the one before.
		d2 := f.signDocs(f.successor(d1, func(b *trust.Bundle) { b.Breakglass = breakglassEntry(first) }), f.policy(), f.root)
		f.addBundle(d2)
		rf.issue()
		prev := d2
		for _, bg := range []*trust.KeyEntry{breakglassEntry(second), nil} {
			b := mustBundle(t, prev)
			b.Version, b.Prev, b.Breakglass = prev.version+1, trust.SHA256Hex(prev.bundle), bg
			prev = f.signDocs(b, f.policy(), f.root)
			f.addBundle(prev)
			rf.issue()
		}
		rep, err := f.verify(join(f.lines()), nil)
		if err != nil {
			t.Fatalf("Verify: %v", err)
		}
		if rep.BundleVersion != 4 {
			t.Fatalf("the report names bundle version %d, want 4", rep.BundleVersion)
		}
	})
	t.Run("revoke_breakglass_key_in_log_refused", func(t *testing.T) {
		bg := newSigner(t, "ed25519").PublicKey()
		rf, _ := breakglassLog(t, breakglassEntry(bg))
		k := bg.Marshal()
		rf.revoke(&wire.RevokeRequest{Target: wire.TargetKey, Key: k}, []tlog.RevokedEntry{{Kind: tlog.RevokedKey, Key: k}}, nil)
		rf.publish(nil)
		_, err := rf.verifyAll()
		if err == nil || !strings.Contains(err.Error(), "key_is_ca_of_this_installation") {
			t.Fatalf("Verify = %v, want the revocation of the break-glass key %s refused key_is_ca_of_this_installation", err, ssh.FingerprintSHA256(bg))
		}
	})
}

// nextDocs logs the successor of prev under pol, changed by edit and
// signed by signers, and returns its documents.
func (f *fixture) nextDocs(prev docs, pol *trust.Policy, edit func(*trust.Bundle), signers ...ssh.Signer) docs {
	f.t.Helper()
	b := mustBundle(f.t, prev)
	b.Version, b.Prev = prev.version+1, trust.SHA256Hex(prev.bundle)
	edit(b)
	d := f.signDocs(b, pol, signers...)
	f.addBundle(d)
	return d
}

// nextPolicyOf is f's genesis policy at the version after the one whose
// bytes are prev, chained to them, changed by edit.
func (f *fixture) nextPolicyOf(prev docs, edit func(*trust.Policy)) *trust.Policy {
	f.t.Helper()
	pp, err := trust.ParsePolicy(prev.policy)
	if err != nil {
		f.t.Fatal(err)
	}
	p := f.policy()
	p.Version, p.Prev = pp.Version+1, trust.SHA256Hex(prev.policy)
	edit(p)
	return p
}

// issueTo logs an admin issue entry (kr1, subject u:alice, an hour) whose
// certificate key is subject, with the next serial.
func (rf *revokeFixture) issueTo(subject ssh.PublicKey) {
	rf.t.Helper()
	rf.serial++
	rf.request++
	keyID := cert.KeyID{CA: "user", Subject: "u:alice", Request: strings.Repeat(hex.EncodeToString([]byte{rf.request}), 16), Policy: 1, Serial: rf.serial}
	c, err := cert.Build(cert.Request{
		Profile: cert.DefaultUserProfile(), Subject: subject, Principals: []string{"alice"},
		Now: issuedAt(rf.serial), ValidFor: time.Hour, KeyID: keyID, Serial: rf.serial,
	}, rf.ca, rand.Reader)
	if err != nil {
		rf.t.Fatal(err)
	}
	rf.add(tlog.KindIssue, issueBody(rf.t, c, rf.serial))
}

// TestVerifyBreakglassHistory (03-14): audit verify keeps the break-glass
// key of every accepted bundle, as the signer does, and refuses a log in
// which a key once named as the break-glass key becomes a CA generation, a
// policy admin, or a machine, probe or user subject key, and a bundle
// whose break-glass key is a root or an admin of any earlier bundle.
func TestVerifyBreakglassHistory(t *testing.T) {
	refused := func(t *testing.T, f *fixture, want string) {
		t.Helper()
		if _, err := f.verify(join(f.lines()), nil); err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("Verify = %v, want an error naming %q", err, want)
		}
	}
	keep := func(*trust.Bundle) {}
	remove := func(b *trust.Bundle) { b.Breakglass = nil }

	t.Run("ca_generation_equal_to_breakglass_in_force_refused", func(t *testing.T) {
		bg := newSigner(t, "ed25519").PublicKey()
		rf, _ := breakglassLog(t, breakglassEntry(bg))
		rf.add(tlog.KindCAGeneration, caGenBody(t, "user", 2, bg))
		refused(t, rf.fixture, "break-glass")
	})
	t.Run("ca_generation_equal_to_removed_breakglass_refused", func(t *testing.T) {
		bg := newSigner(t, "ed25519").PublicKey()
		rf, d1 := breakglassLog(t, breakglassEntry(bg))
		rf.nextDocs(d1, rf.policy(), remove, rf.root)
		rf.add(tlog.KindCAGeneration, caGenBody(t, "user", 2, bg))
		refused(t, rf.fixture, "break-glass")
	})
	t.Run("admin_equal_to_removed_breakglass_refused", func(t *testing.T) {
		bg := newSigner(t, "ed25519").PublicKey()
		rf, d1 := breakglassLog(t, breakglassEntry(bg))
		d2 := rf.nextDocs(d1, rf.policy(), remove, rf.root)
		pol := rf.nextPolicyOf(d2, func(p *trust.Policy) {
			p.Admins = append(p.Admins, trust.AdminKey{Name: "oldbg", Key: trust.FormatKey(bg)})
		})
		rf.nextDocs(d2, pol, keep, rf.root)
		refused(t, rf.fixture, "break-glass")
	})
	t.Run("breakglass_equal_to_retired_root_refused", func(t *testing.T) {
		rf, d1 := breakglassLog(t, nil)
		r2 := newSigner(t, "ed25519")
		// v2 replaces the root R with R2; R and R2 both sign it. v3,
		// signed by R2, names the retired root R as break-glass key.
		d2 := rf.nextDocs(d1, rf.policy(), func(b *trust.Bundle) {
			b.Root.Keys = []trust.RootKey{{Key: trust.FormatKey(r2.PublicKey()), Custody: "software"}}
		}, rf.root, r2)
		rf.nextDocs(d2, rf.policy(), func(b *trust.Bundle) { b.Breakglass = breakglassEntry(rf.root.PublicKey()) }, r2)
		refused(t, rf.fixture, "break-glass")
	})
	t.Run("breakglass_equal_to_earlier_admin_refused", func(t *testing.T) {
		rf, d1 := breakglassLog(t, nil)
		// v2's policy replaces the admin A with a new admin; v3 names A
		// as break-glass key.
		pol := rf.nextPolicyOf(d1, func(p *trust.Policy) {
			p.Admins = []trust.AdminKey{{Name: "newadmin", Key: trust.FormatKey(newSigner(t, "ed25519").PublicKey())}}
		})
		d2 := rf.nextDocs(d1, pol, keep, rf.root)
		rf.nextDocs(d2, pol, func(b *trust.Bundle) { b.Breakglass = breakglassEntry(rf.admin.PublicKey()) }, rf.root)
		refused(t, rf.fixture, "break-glass")
	})

	t.Run("machine_key_equal_to_removed_breakglass_refused", func(t *testing.T) {
		mf := newMachineFixture(t)
		bg := newSigner(t, "ed25519")
		mf.installSuccessor(func(b *trust.Bundle) { b.Breakglass = breakglassEntry(bg.PublicKey()) })
		mf.installSuccessor(remove)
		mf.machines = append(mf.machines, directory.Machine{Name: "bgm", Key: trust.FormatKey(bg.PublicKey()), Roles: []string{"deploy"},
			MaxTTLSeconds: 3600, Status: directory.StatusActive})
		mf.publish()
		mf.addMachine(bg, nil, nil, nil)
		mf.wantFail(t, "machine_key_unusable")
	})
	t.Run("probe_key_equal_to_removed_breakglass_refused", func(t *testing.T) {
		pf := newProbeFixture(t)
		bg := newSigner(t, "ed25519")
		pf.installSuccessor(func(b *trust.Bundle) { b.Breakglass = breakglassEntry(bg.PublicKey()) })
		pf.installSuccessor(remove)
		pf.addProbe(pf.key, false, func(p *probeIssue) { p.req.ProbeKey, p.probePoPKey = bg.PublicKey().Marshal(), bg }, nil, nil)
		pf.wantFail(t, "probe_key_unusable")
	})

	t.Run("issue_subject_key_equal_to_breakglass_in_force_refused", func(t *testing.T) {
		bg := newSigner(t, "ed25519").PublicKey()
		rf, _ := breakglassLog(t, breakglassEntry(bg))
		rf.issueTo(bg)
		refused(t, rf.fixture, "bad_subject_key")
	})
	t.Run("issue_subject_key_equal_to_removed_breakglass_refused", func(t *testing.T) {
		bg := newSigner(t, "ed25519").PublicKey()
		rf, d1 := breakglassLog(t, breakglassEntry(bg))
		rf.nextDocs(d1, rf.policy(), remove, rf.root)
		rf.issueTo(bg)
		refused(t, rf.fixture, "bad_subject_key")
	})
	t.Run("login_subject_key_equal_to_breakglass_in_force_refused", func(t *testing.T) {
		lf := newLoginFixture(t, true)
		lf.addDirectory(lf.directory(nil), nil)
		bg := newSigner(t, "ed25519").PublicKey()
		lf.installSuccessor(func(b *trust.Bundle) { b.Breakglass = breakglassEntry(bg) })
		lf.addLogin(func(l *login) { l.req.SubjectKey, l.certKey = bg.Marshal(), bg }, nil)
		refused(t, lf.fixture, "bad_subject_key")
	})
	t.Run("login_subject_key_equal_to_removed_breakglass_refused", func(t *testing.T) {
		lf := newLoginFixture(t, true)
		lf.addDirectory(lf.directory(nil), nil)
		bg := newSigner(t, "ed25519").PublicKey()
		lf.installSuccessor(func(b *trust.Bundle) { b.Breakglass = breakglassEntry(bg) })
		lf.installSuccessor(remove)
		lf.addLogin(func(l *login) { l.req.SubjectKey, l.certKey = bg.Marshal(), bg }, nil)
		refused(t, lf.fixture, "bad_subject_key")
	})
}

// skOver is the security-key public key over the point of the plain
// Ed25519 or P-256 key pub, with application "ssh:" (03-14, Bsk).
func skOver(t testing.TB, pub ssh.PublicKey) ssh.PublicKey {
	t.Helper()
	var blob []byte
	switch k := pub.(ssh.CryptoPublicKey).CryptoPublicKey().(type) {
	case ed25519.PublicKey:
		blob = ssh.Marshal(struct {
			Name string
			Key  []byte
			App  string
		}{ssh.KeyAlgoSKED25519, k, "ssh:"})
	case *ecdsa.PublicKey:
		point, err := k.ECDH()
		if err != nil {
			t.Fatal(err)
		}
		blob = ssh.Marshal(struct {
			Name, Curve string
			Key         []byte
			App         string
		}{ssh.KeyAlgoSKECDSA256, "nistp256", point.Bytes(), "ssh:"})
	default:
		t.Fatalf("no security-key type over a %s key", pub.Type())
	}
	sk, err := ssh.ParsePublicKey(blob)
	if err != nil {
		t.Fatal(err)
	}
	return sk
}

// fidoEntry is the break-glass entry of the security key k, custody fido
// (03-14, Bsk).
func fidoEntry(k ssh.PublicKey) *trust.KeyEntry {
	return &trust.KeyEntry{Key: trust.FormatKey(k), Alg: k.Type(), Custody: "fido"}
}

// TestVerifySKPointAlias (03-14, Bsk): audit verify keeps keys apart by
// the point, as the signer does: whoever holds a plain private key can
// sign as the sk key over its point, so a log in which a plain key over
// the point of an sk break-glass key, or the reverse, takes up any role
// the break-glass key itself may not is refused.
func TestVerifySKPointAlias(t *testing.T) {
	refused := func(t *testing.T, f *fixture, want string) {
		t.Helper()
		if _, err := f.verify(join(f.lines()), nil); err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("Verify = %v, want an error naming %q", err, want)
		}
	}
	keep := func(*trust.Bundle) {}
	remove := func(b *trust.Bundle) { b.Breakglass = nil }
	ed := func(t *testing.T) ssh.Signer { return newSigner(t, "ed25519") }

	t.Run("ca_generation_over_removed_sk_breakglass_refused", func(t *testing.T) {
		k := ed(t).PublicKey()
		rf, d1 := breakglassLog(t, fidoEntry(skOver(t, k)))
		rf.nextDocs(d1, rf.policy(), remove, rf.root)
		rf.add(tlog.KindCAGeneration, caGenBody(t, "user", 2, k))
		refused(t, rf.fixture, "break-glass")
	})
	t.Run("admin_over_removed_sk_breakglass_refused", func(t *testing.T) {
		k := ed(t).PublicKey()
		rf, d1 := breakglassLog(t, fidoEntry(skOver(t, k)))
		d2 := rf.nextDocs(d1, rf.policy(), remove, rf.root)
		pol := rf.nextPolicyOf(d2, func(p *trust.Policy) {
			p.Admins = append(p.Admins, trust.AdminKey{Name: "oldbg", Key: trust.FormatKey(k)})
		})
		rf.nextDocs(d2, pol, keep, rf.root)
		refused(t, rf.fixture, "break-glass")
	})
	t.Run("sk_breakglass_over_retired_root_refused", func(t *testing.T) {
		rf, d1 := breakglassLog(t, nil)
		r2 := ed(t)
		d2 := rf.nextDocs(d1, rf.policy(), func(b *trust.Bundle) {
			b.Root.Keys = []trust.RootKey{{Key: trust.FormatKey(r2.PublicKey()), Custody: "software"}}
		}, rf.root, r2)
		rf.nextDocs(d2, rf.policy(), func(b *trust.Bundle) { b.Breakglass = fidoEntry(skOver(t, rf.root.PublicKey())) }, r2)
		refused(t, rf.fixture, "break-glass")
	})
	t.Run("sk_breakglass_over_earlier_admin_refused", func(t *testing.T) {
		rf, d1 := breakglassLog(t, nil)
		pol := rf.nextPolicyOf(d1, func(p *trust.Policy) {
			p.Admins = []trust.AdminKey{{Name: "newadmin", Key: trust.FormatKey(ed(t).PublicKey())}}
		})
		d2 := rf.nextDocs(d1, pol, keep, rf.root)
		rf.nextDocs(d2, pol, func(b *trust.Bundle) { b.Breakglass = fidoEntry(skOver(t, rf.admin.PublicKey())) }, rf.root)
		refused(t, rf.fixture, "break-glass")
	})

	// inForceAndRemoved runs f with the break-glass key in force and with
	// it removed again.
	inForceAndRemoved := func(t *testing.T, f func(t *testing.T, removed bool)) {
		t.Run("in_force", func(t *testing.T) { f(t, false) })
		t.Run("removed", func(t *testing.T) { f(t, true) })
	}
	t.Run("machine_key_over_sk_breakglass_refused", func(t *testing.T) {
		inForceAndRemoved(t, func(t *testing.T, removed bool) {
			mf := newMachineFixture(t)
			k := ed(t)
			mf.installSuccessor(func(b *trust.Bundle) { b.Breakglass = fidoEntry(skOver(t, k.PublicKey())) })
			if removed {
				mf.installSuccessor(remove)
			}
			mf.machines = append(mf.machines, directory.Machine{Name: "bgm", Key: trust.FormatKey(k.PublicKey()), Roles: []string{"deploy"},
				MaxTTLSeconds: 3600, Status: directory.StatusActive})
			mf.publish()
			mf.addMachine(k, nil, nil, nil)
			mf.wantFail(t, "machine_key_unusable")
		})
	})
	t.Run("probe_key_over_sk_breakglass_refused", func(t *testing.T) {
		inForceAndRemoved(t, func(t *testing.T, removed bool) {
			pf := newProbeFixture(t)
			k := ed(t)
			pf.installSuccessor(func(b *trust.Bundle) { b.Breakglass = fidoEntry(skOver(t, k.PublicKey())) })
			if removed {
				pf.installSuccessor(remove)
			}
			pf.addProbe(pf.key, false, func(p *probeIssue) { p.req.ProbeKey, p.probePoPKey = k.PublicKey().Marshal(), k }, nil, nil)
			pf.wantFail(t, "probe_key_unusable")
		})
	})

	// eachDirection runs f as a plain subject key over an sk break-glass
	// point and as an sk subject key over a plain break-glass key.
	eachDirection := func(t *testing.T, f func(t *testing.T, bg *trust.KeyEntry, subject ssh.PublicKey)) {
		t.Run("plain_subject_sk_breakglass", func(t *testing.T) {
			k := ed(t).PublicKey()
			f(t, fidoEntry(skOver(t, k)), k)
		})
		t.Run("sk_subject_plain_breakglass", func(t *testing.T) {
			k := ed(t).PublicKey()
			f(t, breakglassEntry(k), skOver(t, k))
		})
	}
	t.Run("issue_subject_key_over_removed_breakglass_point_refused", func(t *testing.T) {
		eachDirection(t, func(t *testing.T, bg *trust.KeyEntry, subject ssh.PublicKey) {
			rf, d1 := breakglassLog(t, bg)
			rf.nextDocs(d1, rf.policy(), remove, rf.root)
			rf.issueTo(subject)
			refused(t, rf.fixture, "bad_subject_key")
		})
	})
	t.Run("login_subject_key_over_breakglass_point_refused", func(t *testing.T) {
		eachDirection(t, func(t *testing.T, bg *trust.KeyEntry, subject ssh.PublicKey) {
			lf := newLoginFixture(t, true)
			lf.addDirectory(lf.directory(nil), nil)
			lf.installSuccessor(func(b *trust.Bundle) { b.Breakglass = bg })
			lf.addLogin(func(l *login) { l.req.SubjectKey, l.certKey = subject.Marshal(), subject }, nil)
			refused(t, lf.fixture, "bad_subject_key")
		})
	})
	t.Run("revoke_plain_key_over_sk_breakglass_refused", func(t *testing.T) {
		k := ed(t).PublicKey()
		rf, _ := breakglassLog(t, fidoEntry(skOver(t, k)))
		rf.revoke(&wire.RevokeRequest{Target: wire.TargetKey, Key: k.Marshal()}, []tlog.RevokedEntry{{Kind: tlog.RevokedKey, Key: k.Marshal()}}, nil)
		rf.publish(nil)
		if _, err := rf.verifyAll(); err == nil || !strings.Contains(err.Error(), "key_is_ca_of_this_installation") {
			t.Fatalf("Verify = %v, want the revocation of the plain key over the sk break-glass point refused key_is_ca_of_this_installation", err)
		}
	})
}
