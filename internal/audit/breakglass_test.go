package audit

import (
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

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
