//go:build linux

package signer

import (
	"errors"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/Labontese/certlease/internal/directory"
	"github.com/Labontese/certlease/internal/keystore"
	"github.com/Labontese/certlease/internal/tlog"
	"github.com/Labontese/certlease/internal/trust"
	"github.com/Labontese/certlease/internal/wire"
)

// newBreakglassLoginEnv is a revokeEnv for passkey logins (03-14): its
// policy names the test relying party and the login directory of pk is
// installed, so installBreakglass can change the bundle under it.
func newBreakglassLoginEnv(t *testing.T, pk *passkeys) *revokeEnv {
	t.Helper()
	fx := NewFixture(t, 1, 1)
	fx.PolicyEdit = func(p *trust.Policy) {
		p.WebAuthn = &trust.WebAuthnRP{RPID: loginRP, Origins: []string{loginOrigin}}
	}
	clock := &revokeClock{now: time.Now().Truncate(time.Second).Add(500 * time.Millisecond)}
	e := &revokeEnv{logEnv: newLogEnvClock(t, fx, clock.Now), clock: clock}
	doc, sigs := signDirectory(t, loginDirectory(pk, 1, trust.GenesisPrev), fx.Admins[:fx.Quorum]...)
	e.installDirectory(t, doc, sigs)
	return e
}

// TestBreakglassHistory (03-14): the signer keeps the break-glass key of
// every trust bundle its log records, not only the bundle in force. A key
// once named as the break-glass key never becomes a CA generation, a
// policy admin, a machine, probe or user subject key, and no break-glass
// key may be a root or an admin of any logged bundle, retired or removed
// ones included. Each refusal writes nothing.
func TestBreakglassHistory(t *testing.T) {
	// installRefused requires the install of d to be refused ErrBundleKeys
	// naming the break-glass key and the key k, with no leaf written and
	// the bundle in force unchanged.
	installRefused := func(t *testing.T, e *genEnv, d [4][]byte, k ssh.PublicKey) {
		t.Helper()
		before, _ := installedDocs(t, e.db)
		leaves := e.leaves(t)
		_, err := e.install(d)
		if !errors.Is(err, ErrBundleKeys) || !strings.Contains(err.Error(), "break-glass") || !strings.Contains(err.Error(), ssh.FingerprintSHA256(k)) {
			t.Fatalf("install = %v, want ErrBundleKeys naming the break-glass key and %s", err, ssh.FingerprintSHA256(k))
		}
		if n := e.leaves(t); n != leaves {
			t.Fatalf("%d leaves after the refusal, want %d", n, leaves)
		}
		if after, _ := installedDocs(t, e.db); after.Version != before.Version {
			t.Fatalf("bundle v%d in force after the refusal, want v%d", after.Version, before.Version)
		}
	}
	// installBG installs on e the successor whose break-glass entry is bg
	// or, with remove, none.
	installBG := func(t *testing.T, e *genEnv, bg *trust.KeyEntry, remove bool) {
		t.Helper()
		if _, err := e.install(breakglassDocs(t, e.db, e.fx.Root, nextIssuedAt(t, e.db, time.Now()), bg, remove)); err != nil {
			t.Fatalf("install (break-glass %+v, remove %t): %v", bg, remove, err)
		}
	}
	// prepareRefused requires PrepareGeneration of a user key held as k to
	// be refused ErrBundleKeys naming the break-glass key, with no leaf and
	// no generation row written.
	prepareRefused := func(t *testing.T, e *genEnv, k ssh.Signer) {
		t.Helper()
		fp := ssh.FingerprintSHA256(k.PublicKey())
		e.be.keys[fp] = k
		leaves, rows := e.leaves(t), len(e.gens(t))
		_, err := e.prepare(keystore.RoleUser, fp)
		if !errors.Is(err, ErrBundleKeys) || !strings.Contains(err.Error(), "break-glass") {
			t.Fatalf("PrepareGeneration with the key %s = %v, want ErrBundleKeys naming the break-glass key", fp, err)
		}
		if n := e.leaves(t); n != leaves {
			t.Fatalf("%d leaves after the refusal, want %d", n, leaves)
		}
		if n := len(e.gens(t)); n != rows {
			t.Fatalf("%d generation rows after the refusal, want %d", n, rows)
		}
	}

	t.Run("prepare_equal_to_breakglass_in_force_refused", func(t *testing.T) {
		e := newGenEnv(t)
		k := newEd25519(t)
		installBG(t, e, breakglassEntry(k.PublicKey()), false)
		prepareRefused(t, e, k)
	})
	t.Run("prepare_equal_to_removed_breakglass_refused", func(t *testing.T) {
		e := newGenEnv(t)
		k := newEd25519(t)
		installBG(t, e, breakglassEntry(k.PublicKey()), false)
		installBG(t, e, nil, true)
		prepareRefused(t, e, k)
	})
	t.Run("admin_equal_to_removed_breakglass_refused", func(t *testing.T) {
		e := newGenEnv(t)
		k := newEd25519(t).PublicKey()
		installBG(t, e, breakglassEntry(k), false)
		installBG(t, e, nil, true)
		d := editedSuccessor(t, e.db, nil, func(p *trust.Policy) {
			p.Admins = append(p.Admins, trust.AdminKey{Name: "oldbg", Key: trust.FormatKey(k)})
		}, e.fx.Root)
		installRefused(t, e, d, k)
	})
	t.Run("breakglass_equal_to_retired_root_refused", func(t *testing.T) {
		e := newGenEnv(t)
		r2 := newEd25519(t)
		// v2 replaces the root R with R2; R and R2 both sign it.
		if _, err := e.install(editedSuccessor(t, e.db, func(b *trust.Bundle) {
			b.Root.Keys = []trust.RootKey{{Key: trust.FormatKey(r2.PublicKey()), Custody: "software"}}
		}, nil, e.fx.Root, r2)); err != nil {
			t.Fatalf("root rotation: %v", err)
		}
		// v3, signed by R2, names the retired root R as break-glass key.
		old := e.fx.Root.PublicKey()
		installRefused(t, e, breakglassDocs(t, e.db, r2, nextIssuedAt(t, e.db, time.Now()), breakglassEntry(old), false), old)
	})
	t.Run("breakglass_equal_to_earlier_admin_refused", func(t *testing.T) {
		e := newGenEnv(t)
		// v2's policy replaces the admin A with a new admin, so A is no
		// admin of the policy in force when v3 names it as break-glass key.
		a := e.fx.Admins[0].PublicKey()
		if _, err := e.install(editedSuccessor(t, e.db, nil, func(p *trust.Policy) {
			p.Admins = []trust.AdminKey{{Name: "newadmin", Key: trust.FormatKey(newEd25519(t).PublicKey())}}
		}, e.fx.Root)); err != nil {
			t.Fatalf("admin change: %v", err)
		}
		installRefused(t, e, breakglassDocs(t, e.db, e.fx.Root, nextIssuedAt(t, e.db, time.Now()), breakglassEntry(a), false), a)
	})

	t.Run("machine_key_equal_to_removed_breakglass_refused", func(t *testing.T) {
		e := newMachineEnv(t)
		_, bg := NewEd25519Key(t)
		e.installBreakglass(t, breakglassEntry(bg.PublicKey()), false)
		e.installBreakglass(t, nil, true)
		doc, sigs := e.machineDirectory(t, func(d *directory.Directory) {
			d.Machines = append(d.Machines, directory.Machine{Name: "bgm", Key: trust.FormatKey(bg.PublicKey()), Roles: []string{"deploy"},
				MaxTTLSeconds: 3600, Status: directory.StatusActive})
		})
		e.installDirectory(t, doc, sigs)
		e.docs = append(e.docs, doc)
		e.refusedMachine(t, e.machineReq(bg, "bgm"), "machine_key_unusable", wire.CodeRefused)
	})
	t.Run("probe_key_equal_to_removed_breakglass_refused", func(t *testing.T) {
		e := newHostEnv(t, 90)
		_, bg := NewEd25519Key(t)
		e.installBreakglass(t, breakglassEntry(bg.PublicKey()), false)
		e.installBreakglass(t, nil, true)
		r, _ := e.probeReq(e.ed, "web1", true)
		r.ProbeKey = bg.PublicKey().Marshal()
		e.refusedProbe(t, e.probeSign(r, e.ed, bg, wire.ProbePoPNamespace, wire.ProbePoPNamespace), "probe_key_unusable", wire.CodeRefused)
	})

	// issueRefused requires an admin-approved user request whose subject
	// key is bg to be refused bad_subject_key with one refusal leaf and
	// nothing issued; then a request with a fresh key issues.
	issueRefused := func(t *testing.T, e *revokeEnv, bg ssh.PublicKey) {
		t.Helper()
		e.clock.set(e.clock.Now().Add(time.Millisecond))
		req := e.request()
		req.SubjectKey = bg.Marshal()
		req.Evidence = SignRequest(t, req, e.fx.Admins...)
		e.refuseThroughSigner(t, req, tlog.ReasonBadSubjectKey, "bad_subject_key")
		if _, err := e.issue(); err != nil {
			t.Fatalf("control: an issue with a fresh subject key: %v", err)
		}
	}
	t.Run("issue_subject_key_equal_to_breakglass_in_force_refused", func(t *testing.T) {
		e := newRevokeEnv(t, 1, 1, testInstallationID)
		bg := newEd25519(t).PublicKey()
		e.installBreakglass(t, breakglassEntry(bg), false)
		issueRefused(t, e, bg)
	})
	t.Run("issue_subject_key_equal_to_removed_breakglass_refused", func(t *testing.T) {
		e := newRevokeEnv(t, 1, 1, testInstallationID)
		bg := newEd25519(t).PublicKey()
		e.installBreakglass(t, breakglassEntry(bg), false)
		e.installBreakglass(t, nil, true)
		issueRefused(t, e, bg)
	})

	// loginRefused requires alice's passkey-approved login whose subject
	// key is bg to be refused bad_subject_key with one refusal leaf and
	// nothing issued; then a login with a fresh key issues.
	pk := newPasskeys(t)
	loginRefused := func(t *testing.T, e *revokeEnv, bg ssh.PublicKey) {
		t.Helper()
		e.clock.set(e.clock.Now().Add(time.Millisecond))
		req := e.loginReq(t, "alice")
		req.SubjectKey = bg.Marshal()
		e.refuseLogin(t, approve(t, pk.eddsa, req, nil), "bad_subject_key")
		e.clock.set(e.clock.Now().Add(time.Millisecond))
		e.mustLogin(t, approve(t, pk.eddsa, e.loginReq(t, "alice"), nil))
	}
	t.Run("login_subject_key_equal_to_breakglass_in_force_refused", func(t *testing.T) {
		e := newBreakglassLoginEnv(t, pk)
		bg := newEd25519(t).PublicKey()
		e.installBreakglass(t, breakglassEntry(bg), false)
		loginRefused(t, e, bg)
	})
	t.Run("login_subject_key_equal_to_removed_breakglass_refused", func(t *testing.T) {
		e := newBreakglassLoginEnv(t, pk)
		bg := newEd25519(t).PublicKey()
		e.installBreakglass(t, breakglassEntry(bg), false)
		e.installBreakglass(t, nil, true)
		loginRefused(t, e, bg)
	})
}
