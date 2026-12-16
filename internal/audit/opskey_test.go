package audit

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/Labontese/certlease/internal/krl"
	"github.com/Labontese/certlease/internal/tlog"
	"github.com/Labontese/certlease/internal/trust"
	"github.com/Labontese/certlease/internal/wire"
)

// opsLog is a log whose bundles change the ops key (03-13c), under a
// genesis bundle that names auditInstallationID, so that revoke,
// krl_publish and revocation_recovery entries reach their checks. first
// is the genesis bundle's ops key; the fixture's ops field is the ops key
// of the bundle in force, which publish and importKRL sign with, and last
// is that bundle.
type opsLog struct {
	*revokeFixture
	first ssh.Signer
	last  docs
}

// opsLogWith is an opsLog under root (nil: a root of its own). withInit
// starts the log with a ca_init entry, as a signer's log does; without it
// the genesis bundle_install is entry 0.
func opsLogWith(t testing.TB, root ssh.Signer, withInit bool) *opsLog {
	t.Helper()
	f := newBareFixture(t, "ed25519")
	if root != nil {
		f.root = root
	}
	if withInit {
		f.add(tlog.KindCAInit, f.caInitBody())
	}
	g := f.genesis()
	g.InstallationID = auditInstallationID
	d := f.signDocs(g, f.policy(), f.root)
	f.addBundle(d)
	return &opsLog{revokeFixture: &revokeFixture{fixture: f}, first: f.ops, last: d}
}

// keyEntry is the bundle entry of k with custody.
func keyEntry(k ssh.Signer, custody string) *trust.KeyEntry {
	return &trust.KeyEntry{Key: trust.FormatKey(k.PublicKey()), Alg: k.PublicKey().Type(), Custody: custody}
}

// buildSuccessor is the successor of last that trust.BuildSuccessor
// builds, as root sign does, with last's roots, threshold, policy,
// issued_at and installation ID, edited by edit, signed by f's root.
func buildSuccessor(f *fixture, last docs, edit func(*trust.SuccessorOptions)) docs {
	f.t.Helper()
	prev := mustBundle(f.t, last)
	o := trust.SuccessorOptions{Roots: prev.Root.Keys, Threshold: prev.Root.Threshold, Policy: last.policy,
		IssuedAt: prev.IssuedAt, InstallationID: prev.InstallationID}
	if edit != nil {
		edit(&o)
	}
	b, err := trust.BuildSuccessor(prev, last.bundle, last.policy, o)
	if err != nil {
		f.t.Fatalf("BuildSuccessor: %v", err)
	}
	return f.signDocs(b, f.policy(), f.root)
}

// logOps logs generation gen of role ops with key k, custody agent.
func (o *opsLog) logOps(gen uint32, k ssh.Signer) {
	o.t.Helper()
	o.add(tlog.KindCAGeneration, caGenBody(o.t, "ops", gen, k.PublicKey()))
}

// install logs the successor of the bundle in force that edit describes.
func (o *opsLog) install(edit func(*trust.SuccessorOptions)) {
	o.t.Helper()
	d := buildSuccessor(o.fixture, o.last, edit)
	o.addBundle(d)
	o.last = d
}

// changeOps logs the successor naming k, with custody, as its ops key and
// makes k the key later KRLs are signed with.
func (o *opsLog) changeOps(k ssh.Signer, custody string) {
	o.t.Helper()
	o.install(func(so *trust.SuccessorOptions) { so.OpsRotate = keyEntry(k, custody) })
	o.ops = k
}

// publishUnder logs a krl_publish entry naming the bundle in force, its
// manifest signed by signer (nil: the ops key of the bundle in force).
func (o *opsLog) publishUnder(signer ssh.Signer) {
	o.t.Helper()
	inForce := o.ops
	if signer != nil {
		o.ops = signer
	}
	o.publish(func(p *publishOpts) { p.bundle = o.last.version })
	o.ops = inForce
}

// revokeIssued issues a certificate, revokes it by serial and publishes the
// KRL under signer (nil: the ops key in force), as the signer writes a
// revocation and its publish in one transaction.
func (o *opsLog) revokeIssued(signer ssh.Signer) {
	o.t.Helper()
	c := o.issue()
	o.revoke(&wire.RevokeRequest{Target: wire.TargetSerial, CARole: wire.CARoleUser, Serial: c.Serial}, []tlog.RevokedEntry{serialEntry(c)}, nil)
	o.publishUnder(signer)
}

// revokeKey revokes key k by key and publishes the KRL under the ops key in
// force.
func (o *opsLog) revokeKey(k ssh.PublicKey) {
	o.t.Helper()
	o.revoke(&wire.RevokeRequest{Target: wire.TargetKey, Key: k.Marshal()}, []tlog.RevokedEntry{{Kind: tlog.RevokedKey, Key: k.Marshal()}}, nil)
	o.publishUnder(nil)
}

// TestVerifyOpsKeyRotation (03-13c, D-14, owner decision Q1): audit verify
// follows an ops-key change through a root-signed successor only to a
// generation of role ops that a ca_generation entry before it records,
// with the bundle's algorithm and custody, above the ops generation in
// force; the first bundle's ops key is ops generation 1 with or without a
// ca_init entry. Each krl_publish and recovery import verifies under the
// ops key of the bundle in force at its place, and no ops key the log
// records is revocable by key.
func TestVerifyOpsKeyRotation(t *testing.T) {
	ok := func(t *testing.T, o *opsLog) *Report {
		t.Helper()
		rep, err := o.verifyAll()
		if err != nil {
			t.Fatalf("Verify: %v", err)
		}
		return rep
	}
	refused := func(t *testing.T, o *opsLog, want ...string) {
		t.Helper()
		rep, err := o.verifyAll()
		if err == nil {
			t.Fatalf("Verify accepted the export: %+v", rep)
		}
		for _, w := range want {
			if !strings.Contains(err.Error(), w) {
				t.Fatalf("Verify error = %q, want it to name %q", err, w)
			}
		}
	}
	// opsInForce requires the report's bundle in force to name k as its
	// ops key.
	opsInForce := func(t *testing.T, rep *Report, k ssh.Signer) {
		t.Helper()
		if rep.Bundle == nil || rep.Bundle.OpsKey.Key != trust.FormatKey(k.PublicKey()) {
			t.Fatalf("the bundle in force names ops key %+v, want %s", rep.Bundle, fp(k))
		}
	}
	// notNewer is the start of the refusal of the bundle_install entry at
	// index at.
	notNewer := func(at int) string { return fmt.Sprintf("audit: entry %d: ops_key_not_newer", at) }

	// Accepted.
	t.Run("ops_change_verifies", func(t *testing.T) {
		o := opsLogWith(t, nil, true)
		o.revokeIssued(nil)
		k2 := newSigner(t, "ed25519")
		o.logOps(2, k2)
		o.changeOps(k2, "agent")
		o.revokeIssued(nil)
		o.addIssue()
		rep := ok(t, o)
		opsInForce(t, rep, k2)
		if rep.BundleVersion != 2 || rep.KRLPublishes != 2 || rep.Revocations != 2 || rep.Counts[tlog.KindCAGeneration] != 1 {
			t.Fatalf("report %+v, want bundle v2, two revocations, two KRLs and one ca_generation entry", rep)
		}
		// The last KRL verifies under the new ops key, not the first one.
		l := rep.LastKRL
		if l == nil {
			t.Fatal("no last KRL reported")
		}
		if _, err := krl.VerifyManifest(l.Manifest, l.Sig, l.KRL, rep.Bundle, auditInstallationID, 0); err != nil {
			t.Fatalf("the last KRL under the bundle in force: %v", err)
		}
		if _, err := krl.VerifyManifest(l.Manifest, l.Sig, l.KRL, mustBundle(t, o.last), auditInstallationID, 0); err != nil {
			t.Fatalf("the last KRL under trust bundle v2: %v", err)
		}
		g := *mustBundle(t, o.last)
		g.OpsKey = *keyEntry(o.first, "agent")
		if _, err := krl.VerifyManifest(l.Manifest, l.Sig, l.KRL, &g, auditInstallationID, 0); !errors.Is(err, krl.ErrSigner) {
			t.Fatalf("the last KRL under the first ops key: %v, want krl.ErrSigner", err)
		}
	})
	t.Run("ops_change_without_ca_init_to_logged_generation_ok", func(t *testing.T) {
		o := opsLogWith(t, nil, false)
		o.revokeIssued(nil)
		k2 := newSigner(t, "ed25519")
		o.logOps(2, k2)
		o.changeOps(k2, "agent")
		o.revokeIssued(nil)
		opsInForce(t, ok(t, o), k2)
	})
	t.Run("two_ops_changes_ok", func(t *testing.T) {
		for _, upFront := range []bool{false, true} {
			o := opsLogWith(t, nil, true)
			k2, k3 := newSigner(t, "ed25519"), newSigner(t, "ed25519")
			if upFront {
				// Both generations logged before the first change.
				o.logOps(2, k2)
				o.logOps(3, k3)
			}
			o.revokeIssued(nil)
			if !upFront {
				o.logOps(2, k2)
			}
			o.changeOps(k2, "agent")
			o.revokeIssued(nil)
			if !upFront {
				o.logOps(3, k3)
			}
			o.changeOps(k3, "agent")
			o.revokeIssued(nil)
			rep := ok(t, o)
			opsInForce(t, rep, k3)
			if rep.BundleVersion != 3 || rep.KRLPublishes != 3 {
				t.Fatalf("report %+v, want bundle v3 and three KRLs", rep)
			}
		}
	})
	// opsAndLog is a log with a ca_init entry in which one successor
	// changes the log key to logged generation 2 of log, with its seal and
	// handover, and the ops key to a fresh key, logged as generation 2 of
	// ops when logged is set; it returns the log and that ops key.
	opsAndLog := func(t *testing.T, logged bool) (*rotation, ssh.Signer) {
		r := rotationLog(t, true, 0)
		kl, ko := newSigner(t, "ed25519"), newSigner(t, "ed25519")
		r.add(tlog.KindCAGeneration, caGenBody(t, "log", 2, kl.PublicKey()))
		if logged {
			r.add(tlog.KindCAGeneration, caGenBody(t, "ops", 2, ko.PublicKey()))
		}
		d := buildSuccessor(r.fixture, r.last, func(so *trust.SuccessorOptions) {
			so.LogRotate, so.OpsRotate = keyEntry(kl, "agent"), keyEntry(ko, "agent")
		})
		r.installs, r.keys, r.changes = append(r.installs, len(r.leaves)), append(r.keys, kl), append(r.changes, d)
		r.addBundle(d)
		r.last = d
		r.handover()
		r.addIssue()
		return r, ko
	}
	t.Run("ops_and_log_change_in_one_bundle_ok", func(t *testing.T) {
		r, ko := opsAndLog(t, true)
		n := len(r.leaves)
		rep, err := r.verify(r.exportUnder(r.keys[1], n), nil)
		if err != nil {
			t.Fatalf("Verify: %v", err)
		}
		if rep.BundleVersion != 2 || rep.Counts[tlog.KindLogKeyHandover] != 1 || rep.Bundle.OpsKey.Key != trust.FormatKey(ko.PublicKey()) ||
			rep.LogKey == nil || !bytes.Equal(rep.LogKey.Marshal(), r.keys[1].PublicKey().Marshal()) {
			t.Fatalf("report %+v, want bundle v2 naming both new keys, with one log_key_handover", rep)
		}
		// The log-key rules still apply: without its seal the change is
		// refused.
		if _, err := r.verify(r.exportWith(n, r.cpUnder(r.keys[1], n)), nil); err == nil || !strings.Contains(err.Error(), "log_key_change_unsealed") {
			t.Fatalf("Verify of the change without its seal: %v, want log_key_change_unsealed", err)
		}
	})
	t.Run("ops_and_log_change_ops_unlogged_refused", func(t *testing.T) {
		// The log change is honest; the ops change in the same bundle names
		// a key no ca_generation entry of role ops records.
		r, ko := opsAndLog(t, false)
		n := len(r.leaves)
		_, err := r.verify(r.exportUnder(r.keys[1], n), nil)
		if want := notNewer(r.installs[0]); err == nil || !strings.Contains(err.Error(), want) || !strings.Contains(err.Error(), fp(ko)) {
			t.Fatalf("Verify: %v, want %q naming %s", err, want, fp(ko))
		}
	})
	t.Run("ops_change_beside_ca_next_ok", func(t *testing.T) {
		for _, logged := range []bool{true, false} {
			o := opsLogWith(t, nil, true)
			ku, k2 := newSigner(t, "ed25519"), newSigner(t, "ed25519")
			o.add(tlog.KindCAGeneration, caGenBody(t, "user", 2, ku.PublicKey()))
			if logged {
				o.logOps(2, k2)
			}
			at := len(o.leaves)
			o.install(func(so *trust.SuccessorOptions) {
				so.CANext = []trust.CAEntry{{Role: trust.RoleUser, Key: trust.FormatKey(ku.PublicKey()), Alg: ku.PublicKey().Type(), Custody: "agent", Generation: 2}}
				so.OpsRotate = keyEntry(k2, "agent")
			})
			o.ops = k2
			o.revokeIssued(nil)
			if !logged {
				refused(t, o, notNewer(at), fp(k2), "no ca_generation entry of role ops records")
				continue
			}
			rep := ok(t, o)
			opsInForce(t, rep, k2)
			if !strings.Contains(string(o.last.bundle), `"state":"next"`) {
				t.Fatal("the successor carries no next CA entry")
			}
		}
	})
	t.Run("recovery_manifest_under_later_ops_generation_ok", func(t *testing.T) {
		for _, signer := range []string{"new", "old"} {
			o := opsLogWith(t, nil, true)
			c := o.issue()
			k2 := newSigner(t, "ed25519")
			o.logOps(2, k2)
			o.changeOps(k2, "agent")
			by := k2
			if signer == "old" {
				by = o.first
			}
			im := o.importKRL([]krl.Entry{{Kind: krl.EntrySerial, CAKey: c.SignatureKey.Marshal(), Serial: c.Serial, ValidBefore: c.ValidBefore}}, 7, by, auditInstallationID)
			lost := o.lostCert(o.serial + 1000)
			o.recover([]wire.RecoveryImport{im}, []wire.RecoveredCertificate{{Cert: lost.Marshal(), Revoke: true}}, nil)
			o.publishUnder(nil)
			if signer == "old" {
				// An import under the replaced ops key is no KRL version of
				// the bundle in force.
				refused(t, o, "(revocation_recovery)", "recovery_import_invalid", "trust bundle v2")
				continue
			}
			if rep := ok(t, o); rep.Recoveries != 1 {
				t.Fatalf("report %+v, want one recovery", rep)
			}
		}
	})

	// Refused, each beside a twin that verifies.
	t.Run("ops_change_to_unlogged_key_refused", func(t *testing.T) {
		for _, logged := range []bool{true, false} {
			o := opsLogWith(t, nil, true)
			k2 := newSigner(t, "ed25519")
			if logged {
				o.logOps(2, k2)
			}
			at := len(o.leaves)
			o.changeOps(k2, "agent")
			if logged {
				ok(t, o)
				continue
			}
			refused(t, o, notNewer(at), "trust bundle v2", fp(o.first), fp(k2), "generation 1 in force", "no ca_generation entry of role ops records")
		}
	})
	t.Run("ops_change_to_earlier_generation_refused", func(t *testing.T) {
		// Generations 2 and 3 logged, the change to 3 installed, then one
		// to 2; the twin changes to 3 and then to a logged 4.
		for _, back := range []bool{false, true} {
			o := opsLogWith(t, nil, true)
			k2, k3, k4 := newSigner(t, "ed25519"), newSigner(t, "ed25519"), newSigner(t, "ed25519")
			o.logOps(2, k2)
			o.logOps(3, k3)
			o.changeOps(k3, "agent")
			o.revokeIssued(nil)
			at := len(o.leaves)
			if !back {
				o.logOps(4, k4)
				o.changeOps(k4, "agent")
				opsInForce(t, ok(t, o), k4)
				continue
			}
			o.changeOps(k2, "agent")
			refused(t, o, notNewer(at), "trust bundle v3", fp(k3), fp(k2), "generation 2 of ops", "generation 3 in force")
		}
	})
	t.Run("ops_change_back_to_generation_1_refused", func(t *testing.T) {
		for _, withInit := range []bool{true, false} {
			for _, back := range []bool{false, true} {
				o := opsLogWith(t, nil, withInit)
				k2, k3 := newSigner(t, "ed25519"), newSigner(t, "ed25519")
				o.logOps(2, k2)
				o.changeOps(k2, "agent")
				o.revokeIssued(nil)
				at := len(o.leaves)
				if !back {
					o.logOps(3, k3)
					o.changeOps(k3, "agent")
					ok(t, o)
					continue
				}
				o.changeOps(o.first, "agent")
				// With a ca_init entry the first key is logged generation 1
				// of ops; without one it is the first bundle's ops key.
				why := "generation 1 of ops, which is not above the generation in force"
				if !withInit {
					why = "which no ca_generation entry of role ops records; it is generation 1 of ops"
				}
				refused(t, o, notNewer(at), fp(o.first), "generation 2 in force", why)
			}
		}
	})
	t.Run("first_ops_key_relogged_without_ca_init_refused", func(t *testing.T) {
		// A log without ca_init: the first bundle names K1, a later one K2,
		// then a ca_generation of role ops records K1 again and a bundle
		// names it. The twin logs a fresh key as generation 3 instead.
		for _, relog := range []bool{false, true} {
			o := opsLogWith(t, nil, false)
			k2 := newSigner(t, "ed25519")
			o.logOps(2, k2)
			o.changeOps(k2, "agent")
			o.revokeIssued(nil)
			k3 := newSigner(t, "ed25519")
			if relog {
				k3 = o.first
			}
			at := len(o.leaves)
			o.logOps(3, k3)
			o.changeOps(k3, "agent")
			o.revokeIssued(nil)
			if !relog {
				opsInForce(t, ok(t, o), k3)
				continue
			}
			refused(t, o, fmt.Sprintf("audit: entry %d (ca_generation)", at), fp(o.first), "ca_generation 3 of ops is generation 1 of ops")
		}
	})
	t.Run("ops_change_alg_or_custody_differs_refused", func(t *testing.T) {
		// Custody: generation 2 is logged with custody agent, the successor
		// names it with custody tpm; the twin names it with custody agent.
		for _, custody := range []string{"agent", "tpm"} {
			o := opsLogWith(t, nil, true)
			k2 := newSigner(t, "ed25519")
			o.logOps(2, k2)
			at := len(o.leaves)
			o.changeOps(k2, custody)
			o.revokeIssued(nil)
			if custody == "agent" {
				ok(t, o)
				continue
			}
			refused(t, o, notNewer(at), fp(k2), "custody tpm", "generation 2 of ops records algorithm "+k2.PublicKey().Type()+" and custody agent")
		}
		// Algorithm, through Verify: a ca_init entry records k1 as the ops
		// key under another algorithm, the genesis bundle names k0, and a
		// change names k1 with its own algorithm.
		f := newBareFixture(t, "ed25519")
		k0, k1 := f.ops, newSigner(t, "ed25519")
		f.ops = k1
		body, err := tlog.DecodeCAInitBody(f.caInitBody())
		if err != nil {
			t.Fatal(err)
		}
		f.ops = k0
		body.Keys[3].Alg = "ecdsa-sha2-nistp256" // the ops key, after user, host and machine
		raw, err := body.Encode()
		if err != nil {
			t.Fatal(err)
		}
		f.add(tlog.KindCAInit, raw)
		g := f.signDocs(f.genesis(), f.policy(), f.root)
		f.addBundle(g)
		o := &opsLog{revokeFixture: &revokeFixture{fixture: f}, first: k0, last: g}
		ok(t, o)
		at := len(o.leaves)
		o.changeOps(k1, "agent")
		refused(t, o, notNewer(at), fp(k1), "algorithm ecdsa-sha2-nistp256")
		// The rule itself, called with generation 2 recorded with another
		// algorithm, and the same generation recorded with the key's own.
		k2 := newSigner(t, "ed25519")
		for _, alg := range []string{"ecdsa-sha2-nistp256", k2.PublicKey().Type()} {
			f := newBareFixture(t, "ed25519")
			g := f.signDocs(f.genesis(), f.policy(), f.root)
			opts := Options{Pins: f.pins(), Threshold: 1}
			var a anchor
			if err := a.install(installBody(g), opts); err != nil {
				t.Fatalf("install of the genesis bundle: %v", err)
			}
			a.gens.record(tlog.CAGenerationBody{Role: "ops", Generation: 2, PublicKey: k2.PublicKey().Marshal(), Alg: alg, Custody: "agent"})
			err := a.install(installBody(buildSuccessor(f, g, func(so *trust.SuccessorOptions) { so.OpsRotate = keyEntry(k2, "agent") })), opts)
			if alg == k2.PublicKey().Type() {
				if err != nil {
					t.Fatalf("install of a change to generation 2 recorded with the key's algorithm: %v", err)
				}
				continue
			}
			if err == nil || !strings.Contains(err.Error(), "ops_key_not_newer") || !strings.Contains(err.Error(), "algorithm "+alg) {
				t.Fatalf("install of a change to generation 2 recorded with algorithm %s: %v, want ops_key_not_newer naming it", alg, err)
			}
		}
	})
	t.Run("ops_generation_logged_after_its_bundle_refused", func(t *testing.T) {
		// Today's refusal of this export is at the later ca_generation
		// entry; the bundle_install that names the key before any entry
		// records it is refused first.
		for _, after := range []bool{false, true} {
			o := opsLogWith(t, nil, true)
			k2 := newSigner(t, "ed25519")
			if !after {
				o.logOps(2, k2)
			}
			at := len(o.leaves)
			o.changeOps(k2, "agent")
			if after {
				o.logOps(2, k2)
			}
			o.revokeIssued(nil)
			if !after {
				ok(t, o)
				continue
			}
			refused(t, o, notNewer(at), "trust bundle v2", fp(k2), "no ca_generation entry of role ops records")
		}
	})
	t.Run("ops_change_to_log_generation_refused", func(t *testing.T) {
		// Generation 2 of log is logged and never installed; a successor
		// names its key as the ops key. The twin names a logged ops
		// generation instead.
		for _, toLog := range []bool{false, true} {
			o := opsLogWith(t, nil, true)
			kl, k2 := newSigner(t, "ed25519"), newSigner(t, "ed25519")
			o.add(tlog.KindCAGeneration, caGenBody(t, "log", 2, kl.PublicKey()))
			o.logOps(2, k2)
			at := len(o.leaves)
			if !toLog {
				o.changeOps(k2, "agent")
				ok(t, o)
				continue
			}
			o.changeOps(kl, "agent")
			refused(t, o, notNewer(at), fp(kl), "no ca_generation entry of role ops records; it is generation 2 of log")
		}
	})
	t.Run("krl_under_old_ops_key_after_change_refused", func(t *testing.T) {
		for _, old := range []bool{false, true} {
			o := opsLogWith(t, nil, true)
			o.revokeIssued(nil)
			k2 := newSigner(t, "ed25519")
			o.logOps(2, k2)
			o.changeOps(k2, "agent")
			var by ssh.Signer
			if old {
				by = o.first
			}
			o.revokeIssued(by)
			if !old {
				ok(t, o)
				continue
			}
			refused(t, o, "(krl_publish)", "manifest", krl.ErrSigner.Error())
		}
	})
	t.Run("krl_under_new_ops_key_before_change_refused", func(t *testing.T) {
		for _, early := range []bool{false, true} {
			o := opsLogWith(t, nil, true)
			k2 := newSigner(t, "ed25519")
			o.logOps(2, k2)
			var by ssh.Signer
			if early {
				by = k2
			}
			o.revokeIssued(by)
			o.changeOps(k2, "agent")
			o.revokeIssued(nil)
			if !early {
				ok(t, o)
				continue
			}
			refused(t, o, "(krl_publish)", "manifest", krl.ErrSigner.Error())
		}
	})
	// unrevocable is the refusal of a revocation by key of a CA key of
	// this installation.
	const unrevocable = "key_is_ca_of_this_installation"
	t.Run("revoke_replaced_ops_key_refused", func(t *testing.T) {
		for _, withInit := range []bool{true, false} {
			for _, target := range []string{"replaced", "current", "other"} {
				o := opsLogWith(t, nil, withInit)
				k2 := newSigner(t, "ed25519")
				o.logOps(2, k2)
				o.changeOps(k2, "agent")
				o.revokeIssued(nil)
				k := map[string]ssh.PublicKey{"replaced": o.first.PublicKey(), "current": k2.PublicKey(), "other": newSigner(t, "ed25519").PublicKey()}[target]
				o.revokeKey(k)
				if target == "other" {
					ok(t, o)
					continue
				}
				refused(t, o, "(revoke)", unrevocable, ssh.FingerprintSHA256(k))
			}
		}
	})
	t.Run("revoke_prepared_ops_generation_refused", func(t *testing.T) {
		for _, withInit := range []bool{true, false} {
			for _, changed := range []bool{false, true} {
				for _, prepared := range []bool{true, false} {
					// Generation 2 (or 3, after a change to 2) of ops is
					// logged and never installed; the twin revokes a key
					// the log does not record.
					o := opsLogWith(t, nil, withInit)
					gen := uint32(2)
					if changed {
						k2 := newSigner(t, "ed25519")
						o.logOps(2, k2)
						o.changeOps(k2, "agent")
						gen = 3
					}
					kp := newSigner(t, "ed25519")
					o.logOps(gen, kp)
					k := kp.PublicKey()
					if !prepared {
						k = newSigner(t, "ed25519").PublicKey()
					}
					o.revokeKey(k)
					if !prepared {
						ok(t, o)
						continue
					}
					refused(t, o, "(revoke)", unrevocable, ssh.FingerprintSHA256(k))
				}
			}
		}
	})
}
