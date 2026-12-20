//go:build linux

package signer

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/Labontese/certlease/internal/directory"
	"github.com/Labontese/certlease/internal/keystore"
	"github.com/Labontese/certlease/internal/signerdb"
	"github.com/Labontese/certlease/internal/trust"
	"github.com/Labontese/certlease/internal/wire"
)

// breakglassEntry is the break-glass entry of k: its algorithm, custody
// software (03-14).
func breakglassEntry(k ssh.PublicKey) *trust.KeyEntry {
	return &trust.KeyEntry{Key: trust.FormatKey(k), Alg: k.Type(), Custody: "software"}
}

// nextIssuedAt is the next whole second after both now and the issued_at
// of the bundle installed in db: the issued_at of a ceremony bundle.
func nextIssuedAt(t *testing.T, db *signerdb.DB, now time.Time) time.Time {
	t.Helper()
	b, _ := installedDocs(t, db)
	at, err := time.Parse(trust.TimeFormat, b.IssuedAt)
	if err != nil {
		t.Fatal(err)
	}
	if now.After(at) {
		at = now
	}
	return at.Truncate(time.Second).Add(time.Second)
}

// breakglassDocs returns the root-signed successor of the bundle installed
// in db, built by trust.BuildSuccessor at issuedAt with the installed
// policy unchanged, whose break-glass entry is bg (an addition or a
// replacement) or, with remove, none (03-14).
func breakglassDocs(t *testing.T, db *signerdb.DB, root ssh.Signer, issuedAt time.Time, bg *trust.KeyEntry, remove bool) [4][]byte {
	t.Helper()
	sb, err := db.LatestBundle(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	prev, err := trust.ParseBundle(sb.Bundle)
	if err != nil {
		t.Fatal(err)
	}
	next, err := trust.BuildSuccessor(prev, sb.Bundle, sb.Policy, trust.SuccessorOptions{
		Roots: prev.Root.Keys, Threshold: prev.Root.Threshold, Policy: sb.Policy,
		IssuedAt: issuedAt.UTC().Format(trust.TimeFormat), InstallationID: prev.InstallationID,
		Breakglass: bg, BreakglassRemove: remove,
	})
	if err != nil {
		t.Fatalf("BuildSuccessor: %v", err)
	}
	pol, err := trust.ParsePolicy(sb.Policy)
	if err != nil {
		t.Fatal(err)
	}
	return docs4(t, next, pol, root)
}

// installBreakglass installs, with e's signer stopped and at e's clock
// moved to the ceremony's issued_at, the successor breakglassDocs builds,
// and starts the signer again on the same state (03-14).
func (e *revokeEnv) installBreakglass(t *testing.T, bg *trust.KeyEntry, remove bool) {
	t.Helper()
	e.close()
	db, err := signerdb.Open(e.dbPath)
	if err != nil {
		t.Fatal(err)
	}
	at := nextIssuedAt(t, db, e.clock.Now())
	e.clock.set(at)
	d := breakglassDocs(t, db, e.fx.Root, at, bg, remove)
	if _, err := InstallBundle(context.Background(), db, e.backend, nil, 0, d[0], d[1], d[2], d[3], e.clock.Now); err != nil {
		t.Fatalf("install the break-glass successor: %v", err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	if err := e.open(); err != nil {
		t.Fatalf("New after the break-glass install: %v", err)
	}
}

// TestInstallBundleBreakglass (03-14): install-bundle refuses a bundle
// whose break-glass key is a key the signer stores, a generation no longer
// in the bundle or a prepared one, with nothing written, so the
// break-glass key can never be an online key; a bundle that adds,
// replaces or removes a break-glass key installs, the signer starts on
// each, and audit verify accepts the log.
func TestInstallBundleBreakglass(t *testing.T) {
	// refused requires the install of the successor whose break-glass key
	// is bg to be refused ErrBundleKeys naming the break-glass key, with
	// no leaf written and the bundle in force unchanged.
	refused := func(t *testing.T, e *genEnv, bg ssh.PublicKey) {
		t.Helper()
		before, _ := installedDocs(t, e.db)
		leaves := e.leaves(t)
		_, err := e.install(breakglassDocs(t, e.db, e.fx.Root, nextIssuedAt(t, e.db, time.Now()), breakglassEntry(bg), false))
		if !errors.Is(err, ErrBundleKeys) || !strings.Contains(err.Error(), "break-glass") || !strings.Contains(err.Error(), ssh.FingerprintSHA256(bg)) {
			t.Fatalf("install = %v, want ErrBundleKeys naming the break-glass key %s", err, ssh.FingerprintSHA256(bg))
		}
		if n := e.leaves(t); n != leaves {
			t.Fatalf("%d leaves after the refusal, want %d", n, leaves)
		}
		if after, _ := installedDocs(t, e.db); after.Version != before.Version || after.Breakglass != nil {
			t.Fatalf("bundle v%d in force after the refusal (break-glass %+v), want v%d unchanged", after.Version, after.Breakglass, before.Version)
		}
	}
	t.Run("breakglass_equal_to_stored_generation_refused", func(t *testing.T) {
		// After an ops-key change, ops generation 1 is a stored key and
		// generation that neither the bundle in force nor its successor
		// names, so only the signer's own store can refuse it.
		e := newGenEnv(t)
		installOps(t, e, e.be, logGeneration(t, e, keystore.RoleOps, true))
		refused(t, e, e.fx.Roles[keystore.RoleOps].PublicKey())
	})
	t.Run("breakglass_equal_to_prepared_generation_refused", func(t *testing.T) {
		e := newGenEnv(t)
		g := e.mustPrepare(t, keystore.RoleUser)
		pub, err := ssh.ParsePublicKey(g.PublicKey)
		if err != nil {
			t.Fatal(err)
		}
		refused(t, e, pub)
	})
	t.Run("add_replace_remove_install_ok", func(t *testing.T) {
		e := newGenEnv(t)
		first, second := newEd25519(t).PublicKey(), newEd25519(t).PublicKey()
		for _, step := range []struct {
			name   string
			bg     *trust.KeyEntry
			remove bool
			want   *trust.KeyEntry
		}{
			{"add", breakglassEntry(first), false, breakglassEntry(first)},
			{"replace", breakglassEntry(second), false, breakglassEntry(second)},
			{"remove", nil, true, nil},
		} {
			if _, err := e.install(breakglassDocs(t, e.db, e.fx.Root, nextIssuedAt(t, e.db, time.Now()), step.bg, step.remove)); err != nil {
				t.Fatalf("%s: install: %v", step.name, err)
			}
			got, _ := installedDocs(t, e.db)
			if (got.Breakglass == nil) != (step.want == nil) || (got.Breakglass != nil && *got.Breakglass != *step.want) {
				t.Fatalf("%s: the bundle in force has break-glass %+v, want %+v", step.name, got.Breakglass, step.want)
			}
			if _, err := e.start(); err != nil {
				t.Fatalf("%s: start on bundle v%d: %v", step.name, got.Version, err)
			}
		}
		export, _, err := exportOf(t, e)
		if err != nil {
			t.Fatalf("export: %v", err)
		}
		if rep := verifyExport(t, e, export); rep.BundleVersion != 4 {
			t.Fatalf("audit verify reports bundle v%d, want v4", rep.BundleVersion)
		}
	})
}

// TestSubjectKeyBreakglass (03-14): the break-glass key is an
// installation key, so a probe or machine request whose subject key is the
// break-glass key is refused as for any other key of the bundle, and a
// revoke request naming it as an explicit key is refused
// key_is_ca_of_this_installation: revoking it in the main KRL would do
// nothing, because the emergency account has its own KRL.
func TestSubjectKeyBreakglass(t *testing.T) {
	t.Run("issue_with_breakglass_subject_key_refused", func(t *testing.T) {
		t.Run("probe", func(t *testing.T) {
			e := newHostEnv(t, 90)
			_, bg := NewEd25519Key(t)
			e.installBreakglass(t, breakglassEntry(bg.PublicKey()), false)
			r, _ := e.probeReq(e.ed, "web1", true)
			r.ProbeKey = bg.PublicKey().Marshal()
			e.refusedProbe(t, e.probeSign(r, e.ed, bg, wire.ProbePoPNamespace, wire.ProbePoPNamespace), "probe_key_unusable", wire.CodeRefused)
		})
		t.Run("machine", func(t *testing.T) {
			e := newMachineEnv(t)
			_, bg := NewEd25519Key(t)
			e.installBreakglass(t, breakglassEntry(bg.PublicKey()), false)
			doc, sigs := e.machineDirectory(t, func(d *directory.Directory) {
				d.Machines = append(d.Machines, directory.Machine{Name: "bgm", Key: trust.FormatKey(bg.PublicKey()), Roles: []string{"deploy"},
					MaxTTLSeconds: 3600, Status: directory.StatusActive})
			})
			e.installDirectory(t, doc, sigs)
			e.docs = append(e.docs, doc)
			e.refusedMachine(t, e.machineReq(bg, "bgm"), "machine_key_unusable", wire.CodeRefused)
		})
	})
	t.Run("revoke_breakglass_key_refused", func(t *testing.T) {
		re := newRevokeEnv(t, 1, 1, testInstallationID)
		bg := newEd25519(t).PublicKey()
		re.installBreakglass(t, breakglassEntry(bg), false)
		re.refusedRevoke(keyRevoke(t, re, bg.Marshal()), "key_is_ca_of_this_installation")
	})
}

// TestDirectoryReservedBreakglass (03-14): a new directory may not map
// the default emergency account certlease-breakglass in a host group
// (account_reserved), as for the probe account; a name the agent's
// --breakglass-account flag chooses instead is the agent's guard (B6b),
// and names that only look alike install.
func TestDirectoryReservedBreakglass(t *testing.T) {
	withAccount := func(name string) func(*directory.Directory) {
		return func(d *directory.Directory) {
			d.HostGroups[0].Accounts = append([]directory.AccountMap{{Account: name, Roles: []string{"ops"}}}, d.HostGroups[0].Accounts...)
		}
	}
	t.Run("maps_breakglass_account_refused", func(t *testing.T) {
		e := newHostEnv(t, 90)
		doc, sigs := e.nextDirectory(t, withAccount("certlease-breakglass"))
		e.refuseInstall(t, &wire.InstallDirectoryRequest{Directory: doc, Sigs: sigs}, "account_reserved")
	})
	t.Run("similar_names_fine", func(t *testing.T) {
		e := newHostEnv(t, 90)
		doc, sigs := e.nextDirectory(t, func(d *directory.Directory) {
			withAccount("certlease-breakglas")(d)
			withAccount("certlease-breakglass2")(d)
		})
		e.installDirectory(t, doc, sigs)
	})
}

// TestPolicyAdminsBreakglass (03-14): the signer's own admin check, which
// it repeats on the stored record at every start, refuses a policy admin
// that is the bundle's break-glass key, as trust's verifiers do on
// install: the offline key never authorizes anything online.
func TestPolicyAdminsBreakglass(t *testing.T) {
	t.Run("admin_equal_to_breakglass_refused", func(t *testing.T) {
		e := newGenEnv(t)
		bg := newEd25519(t).PublicKey()
		if _, err := e.install(breakglassDocs(t, e.db, e.fx.Root, nextIssuedAt(t, e.db, time.Now()), breakglassEntry(bg), false)); err != nil {
			t.Fatalf("install: %v", err)
		}
		b, p := installedDocs(t, e.db)
		if err := checkPolicyAdmins(b, p, e.gens(t)); err != nil {
			t.Fatalf("checkPolicyAdmins of the installed bundle and policy: %v", err)
		}
		p.Admins = append(p.Admins, trust.AdminKey{Name: "bg", Key: trust.FormatKey(bg)})
		if err := checkPolicyAdmins(b, p, e.gens(t)); !errors.Is(err, ErrBundleKeys) || !strings.Contains(err.Error(), ssh.FingerprintSHA256(bg)) {
			t.Fatalf("checkPolicyAdmins = %v, want ErrBundleKeys naming the break-glass key %s", err, ssh.FingerprintSHA256(bg))
		}
	})
}
