//go:build linux

package signer

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"io"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/Labontese/certlease/internal/directory"
	"github.com/Labontese/certlease/internal/keystore"
	"github.com/Labontese/certlease/internal/signerdb"
	"github.com/Labontese/certlease/internal/tlog"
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

// TestSKPointAlias (03-14, Bsk): whoever holds a plain private key can
// sign as the sk key over its point, so the signer keeps keys apart by the
// point: an sk break-glass key over a key the signer stores or its log
// records is refused as that key itself is, and a plain key over the
// point of an sk break-glass key, in force or removed, is refused as the
// sk key is, and the reverse.
func TestSKPointAlias(t *testing.T) {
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
	bgDocs := func(t *testing.T, e *genEnv, signer ssh.Signer, bg *trust.KeyEntry, remove bool) [4][]byte {
		t.Helper()
		return breakglassDocs(t, e.db, signer, nextIssuedAt(t, e.db, time.Now()), bg, remove)
	}
	// addRemove installs bg as the break-glass key of a successor and
	// removes it in the next.
	addRemove := func(t *testing.T, e *genEnv, bg *trust.KeyEntry) {
		t.Helper()
		for _, step := range []*trust.KeyEntry{bg, nil} {
			if _, err := e.install(bgDocs(t, e, e.fx.Root, step, step == nil)); err != nil {
				t.Fatalf("install: %v", err)
			}
		}
	}

	t.Run("install_sk_breakglass_over_stored_generation_refused", func(t *testing.T) {
		e := newGenEnv(t)
		installOps(t, e, e.be, logGeneration(t, e, keystore.RoleOps, true))
		bg := skOver(t, e.fx.Roles[keystore.RoleOps].PublicKey())
		installRefused(t, e, bgDocs(t, e, e.fx.Root, fidoEntry(bg), false), bg)
	})
	t.Run("install_sk_breakglass_over_prepared_generation_refused", func(t *testing.T) {
		e := newGenEnv(t)
		pub, err := ssh.ParsePublicKey(e.mustPrepare(t, keystore.RoleUser).PublicKey)
		if err != nil {
			t.Fatal(err)
		}
		bg := skOver(t, pub)
		installRefused(t, e, bgDocs(t, e, e.fx.Root, fidoEntry(bg), false), bg)
	})
	t.Run("install_sk_breakglass_over_retired_root_refused", func(t *testing.T) {
		e := newGenEnv(t)
		r2 := newEd25519(t)
		if _, err := e.install(editedSuccessor(t, e.db, func(b *trust.Bundle) {
			b.Root.Keys = []trust.RootKey{{Key: trust.FormatKey(r2.PublicKey()), Custody: "software"}}
		}, nil, e.fx.Root, r2)); err != nil {
			t.Fatalf("root rotation: %v", err)
		}
		bg := skOver(t, e.fx.Root.PublicKey())
		installRefused(t, e, bgDocs(t, e, r2, fidoEntry(bg), false), bg)
	})
	t.Run("install_sk_breakglass_over_earlier_admin_refused", func(t *testing.T) {
		e := newGenEnv(t)
		a := e.fx.Admins[0].PublicKey()
		if _, err := e.install(editedSuccessor(t, e.db, nil, func(p *trust.Policy) {
			p.Admins = []trust.AdminKey{{Name: "newadmin", Key: trust.FormatKey(newEd25519(t).PublicKey())}}
		}, e.fx.Root)); err != nil {
			t.Fatalf("admin change: %v", err)
		}
		bg := skOver(t, a)
		installRefused(t, e, bgDocs(t, e, e.fx.Root, fidoEntry(bg), false), bg)
	})
	t.Run("admin_over_removed_sk_breakglass_refused", func(t *testing.T) {
		e := newGenEnv(t)
		k := newEd25519(t).PublicKey()
		addRemove(t, e, fidoEntry(skOver(t, k)))
		d := editedSuccessor(t, e.db, nil, func(p *trust.Policy) {
			p.Admins = append(p.Admins, trust.AdminKey{Name: "oldbg", Key: trust.FormatKey(k)})
		}, e.fx.Root)
		installRefused(t, e, d, k)
	})
	t.Run("prepare_over_removed_sk_breakglass_refused", func(t *testing.T) {
		e := newGenEnv(t)
		k := newEd25519(t)
		addRemove(t, e, fidoEntry(skOver(t, k.PublicKey())))
		fp := ssh.FingerprintSHA256(k.PublicKey())
		e.be.keys[fp] = k
		leaves, rows := e.leaves(t), len(e.gens(t))
		if _, err := e.prepare(keystore.RoleUser, fp); !errors.Is(err, ErrBundleKeys) || !strings.Contains(err.Error(), "break-glass") {
			t.Fatalf("PrepareGeneration with the plain key over the removed sk break-glass point = %v, want ErrBundleKeys naming the break-glass key", err)
		}
		if e.leaves(t) != leaves || len(e.gens(t)) != rows {
			t.Fatal("the refused PrepareGeneration wrote a leaf or a generation row")
		}
	})
	t.Run("policy_admin_over_sk_breakglass_refused", func(t *testing.T) {
		e := newGenEnv(t)
		k := newEd25519(t).PublicKey()
		if _, err := e.install(bgDocs(t, e, e.fx.Root, fidoEntry(skOver(t, k)), false)); err != nil {
			t.Fatalf("install: %v", err)
		}
		b, p := installedDocs(t, e.db)
		p.Admins = append(p.Admins, trust.AdminKey{Name: "bg", Key: trust.FormatKey(k)})
		if err := checkPolicyAdmins(b, p, e.gens(t)); !errors.Is(err, ErrBundleKeys) {
			t.Fatalf("checkPolicyAdmins with the plain key over the sk break-glass point as an admin = %v, want ErrBundleKeys", err)
		}
	})

	// eachDirection runs f as a plain subject key over an sk break-glass
	// point and as an sk subject key over a plain break-glass key.
	eachDirection := func(t *testing.T, f func(t *testing.T, bg *trust.KeyEntry, subject ssh.PublicKey)) {
		t.Run("plain_subject_sk_breakglass", func(t *testing.T) {
			k := newEd25519(t).PublicKey()
			f(t, fidoEntry(skOver(t, k)), k)
		})
		t.Run("sk_subject_plain_breakglass", func(t *testing.T) {
			k := newEd25519(t).PublicKey()
			f(t, breakglassEntry(k), skOver(t, k))
		})
	}
	t.Run("issue_subject_key_over_removed_breakglass_point_refused", func(t *testing.T) {
		eachDirection(t, func(t *testing.T, bg *trust.KeyEntry, subject ssh.PublicKey) {
			e := newRevokeEnv(t, 1, 1, testInstallationID)
			e.installBreakglass(t, bg, false)
			e.installBreakglass(t, nil, true)
			e.clock.set(e.clock.Now().Add(time.Millisecond))
			req := e.request()
			req.SubjectKey = subject.Marshal()
			req.Evidence = SignRequest(t, req, e.fx.Admins...)
			e.refuseThroughSigner(t, req, tlog.ReasonBadSubjectKey, "bad_subject_key")
		})
	})
	t.Run("login_subject_key_over_breakglass_point_refused", func(t *testing.T) {
		pk := newPasskeys(t)
		eachDirection(t, func(t *testing.T, bg *trust.KeyEntry, subject ssh.PublicKey) {
			e := newBreakglassLoginEnv(t, pk)
			e.installBreakglass(t, bg, false)
			e.clock.set(e.clock.Now().Add(time.Millisecond))
			req := e.loginReq(t, "alice")
			req.SubjectKey = subject.Marshal()
			e.refuseLogin(t, approve(t, pk.eddsa, req, nil), "bad_subject_key")
		})
	})
	t.Run("machine_key_over_sk_breakglass_refused", func(t *testing.T) {
		e := newMachineEnv(t)
		_, k := NewEd25519Key(t)
		e.installBreakglass(t, fidoEntry(skOver(t, k.PublicKey())), false)
		doc, sigs := e.machineDirectory(t, func(d *directory.Directory) {
			d.Machines = append(d.Machines, directory.Machine{Name: "bgm", Key: trust.FormatKey(k.PublicKey()), Roles: []string{"deploy"},
				MaxTTLSeconds: 3600, Status: directory.StatusActive})
		})
		e.installDirectory(t, doc, sigs)
		e.docs = append(e.docs, doc)
		e.refusedMachine(t, e.machineReq(k, "bgm"), "machine_key_unusable", wire.CodeRefused)
	})
	t.Run("probe_key_over_sk_breakglass_refused", func(t *testing.T) {
		e := newHostEnv(t, 90)
		_, k := NewEd25519Key(t)
		e.installBreakglass(t, fidoEntry(skOver(t, k.PublicKey())), false)
		r, _ := e.probeReq(e.ed, "web1", true)
		r.ProbeKey = k.PublicKey().Marshal()
		e.refusedProbe(t, e.probeSign(r, e.ed, k, wire.ProbePoPNamespace, wire.ProbePoPNamespace), "probe_key_unusable", wire.CodeRefused)
	})
	t.Run("revoke_plain_key_over_sk_breakglass_refused", func(t *testing.T) {
		re := newRevokeEnv(t, 1, 1, testInstallationID)
		k := newEd25519(t).PublicKey()
		re.installBreakglass(t, fidoEntry(skOver(t, k)), false)
		re.refusedRevoke(keyRevoke(t, re, k.Marshal()), "key_is_ca_of_this_installation")
	})
}

// skSigner signs as the security key over the point of the plain key s,
// with application "ssh:", the way whoever holds s's private key can
// (03-14, Bsk).
type skSigner struct {
	t testing.TB
	s ssh.Signer
}

func (k skSigner) PublicKey() ssh.PublicKey { return skOver(k.t, k.s.PublicKey()) }

func (k skSigner) Sign(r io.Reader, data []byte) (*ssh.Signature, error) {
	app, msg := sha256.Sum256([]byte("ssh:")), sha256.Sum256(data)
	rest := []byte{0x01, 0, 0, 0, 7} // user present, counter 7
	sig, err := k.s.Sign(r, slices.Concat(app[:], rest, msg[:]))
	if err != nil {
		return nil, err
	}
	return &ssh.Signature{Format: k.PublicKey().Type(), Blob: sig.Blob, Rest: rest}, nil
}

// TestSKPointAliasStoredSide (03-14, Bsk): the rules of TestSKPointAlias
// with the sk key on the side a check keeps and the plain key over its
// point looked up, and a probe key kept apart from the request's host key
// and the directory's keys by the point.
func TestSKPointAliasStoredSide(t *testing.T) {
	pubOf := func(t *testing.T, blob []byte) ssh.PublicKey {
		t.Helper()
		pub, err := ssh.ParsePublicKey(blob)
		if err != nil {
			t.Fatal(err)
		}
		return pub
	}
	t.Run("bundle_sk_root_over_stored_or_prepared_key_refused", func(t *testing.T) {
		e := newGenEnv(t)
		prepared := pubOf(t, e.mustPrepare(t, keystore.RoleUser).PublicKey)
		if b, _ := installedDocs(t, e.db); e.checkKeys(t, [4][]byte{}, b) != nil {
			t.Fatalf("the control, the installed bundle, is refused: %v", e.checkKeys(t, [4][]byte{}, b))
		}
		for _, k := range []ssh.PublicKey{e.fx.Roles[keystore.RoleOps].PublicKey(), prepared} {
			b, _ := installedDocs(t, e.db)
			b.Root.Keys = append(b.Root.Keys, trust.RootKey{Key: trust.FormatKey(skOver(t, k)), Custody: "fido"})
			if err := e.checkKeys(t, [4][]byte{}, b); !errors.Is(err, ErrBundleKeys) || !strings.Contains(err.Error(), "is a root key") {
				t.Fatalf("checkBundleKeys with an sk root over the point of %s = %v, want ErrBundleKeys naming a root key", ssh.FingerprintSHA256(k), err)
			}
		}
	})
	t.Run("policy_sk_admin_over_generation_or_breakglass_refused", func(t *testing.T) {
		e := newGenEnv(t)
		bg := newEd25519(t).PublicKey()
		if _, err := e.install(breakglassDocs(t, e.db, e.fx.Root, nextIssuedAt(t, e.db, time.Now()), breakglassEntry(bg), false)); err != nil {
			t.Fatalf("install: %v", err)
		}
		prepared := pubOf(t, e.mustPrepare(t, keystore.RoleUser).PublicKey)
		b, p := installedDocs(t, e.db)
		for _, c := range []struct {
			k    ssh.PublicKey
			want string
		}{{prepared, "generation"}, {bg, "a key of the bundle"}} {
			q := *p
			q.Admins = append(slices.Clone(p.Admins), trust.AdminKey{Name: "zsk", Key: trust.FormatKey(skOver(t, c.k))})
			if err := checkPolicyAdmins(b, &q, e.gens(t)); !errors.Is(err, ErrBundleKeys) || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("checkPolicyAdmins with an sk admin over %s = %v, want ErrBundleKeys naming %q", ssh.FingerprintSHA256(c.k), err, c.want)
			}
		}
	})
	t.Run("logged_sk_keys_then_plain_refused", func(t *testing.T) {
		e := newGenEnv(t)
		_, p := installedDocs(t, e.db)
		bgK, adminK, rootK, fresh := newEd25519(t).PublicKey(), newEd25519(t).PublicKey(), newEd25519(t).PublicKey(), newEd25519(t).PublicKey()
		q := *p
		q.Admins = append(slices.Clone(p.Admins), trust.AdminKey{Name: "zsk", Key: trust.FormatKey(skOver(t, adminK))})
		pol, err := q.Canonical()
		if err != nil {
			t.Fatal(err)
		}
		li := &loggedInstalls{roots: [][]trust.RootKey{{{Key: trust.FormatKey(skOver(t, rootK)), Custody: "fido"}}}}
		if err := li.recordKeys(&trust.Bundle{Breakglass: fidoEntry(skOver(t, bgK))}, pol); err != nil {
			t.Fatalf("recordKeys: %v", err)
		}
		admin := func(k ssh.PublicKey) *trust.Policy {
			return &trust.Policy{Admins: []trust.AdminKey{{Name: "plain", Key: trust.FormatKey(k)}}}
		}
		breakglass := func(k ssh.PublicKey) *trust.Bundle { return &trust.Bundle{Version: 9, Breakglass: breakglassEntry(k)} }
		if li.checkAdmins(admin(fresh)) != nil || li.checkBreakglass(breakglass(fresh)) != nil {
			t.Fatalf("the control, a fresh key, is refused: %v, %v", li.checkAdmins(admin(fresh)), li.checkBreakglass(breakglass(fresh)))
		}
		if err := li.checkAdmins(admin(bgK)); !errors.Is(err, ErrBundleKeys) {
			t.Fatalf("checkAdmins with a plain admin over a logged sk break-glass point = %v, want ErrBundleKeys", err)
		}
		for _, k := range []ssh.PublicKey{adminK, rootK} {
			if err := li.checkBreakglass(breakglass(k)); !errors.Is(err, ErrBundleKeys) {
				t.Fatalf("checkBreakglass with a plain break-glass key over a logged sk admin or root point = %v, want ErrBundleKeys", err)
			}
		}
	})
	t.Run("prepare_over_sk_root_or_admin_refused", func(t *testing.T) {
		rootK, adminK, fresh := newEd25519(t).PublicKey(), newEd25519(t).PublicKey(), newEd25519(t).PublicKey()
		roots := []trust.RootKey{{Key: trust.FormatKey(skOver(t, rootK)), Custody: "fido"}}
		p := &trust.Policy{Admins: []trust.AdminKey{{Name: "skadmin", Key: trust.FormatKey(skOver(t, adminK))}}}
		if err := checkGenerationDistinct(fresh.Marshal(), nil, roots, nil, &trust.Bundle{}, p); err != nil {
			t.Fatalf("the control, a fresh key, is refused: %v", err)
		}
		for _, c := range []struct {
			k    ssh.PublicKey
			want string
		}{{rootK, "root key"}, {adminK, "policy admin skadmin"}} {
			if err := checkGenerationDistinct(c.k.Marshal(), nil, roots, nil, &trust.Bundle{}, p); !errors.Is(err, ErrBundleKeys) || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("checkGenerationDistinct with a plain key over an sk point = %v, want ErrBundleKeys naming %q", err, c.want)
			}
		}
	})
	t.Run("machine_sk_key_over_installation_key_refused", func(t *testing.T) {
		e := newMachineEnv(t)
		k := skSigner{t: t, s: e.fx.Roles[keystore.RoleUser]}
		doc, sigs := e.machineDirectory(t, func(d *directory.Directory) {
			d.Machines = append(d.Machines, directory.Machine{Name: "skm", Key: trust.FormatKey(k.PublicKey()), Roles: []string{"deploy"},
				MaxTTLSeconds: 3600, Status: directory.StatusActive})
		})
		e.installDirectory(t, doc, sigs)
		e.docs = append(e.docs, doc)
		e.refusedMachine(t, e.machineReq(k, "skm"), "machine_key_unusable", wire.CodeRefused)
	})
	t.Run("revoke_sk_blob_over_installation_key_refused", func(t *testing.T) {
		re := newRevokeEnv(t, 1, 1, testInstallationID)
		for _, k := range []ssh.PublicKey{re.fx.Roles[keystore.RoleUser].PublicKey(), re.fx.Roles[keystore.RoleOps].PublicKey(),
			re.fx.Roles[keystore.RoleLog].PublicKey(), re.fx.Root.PublicKey()} {
			re.refusedRevoke(keyRevoke(t, re, skOver(t, k).Marshal()), "key_is_ca_of_this_installation")
		}
	})
	t.Run("probe_key_over_directory_key_point_unusable", func(t *testing.T) {
		host, other, skM, plainM, fresh := newEd25519(t).PublicKey(), newEd25519(t).PublicKey(), newEd25519(t).PublicKey(),
			newEd25519(t).PublicKey(), newEd25519(t).PublicKey()
		dir := &directory.Directory{
			Hosts:    []directory.Host{{Name: "web1", Keys: []string{trust.FormatKey(host)}}, {Name: "web2", Keys: []string{trust.FormatKey(other)}}},
			Machines: []directory.Machine{{Name: "plainm", Key: trust.FormatKey(plainM)}, {Name: "skm", Key: trust.FormatKey(skOver(t, skM))}},
		}
		if !probeKeyUsable(fresh.Marshal(), host.Marshal(), nil, dir) {
			t.Fatal("the control, a fresh probe key, is unusable")
		}
		for name, probe := range map[string][]byte{
			"plain_probe_over_sk_machine_key":  skM.Marshal(),
			"sk_probe_over_plain_machine_key":  skOver(t, plainM).Marshal(),
			"sk_probe_over_request_host_key":   skOver(t, host).Marshal(),
			"sk_probe_over_directory_host_key": skOver(t, other).Marshal(),
		} {
			if probeKeyUsable(probe, host.Marshal(), nil, dir) {
				t.Errorf("%s: probeKeyUsable = true, want false", name)
			}
		}
		bad := *dir
		bad.Machines = append(slices.Clone(dir.Machines), directory.Machine{Name: "zbad", Key: "not a key"})
		if probeKeyUsable(fresh.Marshal(), host.Marshal(), nil, &bad) {
			t.Error("probeKeyUsable with a directory key that does not parse = true, want false (fail closed)")
		}
	})
}
