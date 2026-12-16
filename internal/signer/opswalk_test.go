//go:build linux

package signer

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/Labontese/certlease/internal/keystore"
	"github.com/Labontese/certlease/internal/signerdb"
	"github.com/Labontese/certlease/internal/tlog"
	"github.com/Labontese/certlease/internal/trust"
)

// newOpsGen returns the next ops generation, a fresh Ed25519 key that e's
// backend holds, with the custody of generation 1, neither stored nor
// logged yet (03-13c). logGenEntry records it.
func newOpsGen(t *testing.T, e *genEnv) signerdb.CAGeneration {
	t.Helper()
	k := newEd25519(t)
	hold(e, k)
	var latest uint32
	for _, g := range e.gens(t) {
		if g.Role == string(keystore.RoleOps) {
			latest = max(latest, g.Generation)
		}
	}
	return signerdb.CAGeneration{Role: string(keystore.RoleOps), Generation: latest + 1, PublicKey: k.PublicKey().Marshal(), Alg: k.PublicKey().Type(),
		Custody: string(keystore.CustodySoftware), CreatedAtMicros: time.Now().UnixMicro()}
}

// opsChange records the next ops generation with its row and its
// ca_generation entry, then logs the successor of the installed bundle
// naming it, both entries signed by by, as O6's install will write an
// ops-only change (03-13c): no seal and no handover. It returns the
// generation.
func opsChange(t *testing.T, e *genEnv, by ssh.Signer) signerdb.CAGeneration {
	t.Helper()
	g := newOpsGen(t, e)
	logGenEntry(t, e, by, g)
	rawBundle(t, e, by, setOps(t, g))
	return g
}

// opsGenEntry records row as a stored generation and entry as its
// ca_generation entry, signed by by: the two differ only in a fixture that
// makes the log disagree with rows that match the bundle.
func opsGenEntry(t *testing.T, e *genEnv, by ssh.Signer, row, entry signerdb.CAGeneration) {
	t.Helper()
	body, err := (&tlog.CAGenerationBody{Role: entry.Role, Generation: entry.Generation, PublicKey: entry.PublicKey, Alg: entry.Alg, Custody: entry.Custody}).Encode()
	if err != nil {
		t.Fatal(err)
	}
	rawAppend(t, e, by, tlog.KindCAGeneration, body, func(tx *sql.Tx) error { return e.db.InsertCAGenerationTx(tx, row) })
}

// logRotation records the next log generation and logs the successor of the
// installed bundle naming it, edited by edit when it is not nil, sealed by
// by, the log key in force, and handed over to the new key, as 03-13b's
// install writes a log-key change. It returns the new log key.
func logRotation(t *testing.T, e *genEnv, by ssh.Signer, edit func(*trust.Bundle)) ssh.Signer {
	t.Helper()
	g, k := rawLogGeneration(t, e, by, true)
	rawBundle(t, e, by, func(b *trust.Bundle) {
		setLog(t, g)(b)
		if edit != nil {
			edit(b)
		}
	})
	b, err := trust.ParseBundle(storedDocs(t, e)[0])
	if err != nil {
		t.Fatal(err)
	}
	body, err := (&tlog.LogKeyHandoverBody{BundleVersion: b.Version, OldKey: by.PublicKey().Marshal(), NewKey: k.PublicKey().Marshal()}).Encode()
	if err != nil {
		t.Fatal(err)
	}
	rawAppend(t, e, k, tlog.KindLogKeyHandover, body, nil)
	return k
}

// genRow returns the stored generation n of role.
func genRow(t *testing.T, e *genEnv, role keystore.Role, n uint32) signerdb.CAGeneration {
	t.Helper()
	gens := e.gens(t)
	i := slices.IndexFunc(gens, func(g signerdb.CAGeneration) bool { return g.Role == string(role) && g.Generation == n })
	if i < 0 {
		t.Fatalf("no stored %s generation %d", role, n)
	}
	return gens[i]
}

// signerWalks is every signer walk over a stored log (03-13b S6a's list):
// start, serve and recovery; install-bundle of an unchanged successor;
// prepare; retire-key; doctor's CheckLog and LogDrain; and CheckTrust.
// twin is what the run returns on a log the walk accepts.
var signerWalks = []struct {
	name string
	twin error
	run  func(t *testing.T, e *genEnv) error
}{
	{"start", nil, func(t *testing.T, e *genEnv) error {
		_, err := startWith(t, e, e.be, false)
		return err
	}},
	{"start_recovery", nil, func(t *testing.T, e *genEnv) error {
		_, err := startWith(t, e, e.be, true)
		return err
	}},
	{"install_bundle", nil, func(t *testing.T, e *genEnv) error {
		d := editedSuccessor(t, e.db, nil, nil, e.fx.Root)
		_, _, err := InstallBundleWithPrevious(context.Background(), e.db, e.be, nil, 0, d[0], d[1], d[2], d[3], nil, nil)
		return err
	}},
	{"prepare", nil, func(_ *testing.T, e *genEnv) error {
		_, err := PrepareGeneration(context.Background(), e.db, e.be, keystore.RoleUser, "", nil)
		return err
	}},
	{"retire_key", ErrNoDrainingEntry, func(_ *testing.T, e *genEnv) error {
		_, err := RetireKeys(context.Background(), e.db, e.be, keystore.RoleUser)
		return err
	}},
	{"check_log", nil, func(_ *testing.T, e *genEnv) error {
		pub, err := LogKeyInForce(context.Background(), e.db)
		if err != nil {
			return err
		}
		return CheckLog(context.Background(), e.db, pub)
	}},
	{"log_drain", nil, func(_ *testing.T, e *genEnv) error {
		pub, err := LogKeyInForce(context.Background(), e.db)
		if err != nil {
			return err
		}
		_, err = LogDrain(context.Background(), e.db, pub)
		return err
	}},
	{"check_trust", nil, func(_ *testing.T, e *genEnv) error { return CheckTrust(context.Background(), e.db) }},
}

// TestOpsWalkRules (03-13c O5, owner decision Q1): every signer walk reads
// the ops key of the logged trust bundles as it reads the log key (03-13b
// S6a). The first logged bundle names ops generation 1, and a bundle that
// names another ops key than the one before it names an ops generation that
// the ca_init and ca_generation entries before it record, with its
// algorithm and custody, above the one in force. Each refused row is a log
// that this rule refuses first, by name and with nothing written, beside an
// honest twin that every walk accepts (retire-key reaching its own
// no_draining_entry); an accepted row has no refused log. The stored rows
// always match the bundle, since start, the recovery start and retire-key
// resolve the ops key in force from them before they walk the log; where
// only the log disagrees with them, generations_not_logged would refuse
// after the walk. No signer installs an ops change before O6, so every log
// here is built by hand.
func TestOpsWalkRules(t *testing.T) {
	const notChained, notNewer = "logged_bundles_not_chained", "ops_key_not_newer"
	rows := []struct {
		name string
		// want is the refusal and detail a phrase of its message; both are
		// empty for a row whose log every walk accepts.
		want, detail string
		build        func(t *testing.T, refused bool) *genEnv
	}{
		{"return_to_earlier_ops_key/2_to_1", notNewer, "generation 1 of ops, which is not above the generation in force", func(t *testing.T, refused bool) *genEnv {
			e := newGenEnv(t)
			k := e.fx.Roles[keystore.RoleLog]
			opsChange(t, e, k)
			if refused {
				rawBundle(t, e, k, setOps(t, genRow(t, e, keystore.RoleOps, 1)))
			}
			return e
		}},
		{"return_to_earlier_ops_key/3_to_2", notNewer, "generation 2 of ops, which is not above the generation in force", func(t *testing.T, refused bool) *genEnv {
			e := newGenEnv(t)
			k := e.fx.Roles[keystore.RoleLog]
			opsChange(t, e, k)
			opsChange(t, e, k)
			if refused {
				rawBundle(t, e, k, setOps(t, genRow(t, e, keystore.RoleOps, 2)))
			}
			return e
		}},
		{"ops_change_to_unlogged_key", notNewer, "records as an ops generation", func(t *testing.T, refused bool) *genEnv {
			// The key is a stored ops generation, so a walk that resolves the
			// ops key in force from the stored rows first opens it; only
			// the log lacks its ca_generation entry.
			e := newGenEnv(t)
			k := e.fx.Roles[keystore.RoleLog]
			if !refused {
				opsChange(t, e, k)
				return e
			}
			g := newOpsGen(t, e)
			if err := e.db.WithTx(context.Background(), func(tx *sql.Tx) error { return e.db.InsertCAGenerationTx(tx, g) }); err != nil {
				t.Fatal(err)
			}
			rawBundle(t, e, k, setOps(t, g))
			return e
		}},
		{"ops_change_to_generation_logged_after_its_bundle", notNewer, "records as an ops generation", func(t *testing.T, refused bool) *genEnv {
			e := newGenEnv(t)
			k := e.fx.Roles[keystore.RoleLog]
			if !refused {
				opsChange(t, e, k)
				return e
			}
			g := newOpsGen(t, e)
			rawBundle(t, e, k, setOps(t, g))
			logGenEntry(t, e, k, g)
			return e
		}},
		{"ops_change_alg_or_custody_differs/alg", notNewer, "named with algorithm", func(t *testing.T, refused bool) *genEnv {
			// The bundle and the stored row name the key with its own type
			// (Validate binds the bundle's); the entry records another
			// algorithm.
			e := newGenEnv(t)
			k := e.fx.Roles[keystore.RoleLog]
			g := newOpsGen(t, e)
			logged := g
			if refused {
				logged.Alg = ssh.KeyAlgoECDSA256
			}
			opsGenEntry(t, e, k, g, logged)
			rawBundle(t, e, k, setOps(t, g))
			return e
		}},
		{"ops_change_alg_or_custody_differs/custody", notNewer, "named with algorithm", func(t *testing.T, refused bool) *genEnv {
			e := newGenEnv(t)
			k := e.fx.Roles[keystore.RoleLog]
			g := newOpsGen(t, e)
			logged := g
			if refused {
				logged.Custody = string(keystore.CustodyAgent)
			}
			opsGenEntry(t, e, k, g, logged)
			rawBundle(t, e, k, setOps(t, g))
			return e
		}},
		{"first_logged_bundle_ops_not_generation_1", notChained, "which is not ops generation 1", func(t *testing.T, refused bool) *genEnv {
			fx := NewFixture(t, 1, 1)
			e := &genEnv{fx: fx, dbPath: filepath.Join(t.TempDir(), "signer.db"), be: newGenBackend(fx)}
			db, err := signerdb.Open(e.dbPath)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = db.Close() })
			e.db = db
			cas, err := InitCA(context.Background(), db, e.be, "test", map[string]string{}, fx.Selection(), nil)
			if err != nil {
				t.Fatal(err)
			}
			k := fx.Roles[keystore.RoleLog]
			g2 := newOpsGen(t, e)
			logGenEntry(t, e, k, g2)
			b := fx.GenesisBundle(t, cas, fx.Policy())
			if refused {
				setOps(t, g2)(b)
			}
			logDocs(t, e, k, docs4(t, b, fx.Policy(), fx.Root), true)
			return e
		}},
		{"ops_and_log_change_in_one_bundle_honest", "", "", func(t *testing.T, _ bool) *genEnv {
			// One successor changes both keys: the log change sealed by log
			// generation 1 and handed over to generation 2, as 03-13b's
			// install writes it.
			e := newGenEnv(t)
			k1 := e.fx.Roles[keystore.RoleLog]
			ops := newOpsGen(t, e)
			logGenEntry(t, e, k1, ops)
			logRotation(t, e, k1, setOps(t, ops))
			return e
		}},
		// The ops rule also holds in a bundle whose log-key change is
		// genuine: the walk checks the ops key after the log key, never
		// instead of it.
		{"log_change_hides_ops_return", notNewer, "generation 1 of ops, which is not above the generation in force", func(t *testing.T, refused bool) *genEnv {
			// v2 changes the ops key to generation 2; v3 rotates the log
			// key to a logged log generation 2 and, refused, puts ops
			// generation 1 back.
			e := newGenEnv(t)
			k1 := e.fx.Roles[keystore.RoleLog]
			opsChange(t, e, k1)
			var edit func(*trust.Bundle)
			if refused {
				edit = setOps(t, genRow(t, e, keystore.RoleOps, 1))
			}
			logRotation(t, e, k1, edit)
			return e
		}},
		{"log_change_hides_unlogged_ops_key", notNewer, "records as an ops generation", func(t *testing.T, refused bool) *genEnv {
			// A genuine log rotation names a new ops key, a stored ops row
			// that, refused, no ca_generation entry records.
			e := newGenEnv(t)
			k1 := e.fx.Roles[keystore.RoleLog]
			ops := newOpsGen(t, e)
			if refused {
				if err := e.db.WithTx(context.Background(), func(tx *sql.Tx) error { return e.db.InsertCAGenerationTx(tx, ops) }); err != nil {
					t.Fatal(err)
				}
			} else {
				logGenEntry(t, e, k1, ops)
			}
			logRotation(t, e, k1, setOps(t, ops))
			return e
		}},
		{"both_changes_bad_log_wins", "log_key_not_newer", "generation 1 of log, which is not above the generation in force", func(t *testing.T, refused bool) *genEnv {
			// After an honest change of both keys to generation 2, the
			// refused v3 returns both to generation 1: the log rule refuses
			// first, as in audit verify.
			e := newGenEnv(t)
			k1 := e.fx.Roles[keystore.RoleLog]
			ops := newOpsGen(t, e)
			logGenEntry(t, e, k1, ops)
			k2 := logRotation(t, e, k1, setOps(t, ops))
			if refused {
				rawBundle(t, e, k2, func(b *trust.Bundle) {
					setLog(t, genRow(t, e, keystore.RoleLog, 1))(b)
					setOps(t, genRow(t, e, keystore.RoleOps, 1))(b)
				})
				rawAppend(t, e, k1, tlog.KindRefusal, refusalLeaf(t), nil)
			}
			return e
		}},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			for _, w := range signerWalks {
				t.Run(w.name, func(t *testing.T) {
					twin := row.build(t, false)
					if err := w.run(t, twin); !errors.Is(err, w.twin) {
						t.Fatalf("the honest twin: %v, want %v", err, w.twin)
					}
					if row.want == "" {
						return
					}
					e := row.build(t, true)
					before := written(t, e)
					err := w.run(t, e)
					if !errors.Is(err, errLogMismatch) || !strings.Contains(err.Error(), row.want) || !strings.Contains(err.Error(), row.detail) {
						t.Fatalf("%s = %v, want %s naming %q", w.name, err, row.want, row.detail)
					}
					if after := written(t, e); after != before {
						t.Fatalf("the refused %s wrote: %s, was %s", w.name, after, before)
					}
				})
			}
		})
	}
}
