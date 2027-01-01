//go:build linux

package signer

import (
	"context"
	"database/sql"
	"errors"
	"io"
	"log/slog"
	"reflect"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/Labontese/certlease/internal/audit"
	"github.com/Labontese/certlease/internal/keystore"
	"github.com/Labontese/certlease/internal/krl"
	"github.com/Labontese/certlease/internal/signerdb"
	"github.com/Labontese/certlease/internal/tlog"
	"github.com/Labontese/certlease/internal/trust"
	"github.com/Labontese/certlease/internal/wire"
)

// statedEnv is a revokeEnv on an installation with an ID, whose issued user
// certificate (e.serial) outlives the hours the tests let pass, and the
// passkeys of the directories it installs.
type statedEnv struct {
	*revokeEnv
	pk *passkeys
}

func newStatedEnv(t *testing.T) *statedEnv {
	t.Helper()
	e := &statedEnv{revokeEnv: newRevokeEnv(t, 1, 1, testInstallationID), pk: newPasskeys(t)}
	e.clock.set(e.clock.Now().Add(time.Millisecond)) // serials come from the clock
	req := e.request()
	req.ValidForSeconds = 8 * 3600
	req.Evidence = SignRequest(t, req, e.fx.Admins...)
	resp, err := e.s.Issue(context.Background(), Peer{UID: 1000}, req)
	if err != nil {
		t.Fatal(err)
	}
	e.serial = resp.Serial
	return e
}

// next is the successor of the installed directory, bound to the
// installation and signed by the admin.
func (e *statedEnv) next(t *testing.T) (doc, sigs []byte) {
	t.Helper()
	version, prev := uint64(1), trust.GenesisPrev
	if got := e.s.GetDirectory(); got.Directory != nil {
		version, prev = got.Version+1, trust.SHA256Hex(got.Directory)
	}
	return signDirectory(t, boundDirectory(e.pk, version, prev, testInstallationID), e.fx.Admins[0])
}

// install installs the next directory and returns its bytes.
func (e *statedEnv) install(t *testing.T) []byte {
	t.Helper()
	doc, sigs := e.next(t)
	e.installDirectory(t, doc, sigs)
	return doc
}

// statement is what a KRL must state while the bundle stored in e's
// database is in force and doc, of version v, is installed (nil and 0:
// none).
func (e *statedEnv) statement(t *testing.T, v uint64, doc []byte) *krl.Installed {
	t.Helper()
	stored, err := e.db.LatestBundle(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	in := krl.NewInstalled(stored.Bundle, v, doc)
	return &in
}

// wantKRL requires the served KRL to state want (nil: nothing) and to
// revoke serials under the user CA, and the exported log to verify and to
// report the same last KRL and statement. It returns the report.
func (e *logEnv) wantKRL(t *testing.T, want *krl.Installed, serials ...uint64) *audit.Report {
	t.Helper()
	p := e.parsedKRL(t)
	comment := ""
	if want != nil {
		var err error
		if comment, err = want.Comment(); err != nil {
			t.Fatal(err)
		}
	}
	if p.Comment != comment {
		t.Fatalf("the served KRL (version %d) has the comment %q, want %q", p.Version, p.Comment, comment)
	}
	userCA := e.fx.Roles[keystore.RoleUser].PublicKey().Marshal()
	for _, ser := range serials {
		if !p.RevokesSerial(userCA, ser) {
			t.Fatalf("the served KRL (version %d) does not revoke serial %d", p.Version, ser)
		}
	}
	rep := e.verifyExport()
	if rep.KRLVersion != p.Version || !reflect.DeepEqual(rep.LastKRLStatement, want) {
		t.Fatalf("audit verify reports KRL version %d with the statement %+v, want %d and %+v", rep.KRLVersion, rep.LastKRLStatement, p.Version, want)
	}
	return rep
}

func (e *statedEnv) revoke(t *testing.T, serial uint64) {
	t.Helper()
	e.revoked(e.revokeRequest(serial, wire.CARoleUser, wire.RevokeSSHSIGNamespace, e.fx.Admins[0]), 0)
}

// brokenKey is a key whose signatures fail.
type brokenKey struct{ keystore.CAKey }

func (brokenKey) Sign(io.Reader, []byte) (*ssh.Signature, error) {
	return nil, errors.New("injected ops key failure")
}

// breakOpsKey makes every KRL publish fail until the returned function
// runs.
func (e *logEnv) breakOpsKey() (restore func()) {
	e.s.mu.Lock()
	defer e.s.mu.Unlock()
	good := e.s.opsKey
	e.s.opsKey = brokenKey{good}
	return func() {
		e.s.mu.Lock()
		defer e.s.mu.Unlock()
		e.s.opsKey = good
	}
}

// logTo sends the running signer's operator log to the returned buffer.
func (e *logEnv) logTo() *syncBuffer {
	b := &syncBuffer{}
	e.s.log = slog.New(slog.NewTextHandler(b, nil))
	return b
}

func (e *logEnv) restart(t *testing.T) {
	t.Helper()
	e.close()
	if err := e.open(); err != nil {
		t.Fatalf("restart: %v", err)
	}
}

// publishWithout publishes a KRL that states nothing, as a signer of an
// earlier release stored it: the statement is made not to fit, and the
// hour of the last publish is let pass.
func (e *statedEnv) publishWithout(t *testing.T) {
	t.Helper()
	e.s.statementLimit = 1
	e.tick(time.Hour)
	if !e.s.republishIfDue(context.Background()) {
		t.Fatal("no publish an hour after the last one")
	}
	if c := e.parsedKRL(t).Comment; c != "" {
		t.Fatalf("control: the KRL under a statement limit of 1 byte has the comment %q", c)
	}
}

// TestKRLStatesInstalled (04-07b): every KRL the signer publishes states
// the installed bundle and directory, a directory install is followed by
// its KRL, and neither the statement nor its publish holds back a
// revocation.
func TestKRLStatesInstalled(t *testing.T) {
	ctx := context.Background()

	t.Run("first_krl_states_no_directory", func(t *testing.T) {
		e := newStatedEnv(t)
		if !e.s.republishIfDue(ctx) {
			t.Fatal("no first publish")
		}
		e.wantKRL(t, e.statement(t, 0, nil))
	})

	t.Run("install_publishes_the_new_directory", func(t *testing.T) {
		e := newStatedEnv(t)
		e.revoke(t, e.serial)
		for v := uint64(1); v <= 2; v++ {
			e.tick(time.Second)
			before := len(e.leavesOf())
			doc := e.install(t)
			leaves := e.leavesOf()[before:]
			if len(leaves) != 2 || leaves[0].Kind != tlog.KindDirectoryInstall || leaves[1].Kind != tlog.KindKRLPublish {
				t.Fatalf("leaves of install %d: %+v; want one directory_install, then one krl_publish", v, leaves)
			}
			if rep := e.wantKRL(t, e.statement(t, v, doc), e.serial); !rep.LastKRLStatesInstalled {
				t.Fatalf("after install %d audit verify says the last KRL does not state the installed directory", v)
			}
		}
	})

	t.Run("refused_install_publishes_nothing", func(t *testing.T) {
		e := newStatedEnv(t)
		doc := e.install(t)
		before := len(publishes(e.logEnv))
		e.tick(time.Second)
		wrong, sigs := signDirectory(t, boundDirectory(e.pk, 9, trust.SHA256Hex(doc), testInstallationID), e.fx.Admins[0])
		if _, err := e.s.InstallDirectory(ctx, Peer{UID: 1000}, &wire.InstallDirectoryRequest{Directory: wrong, Sigs: sigs}); err == nil {
			t.Fatal("version 9 installed after version 1")
		}
		if n := len(publishes(e.logEnv)); n != before {
			t.Fatalf("%d krl_publish leaves after a refused install, want %d", n, before)
		}
		e.wantKRL(t, e.statement(t, 1, doc))
	})

	t.Run("publish_failure_keeps_the_install", func(t *testing.T) {
		e := newStatedEnv(t)
		e.revoke(t, e.serial)
		log := e.logTo()
		e.breakOpsKey()
		before := len(publishes(e.logEnv))
		doc, sigs := e.next(t)
		resp, err := e.s.InstallDirectory(ctx, Peer{UID: 1000}, &wire.InstallDirectoryRequest{Directory: doc, Sigs: sigs})
		if err != nil || resp == nil || resp.Version != 1 {
			t.Fatalf("an install whose publish fails: %+v, %v; want version 1 installed", resp, err)
		}
		e.wantDirectory(t, 1, doc, sigs, true)
		if n := len(publishes(e.logEnv)); n != before {
			t.Fatalf("%d krl_publish leaves, want %d", n, before)
		}
		if !strings.Contains(log.String(), "KRL publish after the directory install failed") {
			t.Fatalf("the failed publish is not logged:\n%s", log.String())
		}
		if rep := e.wantKRL(t, e.statement(t, 0, nil), e.serial); rep.LastKRLStatesInstalled {
			t.Fatal("audit verify says the KRL from before the install states the installed directory")
		}
	})

	t.Run("cancelled_caller_keeps_the_publish", func(t *testing.T) {
		// The caller goes away after the install's commit and before its
		// publish.
		e := newStatedEnv(t)
		e.revoke(t, e.serial)
		cancelled, cancel := context.WithCancel(ctx)
		defer cancel()
		clock := e.s.clock
		e.s.clock = func() time.Time {
			// The install reads the clock again once the directory is set in
			// memory, which is after COMMIT: for the publish.
			if e.s.directoryVersion == 1 {
				cancel()
			}
			return clock()
		}
		doc, sigs := e.next(t)
		resp, err := e.s.InstallDirectory(cancelled, Peer{UID: 1000}, &wire.InstallDirectoryRequest{Directory: doc, Sigs: sigs})
		if err != nil || resp == nil || resp.Version != 1 {
			t.Fatalf("an install whose caller goes away after the commit: %+v, %v; want version 1 installed", resp, err)
		}
		if cancelled.Err() == nil {
			t.Fatal("control: the caller's context was not canceled during the install")
		}
		e.s.clock = clock
		e.wantKRL(t, e.statement(t, 1, doc), e.serial)
	})

	t.Run("loop_retries_after_failure", func(t *testing.T) {
		e := newStatedEnv(t)
		e.revoke(t, e.serial)
		restore := e.breakOpsKey()
		doc := e.install(t)
		e.tick(krlCheckInterval)
		if e.s.republishIfDue(ctx) {
			t.Fatal("a check published while the ops key fails")
		}
		restore()
		e.tick(krlCheckInterval)
		if !e.s.republishIfDue(ctx) {
			t.Fatal("the check after a failed publish did not publish")
		}
		e.wantKRL(t, e.statement(t, 1, doc), e.serial)
		if e.s.republishIfDue(ctx) {
			t.Fatal("a check after the retry published again")
		}
	})

	t.Run("start_with_an_unstated_krl_publishes", func(t *testing.T) {
		e := newStatedEnv(t)
		e.revoke(t, e.serial)
		doc := e.install(t)
		e.publishWithout(t)
		e.restart(t)
		e.tick(time.Minute)
		before := len(publishes(e.logEnv))
		serveKRL(t, e.logEnv, make(chan time.Time))()
		if n := len(publishes(e.logEnv)); n != before+1 {
			t.Fatalf("%d krl_publish leaves after the start, want %d", n, before+1)
		}
		e.wantKRL(t, e.statement(t, 1, doc), e.serial)
	})

	t.Run("start_after_a_failed_publish_states_the_new_directory", func(t *testing.T) {
		// What a crash between the install's commit and its publish leaves:
		// the directory installed and logged, the KRL stating the previous
		// one.
		e := newStatedEnv(t)
		e.revoke(t, e.serial)
		doc1 := e.install(t)
		e.breakOpsKey()
		e.tick(time.Second)
		doc2 := e.install(t)
		if rep := e.wantKRL(t, e.statement(t, 1, doc1), e.serial); rep.LastKRLStatesInstalled {
			t.Fatal("audit verify says the KRL stating version 1 states the installed directory")
		}
		e.restart(t)
		before := len(publishes(e.logEnv))
		serveKRL(t, e.logEnv, make(chan time.Time))()
		if n := len(publishes(e.logEnv)); n != before+1 {
			t.Fatalf("%d krl_publish leaves after the start, want %d", n, before+1)
		}
		e.wantKRL(t, e.statement(t, 2, doc2), e.serial)
	})

	t.Run("start_after_bundle_install_publishes", func(t *testing.T) {
		e := newStatedEnv(t)
		e.revoke(t, e.serial)
		doc := e.install(t)
		old := e.statement(t, 1, doc)
		e.wantKRL(t, old, e.serial)
		e.restartWithInstallation(t, testInstallationID)
		now := e.statement(t, 1, doc)
		if *now == *old {
			t.Fatal("control: the successor bundle has the hash of its predecessor")
		}
		before := len(publishes(e.logEnv))
		serveKRL(t, e.logEnv, make(chan time.Time))()
		if n := len(publishes(e.logEnv)); n != before+1 {
			t.Fatalf("%d krl_publish leaves after the start, want %d", n, before+1)
		}
		e.wantKRL(t, now, e.serial)
	})

	t.Run("start_publish_failure_logged_not_returned", func(t *testing.T) {
		e := newStatedEnv(t)
		e.revoke(t, e.serial)
		doc := e.install(t)
		e.publishWithout(t)
		e.restart(t)
		log := e.logTo()
		restore := e.breakOpsKey()
		before := len(publishes(e.logEnv))
		tick := make(chan time.Time)
		stop := serveKRL(t, e.logEnv, tick) // fails the test when Serve refuses the start
		if !strings.Contains(log.String(), "KRL publish failed") {
			t.Fatalf("the failed publish at start is not logged:\n%s", log.String())
		}
		if n := len(publishes(e.logEnv)); n != before {
			t.Fatalf("%d krl_publish leaves after the failed start publish, want %d", n, before)
		}
		e.wantKRL(t, nil, e.serial)
		restore()
		tick <- time.Now()
		tick <- time.Now() // the first check has finished
		stop()
		e.wantKRL(t, e.statement(t, 1, doc), e.serial)
	})

	t.Run("start_with_a_current_krl_publishes_nothing", func(t *testing.T) {
		e := newStatedEnv(t)
		doc := e.install(t)
		e.restart(t)
		e.tick(5 * time.Minute)
		before, served := len(publishes(e.logEnv)), e.s.GetKRL()
		serveKRL(t, e.logEnv, make(chan time.Time))()
		if n := len(publishes(e.logEnv)); n != before || string(e.s.GetKRL().KRL) != string(served.KRL) {
			t.Fatalf("%d krl_publish leaves after a start with a current KRL, want %d and the same KRL", n, before)
		}
		e.wantKRL(t, e.statement(t, 1, doc))
	})

	t.Run("revoke_and_hourly_krl_state_it", func(t *testing.T) {
		e := newStatedEnv(t)
		doc := e.install(t)
		e.tick(time.Second)
		e.revoke(t, e.serial)
		e.wantKRL(t, e.statement(t, 1, doc), e.serial)
		e.tick(time.Hour)
		if !e.s.republishIfDue(ctx) {
			t.Fatal("no hourly publish")
		}
		e.wantKRL(t, e.statement(t, 1, doc), e.serial)
	})

	t.Run("installs_in_one_second_have_rising_versions", func(t *testing.T) {
		e := newStatedEnv(t) // the clock stands still
		var (
			doc  []byte
			last uint64
		)
		for v := uint64(1); v <= 3; v++ {
			doc = e.install(t)
			p := e.parsedKRL(t)
			if v > 1 && p.Version != last+1 {
				t.Fatalf("install %d in the same second published version %d after %d", v, p.Version, last)
			}
			last = p.Version
		}
		e.wantKRL(t, e.statement(t, 3, doc))
	})

	t.Run("unauthorized_directory_still_stated", func(t *testing.T) {
		e := newStatedEnv(t)
		doc := e.install(t)
		// The same admins, but a user CA cap below the roles' 3600 s.
		e.restartUnderPolicy(t, func(p *trust.Policy) { p.CAProfiles[0].MaxTTLSeconds = 1800 })
		if e.s.GetDirectory().Authorized {
			t.Fatal("control: the directory is still authorized")
		}
		if !e.s.republishIfDue(ctx) {
			t.Fatal("no publish for the new bundle")
		}
		e.wantKRL(t, e.statement(t, 1, doc))
	})

	t.Run("loaded_directory_behind_the_stored_one_states_nothing", func(t *testing.T) {
		// A directory install whose COMMIT reached the disk although it
		// failed leaves the database and the log ahead of the loaded
		// directory, and no KRL was published for it. The KRL in force goes
		// on stating the loaded version until the next publish. Stating that
		// version in a publish made after the failure would make audit verify
		// refuse the log.
		e := newStatedEnv(t)
		doc := e.install(t)
		behind := e.s.directoryState
		restore := e.breakOpsKey() // the failed install publishes nothing
		e.tick(time.Second)
		e.install(t)
		e.s.mu.Lock()
		e.s.setDirectoryLocked(behind)
		e.s.mu.Unlock()
		restore()
		before := len(publishes(e.logEnv))
		for _, after := range []time.Duration{krlCheckInterval, krlRepublishAfter - krlCheckInterval - 2*time.Second} {
			e.tick(after)
			if e.s.republishIfDue(ctx) {
				t.Fatal("a check within the hour of the last publish published")
			}
		}
		if n := len(publishes(e.logEnv)); n != before {
			t.Fatalf("%d krl_publish leaves, want %d", n, before)
		}
		e.wantKRL(t, e.statement(t, 1, doc))
		e.tick(krlCheckInterval)
		if !e.s.republishIfDue(ctx) {
			t.Fatal("no publish an hour after the last one")
		}
		e.wantKRL(t, nil)
		e.revoke(t, e.serial)
		e.wantKRL(t, nil, e.serial)
		if e.s.republishIfDue(ctx) {
			t.Fatal("a check after a publish without a statement published again")
		}
	})

	t.Run("too_large_with_statement_published_without", func(t *testing.T) {
		e := newStatedEnv(t)
		doc := e.install(t)
		e.wantKRL(t, e.statement(t, 1, doc))
		// The KRL so far fits exactly; with the revocation's row it fits
		// only without the statement.
		e.s.statementLimit = len(e.s.GetKRL().KRL)
		e.tick(time.Second)
		e.revoke(t, e.serial)
		e.wantKRL(t, nil, e.serial)
		statementAtMaxKRL(t)
	})

	t.Run("published_without_is_not_due_each_minute", func(t *testing.T) {
		e := newStatedEnv(t)
		doc := e.install(t)
		e.wantKRL(t, e.statement(t, 1, doc))
		e.s.statementLimit = len(e.s.GetKRL().KRL)
		e.tick(time.Second)
		e.revoke(t, e.serial)
		e.tick(krlCheckInterval)
		if e.s.republishIfDue(ctx) {
			t.Fatal("a KRL published without the statement is due at the next check")
		}
		e.tick(time.Hour)
		if !e.s.republishIfDue(ctx) {
			t.Fatal("not due an hour later")
		}
		// Another installed pair is due at once: here after an install
		// whose publish failed.
		restore := e.breakOpsKey()
		e.tick(time.Second)
		doc = e.install(t)
		restore()
		if !e.s.republishIfDue(ctx) {
			t.Fatal("not due after the installed directory changed")
		}
		e.wantKRL(t, nil, e.serial)
		if e.s.republishIfDue(ctx) {
			t.Fatal("due again for the same directory")
		}
		e.s.statementLimit = 0
		e.tick(time.Hour)
		if !e.s.republishIfDue(ctx) {
			t.Fatal("not due an hour later")
		}
		e.wantKRL(t, e.statement(t, 2, doc), e.serial)
	})

	t.Run("probe_needs_room_for_the_statement", func(t *testing.T) {
		for _, mode := range []string{"immediate", "ride", "coalesced"} {
			t.Run(mode, func(t *testing.T) { probeNeedsRoom(t, mode) })
		}
	})

	t.Run("no_installation_id_publishes_nothing", func(t *testing.T) {
		pk := newPasskeys(t)
		e := newRevokeEnv(t, 1, 1, "")
		doc, sigs := signDirectory(t, loginDirectory(pk, 1, trust.GenesisPrev), e.fx.Admins[0])
		e.installDirectory(t, doc, sigs)
		if e.s.republishIfDue(ctx) || len(e.s.GetKRL().KRL) != 0 || len(publishes(e.logEnv)) != 0 {
			t.Fatal("a signer without an installation ID published a KRL")
		}
		if rep := e.verifyExport(); rep.LastKRLStatement != nil || rep.KRLPublishes != 0 {
			t.Fatalf("audit verify reports %d KRL publishes, statement %+v", rep.KRLPublishes, rep.LastKRLStatement)
		}
	})
}

// statementAtMaxKRL: a revocation set that fills krl.MaxKRL to the byte
// without the statement is built, without one. The rows are staged in a
// transaction that is rolled back, since no log entry records them.
func statementAtMaxKRL(t *testing.T) {
	t.Helper()
	e := newHostEnv(t, 90)
	ctx := context.Background()
	machine := e.fx.Roles[keystore.RoleMachine].PublicKey().Marshal()
	at := e.clock.Now().Add(time.Millisecond)
	extra := krl.Entry{Kind: krl.EntrySerial, CAKey: machine, Serial: 7, ValidBefore: uint64(at.Unix()) + 86400} //nolint:gosec // G115: after 1970
	tooLargeSeed(t, e, machine, 4176)
	setTuning(t, e, tuneToEdge(t, e, extra, at))
	errRollback := errors.New("roll back")
	e.s.mu.Lock()
	defer e.s.mu.Unlock()
	err := e.db.WithTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.Exec(`INSERT INTO revocation (kind, ca_key, key_id, request_id, leaf_index, revoked_at_us)
			SELECT 'key_id', ca, key_id, zeroblob(16), 0, 1 FROM bulk`); err != nil {
			return err
		}
		if err := e.db.InsertRevocation(tx, signerdb.Revocation{Kind: signerdb.RevocationSerial, CAKey: machine, Serial: extra.Serial,
			ValidBeforeMicros: extra.ValidBefore * 1_000_000, LeafIndex: 0, RevokedAt: at}); err != nil {
			return err
		}
		b, err := e.s.buildKRLLocked(ctx, tx, at)
		if err != nil {
			return err
		}
		p, err := krl.Parse(b.data)
		if err != nil {
			return err
		}
		if len(b.data) != krl.MaxKRL || p.Comment != "" || !p.RevokesSerial(machine, extra.Serial) {
			t.Errorf("the KRL of a set at krl.MaxKRL: %d bytes, comment %q; want %d bytes, no comment and serial %d revoked",
				len(b.data), p.Comment, krl.MaxKRL, extra.Serial)
		}
		return errRollback
	})
	if !errors.Is(err, errRollback) {
		t.Fatal(err)
	}
}

// probeNeedsRoom: a negative probe whose row leaves no room for the
// statement is refused krl_too_large, whether its row would publish at
// once, ride or wait for the flag, and nothing probe-related is written;
// with room the same issuance passes and the KRL still states.
func probeNeedsRoom(t *testing.T, mode string) {
	e := newHostEnv(t, 90)
	ctx := context.Background()
	key, host := e.ed, "web1"
	var userSerial uint64
	switch mode {
	case "immediate":
		// A user certificate to revoke after the refusal.
		e.clock.set(e.clock.Now().Add(time.Millisecond))
		user, err := e.issue()
		if err != nil {
			t.Fatal(err)
		}
		userSerial = user.Serial
		if len(e.s.GetKRL().KRL) == 0 {
			e.s.republishIfDue(ctx)
		}
	case "ride":
		r, _ := e.probeReq(e.ed, "web1", true)
		c1, _ := e.mustProbe(r)
		e.tickTo(issuedSecs(c1) + 16*3600)
	case "coalesced":
		r, _ := e.probeReq(e.ed, "web1", true)
		e.mustProbe(r)
		e.tick(10 * time.Second)
		key, host = e.other, "web3"
	}
	// The KRL in force fits exactly; one more row does not with the
	// statement.
	e.s.statementLimit = len(e.s.GetKRL().KRL)
	served, pubs, issued := e.s.GetKRL(), e.leafCount(tlog.KindKRLPublish), e.leafCount(tlog.KindProbeIssue)
	e.clock.set(e.clock.Now().Add(time.Millisecond))
	req, _ := e.probeReq(key, host, true)
	resp, er := e.s.probeIssueOrRefuse(ctx, Peer{UID: 1000}, req)
	if er == nil || er.Message != "krl_too_large" || er.Code != wire.CodeUnavailable {
		t.Fatalf("answer %+v, refusal %+v; want krl_too_large (unavailable)", resp, er)
	}
	if p, k := e.leafCount(tlog.KindProbeIssue), e.leafCount(tlog.KindKRLPublish); p != issued || k != pubs || string(e.s.GetKRL().KRL) != string(served.KRL) {
		t.Fatalf("the refusal wrote: probe leaves %d -> %d, publishes %d -> %d", issued, p, pubs, k)
	}
	if mode == "immediate" {
		// The refused issuance leaves nothing behind: a revocation right
		// after it, under the same limit, is published, without a statement.
		e.revoked(e.revokeRequest(userSerial, wire.CARoleUser, wire.RevokeSSHSIGNamespace, e.fx.Admins...), 0)
		e.wantKRL(t, nil, userSerial)
	}
	e.s.statementLimit = 0
	e.clock.set(e.clock.Now().Add(time.Millisecond))
	again, _ := e.probeReq(key, host, true)
	e.mustProbe(again)
	if e.parsedKRL(t).Comment == "" {
		t.Fatal("the KRL states nothing after a probe issuance with room")
	}
	e.verifyExport()
}
