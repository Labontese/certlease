//go:build linux

package signer

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/Labontese/certlease/internal/keystore"
	"github.com/Labontese/certlease/internal/krl"
	"github.com/Labontese/certlease/internal/signerdb"
	"github.com/Labontese/certlease/internal/tlog"
	"github.com/Labontese/certlease/internal/trust"
	"github.com/Labontese/certlease/internal/wire"
)

// opsEnv is a revokeEnv (one issued user certificate, a settable clock)
// with the genEnv view of the same database, fixture and key map that
// logGeneration and putInForce take (03-13c). Its database is never
// reopened, so the view stays valid.
type opsEnv struct {
	*revokeEnv
	gen *genEnv
}

func newOpsEnv(t *testing.T, installationID string) *opsEnv {
	t.Helper()
	e := newRevokeEnv(t, 1, 1, installationID)
	return &opsEnv{revokeEnv: e, gen: &genEnv{fx: e.fx, dbPath: e.dbPath, db: e.db, be: &genBackend{memBackend: e.backend, fx: e.fx}}}
}

// opsChange puts ops generation 2 in force as 03-13b S4's tests do, without
// install-bundle: the generation logged and held, then a successor naming
// it with its bundle_install entry (logGeneration, putInForce).
func (o *opsEnv) opsChange(t *testing.T) signerdb.CAGeneration {
	t.Helper()
	g := logGeneration(t, o.gen, keystore.RoleOps, true)
	putInForce(t, o.gen, setOps(t, g))
	return g
}

// krlPublishes counts the krl_publish entries of o's log.
func (o *opsEnv) krlPublishes() int { return len(publishes(o.logEnv)) }

// underOps1 is the bundle in force with ops generation 1 (the fixture's
// ops key) as its ops key.
func (o *opsEnv) underOps1(t *testing.T) *trust.Bundle {
	t.Helper()
	inForce, _ := installedDocs(t, o.db)
	old := *inForce
	ops1 := o.fx.Roles[keystore.RoleOps].PublicKey()
	old.OpsKey = trust.KeyEntry{Key: trust.FormatKey(ops1), Alg: ops1.Type(), Custody: inForce.OpsKey.Custody}
	return &old
}

// hookedKey is a CA key whose signatures go through sign.
type hookedKey struct {
	keystore.CAKey
	sign func(k keystore.CAKey, rnd io.Reader, data []byte) (*ssh.Signature, error)
}

func (k hookedKey) Sign(rnd io.Reader, data []byte) (*ssh.Signature, error) {
	return k.sign(k.CAKey, rnd, data)
}

// hookBackend is o's key map, whose key with fingerprint fp signs through
// sign: a signature that blocks, fails or is refused (03-13c).
type hookBackend struct {
	*memBackend
	fp   string
	sign func(k keystore.CAKey, rnd io.Reader, data []byte) (*ssh.Signature, error)
}

func (b *hookBackend) Key(role keystore.Role, fp string) (keystore.CAKey, error) {
	k, err := b.memBackend.Key(role, fp)
	if err != nil || fp != b.fp {
		return k, err
	}
	return hookedKey{CAKey: k, sign: b.sign}, nil
}

// failSign is a sign hook that returns err.
func failSign(err error) func(keystore.CAKey, io.Reader, []byte) (*ssh.Signature, error) {
	return func(keystore.CAKey, io.Reader, []byte) (*ssh.Signature, error) { return nil, err }
}

// blockedSign is a sign hook that reports its first call on entered and
// waits for release (at most a minute, so a lost release cannot hang the
// package); then it signs, or fails with fail when that is set.
type blockedSign struct {
	entered, released chan struct{}
	enter, open       sync.Once
	fail              error
}

func newBlockedSign(fail error) *blockedSign {
	return &blockedSign{entered: make(chan struct{}), released: make(chan struct{}), fail: fail}
}

func (b *blockedSign) sign(k keystore.CAKey, rnd io.Reader, data []byte) (*ssh.Signature, error) {
	b.enter.Do(func() { close(b.entered) })
	select {
	case <-b.released:
	case <-time.After(time.Minute):
		return nil, errors.New("the test never released the signature")
	}
	if b.fail != nil {
		return nil, b.fail
	}
	return k.Sign(rnd, data)
}

func (b *blockedSign) release() { b.open.Do(func() { close(b.released) }) }

// newSigner starts a signer over o's database with be, on o's clock,
// allowing this process's uid on the socket, and returns it with its
// operator log.
func (o *opsEnv) newSigner(t *testing.T, be keystore.Backend, recovery bool) (*Signer, *syncBuffer) {
	t.Helper()
	logs := &syncBuffer{}
	s, err := New(Config{Backend: be, DB: o.db, Clock: o.clock.Now, Recovery: recovery,
		AllowUIDs: []uint32{uint32(os.Getuid())}, //nolint:gosec // G115: a uid fits uint32
		Logger:    slog.New(slog.NewTextHandler(logs, nil))})
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	return s, logs
}

// opsServing is a signer serving on a socket of its own. looped is closed
// when krlLoop starts, which Serve does only after its start check; done
// is closed when Serve returns, with its error in err.
type opsServing struct {
	sock   string
	logs   *syncBuffer
	looped chan struct{}
	done   chan struct{}
	err    error
}

// serveSigner runs s.Serve in a goroutine. On cleanup it runs release (when
// not nil), stops Serve and waits for it, at most 10 s.
func serveSigner(t *testing.T, s *Signer, logs *syncBuffer, release func()) *opsServing {
	t.Helper()
	dir, err := os.MkdirTemp("", "krops")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	l, err := Listen(filepath.Join(dir, "s.sock"), -1)
	if err != nil {
		t.Fatal(err)
	}
	v := &opsServing{sock: filepath.Join(dir, "s.sock"), logs: logs, looped: make(chan struct{}), done: make(chan struct{})}
	s.newKRLTicker = func() (<-chan time.Time, func()) {
		close(v.looped)
		return make(chan time.Time), func() {}
	}
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		v.err = s.Serve(ctx, l)
		close(v.done)
	}()
	t.Cleanup(func() {
		if release != nil {
			release()
		}
		cancel()
		_ = l.Close() // a refused start leaves the listener open
		select {
		case <-v.done:
		case <-time.After(10 * time.Second):
			t.Error("Serve did not return within 10 s of its cancellation")
		}
	})
	return v
}

// started waits until Serve has passed its start check.
func (v *opsServing) started(t *testing.T) {
	t.Helper()
	select {
	case <-v.looped:
	case <-v.done:
		t.Fatalf("Serve returned at start: %v", v.err)
	case <-time.After(10 * time.Second):
		t.Fatal("Serve did not pass its start check within 10 s")
	}
}

// refused waits until Serve returns and returns its error; Serve passing its
// start check first fails the test.
func (v *opsServing) refused(t *testing.T) error {
	t.Helper()
	select {
	case <-v.done:
		if v.err == nil {
			t.Fatal("Serve returned no error")
		}
		t.Logf("refusal: %v", v.err)
		return v.err
	case <-v.looped:
		t.Fatal("Serve passed its start check; want the start refused")
	case <-time.After(10 * time.Second):
		t.Fatal("Serve neither returned nor passed its start check within 10 s")
	}
	return nil
}

// askKRL dials the signer's socket and sends one GetKRL request.
func askKRL(t *testing.T, sock string) *net.UnixConn {
	t.Helper()
	conn, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: sock, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	if err := conn.SetWriteDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := wire.WriteMessage(conn, wire.TypeGetKRL, nil); err != nil {
		t.Fatal(err)
	}
	return conn
}

// readKRL reads the answer to askKRL's request, waiting at most wait.
func readKRL(conn *net.UnixConn, wait time.Duration) (*wire.GetKRLResponse, error) {
	if err := conn.SetReadDeadline(time.Now().Add(wait)); err != nil {
		return nil, err
	}
	typ, body, err := wire.ReadMessage(conn, wire.ResponseCaps(wire.TypeGetKRLResponse))
	if err != nil {
		return nil, err
	}
	if typ != wire.TypeGetKRLResponse {
		e, err := wire.ParseErrorResponse(body)
		if err != nil {
			return nil, err
		}
		return nil, fmt.Errorf("refused: %w", e)
	}
	return wire.ParseGetKRLResponse(body)
}

// noAnswer requires that conn's request gets no answer within a second:
// the read runs into its deadline, so no connection was accepted.
func noAnswer(t *testing.T, conn *net.UnixConn, what string) {
	t.Helper()
	if resp, err := readKRL(conn, time.Second); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("%s: a GetKRL got %+v, %v; want no answer", what, resp, err)
	}
}

// answered requires an answer to conn's request within 10 s.
func answered(t *testing.T, conn *net.UnixConn) *wire.GetKRLResponse {
	t.Helper()
	resp, err := readKRL(conn, 10*time.Second)
	if err != nil {
		t.Fatalf("GetKRL: %v", err)
	}
	return resp
}

// refusedOpsKRL requires err to be ops_krl_not_published wrapping the
// refusal reason, naming the ops generation, its fingerprint and the
// bundle version.
func refusedOpsKRL(t *testing.T, err error, reason string, g signerdb.CAGeneration, bundleVersion uint64) {
	t.Helper()
	if !errors.Is(err, ErrOpsKRLNotPublished) {
		t.Fatalf("Serve = %v, want ops_krl_not_published", err)
	}
	var r *refusal
	if !errors.As(err, &r) || r.reason != reason {
		t.Fatalf("Serve = %v, want it to wrap %s", err, reason)
	}
	for _, want := range []string{"ops_krl_not_published", fmt.Sprintf("generation %d", g.Generation), fingerprintOfWire(g.PublicKey), fmt.Sprintf("bundle v%d", bundleVersion)} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("the refusal does not name %q: %v", want, err)
		}
	}
}

// publishLine returns the operator log line naming ops_generation=gen,
// or "" when there is none.
func publishLine(logs *syncBuffer, gen uint32) string {
	for line := range strings.SplitSeq(logs.String(), "\n") {
		if strings.Contains(line, fmt.Sprintf("ops_generation=%d", gen)) {
			return line
		}
	}
	return ""
}

// TestStartPublishUnderOpsKey (03-13c O3, owner decision Q2): the first
// start after an ops change publishes the KRL under the bundle's ops key
// before it accepts a connection, or refuses to start
// ops_krl_not_published wrapping the publish's error; every other start is
// today's.
func TestStartPublishUnderOpsKey(t *testing.T) {
	ctx := context.Background()
	t.Run("ops_change_publishes_before_first_request", func(t *testing.T) {
		o := newOpsEnv(t, testInstallationID)
		userCA := o.fx.Roles[keystore.RoleUser].PublicKey().Marshal()
		key := newEd25519(t).PublicKey().Marshal()
		o.revokeAny(t, &wire.RevokeRequest{Target: wire.TargetSerial, CARole: wire.CARoleUser, Serial: o.serial})
		o.tick(time.Second)
		o.revokeAny(t, &wire.RevokeRequest{Target: wire.TargetKey, Key: key})
		old := o.s.GetKRL()
		oldM, err := krl.VerifyManifest(old.Manifest, old.Sig, old.KRL, o.bundle(), testInstallationID, 0)
		if err != nil {
			t.Fatal(err)
		}
		g := o.opsChange(t)
		o.tick(5 * time.Minute) // the KRL under generation 1 is minutes old, not due
		before := o.krlPublishes()

		blk := newBlockedSign(nil)
		s, logs := o.newSigner(t, &hookBackend{memBackend: o.backend, fp: fingerprintOfWire(g.PublicKey), sign: blk.sign}, false)
		v := serveSigner(t, s, logs, blk.release)
		select {
		case <-blk.entered:
		case <-v.looped:
			t.Fatal("the signer passed its start check without a signature by ops generation 2")
		case <-v.done:
			t.Fatalf("Serve returned: %v", v.err)
		case <-time.After(10 * time.Second):
			t.Fatal("no signature by ops generation 2 within 10 s of the start")
		}
		conn := askKRL(t, v.sock)
		noAnswer(t, conn, "while the signature by ops generation 2 is blocked")
		blk.release()
		got := answered(t, conn)

		inForce, _ := installedDocs(t, o.db)
		m, err := krl.VerifyManifest(got.Manifest, got.Sig, got.KRL, inForce, testInstallationID, oldM.KRLVersion)
		if err != nil {
			t.Fatalf("the first answer does not verify under ops generation 2 above version %d: %v", oldM.KRLVersion, err)
		}
		if _, err := krl.VerifyManifest(got.Manifest, got.Sig, got.KRL, o.underOps1(t), testInstallationID, 0); !errors.Is(err, krl.ErrSigner) {
			t.Fatalf("the first answer under ops generation 1: %v, want krl.ErrSigner", err)
		}
		if m.BundleVersion != inForce.Version {
			t.Fatalf("the manifest names bundle v%d, want v%d", m.BundleVersion, inForce.Version)
		}
		po, err := krl.Parse(old.KRL)
		if err != nil {
			t.Fatal(err)
		}
		pn, err := krl.Parse(got.KRL)
		if err != nil {
			t.Fatal(err)
		}
		if !pn.RevokesSerial(userCA, o.serial) || !pn.RevokesKey(key) || !reflect.DeepEqual(pn.Certs, po.Certs) || !reflect.DeepEqual(pn.Keys, po.Keys) {
			t.Fatalf("the KRL under generation 2 does not list every live entry of the one under generation 1: %+v, want %+v", pn, po)
		}
		if n := o.krlPublishes(); n != before+1 {
			t.Fatalf("%d krl_publish entries after the start, want %d", n, before+1)
		}
		line := publishLine(logs, g.Generation)
		if line == "" || !strings.Contains(line, fmt.Sprintf("bundle_version=%d", inForce.Version)) {
			t.Fatalf("no log line names ops generation %d and bundle v%d:\n%s", g.Generation, inForce.Version, logs.String())
		}
	})

	t.Run("ops_change_publish_fails_start_refused", func(t *testing.T) {
		o := newOpsEnv(t, testInstallationID)
		o.revokeAny(t, &wire.RevokeRequest{Target: wire.TargetSerial, CARole: wire.CARoleUser, Serial: o.serial})
		old := o.s.GetKRL()
		g := o.opsChange(t)
		o.tick(5 * time.Minute)
		before := o.krlPublishes()

		// The key opens; its signature fails after a connection is waiting.
		blk := newBlockedSign(errors.New("the token did not sign"))
		s, logs := o.newSigner(t, &hookBackend{memBackend: o.backend, fp: fingerprintOfWire(g.PublicKey), sign: blk.sign}, false)
		v := serveSigner(t, s, logs, blk.release)
		select {
		case <-blk.entered:
		case <-v.looped:
			t.Fatal("the signer passed its start check without a signature by ops generation 2")
		case <-time.After(10 * time.Second):
			t.Fatal("no signature by ops generation 2 within 10 s of the start")
		}
		conn := askKRL(t, v.sock)
		blk.release()
		refusedOpsKRL(t, v.refused(t), "ops_key_unavailable", g, 2)
		noAnswer(t, conn, "after the refused start")
		if n := o.krlPublishes(); n != before {
			t.Fatalf("%d krl_publish entries after the refusal, want %d", n, before)
		}
		if st, err := o.db.KRLState(ctx); err != nil || st == nil || string(st.Sig) != string(old.Sig) {
			t.Fatalf("the stored KRL changed after the refusal: %v", err)
		}
	})

	t.Run("credential_refused_stays_wrapped", func(t *testing.T) {
		o := newOpsEnv(t, testInstallationID)
		o.revokeAny(t, &wire.RevokeRequest{Target: wire.TargetSerial, CARole: wire.CARoleUser, Serial: o.serial})
		g := o.opsChange(t)
		be := &hookBackend{memBackend: o.backend, fp: fingerprintOfWire(g.PublicKey),
			sign: failSign(fmt.Errorf("the card refused the PIN: %w", keystore.ErrCredentialRefused))}
		s, logs := o.newSigner(t, be, false)
		err := serveSigner(t, s, logs, nil).refused(t)
		refusedOpsKRL(t, err, "ops_key_unavailable", g, 2)
		if !errors.Is(err, keystore.ErrCredentialRefused) {
			t.Fatalf("Serve = %v, want it to wrap keystore.ErrCredentialRefused", err)
		}
	})

	t.Run("krl_too_large_refuses_start", func(t *testing.T) {
		o := newOpsEnv(t, testInstallationID)
		o.revokeAny(t, &wire.RevokeRequest{Target: wire.TargetSerial, CARole: wire.CARoleUser, Serial: o.serial})
		g := o.opsChange(t)
		before := o.krlPublishes()
		s, logs := o.newSigner(t, o.backend, false)
		// Key-ID rows of about 1000 bytes each, about 4.3 MB in all,
		// written behind the signer after its start-up checks: the publish
		// set encodes above krl.MaxKRL, which buildKRLLocked refuses
		// before the logged-rows check.
		userCA := o.fx.Roles[keystore.RoleUser].PublicKey().Marshal()
		if err := o.db.WithTx(ctx, func(tx *sql.Tx) error {
			_, err := tx.Exec(`WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c WHERE x < 4300)
				INSERT INTO revocation (kind, ca_key, key_id, request_id, leaf_index, revoked_at_us)
				SELECT 'key_id', ?, printf('%06d', x) || substr(replace(hex(zeroblob(600)), '0', 'k'), 1, 994), zeroblob(16), 0, 1 FROM c`, userCA)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		v := serveSigner(t, s, logs, nil)
		refusedOpsKRL(t, v.refused(t), "krl_too_large", g, 2)
		noAnswer(t, askKRL(t, v.sock), "after the refused start")
		if n := o.krlPublishes(); n != before {
			t.Fatalf("%d krl_publish entries after the refusal, want %d", n, before)
		}
	})

	// Since 04-07b the KRL states the installed bundle, so this start
	// publishes once, for the statement; a failure there does not refuse
	// the start (TestKRLStatesInstalled).
	t.Run("ca_install_with_unchanged_ops_key_publishes_the_new_bundle", func(t *testing.T) {
		o := newOpsEnv(t, testInstallationID)
		o.revokeAny(t, &wire.RevokeRequest{Target: wire.TargetSerial, CARole: wire.CARoleUser, Serial: o.serial})
		old := o.s.GetKRL()
		next := o.gen.mustPrepare(t, keystore.RoleUser)
		putInForce(t, o.gen, func(b *trust.Bundle) { insertCA(b, nextEntry(t, next)) })
		if inForce, _ := installedDocs(t, o.db); inForce.Version != 2 || inForce.OpsKey.Key != o.underOps1(t).OpsKey.Key {
			t.Fatalf("bundle v%d in force with ops key %s; want v2 with ops generation 1", inForce.Version, inForce.OpsKey.Key)
		}
		o.tick(5 * time.Minute)
		before := o.krlPublishes()
		s, logs := o.newSigner(t, o.backend, false)
		v := serveSigner(t, s, logs, nil)
		v.started(t)
		got := answered(t, askKRL(t, v.sock))
		stored, err := o.db.LatestBundle(ctx)
		if err != nil {
			t.Fatal(err)
		}
		comment, err := krl.NewInstalled(stored.Bundle, 0, nil).Comment()
		if err != nil {
			t.Fatal(err)
		}
		p, err := krl.Parse(got.KRL)
		if err != nil {
			t.Fatal(err)
		}
		if p.Comment != comment || string(got.KRL) == string(old.KRL) {
			t.Fatalf("the signer serves a KRL with the comment %q, want one that states the new bundle: %q", p.Comment, comment)
		}
		if !p.RevokesSerial(o.fx.Roles[keystore.RoleUser].PublicKey().Marshal(), o.serial) {
			t.Fatalf("the KRL of the start does not revoke serial %d", o.serial)
		}
		if n := o.krlPublishes(); n != before+1 {
			t.Fatalf("%d krl_publish entries after the start, want %d", n, before+1)
		}
	})

	t.Run("no_krl_start_unchanged", func(t *testing.T) {
		t.Run("publishes", func(t *testing.T) {
			o := newOpsEnv(t, testInstallationID)
			s, logs := o.newSigner(t, o.backend, false)
			v := serveSigner(t, s, logs, nil)
			v.started(t)
			got := answered(t, askKRL(t, v.sock))
			if _, err := krl.VerifyManifest(got.Manifest, got.Sig, got.KRL, o.bundle(), testInstallationID, 0); err != nil {
				t.Fatalf("the first KRL under ops generation 1: %v", err)
			}
			if n := o.krlPublishes(); n != 1 {
				t.Fatalf("%d krl_publish entries after the first start, want 1", n)
			}
			if line := publishLine(logs, 1); line != "" {
				t.Fatalf("a start under ops generation 1 logs the start publish: %s", line)
			}
		})
		t.Run("failure_logged_not_returned", func(t *testing.T) {
			o := newOpsEnv(t, testInstallationID)
			be := &hookBackend{memBackend: o.backend, fp: fpOfSigner(o.fx.Roles[keystore.RoleOps]), sign: failSign(errors.New("the token did not sign"))}
			s, logs := o.newSigner(t, be, false)
			v := serveSigner(t, s, logs, nil)
			v.started(t)
			if got := answered(t, askKRL(t, v.sock)); len(got.KRL) != 0 {
				t.Fatal("a KRL is served after a failed first publish")
			}
			if n := o.krlPublishes(); n != 0 {
				t.Fatalf("%d krl_publish entries after a failed first publish, want 0", n)
			}
			if !strings.Contains(logs.String(), "KRL publish failed; retrying at the next check") {
				t.Fatalf("the failed first publish is not logged:\n%s", logs.String())
			}
		})
	})

	t.Run("no_krl_after_ops_change_publish_fails_start_refused", func(t *testing.T) {
		o := newOpsEnv(t, testInstallationID)
		g := o.opsChange(t)
		be := &hookBackend{memBackend: o.backend, fp: fingerprintOfWire(g.PublicKey), sign: failSign(errors.New("the token did not sign"))}
		s, logs := o.newSigner(t, be, false)
		v := serveSigner(t, s, logs, nil)
		refusedOpsKRL(t, v.refused(t), "ops_key_unavailable", g, 2)
		noAnswer(t, askKRL(t, v.sock), "after the refused start")
		if n := o.krlPublishes(); n != 0 {
			t.Fatalf("%d krl_publish entries after the refusal, want 0", n)
		}
		if st, err := o.db.KRLState(ctx); err != nil || st != nil {
			t.Fatalf("a KRL is stored after the refusal (%v)", err)
		}
	})

	t.Run("no_installation_id_ops_change_start_unchanged", func(t *testing.T) {
		o := newOpsEnv(t, "")
		g := o.opsChange(t)
		be := &hookBackend{memBackend: o.backend, fp: fingerprintOfWire(g.PublicKey), sign: failSign(errors.New("no signature is wanted"))}
		s, logs := o.newSigner(t, be, false)
		v := serveSigner(t, s, logs, nil)
		v.started(t)
		if got := answered(t, askKRL(t, v.sock)); len(got.KRL) != 0 {
			t.Fatal("a KRL is served under a bundle with no installation ID")
		}
		if n := o.krlPublishes(); n != 0 {
			t.Fatalf("%d krl_publish entries, want 0", n)
		}
	})

	t.Run("recovery_publishes_under_later_ops_generation", func(t *testing.T) {
		o := newOpsEnv(t, testInstallationID)
		o.revokeAny(t, &wire.RevokeRequest{Target: wire.TargetSerial, CARole: wire.CARoleUser, Serial: o.serial})
		g := o.opsChange(t)
		o.tick(time.Minute)
		r, _ := o.newSigner(t, o.backend, true)
		o.s = r // recoveryRequest and recover read o.s
		ops2, ok := o.backend.keys[fingerprintOfWire(g.PublicKey)]
		if !ok {
			t.Fatal("ops generation 2 is not held")
		}
		im := importKRL(t, krl.Set{}, uint64(o.clock.Now().Add(-time.Second).Unix()), o.clock.Now().Add(-time.Second), testInstallationID, ops2) //nolint:gosec // G115: after 1970
		res := o.recover(t, o.recoveryRequest(t, []wire.RecoveryImport{im}, nil, nil))
		got := r.GetKRL()
		inForce, _ := installedDocs(t, o.db)
		if m, err := krl.VerifyManifest(got.Manifest, got.Sig, got.KRL, inForce, testInstallationID, 0); err != nil || m.KRLVersion != res.KRLVersion {
			t.Fatalf("the recovery's KRL under ops generation 2: %+v, %v (result %+v)", m, err, res)
		}
		if _, err := krl.VerifyManifest(got.Manifest, got.Sig, got.KRL, o.underOps1(t), testInstallationID, 0); !errors.Is(err, krl.ErrSigner) {
			t.Fatalf("the recovery's KRL under ops generation 1: %v, want krl.ErrSigner", err)
		}
	})
}

// opsDocs returns the root-signed successor of e's installed bundle that
// names ops generation g (03-13c).
func opsDocs(t *testing.T, e *genEnv, g signerdb.CAGeneration) [4][]byte {
	t.Helper()
	return editedSuccessor(t, e.db, setOps(t, g), nil, e.fx.Root)
}

// installOps installs the successor naming ops generation g through be,
// without --previous, and requires success.
func installOps(t *testing.T, e *genEnv, be keystore.Backend, g signerdb.CAGeneration) {
	t.Helper()
	if err := installRot(e, be, opsDocs(t, e, g), nil); err != nil {
		t.Fatalf("install of the change to ops generation %d: %v", g.Generation, err)
	}
}

// opsInForce starts a signer over e's state and requires Status to report
// the ops key of generation g.
func opsInForce(t *testing.T, e *genEnv, be keystore.Backend, g signerdb.CAGeneration) *Signer {
	t.Helper()
	s, err := startWith(t, e, be, false)
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	if got, want := statusFingerprint(t, s, "ops"), fingerprintOfWire(g.PublicKey); got != want {
		t.Fatalf("Status reports the ops key %s, want generation %d (%s)", got, g.Generation, want)
	}
	return s
}

// refusedOpsInstall requires err to be want and to name each of names,
// not to come from the chain rule, nothing written since before, and a
// start on the old bundle with the ops key of generation old.
func refusedOpsInstall(t *testing.T, e *genEnv, before string, err, want error, old signerdb.CAGeneration, names ...string) {
	t.Helper()
	if !errors.Is(err, want) || errors.Is(err, trust.ErrVersionChain) {
		t.Fatalf("install = %v, want %v from the signer", err, want)
	}
	t.Logf("refusal: %v", err)
	for _, n := range names {
		if !strings.Contains(err.Error(), n) {
			t.Fatalf("the refusal does not name %q: %v", n, err)
		}
	}
	if after := written(t, e); after != before {
		t.Fatalf("the refused install wrote: %s, was %s", after, before)
	}
	opsInForce(t, e, e.be, old)
}

// TestOpsKeyRotationInstall (03-13c O6, owner decision Q1): install-bundle
// installs a successor naming a newer stored ops generation, with the
// bundle's algorithm and custody, after the new key opened and signed a
// challenge that verifies under the bundle's ops key. It appends one leaf,
// needs no --previous, never opens the old ops key, and the next start
// publishes the KRL under the new key. Every other ops key is refused
// ops_key_not_newer or rotated_key_unavailable with nothing written, and
// the signer starts on the old bundle.
func TestOpsKeyRotationInstall(t *testing.T) {
	ctx := context.Background()
	t.Run("install_and_restart_publishes_under_new_key", func(t *testing.T) {
		o := newOpsEnv(t, testInstallationID)
		o.revokeAny(t, &wire.RevokeRequest{Target: wire.TargetSerial, CARole: wire.CARoleUser, Serial: o.serial})
		old := o.s.GetKRL()
		oldM, err := krl.VerifyManifest(old.Manifest, old.Sig, old.KRL, o.bundle(), testInstallationID, 0)
		if err != nil {
			t.Fatal(err)
		}
		g := logGeneration(t, o.gen, keystore.RoleOps, true)
		installOps(t, o.gen, o.gen.be, g)
		o.gen.be.drop(t, keystore.RoleOps, 1)
		o.tick(5 * time.Minute)

		s, logs := o.newSigner(t, o.backend, false)
		v := serveSigner(t, s, logs, nil)
		v.started(t)
		got := answered(t, askKRL(t, v.sock))
		inForce, _ := installedDocs(t, o.db)
		if _, err := krl.VerifyManifest(got.Manifest, got.Sig, got.KRL, inForce, testInstallationID, oldM.KRLVersion); err != nil {
			t.Fatalf("the first KRL after the restart does not verify under ops generation 2 above version %d: %v", oldM.KRLVersion, err)
		}
		if _, err := krl.VerifyManifest(got.Manifest, got.Sig, got.KRL, o.underOps1(t), testInstallationID, 0); !errors.Is(err, krl.ErrSigner) {
			t.Fatalf("the first KRL after the restart under ops generation 1: %v, want krl.ErrSigner", err)
		}
		// The krl_publish entries on both sides of the install verify.
		var installAt uint64
		var publishes []uint64
		for _, l := range o.leavesOf() {
			switch l.Kind {
			case tlog.KindBundleInstall:
				installAt = l.Index
			case tlog.KindKRLPublish:
				publishes = append(publishes, l.Index)
			}
		}
		if len(publishes) != 2 || publishes[0] > installAt || publishes[1] < installAt {
			t.Fatalf("krl_publish entries at %v, want one before and one after the install of bundle v%d at %d", publishes, inForce.Version, installAt)
		}
		export, _, err := exportOf(t, o.gen)
		if err != nil {
			t.Fatalf("export: %v", err)
		}
		if rep := verifyExport(t, o.gen, export); rep.Counts[tlog.KindKRLPublish] != 2 {
			t.Fatalf("audit counts %d krl_publish entries, want the one under generation 1 and the one under generation 2", rep.Counts[tlog.KindKRLPublish])
		}
	})
	t.Run("install_needs_no_previous", func(t *testing.T) {
		e := newGenEnv(t)
		g := logGeneration(t, e, keystore.RoleOps, true)
		if _, err := e.install(opsDocs(t, e, g)); err != nil {
			t.Fatalf("install of an ops-only change without --previous: %v", err)
		}
		opsInForce(t, e, e.be, g)
	})
	t.Run("install_appends_one_leaf", func(t *testing.T) {
		e := newGenEnv(t)
		g := logGeneration(t, e, keystore.RoleOps, true)
		i := e.leaves(t)
		installOps(t, e, e.be, g)
		if n := e.leaves(t); n != i+1 {
			t.Fatalf("%d leaves after the install, want %d", n, i+1)
		}
		var last tlog.Leaf
		if err := e.db.ForEachLeaf(ctx, func(_ uint64, leaf []byte) error {
			var err error
			last, err = tlog.DecodeLeaf(leaf)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if last.Kind != tlog.KindBundleInstall {
			t.Fatalf("the install appended a %s entry, want bundle_install", last.Kind)
		}
		if cp := latestCP(t, e); !opensUnder(cp, e.logKey()) {
			t.Fatal("the install's checkpoint is not signed by the log key in force")
		}
	})
	t.Run("two_ops_rotations_ok", func(t *testing.T) {
		e := newGenEnv(t)
		g2 := logGeneration(t, e, keystore.RoleOps, true)
		g3 := logGeneration(t, e, keystore.RoleOps, true)
		installOps(t, e, e.be, g2)
		installOps(t, e, e.be, g3)
		e.be.drop(t, keystore.RoleOps, 1)
		e.be.mu.Lock()
		delete(e.be.keys, fingerprintOfWire(g2.PublicKey))
		e.be.mu.Unlock()
		opsInForce(t, e, e.be, g3)
		export, _, err := exportOf(t, e)
		if err != nil {
			t.Fatalf("export: %v", err)
		}
		verifyExport(t, e, export)
	})
	t.Run("ops_and_log_change_in_one_bundle_ok", func(t *testing.T) {
		// The ops generation is logged while log generation 1 is in force.
		e := newGenEnv(t)
		gOps := logGeneration(t, e, keystore.RoleOps, true)
		gLog := prepareLog(t, e)
		d := editedSuccessor(t, e.db, func(b *trust.Bundle) {
			setOps(t, gOps)(b)
			setLog(t, gLog)(b)
		}, nil, e.fx.Root)
		before := written(t, e)
		if err := installRot(e, e.be, d, nil); !errors.Is(err, ErrInstallPreviousRequired) {
			t.Fatalf("install of an ops and log change without --previous = %v, want install_previous_required", err)
		}
		if after := written(t, e); after != before {
			t.Fatalf("the refused install wrote: %s, was %s", after, before)
		}
		i := e.leaves(t)
		if err := installRot(e, e.be, d, latestCP(t, e)); err != nil {
			t.Fatalf("install of an ops and log change with --previous: %v", err)
		}
		if n := e.leaves(t); n != i+2 {
			t.Fatalf("%d leaves after the install, want %d (the seal and the handover)", n, i+2)
		}
		e.be.drop(t, keystore.RoleOps, 1)
		e.be.drop(t, keystore.RoleLog, 1)
		s := opsInForce(t, e, e.be, gOps)
		if !bytes.Equal(s.LogPublicKey().Marshal(), gLog.PublicKey) {
			t.Fatal("the signer's log key is not the new log key")
		}
		export, _, err := exportOf(t, e)
		if err != nil {
			t.Fatalf("export: %v", err)
		}
		verifyExport(t, e, export)
	})
	t.Run("ops_change_beside_ca_switch_ok", func(t *testing.T) {
		e := newGenEnv(t)
		t0 := time.Now().UTC().Truncate(time.Second).Add(time.Minute)
		u2 := e.mustPrepare(t, keystore.RoleUser)
		if _, err := e.install(editedSuccessor(t, e.db, func(b *trust.Bundle) {
			insertCA(b, nextEntry(t, u2))
			b.IssuedAt = t0.Format(trust.TimeFormat)
		}, nil, e.fx.Root)); err != nil {
			t.Fatalf("ceremony 1: %v", err)
		}
		g := logGeneration(t, e, keystore.RoleOps, true)
		sb, err := e.db.LatestBundle(ctx)
		if err != nil {
			t.Fatal(err)
		}
		prev, err := trust.ParseBundle(sb.Bundle)
		if err != nil {
			t.Fatal(err)
		}
		next, err := trust.BuildSuccessor(prev, sb.Bundle, sb.Policy, trust.SuccessorOptions{
			Roots: prev.Root.Keys, Threshold: prev.Root.Threshold, Policy: sb.Policy,
			IssuedAt: t0.Format(trust.TimeFormat), InstallationID: prev.InstallationID,
			CASwitch: []string{trust.RoleUser}, DrainAllowance: 20 * time.Second,
			OpsRotate: &trust.KeyEntry{Key: formatWire(t, g.PublicKey), Alg: g.Alg, Custody: g.Custody},
		})
		if err != nil {
			t.Fatalf("BuildSuccessor: %v", err)
		}
		pol, err := trust.ParsePolicy(sb.Policy)
		if err != nil {
			t.Fatal(err)
		}
		d := docs4(t, next, pol, e.fx.Root)
		i := e.leaves(t)
		_, notes, err := InstallBundleWithPrevious(ctx, e.db, e.be, nil, 0, d[0], d[1], d[2], d[3], fixedClock(t0.Add(20*time.Second)), latestCP(t, e))
		if err != nil {
			t.Fatalf("install of a switch beside an ops-key change: %v", err)
		}
		if len(notes) != 1 || notes[0].Role != trust.RoleUser {
			t.Fatalf("the install bound %d drains, want the user switch", len(notes))
		}
		if n := e.leaves(t); n != i+1 {
			t.Fatalf("%d leaves after the install, want %d", n, i+1)
		}
		if inForce, _ := installedDocs(t, e.db); inForce.OpsKey.Key != formatWire(t, g.PublicKey) {
			t.Fatal("the installed bundle does not name ops generation 2")
		}
		export, _, err := exportOf(t, e)
		if err != nil {
			t.Fatalf("export: %v", err)
		}
		verifyExport(t, e, export)
	})
	t.Run("old_ops_key_never_opened", func(t *testing.T) {
		e := newGenEnv(t)
		g := logGeneration(t, e, keystore.RoleOps, true)
		e.be.drop(t, keystore.RoleOps, 1)
		rb := newRouteBackend(e.be)
		// only requires that every ops key opened is generation g, by
		// generation, and that at least one was.
		only := func(what string) {
			t.Helper()
			opens := rb.opens(keystore.RoleOps)
			if len(opens) == 0 {
				t.Fatalf("the %s opened no ops key", what)
			}
			for _, o := range opens {
				if !o.keyAt || o.generation != g.Generation {
					t.Fatalf("the %s opened the ops key as %+v, want only generation %d by generation", what, o, g.Generation)
				}
			}
			rb.reset()
		}
		installOps(t, e, rb, g)
		only("install")
		opsInForce(t, e, rb, g)
		only("start")
	})
	t.Run("status_reports_ops_key_in_force", func(t *testing.T) {
		e := newGenEnv(t)
		g := logGeneration(t, e, keystore.RoleOps, true)
		installOps(t, e, e.be, g)
		opsInForce(t, e, e.be, g)
	})
	t.Run("revoke_replaced_and_new_ops_key_refused", func(t *testing.T) {
		o := newOpsEnv(t, testInstallationID)
		g := logGeneration(t, o.gen, keystore.RoleOps, true)
		installOps(t, o.gen, o.gen.be, g)
		o.s, _ = o.newSigner(t, o.backend, false)
		for _, key := range [][]byte{o.fx.Roles[keystore.RoleOps].PublicKey().Marshal(), g.PublicKey} {
			o.refusedRevoke(keyRevoke(t, o.revokeEnv, key), "key_is_ca_of_this_installation")
		}
	})

	t.Run("new_ops_key_not_a_stored_generation_refused", func(t *testing.T) {
		e := newGenEnv(t)
		g := newOpsGen(t, e)
		before := written(t, e)
		err := installRot(e, e.be, opsDocs(t, e, g), nil)
		refusedOpsInstall(t, e, before, err, ErrOpsKeyNotNewer, genRow(t, e, keystore.RoleOps, 1), "ops_key_not_newer", fingerprintOfWire(g.PublicKey))
	})
	t.Run("new_ops_key_earlier_generation_refused", func(t *testing.T) {
		// Generation 3 is installed, skipping the stored generation 2.
		e := newGenEnv(t)
		g2 := logGeneration(t, e, keystore.RoleOps, true)
		g3 := logGeneration(t, e, keystore.RoleOps, true)
		installOps(t, e, e.be, g3)
		before := written(t, e)
		err := installRot(e, e.be, opsDocs(t, e, g2), nil)
		refusedOpsInstall(t, e, before, err, ErrOpsKeyNotNewer, g3, "ops_key_not_newer", "generation 2", "generation 3")
	})
	t.Run("return_to_generation_1_refused", func(t *testing.T) {
		e := newGenEnv(t)
		g2 := logGeneration(t, e, keystore.RoleOps, true)
		installOps(t, e, e.be, g2)
		before := written(t, e)
		err := installRot(e, e.be, opsDocs(t, e, genRow(t, e, keystore.RoleOps, 1)), nil)
		refusedOpsInstall(t, e, before, err, ErrOpsKeyNotNewer, g2, "ops_key_not_newer", "generation 1", "generation 2")
	})
	t.Run("new_ops_key_alg_or_custody_differs_refused", func(t *testing.T) {
		t.Run("custody", func(t *testing.T) {
			e := newGenEnv(t)
			g := logGeneration(t, e, keystore.RoleOps, true)
			named := g
			named.Custody = string(keystore.CustodyAgent)
			before := written(t, e)
			err := installRot(e, e.be, opsDocs(t, e, named), nil)
			refusedOpsInstall(t, e, before, err, ErrOpsKeyNotNewer, genRow(t, e, keystore.RoleOps, 1), "ops_key_not_newer", "custody")
		})
		t.Run("alg", func(t *testing.T) {
			// The stored row and its entry record another algorithm than
			// the key's, which the bundle names.
			e := newGenEnv(t)
			g := newOpsGen(t, e)
			g.Alg = ssh.KeyAlgoECDSA256
			opsGenEntry(t, e, e.fx.Roles[keystore.RoleLog], g, g)
			named := g
			named.Alg = ssh.KeyAlgoED25519
			before := written(t, e)
			err := installRot(e, e.be, opsDocs(t, e, named), nil)
			refusedOpsInstall(t, e, before, err, ErrOpsKeyNotNewer, genRow(t, e, keystore.RoleOps, 1), "ops_key_not_newer", "algorithm")
		})
	})
	t.Run("new_ops_key_unopenable_refused", func(t *testing.T) {
		e := newGenEnv(t)
		g := logGeneration(t, e, keystore.RoleOps, false)
		before := written(t, e)
		err := installRot(e, e.be, opsDocs(t, e, g), nil)
		refusedOpsInstall(t, e, before, err, ErrRotatedKeyUnavailable, genRow(t, e, keystore.RoleOps, 1), "rotated_key_unavailable", "the new ops key", "generation 2", fingerprintOfWire(g.PublicKey))
	})
	// faulty installs the change to a new ops generation whose key the
	// backend opens through wrap, and requires rotated_key_unavailable.
	faulty := func(t *testing.T, wrap func(keystore.CAKey) keystore.CAKey) {
		t.Helper()
		e := newGenEnv(t)
		g := logGeneration(t, e, keystore.RoleOps, true)
		fb := &faultyBackend{genBackend: e.be, fp: fingerprintOfWire(g.PublicKey), wrap: wrap}
		before := written(t, e)
		err := installRot(e, fb, opsDocs(t, e, g), nil)
		refusedOpsInstall(t, e, before, err, ErrRotatedKeyUnavailable, genRow(t, e, keystore.RoleOps, 1), "rotated_key_unavailable", "the new ops key", fingerprintOfWire(g.PublicKey))
	}
	t.Run("new_ops_key_signature_fails_refused", func(t *testing.T) {
		other := newEd25519(t)
		t.Run("signs_with_another_key", func(t *testing.T) {
			faulty(t, func(k keystore.CAKey) keystore.CAKey { return &faultyKey{CAKey: k, sign: other.Sign} })
		})
		t.Run("signs_other_data", func(t *testing.T) {
			faulty(t, func(k keystore.CAKey) keystore.CAKey {
				return &faultyKey{CAKey: k, sign: func(r io.Reader, data []byte) (*ssh.Signature, error) {
					return k.Sign(r, append(slices.Clone(data), 0))
				}}
			})
		})
		t.Run("reports_another_key_after_open", func(t *testing.T) {
			faulty(t, func(k keystore.CAKey) keystore.CAKey {
				return &faultyKey{CAKey: k, sign: other.Sign, after: other.PublicKey()}
			})
		})
	})
	t.Run("new_ops_key_sign_error_refused", func(t *testing.T) {
		faulty(t, func(k keystore.CAKey) keystore.CAKey {
			return &faultyKey{CAKey: k, sign: func(io.Reader, []byte) (*ssh.Signature, error) { return nil, errors.New("the device refused to sign") }}
		})
	})
}
