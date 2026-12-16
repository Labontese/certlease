//go:build linux

package signer

import (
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
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/Labontese/certlease/internal/keystore"
	"github.com/Labontese/certlease/internal/krl"
	"github.com/Labontese/certlease/internal/signerdb"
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

	t.Run("unchanged_ops_key_after_ca_install_publishes_nothing", func(t *testing.T) {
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
		if string(got.KRL) != string(old.KRL) || string(got.Sig) != string(old.Sig) {
			t.Fatal("the signer serves another KRL than the young one under the unchanged ops key")
		}
		if n := o.krlPublishes(); n != before {
			t.Fatalf("%d krl_publish entries after a start with a young KRL under the ops key in force, want %d", n, before)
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
