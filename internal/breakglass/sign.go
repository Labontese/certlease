package breakglass

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/Labontese/certlease/internal/cert"
	"github.com/Labontese/certlease/internal/trust"
)

// DefaultTTL is a break-glass certificate's validity when none is asked
// for: the longest the break-glass profile allows (03-14).
const DefaultTTL = cert.BreakglassMaxTTL

// The refusals of a break-glass signing (03-14). Each message starts with
// its code.
var (
	ErrNoBreakglass     = errors.New("no_breakglass_key: the bundle names no break-glass key")
	ErrKeyMismatch      = errors.New("breakglass_key_mismatch: the signing key is not the bundle's break-glass key")
	ErrCustodyMismatch  = errors.New("breakglass_custody_mismatch: a software key cannot sign for a break-glass key the bundle says is held in hardware")
	ErrTTLTooLong       = fmt.Errorf("breakglass_ttl_too_long: a break-glass certificate is valid for at most %s", cert.BreakglassMaxTTL)
	ErrSubjectBundleKey = errors.New("breakglass_subject_key_in_bundle: the subject key is a key of the bundle")
)

// Request is a break-glass certificate to sign: for Subject, a key of the
// operator named Operator, valid for TTL from Now, under the bundle in
// force, whose break-glass key must sign it.
type Request struct {
	Bundle   *trust.Bundle
	Subject  ssh.PublicKey
	Operator string
	TTL      time.Duration
	Now      time.Time
}

// Sign signs req with the software break-glass key k. The bundle's
// break-glass key must be k's and its custody software.
func (k *Key) Sign(rnd io.Reader, req Request) (*ssh.Certificate, error) {
	if k.signer == nil {
		return nil, errKeyClosed
	}
	return sign(rnd, k.signer, true, req)
}

// SignWithAgent signs req with s, the bundle's break-glass key held in
// ssh-agent: a PIV, PKCS#11 or FIDO key, or a software key in the agent.
// Whether the agent's key is hardware the tool cannot tell (as for roots).
func SignWithAgent(rnd io.Reader, s ssh.Signer, req Request) (*ssh.Certificate, error) {
	if s == nil {
		return nil, errors.New("breakglass: no signer")
	}
	return sign(rnd, s, false, req)
}

// sign checks req against the bundle and signs it through cert.Build
// under the break-glass profile with a random non-zero serial. software
// says that ca is a key the tool decrypted itself.
func sign(rnd io.Reader, ca ssh.Signer, software bool, req Request) (*ssh.Certificate, error) {
	if rnd == nil || req.Bundle == nil || req.Subject == nil {
		return nil, errors.New("breakglass: a signing needs a random source, the bundle and the subject key")
	}
	b := req.Bundle
	if b.Breakglass == nil {
		return nil, fmt.Errorf("%w (bundle v%d)", ErrNoBreakglass, b.Version)
	}
	bg, err := trust.ParseKey(b.Breakglass.Key)
	if err != nil {
		return nil, fmt.Errorf("breakglass: the bundle's break-glass key: %w", err)
	}
	// The exact key: sshd matches the certificate's CA key blob against
	// the break-glass CA list, so a key that signs as it is not enough.
	if caPub := ca.PublicKey(); !bytes.Equal(caPub.Marshal(), bg.Marshal()) {
		return nil, fmt.Errorf("%w: it is %s, the break-glass key of bundle v%d is %s", ErrKeyMismatch,
			ssh.FingerprintSHA256(caPub), b.Version, ssh.FingerprintSHA256(bg))
	}
	if software && b.Breakglass.Custody != "software" {
		return nil, fmt.Errorf("%w: bundle v%d declares custody=%s for %s", ErrCustodyMismatch, b.Version, b.Breakglass.Custody, ssh.FingerprintSHA256(bg))
	}
	if req.TTL <= 0 || req.TTL%time.Second != 0 {
		return nil, fmt.Errorf("breakglass: the validity %s must be a positive whole number of seconds", req.TTL)
	}
	if req.TTL > cert.BreakglassMaxTTL {
		return nil, fmt.Errorf("%w, not %s", ErrTTLTooLong, req.TTL)
	}
	if err := checkSubject(b, req.Subject); err != nil {
		return nil, err
	}
	now := req.Now.Unix()
	if now <= 0 {
		return nil, fmt.Errorf("breakglass: issuance time %s out of range", req.Now)
	}
	serial, err := randomSerial(rnd)
	if err != nil {
		return nil, err
	}
	id := cert.BreakglassKeyID{Operator: req.Operator, At: uint64(now), Serial: serial} //nolint:gosec // G115: now > 0, checked above
	if _, err := cert.ParseBreakglassKeyID(id.String()); err != nil {
		return nil, fmt.Errorf("breakglass: operator %q: %w", req.Operator, err)
	}
	c, err := cert.Build(cert.Request{
		Profile:         cert.BreakglassProfile(),
		Subject:         req.Subject,
		Principals:      []string{cert.BreakglassPrincipal},
		Now:             time.Unix(now, 0),
		ValidFor:        req.TTL,
		BreakglassKeyID: id,
		Serial:          serial,
	}, ca, rnd)
	if err != nil {
		return nil, fmt.Errorf("breakglass: %w", err)
	}
	return c, nil
}

// checkSubject refuses a subject key that is, or signs as, a key of the
// bundle: a root, a CA key of any state, the ops or log key, or the
// break-glass key (trust.SigningIdentity, as every key rule of the
// installation compares keys).
func checkSubject(b *trust.Bundle, subject ssh.PublicKey) error {
	type named struct{ role, key string }
	keys := []named{{"ops", b.OpsKey.Key}, {"log", b.Log.Key}, {"break-glass", b.Breakglass.Key}}
	for _, r := range b.Root.Keys {
		keys = append(keys, named{"root", r.Key})
	}
	for _, ca := range b.CAs {
		keys = append(keys, named{fmt.Sprintf("%s CA generation %d", ca.Role, ca.Generation), ca.Key})
	}
	id := trust.SigningIdentity(subject)
	for _, k := range keys {
		pub, err := trust.ParseKey(k.key)
		if err != nil {
			return fmt.Errorf("breakglass: the bundle's %s key: %w", k.role, err)
		}
		if trust.SigningIdentity(pub) == id {
			return fmt.Errorf("%w: it is the %s key %s of bundle v%d", ErrSubjectBundleKey, k.role, ssh.FingerprintSHA256(pub), b.Version)
		}
	}
	return nil
}

// randomSerial draws a uniformly random non-zero serial from rnd.
func randomSerial(rnd io.Reader) (uint64, error) {
	var buf [8]byte
	for range 64 {
		if _, err := io.ReadFull(rnd, buf[:]); err != nil {
			return 0, fmt.Errorf("breakglass: draw a serial: %w", err)
		}
		if s := binary.BigEndian.Uint64(buf[:]); s != 0 {
			return s, nil
		}
	}
	return 0, errors.New("breakglass: the random source gave only zero serials")
}
