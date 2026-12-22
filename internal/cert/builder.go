// Package cert builds and signs OpenSSH certificates. Build is the only place
// in the module that calls SignCert (enforced by signcert_guard_test.go and a
// forbidigo rule). The package is a leaf: it imports no other internal
// package.
package cert

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

// backdate is how far ValidAfter lies before the issuance time, to absorb
// clock skew between the signer and the hosts.
const backdate = 5 * time.Minute

// Profile is the per-CA certificate profile.
type Profile struct {
	CertType               uint32
	MaxTTL                 time.Duration
	DefaultExtensions      map[string]string
	AllowedExtensions      []string
	AllowedCriticalOptions []string
	// ReservedPrincipals allows principals with ReservedPrincipalPrefix
	// (03-10). Only certprofile.ProbeProfile sets it
	// (TestReservedPrincipalsGuard), so Build signs the prefix, and
	// CheckIssued passes it, for probe certificates alone.
	ReservedPrincipals bool
	// breakglass marks the break-glass profile (03-14). Only
	// BreakglassProfile sets it, and only internal/breakglass calls that
	// (TestBreakglassProfileGuard).
	breakglass bool
}

// The break-glass certificate's fixed principal and longest lifetime
// (03-14).
const (
	BreakglassPrincipal = "breakglass"
	BreakglassMaxTTL    = time.Hour
)

// BreakglassProfile returns the break-glass profile (03-14): a user
// certificate for principal BreakglassPrincipal, permit-pty only, no
// critical options, valid until at most BreakglassMaxTTL after issuance
// (the window starts 5 min earlier, as Build backdates every
// certificate), with a kbg1 key ID (Request.BreakglassKeyID). It is the
// only profile Build and CheckIssued accept principal
// BreakglassPrincipal under, and the only one Build signs with an
// sk-ed25519 or sk-ecdsa256 CA key under (checkCAKeyFor, Bsk).
func BreakglassProfile() Profile {
	return Profile{
		CertType:          ssh.UserCert,
		MaxTTL:            BreakglassMaxTTL,
		DefaultExtensions: map[string]string{"permit-pty": ""},
		breakglass:        true,
	}
}

// The names reserved for probe certificates (03-10, Q4): the principal
// prefix of the probe account's principal certlease-probe:<host>, which
// Build and CheckIssued refuse unless the profile sets
// ReservedPrincipals, and the probe account's name, which the signer
// refuses as a host-group account at directory install.
const (
	ReservedPrincipalPrefix = "certlease-probe:"
	ReservedAccountName     = "certlease-probe"
)

// ErrReservedPrincipal is a principal with ReservedPrincipalPrefix under a
// profile that does not allow it. It is an ErrPrincipal, so the signer
// refuses it as bad_principal.
var ErrReservedPrincipal = fmt.Errorf("%w: the principal prefix %s is reserved for probe certificates", ErrPrincipal, ReservedPrincipalPrefix)

// ErrBreakglassPrincipal is the principal BreakglassPrincipal under a
// profile other than BreakglassProfile (03-14). It is an ErrPrincipal, so
// the signer refuses it as bad_principal.
var ErrBreakglassPrincipal = fmt.Errorf("%w: the principal %s is reserved for break-glass certificates", ErrPrincipal, BreakglassPrincipal)

// checkReserved refuses a principal with ReservedPrincipalPrefix unless p
// sets ReservedPrincipals, and the principal BreakglassPrincipal unless p
// is BreakglassProfile (03-14). Build and CheckIssued both call it, so
// they stay in step.
func checkReserved(principals []string, p Profile) error {
	for i, name := range principals {
		if !p.ReservedPrincipals && strings.HasPrefix(name, ReservedPrincipalPrefix) {
			return fmt.Errorf("%w (principal %d)", ErrReservedPrincipal, i)
		}
		if !p.breakglass && name == BreakglassPrincipal {
			return fmt.Errorf("%w (principal %d)", ErrBreakglassPrincipal, i)
		}
	}
	return nil
}

// DefaultUserProfile is the user CA profile: at most 12 hours, permit-pty
// and nothing else (CA-05). Forwarding, X11 and user-rc are therefore off.
func DefaultUserProfile() Profile {
	return Profile{
		CertType:          ssh.UserCert,
		MaxTTL:            12 * time.Hour,
		DefaultExtensions: map[string]string{"permit-pty": ""},
	}
}

// Request is everything Build needs. Every field must be set explicitly;
// zero values are refused. The key ID is KeyID, or BreakglassKeyID under
// BreakglassProfile (03-14); the other one stays zero.
type Request struct {
	Profile    Profile
	Subject    ssh.PublicKey
	Principals []string
	Now        time.Time
	ValidFor   time.Duration
	KeyID      KeyID
	// BreakglassKeyID is the kbg1 key ID of a break-glass certificate
	// (03-14), set instead of KeyID and only under BreakglassProfile.
	BreakglassKeyID BreakglassKeyID
	Serial          uint64
	ExtraExtensions map[string]string
	CriticalOptions map[string]string
}

// Build validates req, signs the certificate with ca, then re-parses the
// marshalled certificate and verifies its signature with the CA public key
// before returning it. It is the only SignCert call site in the module.
func Build(req Request, ca ssh.Signer, rnd io.Reader) (*ssh.Certificate, error) {
	if ca == nil || rnd == nil {
		return nil, errors.New("cert: Build needs a CA signer and a random source")
	}
	caPub := ca.PublicKey()
	if err := checkCAKeyFor(caPub, req.Profile); err != nil {
		return nil, err
	}
	if err := CheckSubjectKey(req.Subject, caPub); err != nil {
		return nil, err
	}
	if err := ValidatePrincipals(req.Principals); err != nil {
		return nil, err
	}
	if err := checkReserved(req.Principals, req.Profile); err != nil {
		return nil, err
	}
	if req.Serial == 0 {
		return nil, fmt.Errorf("%w: serial 0", ErrSerial)
	}
	keyID, err := req.keyID()
	if err != nil {
		return nil, err
	}

	p := req.Profile
	switch p.CertType {
	case ssh.UserCert, ssh.HostCert:
	default:
		return nil, fmt.Errorf("%w: unknown certificate type", ErrProfile)
	}
	if p.MaxTTL <= 0 {
		return nil, fmt.Errorf("%w: no maximum TTL", ErrProfile)
	}
	if req.ValidFor <= 0 || req.ValidFor > p.MaxTTL {
		return nil, fmt.Errorf("%w: validity must be above 0 and at most %s", ErrValidity, p.MaxTTL)
	}
	if req.Now.IsZero() {
		return nil, fmt.Errorf("%w: no issuance time", ErrValidity)
	}
	after := req.Now.Add(-backdate).Unix()
	before := req.Now.Add(req.ValidFor).Unix()
	if after <= 0 || before <= after {
		return nil, fmt.Errorf("%w: issuance time out of range", ErrValidity)
	}

	extensions, err := buildExtensions(p, req.ExtraExtensions)
	if err != nil {
		return nil, err
	}
	critical := map[string]string{}
	for k, v := range req.CriticalOptions {
		if !slices.Contains(p.AllowedCriticalOptions, k) {
			return nil, fmt.Errorf("%w: critical option %q", ErrExtension, k)
		}
		critical[k] = v
	}
	if p.breakglass {
		if err := checkBreakglass(&req, extensions, critical); err != nil {
			return nil, err
		}
	}

	c := &ssh.Certificate{
		Key:             req.Subject,
		Serial:          req.Serial,
		CertType:        p.CertType,
		KeyId:           keyID,
		ValidPrincipals: slices.Clone(req.Principals),
		ValidAfter:      uint64(after),  //nolint:gosec // G115: after > 0, checked above
		ValidBefore:     uint64(before), //nolint:gosec // G115: before > after > 0, checked above
		Permissions: ssh.Permissions{
			CriticalOptions: critical,
			Extensions:      extensions,
		},
	}
	if err := c.SignCert(rnd, ca); err != nil {
		return nil, fmt.Errorf("cert: sign: %w", err)
	}
	if err := verifySigned(c, caPub); err != nil {
		return nil, err
	}
	return c, nil
}

// keyID returns the key ID Build writes, chosen by the key ID the request
// carries (03-14): a kbg1 key ID only under BreakglassProfile, a kr1, kr2
// or kr3 key ID only under any other profile, and never both. Either is
// parsed back and compared, and its serial must be the certificate's.
func (req *Request) keyID() (string, error) {
	if req.BreakglassKeyID != (BreakglassKeyID{}) {
		if !req.Profile.breakglass {
			return "", fmt.Errorf("%w: a kbg1 key ID is signed only under the break-glass profile", ErrKeyID)
		}
		if !req.KeyID.Equal(KeyID{}) {
			return "", fmt.Errorf("%w: the request carries both a kr and a kbg1 key ID", ErrKeyID)
		}
		return req.breakglassKeyID()
	}
	if req.Profile.breakglass {
		return "", fmt.Errorf("%w: the break-glass profile signs only kbg1 key IDs", ErrKeyID)
	}
	if req.KeyID.Serial != req.Serial {
		return "", fmt.Errorf("%w: key ID serial differs from the certificate serial", ErrSerial)
	}
	keyID := req.KeyID.String()
	parsed, err := ParseKeyID(keyID)
	if err != nil {
		return "", err
	}
	if !parsed.Equal(req.KeyID) {
		return "", fmt.Errorf("%w: key ID does not round-trip", ErrKeyID)
	}
	return keyID, nil
}

// breakglassKeyID checks and formats the request's kbg1 key ID (03-14):
// its serial is the certificate's, its issuance time the request's Now in
// Unix seconds, and it round-trips through ParseBreakglassKeyID.
func (req *Request) breakglassKeyID() (string, error) {
	k := req.BreakglassKeyID
	if k.Serial != req.Serial {
		return "", fmt.Errorf("%w: key ID serial differs from the certificate serial", ErrSerial)
	}
	now := req.Now.Unix()
	if now <= 0 || k.At != uint64(now) { //nolint:gosec // G115: now > 0, checked first
		return "", fmt.Errorf("%w: the kbg1 issuance time %d is not the request's %d", ErrKeyID, k.At, now)
	}
	keyID := k.String()
	parsed, err := ParseBreakglassKeyID(keyID)
	if err != nil {
		return "", err
	}
	if parsed != k {
		return "", fmt.Errorf("%w: key ID does not round-trip", ErrKeyID)
	}
	return keyID, nil
}

// checkBreakglass holds a certificate under the break-glass profile to the
// profile's fixed terms (03-14), whatever a copy of the profile changed: a
// user certificate for principal BreakglassPrincipal alone, valid for at
// most BreakglassMaxTTL, carrying the extension permit-pty and nothing
// else, and no critical option.
func checkBreakglass(req *Request, extensions, critical map[string]string) error {
	if req.Profile.CertType != ssh.UserCert {
		return fmt.Errorf("%w: a break-glass certificate is a user certificate", ErrProfile)
	}
	if len(req.Principals) != 1 || req.Principals[0] != BreakglassPrincipal {
		return fmt.Errorf("%w: a break-glass certificate names principal %s and no other", ErrPrincipal, BreakglassPrincipal)
	}
	if req.ValidFor > BreakglassMaxTTL {
		return fmt.Errorf("%w: a break-glass certificate is valid for at most %s", ErrValidity, BreakglassMaxTTL)
	}
	if pty, ok := extensions["permit-pty"]; len(extensions) != 1 || !ok || pty != "" {
		return fmt.Errorf("%w: a break-glass certificate carries the extension permit-pty and no other", ErrExtension)
	}
	if len(critical) != 0 {
		return fmt.Errorf("%w: a break-glass certificate carries no critical option", ErrExtension)
	}
	return nil
}

// buildExtensions returns the profile defaults plus the allowed extras. Host
// certificates carry no extensions at all.
func buildExtensions(p Profile, extra map[string]string) (map[string]string, error) {
	if p.CertType == ssh.HostCert {
		if len(p.DefaultExtensions) != 0 || len(extra) != 0 {
			return nil, fmt.Errorf("%w: host certificates carry no extensions", ErrExtension)
		}
		return map[string]string{}, nil
	}
	ext := maps.Clone(p.DefaultExtensions)
	if ext == nil {
		ext = map[string]string{}
	}
	for k, v := range extra {
		if !slices.Contains(p.AllowedExtensions, k) {
			return nil, fmt.Errorf("%w: extension %q", ErrExtension, k)
		}
		ext[k] = v
	}
	return ext, nil
}

// CheckIssued re-checks a signed certificate against the profile p it was
// issued under, with Build's rules as far as the certificate shows them:
// p's certificate type, a subject key Build accepts for this CA key,
// valid principals, a non-zero serial, a validity of at most p.MaxTTL
// (Build backdates ValidAfter by five minutes, so the certificate spans
// up to MaxTTL plus those five minutes), a validity that starts where
// Build puts it for an issuance time between issuedFrom and issuedTo
// (ValidAfter is that time minus the backdate, in whole seconds), no
// extension other than p's default and allowed ones (none on a host
// certificate), and no critical option p does not allow. It does not
// check that the default extensions are present: a certificate without
// them grants less, not more. The audit log verifier uses it on every
// logged certificate, with the bounds the log records for its issuance.
func CheckIssued(c *ssh.Certificate, p Profile, issuedFrom, issuedTo time.Time) error {
	if c == nil || c.SignatureKey == nil {
		return errors.New("cert: no certificate or no CA key")
	}
	switch p.CertType {
	case ssh.UserCert, ssh.HostCert:
	default:
		return fmt.Errorf("%w: unknown certificate type", ErrProfile)
	}
	if p.MaxTTL <= 0 {
		return fmt.Errorf("%w: no maximum TTL", ErrProfile)
	}
	if c.CertType != p.CertType {
		return fmt.Errorf("%w: certificate type %d, the profile issues type %d", ErrProfile, c.CertType, p.CertType)
	}
	if err := CheckSubjectKey(c.Key, c.SignatureKey); err != nil {
		return err
	}
	if err := ValidatePrincipals(c.ValidPrincipals); err != nil {
		return err
	}
	if err := checkReserved(c.ValidPrincipals, p); err != nil {
		return err
	}
	if c.Serial == 0 {
		return fmt.Errorf("%w: serial 0", ErrSerial)
	}
	backdateSecs := uint64(backdate / time.Second)
	maxSecs := uint64(p.MaxTTL / time.Second) //nolint:gosec // G115: MaxTTL > 0, checked above
	if c.ValidAfter == 0 || c.ValidBefore <= c.ValidAfter {
		return fmt.Errorf("%w: valid after %d, before %d", ErrValidity, c.ValidAfter, c.ValidBefore)
	}
	if span := c.ValidBefore - c.ValidAfter; span <= backdateSecs || span-backdateSecs > maxSecs {
		return fmt.Errorf("%w: the certificate spans %d s; the profile allows more than the %d s backdate and at most %d s beyond it",
			ErrValidity, span, backdateSecs, maxSecs)
	}
	if err := checkValidAfter(c.ValidAfter, issuedFrom, issuedTo); err != nil {
		return err
	}
	for k := range c.Extensions {
		if p.CertType == ssh.HostCert {
			return fmt.Errorf("%w: host certificates carry no extensions, this one has %q", ErrExtension, k)
		}
		if _, isDefault := p.DefaultExtensions[k]; !isDefault && !slices.Contains(p.AllowedExtensions, k) {
			return fmt.Errorf("%w: extension %q", ErrExtension, k)
		}
	}
	for k := range c.CriticalOptions {
		if !slices.Contains(p.AllowedCriticalOptions, k) {
			return fmt.Errorf("%w: critical option %q", ErrExtension, k)
		}
	}
	return nil
}

// checkValidAfter requires validAfter to be what Build sets for an
// issuance time between from and to: that time minus the backdate, in
// whole seconds (time.Unix rounds down, as in Build).
func checkValidAfter(validAfter uint64, from, to time.Time) error {
	if from.IsZero() || to.IsZero() || to.Before(from) {
		return fmt.Errorf("%w: no issuance time range (from %s to %s)", ErrValidity, from, to)
	}
	lo, hi := from.Add(-backdate).Unix(), to.Add(-backdate).Unix()
	if lo <= 0 {
		return fmt.Errorf("%w: issuance time %s out of range", ErrValidity, from)
	}
	if validAfter < uint64(lo) || validAfter > uint64(hi) { //nolint:gosec // G115: hi >= lo > 0, checked above
		return fmt.Errorf("%w: valid after %d, but an issuance between %d and %d gives a value from %d to %d (backdate %s)",
			ErrValidity, validAfter, from.Unix(), to.Unix(), lo, hi, backdate)
	}
	return nil
}

// verifySigned re-parses the marshalled certificate and checks that it is
// byte-identical, names the CA key, and carries a valid signature by it.
func verifySigned(c *ssh.Certificate, caPub ssh.PublicKey) error {
	wire := c.Marshal()
	pk, err := ssh.ParsePublicKey(wire)
	if err != nil {
		return fmt.Errorf("cert: re-parse signed certificate: %w", err)
	}
	parsed, ok := pk.(*ssh.Certificate)
	if !ok {
		return errors.New("cert: signed blob is not a certificate")
	}
	if !bytes.Equal(parsed.Marshal(), wire) {
		return errors.New("cert: signed certificate does not round-trip")
	}
	if parsed.SignatureKey == nil || !bytes.Equal(parsed.SignatureKey.Marshal(), caPub.Marshal()) {
		return errors.New("cert: signed certificate names another CA key")
	}
	if parsed.Signature == nil {
		return errors.New("cert: signed certificate has no signature")
	}
	if err := caPub.Verify(bytesForSigning(parsed), parsed.Signature); err != nil {
		return fmt.Errorf("cert: signature does not verify: %w", err)
	}
	return nil
}

// bytesForSigning mirrors x/crypto's unexported helper: the marshalled
// certificate without its trailing signature field.
func bytesForSigning(c *ssh.Certificate) []byte {
	c2 := *c
	c2.Signature = nil
	out := c2.Marshal()
	return out[:len(out)-4]
}
