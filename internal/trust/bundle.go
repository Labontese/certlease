// Package trust defines certlease's root-signed trust anchor: the trust
// bundle (root set, CA keys, ops and log keys, policy hash) and the policy
// (admin keys, quorum, CA profiles), both canonical JSON with detached
// SSHSIG signatures by the root keys, and their verification against
// operator-pinned root fingerprints (KEY-07, D-01, D-09, D-13).
//
// Trust anchors never come from the document being verified: a genesis
// bundle is checked against the fingerprints the operator pins, and a
// successor against the previously accepted bundle (TUF rule).
package trust

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

// NamespaceBundle is the SSHSIG namespace of root signatures over a trust
// bundle. A signature under one namespace never verifies under another
// (NamespacePolicy is in policy.go).
const NamespaceBundle = "certlease/trust-bundle/v1"

// GenesisPrev is the prev hash of a version 1 bundle or policy.
const GenesisPrev = "0000000000000000000000000000000000000000000000000000000000000000"

// LogOriginPrefix starts every certlease log origin (same rule as
// internal/tlog.Origin; the two are cross-checked by the signer in 01-07).
const LogOriginPrefix = "certlease/log/"

// CA roles, in the fixed order the bundle lists them.
const (
	RoleUser    = "user"
	RoleHost    = "host"
	RoleMachine = "machine"
)

var caRoles = []string{RoleUser, RoleHost, RoleMachine}

// Validation errors. Each refusal class has its own error so tests and
// operators can tell them apart.
var (
	ErrInvalid      = errors.New("trust: invalid document")
	ErrKeyIsRoot    = errors.New("trust: a CA, ops, log, break-glass or policy admin key equals a root key")
	ErrDuplicateKey = errors.New("trust: the same key appears twice")
	ErrAlgorithm    = errors.New("trust: algorithm not allowed or not the key's type")
	ErrCustody      = errors.New("trust: custody value not allowed")
	ErrCARole       = errors.New("trust: CA roles missing or out of order")
	ErrActiveCA     = errors.New("trust: a CA role must have exactly one active key")
	ErrLogOrigin    = errors.New("trust: log origin does not match the log key")
)

// Bundle is the root-signed trust bundle.
type Bundle struct {
	Version      uint64    `json:"version"`
	Prev         string    `json:"prev"`
	IssuedAt     string    `json:"issued_at"`
	Root         RootSet   `json:"root"`
	CAs          []CAEntry `json:"cas"`
	OpsKey       KeyEntry  `json:"ops_key"`
	Log          LogEntry  `json:"log"`
	PolicySHA256 string    `json:"policy_sha256"`
	// InstallationID binds the bundle, and every directory and KRL manifest
	// that repeats it, to one deployment (D-04, Phase 3): 32 lowercase hex
	// digits (128 random bits) chosen by root sign at genesis, or added
	// once by a successor of a bundle without one, and then carried
	// unchanged by every successor. It is the last field with omitempty,
	// so every Phase 1 and 2 bundle keeps its exact bytes and
	// "installation_id":"" is refused as non-canonical.
	InstallationID string `json:"installation_id,omitempty"`
	// Breakglass is the offline break-glass CA key (D-13, BREAK-01, 03-14):
	// the one key every host agent trusts for its emergency account alone.
	// Only the root set grants it; the bundle names no account (each agent
	// takes the account from its own flag). It is the last field with
	// omitempty, so every earlier bundle keeps its exact bytes, and
	// "breakglass":{} and "breakglass":null are refused as non-canonical.
	Breakglass *KeyEntry `json:"breakglass,omitempty"`
}

// RootSet is the set of root keys and how many of them must sign.
type RootSet struct {
	Keys      []RootKey `json:"keys"`
	Threshold uint32    `json:"threshold"`
}

// RootKey is one root public key and where its private half lives.
type RootKey struct {
	Key     string `json:"key"`
	Custody string `json:"custody"`
}

// CAEntry is one CA key generation for a role.
type CAEntry struct {
	Role       string `json:"role"`
	Key        string `json:"key"`
	Alg        string `json:"alg"`
	Custody    string `json:"custody"`
	State      string `json:"state"`
	Generation uint32 `json:"generation"`
	// TrustedUntil is the end of a draining entry's trust, a time in
	// TimeFormat (03-12c): the one entry field that a state may leave
	// empty. It is the last field with omitempty, so every entry that is
	// not draining keeps its exact bytes.
	TrustedUntil string `json:"trusted_until,omitempty"`
}

// KeyEntry is a non-CA online key (the ops key, the KRL authority used from
// Phase 3).
type KeyEntry struct {
	Key     string `json:"key"`
	Alg     string `json:"alg"`
	Custody string `json:"custody"`
}

// LogEntry is the audit-log checkpoint key and its log origin.
type LogEntry struct {
	Key     string `json:"key"`
	Alg     string `json:"alg"`
	Custody string `json:"custody"`
	Origin  string `json:"origin"`
}

// Allowed values (D-09, D-11).
var (
	onlineAlgs    = set(ssh.KeyAlgoED25519, ssh.KeyAlgoECDSA256)
	rootKeyTypes  = set(ssh.KeyAlgoED25519, ssh.KeyAlgoSKED25519, ssh.KeyAlgoECDSA256, ssh.KeyAlgoSKECDSA256)
	rootCustody   = set("software", "fido", "piv", "pkcs11")
	onlineCustody = set("agent", "pkcs11-agent", "tpm", "vtpm", "piv", "software")
	caStates      = set("active", "next", "draining", "retired")
)

func set(vs ...string) map[string]bool {
	m := make(map[string]bool, len(vs))
	for _, v := range vs {
		m[v] = true
	}
	return m
}

// ParseBundle decodes a canonical bundle and validates it.
func ParseBundle(data []byte) (*Bundle, error) {
	var b Bundle
	if err := DecodeStrict(data, &b); err != nil {
		return nil, err
	}
	if err := b.Validate(); err != nil {
		return nil, err
	}
	return &b, nil
}

// Canonical returns the canonical encoding of b (the bytes roots sign).
func (b *Bundle) Canonical() ([]byte, error) { return CanonicalJSON(b) }

// Validate checks every structural rule of a bundle. It does not check
// signatures, pins or the policy hash against a policy document.
//
// For CA entries (03-12c): a draining entry needs a trusted_until in
// TimeFormat and no other state may carry one; a role has at most one
// next entry and any number of draining ones; and a version 1 bundle has
// no draining entry, because a genesis has no earlier key to drain. Every
// parse of a first bundle runs this rule, the agent's first acceptance
// included, so no path can start from a draining genesis.
func (b *Bundle) Validate() error {
	if b.Version < 1 {
		return fmt.Errorf("%w: version must be >= 1", ErrInvalid)
	}
	if !isHash(b.Prev) {
		return fmt.Errorf("%w: prev must be 64 lowercase hex digits", ErrInvalid)
	}
	if b.Version == 1 && b.Prev != GenesisPrev {
		return fmt.Errorf("%w: a version 1 bundle must have an all-zero prev", ErrInvalid)
	}
	if err := checkTimestamp(b.IssuedAt); err != nil {
		return err
	}
	if !isHash(b.PolicySHA256) {
		return fmt.Errorf("%w: policy_sha256 must be 64 lowercase hex digits", ErrInvalid)
	}
	rootKeys, err := b.Root.validate()
	if err != nil {
		return err
	}
	seen := map[string]string{} // SigningIdentity -> where it was used
	for _, k := range rootKeys {
		seen[SigningIdentity(k)] = "root"
	}
	use := func(where string, pub ssh.PublicKey) error {
		if prior, ok := seen[SigningIdentity(pub)]; ok {
			if prior == "root" {
				return fmt.Errorf("%w: %s (%s)", ErrKeyIsRoot, where, ssh.FingerprintSHA256(pub))
			}
			return fmt.Errorf("%w: %s and %s (%s)", ErrDuplicateKey, prior, where, ssh.FingerprintSHA256(pub))
		}
		seen[SigningIdentity(pub)] = where
		return nil
	}

	if b.CAs == nil {
		return fmt.Errorf("%w: cas must be an array", ErrCARole)
	}
	roleIdx := -1
	var lastGen uint32
	active, next := map[string]int{}, map[string]int{}
	for i, ca := range b.CAs {
		where := fmt.Sprintf("cas[%d] (%s)", i, ca.Role)
		idx := indexOf(caRoles, ca.Role)
		if idx < 0 {
			return fmt.Errorf("%w: %s: unknown role %q", ErrCARole, where, ca.Role)
		}
		if idx < roleIdx || (idx == roleIdx && ca.Generation <= lastGen) {
			return fmt.Errorf("%w: %s: entries must be ordered user, host, machine, then by increasing generation", ErrCARole, where)
		}
		roleIdx, lastGen = idx, ca.Generation
		if ca.Generation < 1 {
			return fmt.Errorf("%w: %s: generation must be >= 1", ErrInvalid, where)
		}
		if !caStates[ca.State] {
			return fmt.Errorf("%w: %s: state %q (want active, next, draining or retired)", ErrInvalid, where, ca.State)
		}
		if err := checkTrustedUntil(where, b.Version, ca); err != nil {
			return err
		}
		switch ca.State {
		case "active":
			active[ca.Role]++
		case "next":
			if next[ca.Role]++; next[ca.Role] > 1 {
				return fmt.Errorf("%w: %s: role %s has more than one next entry", ErrInvalid, where, ca.Role)
			}
		}
		pub, err := checkOnlineKey(where, ca.Key, ca.Alg, ca.Custody)
		if err != nil {
			return err
		}
		if err := use(where, pub); err != nil {
			return err
		}
	}
	for _, role := range caRoles {
		if active[role] != 1 {
			if active[role] == 0 && !hasRole(b.CAs, role) {
				return fmt.Errorf("%w: no CA for role %s", ErrCARole, role)
			}
			return fmt.Errorf("%w: role %s has %d active keys", ErrActiveCA, role, active[role])
		}
	}

	ops, err := checkOnlineKey("ops_key", b.OpsKey.Key, b.OpsKey.Alg, b.OpsKey.Custody)
	if err != nil {
		return err
	}
	if err := use("ops_key", ops); err != nil {
		return err
	}
	logKey, err := checkOnlineKey("log", b.Log.Key, b.Log.Alg, b.Log.Custody)
	if err != nil {
		return err
	}
	if err := use("log", logKey); err != nil {
		return err
	}
	if b.Log.Origin != LogOrigin(logKey) {
		return fmt.Errorf("%w: %q, want %q", ErrLogOrigin, b.Log.Origin, LogOrigin(logKey))
	}
	if b.InstallationID != "" && !IsInstallationID(b.InstallationID) {
		return fmt.Errorf("%w: installation_id must be 32 lowercase hex digits", ErrInvalid)
	}
	if bg := b.Breakglass; bg != nil {
		pub, err := checkBreakglassKey(*bg)
		if err != nil {
			return err
		}
		// The break-glass key equals no root, CA, ops or log key (03-14).
		if err := use("breakglass", pub); err != nil {
			return err
		}
	}
	return nil
}

// breakglassKeyTypes are the key types a break-glass key may have (03-14):
// the CA key types cert.CheckCAKey accepts, and the two security-key types
// (Bsk, owner decision Q2), which only cert.Build's break-glass profile
// signs with. No other entry of the bundle takes a security-key type: CA,
// ops and log keys are online keys (onlineAlgs).
var breakglassKeyTypes = set(ssh.KeyAlgoED25519, ssh.KeyAlgoECDSA256, ssh.KeyAlgoSKED25519, ssh.KeyAlgoSKECDSA256)

// checkBreakglassKey checks the bundle's break-glass entry on its own
// (03-14): the key parses, is of a break-glass key type, alg names its type,
// and its custody follows the root rule (checkRootCustody: software, piv,
// pkcs11 or fido, and fido exactly for sk-* keys), since the key is held
// offline as a root is. A FIDO break-glass key is therefore an sk-* key
// with custody fido, and an sk-* key is never software, piv or pkcs11.
func checkBreakglassKey(e KeyEntry) (ssh.PublicKey, error) {
	pub, err := ParseKey(e.Key)
	if err != nil {
		return nil, fmt.Errorf("%w: breakglass: %w", ErrInvalid, err)
	}
	if !breakglassKeyTypes[pub.Type()] {
		return nil, fmt.Errorf("%w: breakglass: key type %s (want ssh-ed25519, ecdsa-sha2-nistp256, %s or %s)", ErrAlgorithm, pub.Type(), ssh.KeyAlgoSKED25519, ssh.KeyAlgoSKECDSA256)
	}
	if e.Alg != pub.Type() {
		return nil, fmt.Errorf("%w: breakglass: alg %q for a %s key", ErrAlgorithm, e.Alg, pub.Type())
	}
	if err := checkRootCustody(pub, e.Custody); err != nil {
		return nil, fmt.Errorf("breakglass: %w", err)
	}
	return pub, nil
}

// checkTrustedUntil applies the trusted_until rules of Validate to the
// entry ca of a bundle at version (03-12c).
func checkTrustedUntil(where string, version uint64, ca CAEntry) error {
	if ca.State != "draining" {
		if ca.TrustedUntil != "" {
			return fmt.Errorf("%w: %s: trusted_until on a %s entry (only a draining entry has one)", ErrInvalid, where, ca.State)
		}
		return nil
	}
	if ca.TrustedUntil == "" {
		return fmt.Errorf("%w: %s: a draining entry needs a trusted_until", ErrInvalid, where)
	}
	if checkTimestamp(ca.TrustedUntil) != nil {
		return fmt.Errorf("%w: %s: trusted_until: %q must be RFC 3339 UTC with whole seconds (%s)", ErrInvalid, where, ca.TrustedUntil, TimeFormat)
	}
	if version == 1 {
		return fmt.Errorf("%w: %s: a version 1 bundle has no draining entry", ErrInvalid, where)
	}
	return nil
}

// installationIDLen is the length of an installation ID in hex digits.
const installationIDLen = 32

// IsInstallationID reports whether s has the form of an installation ID:
// exactly 32 lowercase hex digits (^[0-9a-f]{32}$).
func IsInstallationID(s string) bool {
	if len(s) != installationIDLen {
		return false
	}
	for _, c := range s {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// NewInstallationID returns a fresh installation ID: 16 bytes from
// crypto/rand in lowercase hex.
func NewInstallationID() (string, error) {
	var b [installationIDLen / 2]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("trust: installation id: %w", err)
	}
	return hex.EncodeToString(b[:]), nil
}

// validate checks the root set and returns the parsed root keys.
func (r *RootSet) validate() ([]ssh.PublicKey, error) {
	if len(r.Keys) == 0 {
		return nil, fmt.Errorf("%w: the root set is empty", ErrInvalid)
	}
	if r.Threshold < 1 || int(r.Threshold) > len(r.Keys) {
		return nil, fmt.Errorf("%w: root threshold %d with %d root keys", ErrInvalid, r.Threshold, len(r.Keys))
	}
	keys := make([]ssh.PublicKey, 0, len(r.Keys))
	seen := map[string]bool{}
	for i, rk := range r.Keys {
		where := fmt.Sprintf("root.keys[%d]", i)
		pub, err := ParseKey(rk.Key)
		if err != nil {
			return nil, fmt.Errorf("%w: %s: %w", ErrInvalid, where, err)
		}
		if !rootKeyTypes[pub.Type()] {
			return nil, fmt.Errorf("%w: %s: root key type %s", ErrAlgorithm, where, pub.Type())
		}
		if err := checkRootCustody(pub, rk.Custody); err != nil {
			return nil, fmt.Errorf("%s: %w", where, err)
		}
		if seen[SigningIdentity(pub)] {
			return nil, fmt.Errorf("%w: %s repeats a root key", ErrDuplicateKey, where)
		}
		seen[SigningIdentity(pub)] = true
		keys = append(keys, pub)
	}
	return keys, nil
}

// checkRootCustody requires custody fido exactly for security-key (sk-*)
// root keys.
func checkRootCustody(pub ssh.PublicKey, custody string) error {
	if !rootCustody[custody] {
		return fmt.Errorf("%w: root custody %q (want software, fido, piv or pkcs11)", ErrCustody, custody)
	}
	isSK := strings.HasPrefix(pub.Type(), "sk-")
	if isSK != (custody == "fido") {
		return fmt.Errorf("%w: custody fido is for sk-* keys only, and sk-* keys are custody fido (%s, %s)", ErrCustody, pub.Type(), custody)
	}
	return nil
}

// checkOnlineKey checks a CA, ops or log key entry (D-09).
func checkOnlineKey(where, key, alg, custody string) (ssh.PublicKey, error) {
	pub, err := ParseKey(key)
	if err != nil {
		return nil, fmt.Errorf("%w: %s: %w", ErrInvalid, where, err)
	}
	if !onlineAlgs[alg] || alg != pub.Type() {
		return nil, fmt.Errorf("%w: %s: alg %q for a %s key (want ssh-ed25519 or ecdsa-sha2-nistp256, matching the key)", ErrAlgorithm, where, alg, pub.Type())
	}
	if !onlineCustody[custody] {
		return nil, fmt.Errorf("%w: %s: custody %q", ErrCustody, where, custody)
	}
	return pub, nil
}

// LogOrigin returns the log origin for a log key: "certlease/log/" plus the
// first 16 hex digits of the SHA-256 of the key's SSH wire encoding.
func LogOrigin(logKey ssh.PublicKey) string {
	sum := sha256.Sum256(logKey.Marshal())
	return LogOriginPrefix + hex.EncodeToString(sum[:8])
}

// FormatKey returns pub in authorized_keys format without a comment, the
// only key encoding the documents accept.
func FormatKey(pub ssh.PublicKey) string {
	return strings.TrimSuffix(string(ssh.MarshalAuthorizedKey(pub)), "\n")
}

// ParseKey parses a key in the exact form FormatKey writes: no options, no
// comment, no certificate.
func ParseKey(s string) (ssh.PublicKey, error) {
	pub, comment, options, rest, err := ssh.ParseAuthorizedKey([]byte(s))
	if err != nil {
		return nil, err
	}
	if comment != "" || len(options) != 0 || len(rest) != 0 {
		return nil, errors.New("key must be \"<type> <base64>\" without options or comment")
	}
	if _, ok := pub.(*ssh.Certificate); ok {
		return nil, errors.New("certificates are not allowed as keys")
	}
	if FormatKey(pub) != s {
		return nil, errors.New("key is not in canonical \"<type> <base64>\" form")
	}
	return pub, nil
}

// SigningIdentity returns the wire encoding of the key that signs as pub,
// the form in which every rule that keeps two keys of the installation
// apart, or matches a key against such a set, compares keys (03-14, Bsk):
// an sk-ssh-ed25519@openssh.com key is the plain ssh-ed25519 key over the
// same point, an sk-ecdsa-sha2-nistp256@openssh.com key the plain
// ecdsa-sha2-nistp256 key over the same point, whatever their application
// string, and every other key is its own wire encoding. A security-key
// signature is a plain Ed25519 or ECDSA signature over the application
// hash, the flags, the counter and the data hash, so whoever holds the
// plain private key makes valid signatures as the sk key, and the two
// must never pass for distinct keys: not as a break-glass key beside an
// online key, a root or an admin, nor as two roots counted toward a
// threshold. Only comparisons use it; what is stored, signed or written
// into a KRL stays the key's own encoding. A nil key is
// SigningIdentityOfWire(nil), the empty identity.
func SigningIdentity(pub ssh.PublicKey) string {
	if pub == nil {
		return SigningIdentityOfWire(nil)
	}
	switch pub.Type() {
	case ssh.KeyAlgoSKED25519, ssh.KeyAlgoSKECDSA256:
		return SigningIdentityOfWire(pub.Marshal())
	}
	return string(pub.Marshal())
}

// SigningIdentityOfWire is SigningIdentity of the key whose SSH wire
// encoding is blob. Bytes that are no key, or no security key, are their
// own identity.
func SigningIdentityOfWire(blob []byte) string {
	pub, err := ssh.ParsePublicKey(blob)
	if err != nil {
		return string(blob)
	}
	if t := pub.Type(); t != ssh.KeyAlgoSKED25519 && t != ssh.KeyAlgoSKECDSA256 {
		return string(blob)
	}
	if k, ok := pub.(ssh.CryptoPublicKey); ok {
		if plain, err := ssh.NewPublicKey(k.CryptoPublicKey()); err == nil {
			return string(plain.Marshal())
		}
	}
	return string(blob)
}

// SHA256Hex returns the lowercase hex SHA-256 of data.
func SHA256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func isHash(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, c := range s {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// checkTimestamp requires RFC 3339 UTC with whole seconds, e.g.
// 2026-10-05T07:00:00Z.
func checkTimestamp(s string) error {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil || t.UTC().Format(TimeFormat) != s {
		return fmt.Errorf("%w: issued_at %q must be RFC 3339 UTC with whole seconds (%s)", ErrInvalid, s, TimeFormat)
	}
	return nil
}

// CheckTimestamp applies the issued_at rule of the trust documents (RFC
// 3339 UTC with whole seconds, TimeFormat) to s, for other signed formats
// that carry an issued_at (the KRL manifest). Errors wrap ErrInvalid.
func CheckTimestamp(s string) error { return checkTimestamp(s) }

// TimeFormat is the layout of issued_at.
const TimeFormat = "2006-01-02T15:04:05Z"

func indexOf(list []string, v string) int {
	for i, s := range list {
		if s == v {
			return i
		}
	}
	return -1
}

func hasRole(cas []CAEntry, role string) bool {
	for _, ca := range cas {
		if ca.Role == role {
			return true
		}
	}
	return false
}
