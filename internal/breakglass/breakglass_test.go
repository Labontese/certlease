package breakglass

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/Labontese/certlease/internal/cert"
	"github.com/Labontese/certlease/internal/rootceremony"
	"github.com/Labontese/certlease/internal/trust"
)

const testPassphrase = "correct horse battery staple break-glass"

// testNow is the fixed issuance time of the signing tests.
var testNow = time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)

// newEd25519 returns a fresh Ed25519 private key and its SSH public key.
func newEd25519(t *testing.T) (ed25519.PrivateKey, ssh.PublicKey) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := ssh.NewPublicKey(priv.Public())
	if err != nil {
		t.Fatal(err)
	}
	return priv, pub
}

// newKey returns a Key over a fresh Ed25519 key without an age file, so a
// signing test costs no scrypt run.
func newKey(t *testing.T) *Key {
	t.Helper()
	priv, _ := newEd25519(t)
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return &Key{priv: priv, signer: s, pub: s.PublicKey()}
}

// skAlias returns the sk-ssh-ed25519@openssh.com key over the point of
// the Ed25519 key pub: another encoding of a key that signs as pub.
func skAlias(t *testing.T, pub ssh.PublicKey) ssh.PublicKey {
	t.Helper()
	point := pub.(ssh.CryptoPublicKey).CryptoPublicKey().(ed25519.PublicKey)
	sk, err := ssh.ParsePublicKey(ssh.Marshal(struct {
		Name, Key, App string
	}{ssh.KeyAlgoSKED25519, string(point), "ssh:"}))
	if err != nil {
		t.Fatal(err)
	}
	return sk
}

// testBundle is test/vectors/bundle_genesis_v1.json with bg as its
// break-glass key in custody, or without one for a nil bg.
func testBundle(t *testing.T, bg ssh.PublicKey, custody string) *trust.Bundle {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "test", "vectors", "bundle_genesis_v1.json"))
	if err != nil {
		t.Fatal(err)
	}
	b, err := trust.ParseBundle(data)
	if err != nil {
		t.Fatal(err)
	}
	if bg != nil {
		b.Breakglass = &trust.KeyEntry{Key: trust.FormatKey(bg), Alg: bg.Type(), Custody: custody}
		if err := b.Validate(); err != nil {
			t.Fatalf("the test bundle: %v", err)
		}
	}
	return b
}

// TestBreakglassInit (03-14): the age-encrypted software break-glass key
// file, told apart from a root key file both ways.
func TestBreakglassInit(t *testing.T) {
	enc, pub, err := GenerateKeyFile(rand.Reader, []byte(testPassphrase))
	if err != nil {
		t.Fatalf("GenerateKeyFile: %v", err)
	}
	t.Run("key_file_round_trips", func(t *testing.T) {
		if !bytes.HasPrefix(enc, []byte("-----BEGIN AGE ENCRYPTED FILE-----\n")) {
			t.Fatalf("the key file does not start with the age armor header: %q", enc[:min(len(enc), 40)])
		}
		if bytes.Contains(enc, []byte("PRIVATE KEY")) || bytes.Contains(enc, []byte(pemLabel)) {
			t.Fatal("the key file holds a plaintext key")
		}
		k, err := OpenKeyFile(enc, []byte(testPassphrase))
		if err != nil {
			t.Fatalf("OpenKeyFile: %v", err)
		}
		defer k.Close()
		if pub.Type() != ssh.KeyAlgoED25519 || !bytes.Equal(k.PublicKey().Marshal(), pub.Marshal()) {
			t.Fatalf("opened key %s, generated %s", ssh.FingerprintSHA256(k.PublicKey()), ssh.FingerprintSHA256(pub))
		}
	})
	t.Run("short_passphrase_refused", func(t *testing.T) {
		if enc, pub, err := GenerateKeyFile(rand.Reader, []byte("too short")); err == nil || enc != nil || pub != nil {
			t.Fatalf("GenerateKeyFile with a 9-character passphrase = (%v, %v, %v), want an error", enc != nil, pub, err)
		}
	})
	t.Run("wrong_passphrase_refused", func(t *testing.T) {
		if k, err := OpenKeyFile(enc, []byte(testPassphrase+"!")); err == nil || k != nil {
			t.Fatalf("OpenKeyFile with a wrong passphrase = (%v, %v), want an error", k != nil, err)
		}
	})
	t.Run("root_key_file_refused", func(t *testing.T) {
		root, _, err := rootceremony.GenerateRoot(rand.Reader, []byte(testPassphrase))
		if err != nil {
			t.Fatal(err)
		}
		k, err := OpenKeyFile(root, []byte(testPassphrase))
		if err == nil || k != nil || !strings.Contains(err.Error(), "not a break-glass key") {
			t.Fatalf("OpenKeyFile of a root key file = (%v, %v), want a refusal naming it not a break-glass key", k != nil, err)
		}
	})
	t.Run("refused_as_root_key", func(t *testing.T) {
		if r, err := rootceremony.OpenRoot(enc, []byte(testPassphrase)); err == nil || r != nil {
			t.Fatalf("rootceremony.OpenRoot of a break-glass key file = (%v, %v), want an error", r != nil, err)
		}
	})
	t.Run("closed_key_cannot_sign", func(t *testing.T) {
		k := newKey(t)
		k.Close()
		subject := newKeyPub(t)
		if c, err := k.Sign(rand.Reader, Request{Bundle: testBundle(t, k.PublicKey(), "software"), Subject: subject, Operator: "owner", TTL: time.Hour, Now: testNow}); err == nil || c != nil {
			t.Fatalf("Sign after Close = (%v, %v), want an error", c != nil, err)
		}
	})
}

func newKeyPub(t *testing.T) ssh.PublicKey {
	t.Helper()
	_, pub := newEd25519(t)
	return pub
}

// zeroThen yields n zero bytes, then the bytes of r.
type zeroThen struct {
	n int
	r io.Reader
}

func (z *zeroThen) Read(p []byte) (int, error) {
	if z.n == 0 {
		return z.r.Read(p)
	}
	k := min(len(p), z.n)
	clear(p[:k])
	z.n -= k
	return k, nil
}

// TestBreakglassSign (03-14): the only break-glass signing path, its
// refusals, and the certificate it signs through cert.Build.
func TestBreakglassSign(t *testing.T) {
	k := newKey(t)
	bundle := testBundle(t, k.PublicKey(), "software")
	subject := newKeyPub(t)
	req := func() Request {
		return Request{Bundle: bundle, Subject: subject, Operator: "owner", TTL: 30 * time.Minute, Now: testNow}
	}
	refused := func(t *testing.T, c *ssh.Certificate, err, want error) {
		t.Helper()
		if c != nil || !errors.Is(err, want) {
			t.Fatalf("got (certificate %v, %v), want no certificate and %v", c != nil, err, want)
		}
	}

	t.Run("signs_kbg1_certificate", func(t *testing.T) {
		c, err := k.Sign(rand.Reader, req())
		if err != nil {
			t.Fatalf("Sign: %v", err)
		}
		id, err := cert.ParseBreakglassKeyID(c.KeyId)
		if err != nil {
			t.Fatalf("key ID %q: %v", c.KeyId, err)
		}
		if id != (cert.BreakglassKeyID{Operator: "owner", At: uint64(testNow.Unix()), Serial: c.Serial}) || c.Serial == 0 { //nolint:gosec // G115: a small test time
			t.Fatalf("key ID %q, serial %d", c.KeyId, c.Serial)
		}
		if _, err := cert.ParseKeyID(c.KeyId); err == nil {
			t.Fatalf("cert.ParseKeyID accepts the break-glass key ID %q", c.KeyId)
		}
		if c.CertType != ssh.UserCert || !slices.Equal(c.ValidPrincipals, []string{"breakglass"}) ||
			len(c.Extensions) != 1 || c.Extensions["permit-pty"] != "" || len(c.CriticalOptions) != 0 {
			t.Fatalf("type %d, principals %q, extensions %v, critical options %v", c.CertType, c.ValidPrincipals, c.Extensions, c.CriticalOptions)
		}
		if after, before := int64(c.ValidAfter), int64(c.ValidBefore); after != testNow.Add(-5*time.Minute).Unix() || before != testNow.Add(30*time.Minute).Unix() { //nolint:gosec // G115: small test times
			t.Fatalf("valid %d to %d", after, before)
		}
		if !bytes.Equal(c.SignatureKey.Marshal(), k.PublicKey().Marshal()) || !bytes.Equal(c.Key.Marshal(), subject.Marshal()) {
			t.Fatal("the certificate names another CA or subject key")
		}
		checker := ssh.CertChecker{
			IsUserAuthority: func(a ssh.PublicKey) bool { return bytes.Equal(a.Marshal(), k.PublicKey().Marshal()) },
			Clock:           func() time.Time { return testNow },
		}
		if err := checker.CheckCert("breakglass", c); err != nil {
			t.Fatalf("CertChecker: %v", err)
		}
	})
	t.Run("ttl_at_cap_signs", func(t *testing.T) {
		r := req()
		r.TTL = time.Hour
		if c, err := k.Sign(rand.Reader, r); err != nil || int64(c.ValidBefore) != testNow.Add(time.Hour).Unix() { //nolint:gosec // G115: a small test time
			t.Fatalf("Sign with 1h = %v", err)
		}
	})
	t.Run("agent_signer_signs_hardware_custody", func(t *testing.T) {
		// An agent-held key labelled piv or pkcs11: the tool cannot tell
		// a software key in the agent from hardware, as for roots.
		for _, custody := range []string{"piv", "pkcs11", "software"} {
			r := req()
			r.Bundle = testBundle(t, k.PublicKey(), custody)
			if c, err := SignWithAgent(rand.Reader, k.signer, r); err != nil || c == nil {
				t.Fatalf("custody %s: SignWithAgent = %v", custody, err)
			}
		}
	})
	t.Run("key_mismatch_refused", func(t *testing.T) {
		other := newKey(t)
		c, err := other.Sign(rand.Reader, req())
		refused(t, c, err, ErrKeyMismatch)
		c, err = SignWithAgent(rand.Reader, other.signer, req())
		refused(t, c, err, ErrKeyMismatch)
		// The exact key: an sk key over the same point signs as the
		// software key but is another CA key to sshd.
		r := req()
		r.Bundle = testBundle(t, skAlias(t, k.PublicKey()), "fido")
		c, err = k.Sign(rand.Reader, r)
		refused(t, c, err, ErrKeyMismatch)
	})
	t.Run("custody_mismatch_refused", func(t *testing.T) {
		for _, custody := range []string{"piv", "pkcs11"} {
			r := req()
			r.Bundle = testBundle(t, k.PublicKey(), custody)
			c, err := k.Sign(rand.Reader, r)
			refused(t, c, err, ErrCustodyMismatch)
		}
	})
	t.Run("ttl_too_long_refused", func(t *testing.T) {
		for _, ttl := range []time.Duration{time.Hour + time.Second, 2 * time.Hour, 12 * time.Hour} {
			r := req()
			r.TTL = ttl
			c, err := k.Sign(rand.Reader, r)
			refused(t, c, err, ErrTTLTooLong)
		}
	})
	t.Run("ttl_invalid_refused", func(t *testing.T) {
		for _, ttl := range []time.Duration{0, -time.Minute, 1500 * time.Millisecond} {
			r := req()
			r.TTL = ttl
			if c, err := k.Sign(rand.Reader, r); err == nil || c != nil {
				t.Fatalf("TTL %s: Sign = (%v, %v), want an error", ttl, c != nil, err)
			}
		}
	})
	t.Run("subject_bundle_key_refused", func(t *testing.T) {
		var keys []string
		for _, r := range bundle.Root.Keys {
			keys = append(keys, r.Key)
		}
		for _, ca := range bundle.CAs {
			keys = append(keys, ca.Key)
		}
		keys = append(keys, bundle.OpsKey.Key, bundle.Log.Key, bundle.Breakglass.Key)
		var subjects []ssh.PublicKey
		for _, key := range keys {
			pub, err := trust.ParseKey(key)
			if err != nil {
				t.Fatal(err)
			}
			subjects = append(subjects, pub)
		}
		// An sk key over the Ed25519 root's point signs as that root.
		rootA, err := trust.ParseKey(bundle.Root.Keys[0].Key)
		if err != nil {
			t.Fatal(err)
		}
		subjects = append(subjects, skAlias(t, rootA))
		for _, s := range subjects {
			r := req()
			r.Subject = s
			c, err := k.Sign(rand.Reader, r)
			if c != nil || !errors.Is(err, ErrSubjectBundleKey) {
				t.Errorf("subject %s %s: got (certificate %v, %v), want %v", s.Type(), ssh.FingerprintSHA256(s), c != nil, err, ErrSubjectBundleKey)
			}
		}
	})
	t.Run("no_breakglass_refused", func(t *testing.T) {
		r := req()
		r.Bundle = testBundle(t, nil, "")
		c, err := k.Sign(rand.Reader, r)
		refused(t, c, err, ErrNoBreakglass)
	})
	t.Run("operator_invalid_refused", func(t *testing.T) {
		for _, op := range []string{"", "two words", "a/b", strings.Repeat("o", 65)} {
			r := req()
			r.Operator = op
			if c, err := k.Sign(rand.Reader, r); err == nil || c != nil {
				t.Errorf("operator %q: Sign = (%v, %v), want an error", op, c != nil, err)
			}
		}
	})
	t.Run("serial_random_and_non_zero", func(t *testing.T) {
		c, err := k.Sign(&zeroThen{n: 16, r: rand.Reader}, req())
		if err != nil {
			t.Fatalf("Sign after two zero draws: %v", err)
		}
		if c.Serial == 0 {
			t.Fatal("serial 0 after two zero draws")
		}
		if c, err := k.Sign(&zeroThen{n: 1 << 20, r: rand.Reader}, req()); err == nil || c != nil {
			t.Fatalf("Sign with only zero bytes = (%v, %v), want an error", c != nil, err)
		}
		seen := map[uint64]bool{}
		for range 8 {
			c, err := k.Sign(rand.Reader, req())
			if err != nil {
				t.Fatal(err)
			}
			seen[c.Serial] = true
		}
		if len(seen) != 8 {
			t.Fatalf("8 signings gave %d serials", len(seen))
		}
	})
}

// TestExportedAPI pins the package's exported identifiers, methods
// included, and that no exported function or method returns a signer or a
// private key (03-14): a break-glass key signs only through Key.Sign.
func TestExportedAPI(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	var exported []string
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, name, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range f.Decls {
			switch d := decl.(type) {
			case *ast.FuncDecl:
				if !d.Name.IsExported() {
					continue
				}
				name := d.Name.Name
				if d.Recv != nil {
					typ := d.Recv.List[0].Type
					if star, ok := typ.(*ast.StarExpr); ok {
						typ = star.X
					}
					name = typ.(*ast.Ident).Name + "." + name
				}
				exported = append(exported, name)
				if d.Type.Results == nil {
					continue
				}
				for _, res := range d.Type.Results.List {
					typ := types.ExprString(res.Type)
					for _, bad := range []string{"Signer", "PrivateKey", "crypto.", "ed25519.", "any", "interface"} {
						if strings.Contains(typ, bad) {
							t.Errorf("%s returns %s: no exported API may hand out a break-glass key", name, typ)
						}
					}
				}
			case *ast.GenDecl:
				for _, spec := range d.Specs {
					switch s := spec.(type) {
					case *ast.TypeSpec:
						if s.Name.IsExported() {
							exported = append(exported, s.Name.Name)
						}
					case *ast.ValueSpec:
						for _, n := range s.Names {
							if n.IsExported() {
								exported = append(exported, n.Name)
							}
						}
					}
				}
			}
		}
	}
	slices.Sort(exported)
	want := []string{
		"DefaultTTL", "ErrCustodyMismatch", "ErrKeyMismatch", "ErrNoBreakglass", "ErrSubjectBundleKey", "ErrTTLTooLong",
		"GenerateKeyFile", "Key", "Key.Close", "Key.PublicKey", "Key.Sign", "OpenKeyFile", "Request", "SignWithAgent",
	}
	if !slices.Equal(exported, want) {
		t.Fatalf("exported identifiers = %v, want exactly %v", exported, want)
	}
}
