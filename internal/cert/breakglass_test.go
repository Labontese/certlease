package cert

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"maps"
	"math"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/cryptobyte"
	"golang.org/x/crypto/ssh"

	"github.com/Labontese/certlease/internal/trust"
)

// Break-glass certificates (03-14): the kbg1 key ID and the break-glass
// profile in Build.

// breakglassUnix and breakglassNow are the issuance time of every
// break-glass test request.
const breakglassUnix = 1_700_000_000

var breakglassNow = time.Unix(breakglassUnix, 0)

// breakglassBudget is the key ID budget docs/format-registry.md derives
// from sshd's log line.
const breakglassBudget = 211

// breakglassReq returns a valid break-glass request and its CA signer: the
// break-glass profile, principal breakglass, a kbg1 key ID issued at
// breakglassNow, and the longest lifetime the profile allows.
func breakglassReq(t *testing.T) (Request, ssh.Signer) {
	t.Helper()
	return Request{
		Profile:         BreakglassProfile(),
		Subject:         newEd25519Signer(t).PublicKey(),
		Principals:      []string{BreakglassPrincipal},
		Now:             breakglassNow,
		ValidFor:        time.Hour,
		BreakglassKeyID: BreakglassKeyID{Operator: "owner", At: breakglassUnix, Serial: 42},
		Serial:          42,
	}, newEd25519Signer(t)
}

// wantRefused fails unless Build refused with an error that is want and
// returned no certificate.
func wantRefused(t *testing.T, c *ssh.Certificate, err, want error) {
	t.Helper()
	if !errors.Is(err, want) || c != nil {
		t.Fatalf("Build = (%v, %v), want no certificate and %v", c != nil, err, want)
	}
}

func TestKeyIDBreakglass(t *testing.T) {
	t.Run("kbg1_round_trips", func(t *testing.T) {
		k := BreakglassKeyID{Operator: "owner@example", At: 1_700_000_000, Serial: 9}
		s := k.String()
		if want := "kbg1/sub=owner@example/at=1700000000/ser=9"; s != want {
			t.Fatalf("String() = %q, want %q", s, want)
		}
		got, err := ParseBreakglassKeyID(s)
		if err != nil || got != k {
			t.Fatalf("ParseBreakglassKeyID(%q) = %+v, %v; want %+v", s, got, err, k)
		}
	})
	t.Run("kbg1_budget_max_length", func(t *testing.T) {
		k := BreakglassKeyID{Operator: "a" + strings.Repeat("b", 63), At: math.MaxUint64, Serial: math.MaxUint64}
		s := k.String()
		if len(s) != 122 || len(s) > breakglassBudget {
			t.Fatalf("the longest kbg1 key ID is %d bytes, want 122 (budget %d): %q", len(s), breakglassBudget, s)
		}
		if got, err := ParseBreakglassKeyID(s); err != nil || got != k {
			t.Fatalf("ParseBreakglassKeyID(longest) = %+v, %v; want %+v", got, err, k)
		}
		long := BreakglassKeyID{Operator: strings.Repeat("a", 65), At: 1, Serial: 1}
		if _, err := ParseBreakglassKeyID(long.String()); !errors.Is(err, ErrKeyID) {
			t.Fatalf("a 65-byte operator: %v, want ErrKeyID", err)
		}
	})
	t.Run("zero_serial_refused", func(t *testing.T) {
		if _, err := ParseBreakglassKeyID("kbg1/sub=owner/at=1700000000/ser=0"); !errors.Is(err, ErrKeyID) {
			t.Fatalf("serial 0: %v, want ErrKeyID", err)
		}
		if _, err := ParseBreakglassKeyID("kbg1/sub=owner/at=1700000000/ser=1"); err != nil {
			t.Fatalf("serial 1 (control): %v", err)
		}
	})
	t.Run("parse_keyid_refuses_kbg1", func(t *testing.T) {
		for _, s := range []string{
			"kbg1/sub=owner/at=1700000000/ser=42",
			BreakglassKeyID{Operator: "owner", At: 1, Serial: 1}.String(),
		} {
			if k, err := ParseKeyID(s); !errors.Is(err, ErrKeyID) {
				t.Fatalf("ParseKeyID(%q) = %+v, %v; want ErrKeyID", s, k, err)
			}
		}
	})
	t.Run("kbg1_grammar_refusals", func(t *testing.T) {
		for name, s := range map[string]string{
			"empty":              "",
			"prefix_only":        "kbg1/",
			"kr1":                validKeyIDString,
			"kbg2":               "kbg2/sub=owner/at=1/ser=1",
			"uppercase_prefix":   "KBG1/sub=owner/at=1/ser=1",
			"leading_space":      " kbg1/sub=owner/at=1/ser=1",
			"uppercase_operator": "kbg1/sub=Owner/at=1/ser=1",
			"empty_operator":     "kbg1/sub=/at=1/ser=1",
			"slash_in_operator":  "kbg1/sub=ow/ner/at=1/ser=1",
			"equals_in_operator": "kbg1/sub=ow=ner/at=1/ser=1",
			"leading_zero_at":    "kbg1/sub=owner/at=01/ser=1",
			"leading_zero_ser":   "kbg1/sub=owner/at=1/ser=01",
			"empty_at":           "kbg1/sub=owner/at=/ser=1",
			"negative_at":        "kbg1/sub=owner/at=-1/ser=1",
			"at_overflow":        "kbg1/sub=owner/at=18446744073709551616/ser=1",
			"ser_overflow":       "kbg1/sub=owner/at=1/ser=18446744073709551616",
			"field_order":        "kbg1/sub=owner/ser=1/at=1",
			"missing_at":         "kbg1/sub=owner/ser=1",
			"extra_field":        "kbg1/sub=owner/at=1/ser=1/pol=1",
			"trailing_slash":     "kbg1/sub=owner/at=1/ser=1/",
			"too_long":           "kbg1/sub=owner/at=1/ser=1" + strings.Repeat("0", MaxKeyIDLen),
		} {
			if k, err := ParseBreakglassKeyID(s); !errors.Is(err, ErrKeyID) {
				t.Errorf("%s: ParseBreakglassKeyID(%q) = %+v, %v; want ErrKeyID", name, s, k, err)
			}
		}
	})
}

func TestBuildBreakglass(t *testing.T) {
	t.Run("kbg1_signed", func(t *testing.T) {
		req, ca := breakglassReq(t)
		c, err := Build(req, ca, rand.Reader)
		if err != nil {
			t.Fatalf("Build: %v", err)
		}
		if want := "kbg1/sub=owner/at=1700000000/ser=42"; c.KeyId != want {
			t.Fatalf("key ID %q, want %q", c.KeyId, want)
		}
		if got, err := ParseBreakglassKeyID(c.KeyId); err != nil || got != req.BreakglassKeyID {
			t.Fatalf("ParseBreakglassKeyID(%q) = %+v, %v", c.KeyId, got, err)
		}
		if _, err := ParseKeyID(c.KeyId); !errors.Is(err, ErrKeyID) {
			t.Fatalf("ParseKeyID took the break-glass certificate's key ID %q: %v", c.KeyId, err)
		}
		if c.CertType != ssh.UserCert || !slices.Equal(c.ValidPrincipals, []string{"breakglass"}) || c.Serial != 42 {
			t.Fatalf("type %d, principals %q, serial %d", c.CertType, c.ValidPrincipals, c.Serial)
		}
		if !maps.Equal(c.Extensions, map[string]string{"permit-pty": ""}) || len(c.CriticalOptions) != 0 {
			t.Fatalf("extensions %v, critical options %v", c.Extensions, c.CriticalOptions)
		}
		if c.ValidAfter != breakglassUnix-uint64(backdate/time.Second) || c.ValidBefore != breakglassUnix+uint64(time.Hour/time.Second) {
			t.Fatalf("valid %d to %d", c.ValidAfter, c.ValidBefore)
		}
	})
	t.Run("kbg1_under_user_profile_refused", func(t *testing.T) {
		req, ca := breakglassReq(t)
		// A principal the user profile signs, so only the kbg1 key ID
		// is refused (breakglass itself is reserved).
		req.Profile, req.Principals = DefaultUserProfile(), []string{"alice"}
		c, err := Build(req, ca, rand.Reader)
		wantRefused(t, c, err, ErrKeyID)
	})
	t.Run("kr_under_breakglass_profile_refused", func(t *testing.T) {
		req, ca := breakglassReq(t)
		req.BreakglassKeyID = BreakglassKeyID{}
		req.KeyID = KeyID{CA: "user", Subject: "owner", Request: testRequestHex, Policy: 1, Serial: 42}
		c, err := Build(req, ca, rand.Reader)
		wantRefused(t, c, err, ErrKeyID)
		// The same request under the user profile, with a principal that
		// profile signs, is signed, so the profile mark alone refused it.
		req.Profile, req.Principals = DefaultUserProfile(), []string{"alice"}
		if _, err := Build(req, ca, rand.Reader); err != nil {
			t.Fatalf("control under the user profile: %v", err)
		}
	})
	t.Run("both_key_ids_refused", func(t *testing.T) {
		req, ca := breakglassReq(t)
		req.KeyID = KeyID{CA: "user", Subject: "owner", Request: testRequestHex, Policy: 1, Serial: 42}
		c, err := Build(req, ca, rand.Reader)
		wantRefused(t, c, err, ErrKeyID)
	})
	t.Run("no_key_id_refused", func(t *testing.T) {
		req, ca := breakglassReq(t)
		req.BreakglassKeyID = BreakglassKeyID{}
		c, err := Build(req, ca, rand.Reader)
		wantRefused(t, c, err, ErrKeyID)
	})
	t.Run("kbg1_grammar_enforced", func(t *testing.T) {
		req, ca := breakglassReq(t)
		req.BreakglassKeyID.Operator = "Owner"
		c, err := Build(req, ca, rand.Reader)
		wantRefused(t, c, err, ErrKeyID)
	})
	t.Run("zero_serial_refused", func(t *testing.T) {
		req, ca := breakglassReq(t)
		req.Serial, req.BreakglassKeyID.Serial = 0, 0
		c, err := Build(req, ca, rand.Reader)
		wantRefused(t, c, err, ErrSerial)
	})
	t.Run("serial_differs_refused", func(t *testing.T) {
		req, ca := breakglassReq(t)
		req.BreakglassKeyID.Serial = 43
		c, err := Build(req, ca, rand.Reader)
		wantRefused(t, c, err, ErrSerial)
	})
	t.Run("at_differs_from_now_refused", func(t *testing.T) {
		for _, at := range []uint64{breakglassUnix - 1, breakglassUnix + 1, 0} {
			req, ca := breakglassReq(t)
			req.BreakglassKeyID.At = at
			c, err := Build(req, ca, rand.Reader)
			wantRefused(t, c, err, ErrKeyID)
		}
	})
	t.Run("breakglass_ttl_over_1h_refused", func(t *testing.T) {
		req, ca := breakglassReq(t)
		req.ValidFor = time.Hour + time.Second
		c, err := Build(req, ca, rand.Reader)
		wantRefused(t, c, err, ErrValidity)
		// A copy of the profile with a longer MaxTTL does not lift the
		// break-glass cap.
		req, ca = breakglassReq(t)
		req.Profile.MaxTTL = 12 * time.Hour
		req.ValidFor = 2 * time.Hour
		c, err = Build(req, ca, rand.Reader)
		wantRefused(t, c, err, ErrValidity)
		req.ValidFor = time.Hour
		if _, err := Build(req, ca, rand.Reader); err != nil {
			t.Fatalf("control, 1 h under the widened copy: %v", err)
		}
	})
	t.Run("principal_other_than_breakglass_refused", func(t *testing.T) {
		for _, ps := range [][]string{{"root"}, {"alice"}, {"breakglass", "root"}, {"root", "breakglass"}, {"breakglass", "breakglass"}} {
			req, ca := breakglassReq(t)
			req.Principals = ps
			c, err := Build(req, ca, rand.Reader)
			if !errors.Is(err, ErrPrincipal) || c != nil {
				t.Errorf("principals %q: Build = (%v, %v), want ErrPrincipal", ps, c != nil, err)
			}
		}
	})
	t.Run("extension_other_than_permit_pty_refused", func(t *testing.T) {
		cases := map[string]func(*Request){
			"extra_extension": func(r *Request) {
				r.ExtraExtensions = map[string]string{"permit-agent-forwarding": ""}
			},
			"widened_allowed_extension": func(r *Request) {
				r.Profile.AllowedExtensions = []string{"permit-port-forwarding"}
				r.ExtraExtensions = map[string]string{"permit-port-forwarding": ""}
			},
			"widened_default_extension": func(r *Request) {
				r.Profile.DefaultExtensions = map[string]string{"permit-pty": "", "permit-X11-forwarding": ""}
			},
			"no_permit_pty": func(r *Request) {
				r.Profile.DefaultExtensions = nil
			},
			"permit_pty_with_value": func(r *Request) {
				r.Profile.DefaultExtensions = map[string]string{"permit-pty": "x"}
			},
			"critical_option": func(r *Request) {
				r.Profile.AllowedCriticalOptions = []string{"force-command"}
				r.CriticalOptions = map[string]string{"force-command": "/bin/true"}
			},
		}
		for name, mutate := range cases {
			req, ca := breakglassReq(t)
			mutate(&req)
			c, err := Build(req, ca, rand.Reader)
			if !errors.Is(err, ErrExtension) || c != nil {
				t.Errorf("%s: Build = (%v, %v), want ErrExtension", name, c != nil, err)
			}
		}
	})
	t.Run("host_cert_type_refused", func(t *testing.T) {
		req, ca := breakglassReq(t)
		req.Profile.CertType = ssh.HostCert
		req.Profile.DefaultExtensions = nil
		c, err := Build(req, ca, rand.Reader)
		wantRefused(t, c, err, ErrProfile)
	})

	// Bsk (owner decision Q2): a FIDO break-glass key signs break-glass
	// certificates, and only those.
	t.Run("sk_ca_signs_under_breakglass_profile", func(t *testing.T) {
		for _, ca := range skCASigners(t) {
			req, _ := breakglassReq(t)
			c, err := Build(req, ca, rand.Reader)
			if err != nil {
				t.Fatalf("Build with a %s CA under the break-glass profile: %v", ca.PublicKey().Type(), err)
			}
			if c.SignatureKey.Type() != ca.PublicKey().Type() || c.Signature.Format != ca.PublicKey().Type() {
				t.Fatalf("signature key %s, signature format %s, want %s", c.SignatureKey.Type(), c.Signature.Format, ca.PublicKey().Type())
			}
			if err := ca.PublicKey().Verify(bytesForSigning(c), c.Signature); err != nil {
				t.Fatalf("the %s CA's signature does not verify: %v", ca.PublicKey().Type(), err)
			}
			checker := ssh.CertChecker{IsUserAuthority: func(auth ssh.PublicKey) bool {
				return string(auth.Marshal()) == string(ca.PublicKey().Marshal())
			}, Clock: func() time.Time { return breakglassNow }}
			if err := checker.CheckCert(BreakglassPrincipal, c); err != nil {
				t.Fatalf("x/crypto's CertChecker refuses the %s-signed certificate: %v", ca.PublicKey().Type(), err)
			}
		}
	})
	t.Run("sk_ca_under_user_profile_refused", func(t *testing.T) {
		for _, ca := range skCASigners(t) {
			for name, rp := range reservedProfiles() {
				req, _ := principalReq(t, rp.p, rp.ca, []string{"web1"})
				c, err := Build(req, ca, rand.Reader)
				if !errors.Is(err, ErrCAKeyAlgorithm) || c != nil {
					t.Errorf("a %s CA under the %s profile: Build = (%v, %v), want no certificate and ErrCAKeyAlgorithm", ca.PublicKey().Type(), name, c != nil, err)
				}
			}
			// The control: the same CA signs under the break-glass profile,
			// so only the profile refused it above.
			req, _ := breakglassReq(t)
			if _, err := Build(req, ca, rand.Reader); err != nil {
				t.Errorf("control, a %s CA under the break-glass profile: %v", ca.PublicKey().Type(), err)
			}
		}
	})
	t.Run("checkcakey_still_refuses_sk", func(t *testing.T) {
		for _, pub := range []ssh.PublicKey{newSKEd25519(t), newSKECDSA(t)} {
			if err := CheckCAKey(pub); !errors.Is(err, ErrCAKeyAlgorithm) {
				t.Errorf("CheckCAKey(%s) = %v, want ErrCAKeyAlgorithm", pub.Type(), err)
			}
		}
		for _, ca := range skCASigners(t) {
			if err := CheckCAKey(ca.PublicKey()); !errors.Is(err, ErrCAKeyAlgorithm) {
				t.Errorf("CheckCAKey(%s) = %v, want ErrCAKeyAlgorithm", ca.PublicKey().Type(), err)
			}
		}
	})
	t.Run("sk_certificate_as_ca_refused", func(t *testing.T) {
		// A certificate whose key is a security key is a certificate, not
		// a CA key, under the break-glass profile too.
		for _, ca := range skCASigners(t) {
			req, signer := breakglassReq(t)
			c, err := Build(req, signer, rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			c.Key = ca.PublicKey()
			if err := c.SignCert(rand.Reader, signer); err != nil {
				t.Fatal(err)
			}
			certSigner, err := ssh.NewCertSigner(c, ca)
			if err != nil {
				t.Fatal(err)
			}
			req, _ = breakglassReq(t)
			got, err := Build(req, certSigner, rand.Reader)
			wantRefused(t, got, err, ErrCertificateKey)
		}
	})
}

// skEd25519CA is an in-process stand-in for a FIDO security key holding an
// sk-ssh-ed25519@openssh.com CA key (Bsk), as internal/adminauth's tests
// make one: Ed25519 over SHA-256(application) || flags || counter ||
// SHA-256(data), with the user-presence flag set.
type skEd25519CA struct {
	priv ed25519.PrivateKey
	pub  ssh.PublicKey
}

func (s *skEd25519CA) PublicKey() ssh.PublicKey { return s.pub }

func (s *skEd25519CA) Sign(_ io.Reader, data []byte) (*ssh.Signature, error) {
	signed, rest := skSigned(data)
	return &ssh.Signature{Format: ssh.KeyAlgoSKED25519, Blob: ed25519.Sign(s.priv, signed), Rest: rest}, nil
}

// skECDSACA is the same stand-in for an sk-ecdsa-sha2-nistp256@openssh.com
// CA key: ECDSA P-256 over SHA-256 of the same signed bytes.
type skECDSACA struct {
	priv *ecdsa.PrivateKey
	pub  ssh.PublicKey
}

func (s *skECDSACA) PublicKey() ssh.PublicKey { return s.pub }

func (s *skECDSACA) Sign(rnd io.Reader, data []byte) (*ssh.Signature, error) {
	signed, rest := skSigned(data)
	digest := sha256.Sum256(signed)
	r, sv, err := ecdsa.Sign(rnd, s.priv, digest[:])
	if err != nil {
		return nil, err
	}
	blob := ssh.Marshal(struct{ R, S *big.Int }{r, sv})
	return &ssh.Signature{Format: ssh.KeyAlgoSKECDSA256, Blob: blob, Rest: rest}, nil
}

// skSigned returns the bytes a security key signs for data under
// application "ssh:" (user present, counter 7) and the signature's rest
// field (flags and counter).
func skSigned(data []byte) (signed, rest []byte) {
	app := sha256.Sum256([]byte("ssh:"))
	msg := sha256.Sum256(data)
	rest = make([]byte, 5)
	rest[0] = 0x01 // user present
	binary.BigEndian.PutUint32(rest[1:], 7)
	signed = append(append(append([]byte{}, app[:]...), rest...), msg[:]...)
	return signed, rest
}

// skCASigners returns a fresh CA signer of each security-key type.
func skCASigners(t *testing.T) []ssh.Signer {
	t.Helper()
	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	point, err := ecPriv.PublicKey.ECDH()
	if err != nil {
		t.Fatal(err)
	}
	return []ssh.Signer{
		&skEd25519CA{priv: edPriv, pub: skKeyBlob(t, ssh.KeyAlgoSKED25519, edPub)},
		&skECDSACA{priv: ecPriv, pub: skKeyBlob(t, ssh.KeyAlgoSKECDSA256, []byte("nistp256"), point.Bytes())},
	}
}

// reservedProfiles are the profiles the principal breakglass is refused
// under (03-14), each with the key ID CA it issues for.
func reservedProfiles() map[string]struct {
	p  Profile
	ca string
} {
	return map[string]struct {
		p  Profile
		ca string
	}{
		"user":    {DefaultUserProfile(), "user"},
		"host":    {Profile{CertType: ssh.HostCert, MaxTTL: time.Hour}, "host"},
		"machine": {Profile{CertType: ssh.UserCert, MaxTTL: time.Hour, DefaultExtensions: map[string]string{"permit-pty": ""}}, "machine"},
		"probe":   {Profile{CertType: ssh.UserCert, MaxTTL: time.Hour, ReservedPrincipals: true}, "machine"},
	}
}

// principalReq is a valid kr1 request under p for key ID CA ca with
// principals ps, and its CA signer.
func principalReq(t *testing.T, p Profile, ca string, ps []string) (Request, ssh.Signer) {
	t.Helper()
	return Request{
		Profile: p, Subject: newEd25519Signer(t).PublicKey(), Principals: ps, Now: breakglassNow, ValidFor: time.Minute,
		KeyID: KeyID{CA: ca, Subject: "web1", Request: testRequestHex, Policy: 1, Serial: 7}, Serial: 7,
	}, newEd25519Signer(t)
}

// TestBreakglassPrincipalReserved (03-14): the principal breakglass is
// reserved for break-glass certificates. Build and CheckIssued refuse it
// under every profile without the break-glass mark, and sign and pass it
// under BreakglassProfile.
func TestBreakglassPrincipalReserved(t *testing.T) {
	if !errors.Is(ErrBreakglassPrincipal, ErrPrincipal) {
		t.Fatal("ErrBreakglassPrincipal is not an ErrPrincipal")
	}
	for name, rp := range reservedProfiles() {
		t.Run("build_refuses_under_"+name+"_profile", func(t *testing.T) {
			for _, ps := range [][]string{{BreakglassPrincipal}, {"web1", BreakglassPrincipal}} {
				req, ca := principalReq(t, rp.p, rp.ca, ps)
				c, err := Build(req, ca, rand.Reader)
				if !errors.Is(err, ErrBreakglassPrincipal) || c != nil {
					t.Errorf("principals %q: Build = (%v, %v), want ErrBreakglassPrincipal", ps, c != nil, err)
				}
			}
		})
		t.Run("check_issued_refuses_under_"+name+"_profile", func(t *testing.T) {
			req, ca := principalReq(t, rp.p, rp.ca, []string{"web1"})
			c, err := Build(req, ca, rand.Reader)
			if err != nil {
				t.Fatalf("control, principal web1: %v", err)
			}
			if err := CheckIssued(c, rp.p, breakglassNow, breakglassNow); err != nil {
				t.Fatalf("CheckIssued of the control: %v", err)
			}
			c.ValidPrincipals = []string{BreakglassPrincipal}
			if err := CheckIssued(c, rp.p, breakglassNow, breakglassNow); !errors.Is(err, ErrBreakglassPrincipal) {
				t.Fatalf("CheckIssued with principal breakglass = %v, want ErrBreakglassPrincipal", err)
			}
		})
	}
	t.Run("exact_name_only", func(t *testing.T) {
		for _, p := range []string{"breakglass2", "xbreakglass", "break-glass", "breakglas"} {
			req, ca := principalReq(t, DefaultUserProfile(), "user", []string{p})
			if _, err := Build(req, ca, rand.Reader); err != nil {
				t.Errorf("%q refused: %v", p, err)
			}
		}
	})
	t.Run("signed_and_checked_under_breakglass_profile", func(t *testing.T) {
		req, ca := breakglassReq(t)
		c, err := Build(req, ca, rand.Reader)
		if err != nil {
			t.Fatalf("Build: %v", err)
		}
		if err := CheckIssued(c, BreakglassProfile(), breakglassNow, breakglassNow); err != nil {
			t.Fatalf("CheckIssued under the break-glass profile: %v", err)
		}
	})
}

// markGuard checks internal/cert source files on their syntax trees for
// TestBreakglassProfileGuard (03-14). It counts the writes of the
// break-glass mark inside BreakglassProfile (ctorFiles names the file of
// each), and records as a violation every other write of the mark in any
// form, every reference to BreakglassProfile but its declaration (so no
// second constructor can wrap it), and an import of unsafe. A write is:
//
//   - x.breakglass in any left-hand position of an assignment or of a
//     range clause with =;
//   - the key breakglass in any composite literal;
//   - an unkeyed Profile literal, which sets every field, or an unkeyed
//     literal of elided type with as many elements as Profile has fields;
//   - the address of x.breakglass, through which it can be written.
type markGuard struct {
	profileFields int
	ctorFiles     []string
	violations    []string
}

// isMarkExpr reports whether e is a selector of the field breakglass.
func isMarkExpr(e ast.Expr) bool {
	for {
		p, ok := e.(*ast.ParenExpr)
		if !ok {
			break
		}
		e = p.X
	}
	s, ok := e.(*ast.SelectorExpr)
	return ok && s.Sel.Name == "breakglass"
}

// isProfileType reports whether t names the type Profile.
func isProfileType(t ast.Expr) bool {
	switch t := t.(type) {
	case *ast.Ident:
		return t.Name == "Profile"
	case *ast.SelectorExpr:
		return t.Sel.Name == "Profile"
	}
	return false
}

func (g *markGuard) check(name string, src []byte) error {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, name, src, parser.SkipObjectResolution)
	if err != nil {
		return err
	}
	for _, imp := range f.Imports {
		if imp.Path.Value == `"unsafe"` {
			g.violations = append(g.violations, fmt.Sprintf("%s: imports unsafe", fset.Position(imp.Pos())))
		}
	}
	for _, decl := range f.Decls {
		var ctorName *ast.Ident
		if fd, ok := decl.(*ast.FuncDecl); ok && fd.Recv == nil && fd.Name.Name == "BreakglassProfile" {
			ctorName = fd.Name
		}
		write := func(n ast.Node, what string) {
			if ctorName != nil {
				g.ctorFiles = append(g.ctorFiles, name)
				return
			}
			g.violations = append(g.violations, fmt.Sprintf("%s: %s", fset.Position(n.Pos()), what))
		}
		ast.Inspect(decl, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.Ident:
				if n.Name == "BreakglassProfile" && n != ctorName {
					g.violations = append(g.violations, fmt.Sprintf("%s: references BreakglassProfile", fset.Position(n.Pos())))
				}
			case *ast.AssignStmt:
				for _, lhs := range n.Lhs {
					if isMarkExpr(lhs) {
						write(lhs, "assigns the break-glass mark")
					}
				}
			case *ast.RangeStmt:
				for _, e := range []ast.Expr{n.Key, n.Value} {
					if n.Tok == token.ASSIGN && e != nil && isMarkExpr(e) {
						write(e, "assigns the break-glass mark in a range clause")
					}
				}
			case *ast.UnaryExpr:
				if n.Op == token.AND && isMarkExpr(n.X) {
					write(n, "takes the address of the break-glass mark")
				}
			case *ast.KeyValueExpr:
				if id, ok := n.Key.(*ast.Ident); ok && id.Name == "breakglass" {
					write(n, "sets the break-glass mark in a composite literal")
				}
			case *ast.CompositeLit:
				unkeyed := len(n.Elts) > 0
				if unkeyed {
					_, keyed := n.Elts[0].(*ast.KeyValueExpr)
					unkeyed = !keyed
				}
				if unkeyed && (isProfileType(n.Type) || (n.Type == nil && len(n.Elts) == g.profileFields)) {
					write(n, "an unkeyed Profile literal sets the break-glass mark")
				}
			}
			return true
		})
	}
	return nil
}

// profileFieldCount returns the number of fields of the type Profile
// declared in src.
func profileFieldCount(t *testing.T, src []byte) int {
	t.Helper()
	f, err := parser.ParseFile(token.NewFileSet(), "builder.go", src, parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	ast.Inspect(f, func(node ast.Node) bool {
		ts, ok := node.(*ast.TypeSpec)
		if !ok || ts.Name.Name != "Profile" {
			return true
		}
		st, ok := ts.Type.(*ast.StructType)
		if !ok {
			t.Fatal("Profile is not a struct")
		}
		for _, fld := range st.Fields.List {
			n += max(len(fld.Names), 1)
		}
		return false
	})
	if n == 0 {
		t.Fatal("no type Profile in builder.go")
	}
	return n
}

// TestBreakglassProfileGuard (03-14): only BreakglassProfile marks a
// profile as break-glass, nothing in internal/cert wraps it, and no code
// but internal/cert and internal/breakglass names BreakglassProfile, so
// no other package can sign a kbg1 key ID. The mark is unexported, so
// code outside internal/cert cannot set it at all; inside, markGuard
// finds every write. Each walk asserts that it visited files, as
// TestSignCertOnlyInBuild does.
func TestBreakglassProfileGuard(t *testing.T) {
	root := moduleRoot(t)
	builderSrc, err := os.ReadFile(filepath.Join(root, "internal", "cert", "builder.go")) //nolint:gosec // G304: the module's own source
	if err != nil {
		t.Fatal(err)
	}
	fields := profileFieldCount(t, builderSrc)
	t.Run("checker_catches_planted_writes", func(t *testing.T) {
		if fields != 7 {
			t.Fatalf("Profile has %d fields; the planted unkeyed literals below assume 7", fields)
		}
		const ctor = "func BreakglassProfile() Profile { return Profile{CertType: 1, breakglass: true} }\n"
		for name, body := range map[string]string{
			"assign":              "func f(p *Profile) { p.breakglass = true }",
			"multi_assign":        "func f(p *Profile, x *int) { p.breakglass, *x = true, 1 }",
			"multi_assign_last":   "func f(p *Profile, x *int) { *x, (p.breakglass) = 1, true }",
			"embedded_selector":   "func f(r *Request) { r.Profile.breakglass = true }",
			"range_assign":        "func f(p *Profile, bs []bool) { for _, p.breakglass = range bs {} }",
			"keyed_elsewhere":     "func f() Profile { return Profile{breakglass: true} }",
			"keyed_elided":        "var v = map[string]Profile{\"x\": {breakglass: true}}",
			"unkeyed_literal":     "var v = Profile{1, 2, nil, nil, nil, false, true}",
			"unkeyed_elided":      "var v = []Profile{{1, 2, nil, nil, nil, false, true}}",
			"address_of":          "func f(p *Profile) { *(&p.breakglass) = true }",
			"address_as_argument": "func f(p *Profile) { set(&p.breakglass) }",
			"second_wrapper":      ctor + "func Other() Profile { return BreakglassProfile() }",
			"wrapper_func_value":  ctor + "var Other = BreakglassProfile",
			"wrapper_copy":        ctor + "var bg = BreakglassProfile()",
			"unsafe_import":       "import \"unsafe\"\nvar _ = unsafe.Sizeof(0)",
		} {
			g := markGuard{profileFields: fields}
			if err := g.check(name+".go", []byte("package cert\n"+body+"\n")); err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			if len(g.violations) == 0 {
				t.Errorf("%s: the checker found nothing in %q", name, body)
			}
		}
		// Controls: the constructor alone, and reads of the mark.
		g := markGuard{profileFields: fields}
		src := "package cert\n" + ctor + "func r(p Profile) bool { if p.breakglass { return true }; return p.breakglass && len(p.DefaultExtensions) == 1 }\n"
		if err := g.check("control.go", []byte(src)); err != nil {
			t.Fatal(err)
		}
		if len(g.violations) != 0 || len(g.ctorFiles) != 1 {
			t.Fatalf("control: violations %v, constructor writes %v; want none and one", g.violations, g.ctorFiles)
		}
	})
	t.Run("mark_set_only_in_constructor", func(t *testing.T) {
		g := markGuard{profileFields: fields}
		visited := walkGoFiles(t, root, func(rel string, src []byte) {
			if !strings.HasPrefix(rel, "internal/cert/") {
				return
			}
			if err := g.check(rel, src); err != nil {
				t.Errorf("%s: %v", rel, err)
			}
		})
		for _, v := range g.violations {
			t.Errorf("%s; only BreakglassProfile may set the break-glass mark, and nothing in internal/cert may wrap it", v)
		}
		if visited == 0 || !slices.Equal(g.ctorFiles, []string{"internal/cert/builder.go"}) {
			t.Fatalf("visited %d files; the mark is set inside BreakglassProfile in %v, want once in internal/cert/builder.go", visited, g.ctorFiles)
		}
	})
	t.Run("constructor_named_only_in_cert_and_breakglass", func(t *testing.T) {
		inBuilder := 0
		visited := walkGoFiles(t, root, func(rel string, src []byte) {
			lines := forbiddenRef(src, "BreakglassProfile", false)
			switch {
			case rel == "internal/cert/builder.go":
				inBuilder = len(lines)
			case strings.HasPrefix(rel, "internal/breakglass/"):
			default:
				for _, line := range lines {
					t.Errorf("%s:%d names BreakglassProfile; only internal/breakglass may sign break-glass certificates", rel, line)
				}
			}
		})
		if visited == 0 || inBuilder == 0 {
			t.Fatalf("visited %d files; builder.go names BreakglassProfile %d times, want at least 1", visited, inBuilder)
		}
	})
}

// FuzzParseBreakglassKeyID (03-14): ParseBreakglassKeyID never panics,
// refuses only with ErrKeyID, formats every key ID it accepts back to
// exactly the input, and no string is both a kbg1 key ID and one
// ParseKeyID accepts.
func FuzzParseBreakglassKeyID(f *testing.F) {
	for _, s := range []string{
		"kbg1/sub=owner/at=1700000000/ser=42",
		BreakglassKeyID{Operator: "a" + strings.Repeat("b", 63), At: math.MaxUint64, Serial: math.MaxUint64}.String(),
		"kbg1/sub=owner/at=0/ser=1",
		"kbg1/sub=owner/at=1/ser=0",
		"kbg1/sub=owner/at=01/ser=1",
		"kbg1/sub=ow/ner/at=1/ser=1",
		"kbg1/sub=owner/at=" + strconv.FormatUint(math.MaxUint64, 10) + "0/ser=1",
		validKeyIDString,
		"",
		"kbg1/",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		k, err := ParseBreakglassKeyID(s)
		if err != nil {
			if !errors.Is(err, ErrKeyID) {
				t.Fatalf("ParseBreakglassKeyID(%q) = %v, want ErrKeyID", s, err)
			}
			return
		}
		if got := k.String(); got != s {
			t.Fatalf("accepted kbg1 key ID %q formats back as %q", s, got)
		}
		if k.Serial == 0 {
			t.Fatalf("accepted kbg1 key ID %q with serial 0", s)
		}
		if _, err := ParseKeyID(s); err == nil {
			t.Fatalf("%q is both a kbg1 key ID and one ParseKeyID accepts", s)
		}
	})
}

// TestCheckSubjectKeyPointAlias (03-14, Bsk): whoever holds a plain private
// key signs as every sk key over its point, so CheckSubjectKey refuses a
// subject key over the CA key's point, sk or plain on either side and
// whatever the application string, and its rule agrees with
// trust.SigningIdentity on every pair of keys.
func TestCheckSubjectKeyPointAlias(t *testing.T) {
	isCA := func(sub, ca ssh.PublicKey) bool {
		err := CheckSubjectKey(sub, ca)
		return errors.Is(err, ErrSubjectKey) && strings.Contains(err.Error(), "subject key is the CA key")
	}
	withApp := func(app, keyType string, fields ...[]byte) ssh.PublicKey {
		var b cryptobyte.Builder
		addSSHString(&b, []byte(keyType))
		for _, f := range fields {
			addSSHString(&b, f)
		}
		addSSHString(&b, []byte(app))
		pub, err := ssh.ParsePublicKey(b.BytesOrPanic())
		if err != nil {
			t.Fatal(err)
		}
		return pub
	}
	edPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	point, err := ec.PublicKey.ECDH()
	if err != nil {
		t.Fatal(err)
	}
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := ssh.NewPublicKey(edPub)
	if err != nil {
		t.Fatal(err)
	}
	plainEC, err := ssh.NewPublicKey(&ec.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	other, err := ssh.NewPublicKey(&p384.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	sk := withApp("ssh:", ssh.KeyAlgoSKED25519, edPub)
	skOther := withApp("ssh:other", ssh.KeyAlgoSKED25519, edPub)
	skEC := withApp("ssh:", ssh.KeyAlgoSKECDSA256, []byte("nistp256"), point.Bytes())

	for _, c := range []struct {
		name    string
		sub, ca ssh.PublicKey
	}{
		{"sk_subject_over_plain_ca", sk, plain},
		{"plain_subject_over_sk_breakglass_ca", plain, sk},
		{"sk_subject_over_sk_ca_other_application", skOther, sk},
		{"sk_ecdsa_subject_over_plain_p256_ca", skEC, plainEC},
	} {
		if !isCA(c.sub, c.ca) {
			t.Errorf("%s: CheckSubjectKey = %v, want the subject key refused as the CA key", c.name, CheckSubjectKey(c.sub, c.ca))
		}
	}
	keys := []ssh.PublicKey{plain, sk, skOther, plainEC, skEC, other, newSKEd25519(t)}
	for i, a := range keys {
		for j, b := range keys {
			if same := trust.SigningIdentity(a) == trust.SigningIdentity(b); isCA(a, b) != same {
				t.Errorf("keys %d (%s) and %d (%s): CheckSubjectKey refuses them as the CA key: %v; trust.SigningIdentity equal: %v",
					i, a.Type(), j, b.Type(), isCA(a, b), same)
			}
		}
	}
}
