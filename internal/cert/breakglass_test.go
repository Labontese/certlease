package cert

import (
	"crypto/rand"
	"errors"
	"go/scanner"
	"go/token"
	"maps"
	"math"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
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
		req.Profile = DefaultUserProfile()
		c, err := Build(req, ca, rand.Reader)
		wantRefused(t, c, err, ErrKeyID)
	})
	t.Run("kr_under_breakglass_profile_refused", func(t *testing.T) {
		req, ca := breakglassReq(t)
		req.BreakglassKeyID = BreakglassKeyID{}
		req.KeyID = KeyID{CA: "user", Subject: "owner", Request: testRequestHex, Policy: 1, Serial: 42}
		c, err := Build(req, ca, rand.Reader)
		wantRefused(t, c, err, ErrKeyID)
		// The same request under the user profile is signed, so the
		// profile mark alone refused it.
		req.Profile = DefaultUserProfile()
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
}

// markSites returns the lines of src that set a struct field named name: a
// composite literal key (name:) or an assignment to a selector (x.name =).
func markSites(src []byte, name string) []int {
	fset := token.NewFileSet()
	file := fset.AddFile("src.go", fset.Base(), len(src))
	var s scanner.Scanner
	s.Init(file, src, nil, 0)
	type tok struct {
		pos token.Pos
		tok token.Token
		lit string
	}
	var toks []tok
	for {
		pos, t, lit := s.Scan()
		if t == token.EOF {
			break
		}
		toks = append(toks, tok{pos, t, lit})
	}
	var lines []int
	for i, t := range toks {
		if t.tok != token.IDENT || t.lit != name || i+1 >= len(toks) {
			continue
		}
		next := toks[i+1].tok
		selector := i > 0 && toks[i-1].tok == token.PERIOD
		if next == token.COLON || (selector && next == token.ASSIGN) {
			lines = append(lines, fset.Position(t.pos).Line)
		}
	}
	return lines
}

// TestBreakglassProfileGuard (03-14): only BreakglassProfile marks a
// profile as break-glass, and no code but internal/cert and
// internal/breakglass names BreakglassProfile, so no other package can
// sign a kbg1 key ID. The mark is unexported, so code outside
// internal/cert cannot set it at all; inside, it is set once. Each walk
// asserts that it visited files, as TestSignCertOnlyInBuild does.
func TestBreakglassProfileGuard(t *testing.T) {
	root := moduleRoot(t)
	t.Run("mark_set_only_in_constructor", func(t *testing.T) {
		if got, want := markSites([]byte("package x\nvar p = P{breakglass: true}\nfunc f(p *P) { p.breakglass = true; _ = p.breakglass }\n"), "breakglass"), []int{2, 3}; !slices.Equal(got, want) {
			t.Fatalf("markSites self-check: lines %v, want %v", got, want)
		}
		sites := map[string]int{}
		visited := walkGoFiles(t, root, func(rel string, src []byte) {
			if !strings.HasPrefix(rel, "internal/cert/") {
				return
			}
			if n := len(markSites(src, "breakglass")); n > 0 {
				sites[rel] = n
			}
		})
		if visited == 0 || len(sites) != 1 || sites["internal/cert/builder.go"] != 1 {
			t.Fatalf("visited %d files; the break-glass mark is set at %v, want once in internal/cert/builder.go", visited, sites)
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
