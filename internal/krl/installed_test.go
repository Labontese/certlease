package krl

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

// installedFixed is the statement of the tests and of the pinned vector
// (04-07b): the hashes of the bytes "bundle" and "directory", directory
// version 3.
func installedFixed() Installed { return NewInstalled([]byte("bundle"), 3, []byte("directory")) }

// hexSum is the lowercase hex SHA-256 of s, computed without this package.
func hexSum(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// fixedComment is installedFixed's comment, written out by hand.
func fixedComment() string {
	return `certlease-installed/v1 {"bundle_sha256":"` + hexSum("bundle") + `","directory_version":3,"directory_sha256":"` + hexSum("directory") + `"}`
}

// TestInstalledStatement (04-07b): the statement has one canonical form and
// the reader accepts exactly that.
func TestInstalledStatement(t *testing.T) {
	bundle, dir := hexSum("bundle"), hexSum("directory")
	comment := func(t *testing.T, in Installed) string {
		t.Helper()
		c, err := in.Comment()
		if err != nil {
			t.Fatalf("Comment of %+v: %v", in, err)
		}
		return c
	}
	// refused asserts that the reader says c states nothing, for cause. It
	// never says ErrMalformed, which is a KRL or a set that is unusable.
	refused := func(t *testing.T, c, cause string) {
		t.Helper()
		got, err := ParseInstalled(c)
		if !errors.Is(err, ErrNoStatement) || errors.Is(err, ErrMalformed) || !strings.Contains(err.Error(), cause) || got != (Installed{}) {
			t.Fatalf("ParseInstalled(%q) = %+v, %v; want ErrNoStatement alone for %q", c, got, err, cause)
		}
	}
	// notEncoded asserts that in has no comment and no KRL.
	notEncoded := func(t *testing.T, in Installed, cause string) {
		t.Helper()
		c, err := in.Comment()
		if !errors.Is(err, ErrMalformed) || !strings.Contains(err.Error(), cause) || c != "" {
			t.Fatalf("Comment of %+v = %q, %v; want ErrMalformed for %q", in, c, err, cause)
		}
		if data, err := EncodeInstalled(Set{}, 1, testTime, in); !errors.Is(err, ErrMalformed) || data != nil {
			t.Fatalf("EncodeInstalled with %+v = %d bytes, %v; want ErrMalformed", in, len(data), err)
		}
	}
	statement := func(version uint64, dirSHA string) string {
		return `certlease-installed/v1 {"bundle_sha256":"` + bundle + `","directory_version":` +
			strconv.FormatUint(version, 10) + `,"directory_sha256":"` + dirSHA + `"}`
	}

	t.Run("round_trip", func(t *testing.T) {
		in := installedFixed()
		if in != (Installed{BundleSHA256: bundle, DirectoryVersion: 3, DirectorySHA256: dir}) {
			t.Fatalf("NewInstalled = %+v", in)
		}
		c := comment(t, in)
		if c != fixedComment() {
			t.Fatalf("Comment = %q, want %q", c, fixedComment())
		}
		if got, err := ParseInstalled(c); err != nil || got != in {
			t.Fatalf("ParseInstalled(%q) = %+v, %v; want %+v", c, got, err, in)
		}
	})
	t.Run("no_directory_is_version_zero", func(t *testing.T) {
		in := NewInstalled([]byte("bundle"), 0, nil)
		c := comment(t, in)
		if c != statement(0, "") {
			t.Fatalf("Comment = %q, want %q", c, statement(0, ""))
		}
		if got, err := ParseInstalled(c); err != nil || got != (Installed{BundleSHA256: bundle}) {
			t.Fatalf("ParseInstalled(%q) = %+v, %v", c, got, err)
		}
	})
	t.Run("version_zero_with_hash_refused", func(t *testing.T) {
		refused(t, statement(0, dir), "version 0 means that no directory is installed")
		notEncoded(t, NewInstalled([]byte("bundle"), 0, []byte("directory")), "version 0 means that no directory is installed")
	})
	t.Run("version_without_hash_refused", func(t *testing.T) {
		refused(t, statement(3, ""), "directory_sha256")
		notEncoded(t, NewInstalled([]byte("bundle"), 3, nil), "directory_sha256")
		refused(t, strings.Replace(fixedComment(), bundle, "", 1), "bundle_sha256")
		notEncoded(t, NewInstalled(nil, 0, nil), "bundle_sha256")
		refused(t, strings.Replace(fixedComment(), dir, dir[:62], 1), "directory_sha256")
		refused(t, strings.Replace(fixedComment(), bundle, strings.Repeat("g", 64), 1), "bundle_sha256")
	})
	// JSON that decodes and is no statement: the fields are checked by the
	// rules of Comment, whose ErrMalformed the reader does not pass on.
	t.Run("invalid_fields_are_no_statement_only", func(t *testing.T) {
		refused(t, "certlease-installed/v1 {}", "bundle_sha256")
		refused(t, "certlease-installed/v1 null", "bundle_sha256")
	})
	t.Run("unknown_key_refused", func(t *testing.T) {
		refused(t, strings.TrimSuffix(fixedComment(), "}")+`,"x":1}`, `unknown field "x"`)
	})
	t.Run("other_order_or_spaces_refused", func(t *testing.T) {
		for _, c := range []string{
			`certlease-installed/v1 {"directory_version":3,"bundle_sha256":"` + bundle + `","directory_sha256":"` + dir + `"}`,
			strings.Replace(fixedComment(), ",", ", ", 1),
			strings.Replace(fixedComment(), "v1 {", "v1  {", 1),
			fixedComment() + " ",
			fixedComment() + "\x00",
			fixedComment() + "{}",
			// encoding/json matches keys without regard to case.
			strings.Replace(fixedComment(), "bundle_sha256", "Bundle_SHA256", 1),
			strings.Replace(fixedComment(), "}", `,"directory_version":3}`, 1),
		} {
			refused(t, c, "not in the canonical form")
		}
	})
	t.Run("uppercase_hash_refused", func(t *testing.T) {
		refused(t, strings.Replace(fixedComment(), bundle, strings.ToUpper(bundle), 1), "bundle_sha256")
		refused(t, strings.Replace(fixedComment(), dir, strings.ToUpper(dir), 1), "directory_sha256")
	})
	t.Run("other_prefix_is_no_statement", func(t *testing.T) {
		refused(t, strings.Replace(fixedComment(), "/v1 ", "/v2 ", 1), "does not start with")
		refused(t, "a note about this KRL", "does not start with")
		refused(t, strings.TrimPrefix(fixedComment(), "certlease-installed/v1 "), "does not start with")
	})
	t.Run("empty_comment_is_no_statement", func(t *testing.T) {
		refused(t, "", "does not start with")
		p, err := Parse(rawKRL(0))
		if err != nil {
			t.Fatal(err)
		}
		refused(t, p.Comment, "does not start with")
	})
	t.Run("over_512_bytes_refused", func(t *testing.T) {
		if MaxInstalled != 512 || len(fixedComment()) > MaxInstalled {
			t.Fatalf("MaxInstalled %d, comment %d bytes", MaxInstalled, len(fixedComment()))
		}
		pad := func(n int) string { return fixedComment() + strings.Repeat(" ", n-len(fixedComment())) }
		refused(t, pad(MaxInstalled+1), "513 bytes")
		refused(t, pad(MaxInstalled), "not in the canonical form")
	})
}

// TestKRLInstalledVector (04-07b) pins a KRL with a statement
// (krl_installed_v1.hex): the set, version and time of krl_full_v1.hex with
// installedFixed as the comment. Its bytes are those of krl_full_v1.hex with
// the empty comment at bytes 40..44 replaced by the statement.
func TestKRLInstalledVector(t *testing.T) {
	read := func(name string) []byte {
		raw, err := os.ReadFile(filepath.Clean(vectorPath(name)))
		if err != nil {
			t.Fatal(err)
		}
		data, err := hex.DecodeString(strings.TrimSpace(string(raw)))
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	_, caA := seedKey(t, 0x00)
	_, caB := seedKey(t, 0x20)
	_, key := seedKey(t, 0x40)
	s := Set{
		Certs: []CertSection{
			{CAKey: caA, Serials: []uint64{5, 6, 9}, KeyIDs: []string{"kr1/ca=user/sub=alice/req=000102030405060708090a0b0c0d0e0f/pol=1/ser=7"}},
			{CAKey: caB, KeyIDs: []string{"kr2/ca=user/sub=bob/req=101112131415161718191a1b1c1d1e1f/pol=1/dir=1/roles=ops/ser=8"}},
		},
		Keys: []ssh.PublicKey{key},
	}
	data, err := EncodeInstalled(s, 1, testTime, installedFixed())
	if err != nil {
		t.Fatal(err)
	}
	goldenVector(t, "krl_installed_v1.hex", []byte(hex.EncodeToString(data)+"\n"))

	vector := read("krl_installed_v1.hex")
	full := read("krl_full_v1.hex")
	want := append([]byte(nil), full[:40]...)
	want = append(want, strings32([]byte(fixedComment()))...)
	want = append(want, full[44:]...)
	if hex.EncodeToString(vector) != hex.EncodeToString(want) {
		t.Fatalf("krl_installed_v1.hex is not krl_full_v1.hex with the statement as its comment:\ngot  %x\nwant %x", vector, want)
	}
	p, err := Parse(vector)
	if err != nil || !p.SameContent(s.Normalize()) {
		t.Fatalf("Parse of the vector: %+v, %v", p, err)
	}
	in, err := ParseInstalled(p.Comment)
	if err != nil || in != installedFixed() {
		t.Fatalf("the vector's statement: %+v, %v", in, err)
	}
	t.Logf("krl_installed_v1: %d bytes, SHA-256 %s", len(vector), SHA256Hex(vector))
}

// FuzzParseInstalled (04-07b, T-04-33): the reader never panics, every
// refusal wraps ErrNoStatement, and what it accepts is the canonical form
// of what it returns.
func FuzzParseInstalled(f *testing.F) {
	f.Add(fixedComment())
	f.Add(`certlease-installed/v1 {"bundle_sha256":"` + hexSum("bundle") + `","directory_version":0,"directory_sha256":""}`)
	f.Add("certlease-installed/v1 ")
	f.Add("certlease-installed/v1 null")
	f.Add("certlease-installed/v1 {}")
	f.Add("")
	f.Fuzz(func(t *testing.T, comment string) {
		in, err := ParseInstalled(comment)
		if err != nil {
			if !errors.Is(err, ErrNoStatement) || errors.Is(err, ErrMalformed) || in != (Installed{}) {
				t.Fatalf("ParseInstalled(%q) = %+v, %v", comment, in, err)
			}
			return
		}
		if back, err := in.Comment(); err != nil || back != comment || len(comment) > MaxInstalled {
			t.Fatalf("ParseInstalled(%q) = %+v, whose comment is %q, %v", comment, in, back, err)
		}
	})
}
