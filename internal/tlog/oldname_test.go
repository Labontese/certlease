package tlog

import (
	"bytes"
	"reflect"
	"strings"
	"testing"
)

// TestOldNameRefused (03-13r): a log leaf under the domain tag with the old
// product name is refused; the same leaf under the current one decodes.
func TestOldNameRefused(t *testing.T) {
	want, _ := issueVector(t)
	// leafUnder is EncodeLeaf's output with domain written over LeafDomain,
	// which follows one length byte. Both tags have the same length, so no
	// other byte changes.
	leafUnder := func(t *testing.T, domain string) []byte {
		t.Helper()
		raw := EncodeLeaf(want)
		if len(domain) != len(LeafDomain) || !bytes.HasPrefix(raw[1:], []byte(LeafDomain)) {
			t.Fatalf("cannot write the tag %s over the domain tag of %x", domain, raw)
		}
		copy(raw[1:], domain)
		return raw
	}
	t.Run("leaf_old_domain_refused", func(t *testing.T) {
		old := strings.Replace(LeafDomain, "certlease", "keyroster", 1)
		// DecodeLeaf has one sentinel for every malformed leaf. This input
		// is well-formed apart from the tag (the twin decodes the same
		// bytes after it), so the sentinel can only mean the tag.
		if l, err := DecodeLeaf(leafUnder(t, old)); err != ErrMalformedLeaf { //nolint:errorlint // the tag check returns the bare sentinel
			t.Fatalf("DecodeLeaf of a leaf under %s = %+v, %v; want ErrMalformedLeaf", old, l, err)
		}
	})
	t.Run("leaf_new_domain_accepted", func(t *testing.T) {
		got, err := DecodeLeaf(leafUnder(t, LeafDomain))
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("DecodeLeaf of a leaf under %s = %+v, %v; want %+v", LeafDomain, got, err, want)
		}
	})
}
