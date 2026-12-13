package krl

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/Labontese/certlease/internal/sshsig"
)

// TestOldNameRefused (03-13r): a KRL manifest signed by the ops key under
// the namespace with the old product name is refused, for its namespace;
// the same manifest signed under the current one is accepted.
func TestOldNameRefused(t *testing.T) {
	f := newManifestFixture(t)
	verify := func(t *testing.T, ns string) error {
		t.Helper()
		_, err := VerifyManifest(f.manifest, f.sign(t, f.ops, ns, f.manifest), f.krl, f.bundle, pinnedID, 1)
		return err
	}
	t.Run("manifest_old_namespace_refused", func(t *testing.T) {
		old := strings.Replace(Namespace, "certlease", "keyroster", 1)
		err := verify(t, old)
		// ErrSignature has other causes; sshsig's sentinel and its text
		// name this one.
		if want := fmt.Sprintf("signed under %q, want %q", old, Namespace); !errors.Is(err, ErrSignature) ||
			!errors.Is(err, sshsig.ErrNamespace) || !strings.HasSuffix(err.Error(), want) {
			t.Fatalf("VerifyManifest of a signature under %s = %v, want ErrSignature for the namespace: %s", old, err, want)
		}
	})
	t.Run("manifest_new_namespace_accepted", func(t *testing.T) {
		if err := verify(t, Namespace); err != nil {
			t.Fatalf("VerifyManifest of a signature under %s = %v, want accepted", Namespace, err)
		}
	})
}
