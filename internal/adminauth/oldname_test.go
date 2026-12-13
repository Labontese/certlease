package adminauth

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"testing"

	"github.com/Labontese/certlease/internal/sshsig"
	"github.com/Labontese/certlease/internal/trust"
)

// TestOldNameRefused (03-13r): an admin API request signed under the
// namespace with the old product name, over a message that starts with it,
// is refused with ErrNamespace; its twin under the current namespace is
// accepted.
func TestOldNameRefused(t *testing.T) {
	const nonce = "0123456789abcdef0123456789abcdef"
	admin := newEd25519Signer(t)
	// verify signs the fixed request as Sign does, with ns as both the
	// SSHSIG namespace and the message's first line, and verifies it.
	verify := func(t *testing.T, ns string) (string, error) {
		t.Helper()
		digest := sha256.Sum256([]byte(testBody))
		rest, ok := bytes.CutPrefix(Message(testOrigin, "POST", testPath, digest, tNow.Unix(), nonce), []byte(Namespace+"\n"))
		if !ok {
			t.Fatal("an admin message does not start with the namespace line")
		}
		sig, err := sshsig.Sign(rand.Reader, admin, ns, append([]byte(ns+"\n"), rest...))
		if err != nil {
			t.Fatal(err)
		}
		h := http.Header{}
		h.Set(HeaderTime, strconv.FormatInt(tNow.Unix(), 10))
		h.Set(HeaderNonce, nonce)
		h.Set(HeaderBodySHA256, hex.EncodeToString(digest[:]))
		h.Set(HeaderSignature, base64.StdEncoding.EncodeToString(sig))
		name, _, _, err := Verify(h, testOrigin, "POST", testPath, tNow, []trust.AdminKey{adminOf("alice", admin)})
		return name, err
	}
	t.Run("admin_request_old_namespace_refused", func(t *testing.T) {
		old := strings.Replace(Namespace, "certlease", "keyroster", 1)
		_, err := verify(t, old)
		if want := fmt.Sprintf("signed under %q, want %q", old, Namespace); !errors.Is(err, ErrNamespace) ||
			!errors.Is(err, sshsig.ErrNamespace) || !strings.HasSuffix(err.Error(), want) {
			t.Fatalf("Verify of a request signed under %s = %v, want ErrNamespace: %s", old, err, want)
		}
	})
	t.Run("admin_request_new_namespace_accepted", func(t *testing.T) {
		if name, err := verify(t, Namespace); err != nil || name != "alice" {
			t.Fatalf("Verify of a request signed under %s = %q, %v; want alice", Namespace, name, err)
		}
	})
}
