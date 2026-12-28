package serverclient

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
)

// TestAdminTrustVersion: the method sends a GET of the version's route
// (04-07) through AdminJSON, which signs it (TestAdminJSONSigns), decodes
// the answer as the server sent it, and refuses a body over the response
// limit as every admin call does.
func TestAdminTrustVersion(t *testing.T) {
	admin := edSigner(t)
	t.Run("path", func(t *testing.T) {
		if got := AdminTrustVersionPath(7); got != "/api/v1/admin/trust/7" {
			t.Fatalf("AdminTrustVersionPath(7) = %q", got)
		}
	})
	t.Run("decodes_the_answer", func(t *testing.T) {
		want := TrustResponse{Bundle: []byte("b"), BundleSigs: []byte("bs"), Policy: []byte("p"), PolicySigs: []byte("ps"), BundleVersion: 2, Custody: []KeyCustody{}}
		body, err := json.Marshal(want)
		if err != nil {
			t.Fatal(err)
		}
		var method, target string
		c := adminServer(t, func(w http.ResponseWriter, r *http.Request) {
			method, target = r.Method, r.RequestURI
			statusAnswer(http.StatusOK, string(body), nil)(w, r)
		})
		got, err := c.AdminTrustVersion(context.Background(), 2, admin)
		if err != nil {
			t.Fatal(err)
		}
		if method != http.MethodGet || target != "/api/v1/admin/trust/2" {
			t.Fatalf("sent %s %s", method, target)
		}
		if got.BundleVersion != 2 || string(got.Bundle) != "b" || string(got.BundleSigs) != "bs" || string(got.Policy) != "p" || string(got.PolicySigs) != "ps" {
			t.Fatalf("decoded %+v", got)
		}
	})
	t.Run("oversized_body_refused", func(t *testing.T) {
		over := `{"bundle":"` + strings.Repeat("A", maxResponse) + `"}`
		c := adminServer(t, statusAnswer(http.StatusOK, over, nil))
		if _, err := c.AdminTrustVersion(context.Background(), 1, admin); !errors.Is(err, ErrResponseTooLarge) {
			t.Fatalf("a body over the limit: %v", err)
		}
	})
	t.Run("refusal_is_an_http_error", func(t *testing.T) {
		c := adminServer(t, statusAnswer(http.StatusNotFound, `{"error":"`+AdminErrNoSuchVersion+`"}`, nil))
		_, err := c.AdminTrustVersion(context.Background(), 9, admin)
		var he *HTTPError
		if !errors.As(err, &he) || he.Code != http.StatusNotFound || !he.APIErrorIs(AdminErrNoSuchVersion) {
			t.Fatalf("error %v", err)
		}
	})
}
