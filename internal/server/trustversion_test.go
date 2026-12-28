package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"github.com/Labontese/certlease/internal/serverclient"
	"github.com/Labontese/certlease/internal/wire"
)

// trustVersionEnv is an agent test environment whose signer has installed
// three trust bundles: version 3 is the status bundle, versions 1 and 2
// are served by GetBundle.
func trustVersionEnv(t *testing.T) *agentEnv {
	t.Helper()
	e := newAgentEnv(t, false)
	st := *e.fake.statusNow()
	st.BundleVersion, st.Bundle = 3, []byte("bundle 3")
	e.fake.setStatus(&st, nil)
	e.s.dropStatus()
	e.fake.serveBundle(1, 1, []byte("bundle 1"))
	e.fake.serveBundle(2, 2, []byte("bundle 2"))
	return e
}

// trustVersionGet asks the main handler for bundle version ver.
func trustVersionGet(t *testing.T, e *agentEnv, ver string) *httptest.ResponseRecorder {
	t.Helper()
	return e.adminDo(t, http.MethodGet, serverclient.AdminTrustPath+"/"+ver, nil)
}

// decodeTrust decodes a 200 answer of the route.
func decodeTrust(t *testing.T, rec *httptest.ResponseRecorder) serverclient.TrustResponse {
	t.Helper()
	var r serverclient.TrustResponse
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &r) != nil {
		t.Fatalf("answer %d %s", rec.Code, rec.Body.String())
	}
	return r
}

// TestAdminTrustVersion: GET /api/v1/admin/trust/{version} (04-07) serves
// an installed bundle of any version from 1 to the current one with the
// documents of that version, and refuses what it cannot serve.
func TestAdminTrustVersion(t *testing.T) {
	t.Run("serves_installed_version", func(t *testing.T) {
		e := trustVersionEnv(t)
		st := e.fake.statusNow()
		for _, v := range []uint64{1, 2} {
			rec := trustVersionGet(t, e, strconv.FormatUint(v, 10))
			r := decodeTrust(t, rec)
			want := "bundle " + strconv.FormatUint(v, 10)
			if r.BundleVersion != v || string(r.Bundle) != want || string(r.BundleSigs) != "bundle sigs" ||
				!bytes.Equal(r.Policy, st.Policy) || !bytes.Equal(r.PolicySigs, st.PolicySigs) {
				t.Fatalf("version %d: answer %+v", v, r)
			}
			if r.DirectoryVersion != 0 || len(r.Custody) != 0 {
				t.Fatalf("version %d: the answer carries current state: directory %d, custody %v", v, r.DirectoryVersion, r.Custody)
			}
			if rec.Header().Get(serverclient.CustodyHeader) == "" {
				t.Fatalf("version %d: no custody header on the answer", v)
			}
		}
		if n := e.fake.count("GetBundle"); n != 2 {
			t.Fatalf("GetBundle called %d times for two earlier versions, want 2", n)
		}
	})
	t.Run("serves_current_version", func(t *testing.T) {
		e := trustVersionEnv(t)
		st := e.fake.statusNow()
		r := decodeTrust(t, trustVersionGet(t, e, "3"))
		if r.BundleVersion != 3 || !bytes.Equal(r.Bundle, st.Bundle) || !bytes.Equal(r.BundleSigs, st.BundleSigs) ||
			!bytes.Equal(r.Policy, st.Policy) || !bytes.Equal(r.PolicySigs, st.PolicySigs) {
			t.Fatalf("the current version: answer %+v", r)
		}
		if n := e.fake.count("GetBundle"); n != 0 {
			t.Fatalf("the current version cost %d signer reads, want 0 (the status holds it)", n)
		}
	})
	t.Run("version_above_installed_not_found", func(t *testing.T) {
		e := trustVersionEnv(t)
		for _, v := range []string{"4", "5", "18446744073709551615"} {
			rec := trustVersionGet(t, e, v)
			var apiErr serverclient.APIError
			if rec.Code != http.StatusNotFound || json.Unmarshal(rec.Body.Bytes(), &apiErr) != nil || apiErr.Error != serverclient.AdminErrNoSuchVersion {
				t.Errorf("version %s: %d %s", v, rec.Code, rec.Body.String())
			}
		}
		if n := e.fake.count("GetBundle"); n != 0 {
			t.Fatalf("a version above the installed one cost %d signer reads, want 0", n)
		}
	})
	t.Run("version_zero_or_malformed_refused", func(t *testing.T) {
		e := trustVersionEnv(t)
		for _, v := range []string{"0", "00", "01", "x", "-1", "+1", "1.5", "0x1", "18446744073709551616", "99999999999999999999999"} {
			rec := trustVersionGet(t, e, v)
			var apiErr serverclient.APIError
			if rec.Code != http.StatusBadRequest || json.Unmarshal(rec.Body.Bytes(), &apiErr) != nil || apiErr.Error != serverclient.AdminErrBadVersion {
				t.Errorf("version %q: %d %s", v, rec.Code, rec.Body.String())
			}
		}
		if n := e.fake.count("GetBundle"); n != 0 {
			t.Fatalf("a refused version cost %d signer reads, want 0", n)
		}
	})
	t.Run("signer_answers_other_version_503", func(t *testing.T) {
		e := trustVersionEnv(t)
		e.fake.serveBundle(2, 3, []byte("bundle 3"))
		if rec := trustVersionGet(t, e, "2"); rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("the signer's answer for version 2 is version 3: %d %s", rec.Code, rec.Body.String())
		}
	})
	t.Run("signer_policy_not_parsing_503", func(t *testing.T) {
		e := trustVersionEnv(t)
		e.fake.mu.Lock()
		e.fake.bundles[2] = &wire.GetBundleResponse{Version: 2, Bundle: []byte("bundle 2"), BundleSigs: []byte("bundle sigs"), Policy: []byte("not a policy")}
		e.fake.mu.Unlock()
		if rec := trustVersionGet(t, e, "2"); rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("an unparsable policy: %d %s", rec.Code, rec.Body.String())
		}
	})
	t.Run("signer_failure_503", func(t *testing.T) {
		e := trustVersionEnv(t)
		e.fake.dropBundle(1)
		if rec := trustVersionGet(t, e, "1"); rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("a bundle the signer does not have: %d %s", rec.Code, rec.Body.String())
		}
		// The status read failing is the same refusal, before any bundle read.
		e = trustVersionEnv(t)
		e.fake.setStatus(nil, errNotFound)
		e.s.dropStatus()
		if rec := trustVersionGet(t, e, "1"); rec.Code != http.StatusServiceUnavailable || e.fake.count("GetBundle") != 0 {
			t.Fatalf("no status: %d %s, GetBundle %d times", rec.Code, rec.Body.String(), e.fake.count("GetBundle"))
		}
	})
	t.Run("requires_admin", func(t *testing.T) {
		e := trustVersionEnv(t)
		path := serverclient.AdminTrustPath + "/1"
		unsigned := httptest.NewRequest(http.MethodGet, path, nil)
		unsigned.Host = testRPID
		stranger := signedReq(t, newSigner(t), http.MethodGet, path, path, nil, e.clock.Now())
		for name, req := range map[string]*http.Request{"unsigned": unsigned, "not_an_admin": stranger} {
			if rec := serve(e.s.Handler(), req); rec.Code != http.StatusUnauthorized || rec.Body.String() != uniform401 {
				t.Errorf("%s: %d %q", name, rec.Code, rec.Body.String())
			}
		}
		if n := e.fake.count("GetBundle"); n != 0 {
			t.Fatalf("a request that is no admin's cost %d signer reads, want 0", n)
		}
	})
}
