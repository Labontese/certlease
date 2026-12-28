package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/Labontese/certlease/internal/serverclient"
	"github.com/Labontese/certlease/internal/trust"
	"github.com/Labontese/certlease/internal/wire"
)

// trustDocs is the four documents of one installed trust bundle version.
type trustDocs struct {
	bundle, bundleSigs, policy, policySigs []byte
}

// docsOf gives bundle version v documents of its own: each of the four
// differs from every other version's, and the policy is the base policy
// with the version and prev a successor's would carry, so that it parses.
func docsOf(t *testing.T, base []byte, v uint64) trustDocs {
	t.Helper()
	pol, err := trust.ParsePolicy(base)
	if err != nil {
		t.Fatal(err)
	}
	n := strconv.FormatUint(v, 10)
	pol.Version = v
	if v > 1 {
		pol.Prev = strings.Repeat(n, 64)
	}
	doc, err := pol.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	return trustDocs{bundle: []byte("bundle " + n), bundleSigs: []byte("bundle sigs " + n), policy: doc, policySigs: []byte("policy sigs " + n)}
}

// trustVersionEnv is an agent test environment whose signer has installed
// three trust bundles: version 3 is the status bundle, versions 1 and 2
// are served by GetBundle. Every version has documents of its own, and the
// map holds them by version.
func trustVersionEnv(t *testing.T) (*agentEnv, map[uint64]trustDocs) {
	t.Helper()
	e := newAgentEnv(t, false)
	st := *e.fake.statusNow()
	docs := map[uint64]trustDocs{}
	for v := uint64(1); v <= 3; v++ {
		docs[v] = docsOf(t, st.Policy, v)
	}
	cur := docs[3]
	st.BundleVersion, st.Bundle, st.BundleSigs, st.Policy, st.PolicySigs = 3, cur.bundle, cur.bundleSigs, cur.policy, cur.policySigs
	e.fake.setStatus(&st, nil)
	e.s.dropStatus()
	e.fake.mu.Lock()
	defer e.fake.mu.Unlock()
	e.fake.bundles = map[uint64]*wire.GetBundleResponse{}
	for v := uint64(1); v <= 2; v++ {
		d := docs[v]
		e.fake.bundles[v] = &wire.GetBundleResponse{Version: v, Bundle: d.bundle, BundleSigs: d.bundleSigs, Policy: d.policy, PolicySigs: d.policySigs}
	}
	return e, docs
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

// wantDocs fails unless r is bundle version v with exactly d's four
// documents, and carries no state of the signer's present.
func wantDocs(t *testing.T, r serverclient.TrustResponse, v uint64, d trustDocs) {
	t.Helper()
	if r.BundleVersion != v || !bytes.Equal(r.Bundle, d.bundle) || !bytes.Equal(r.BundleSigs, d.bundleSigs) ||
		!bytes.Equal(r.Policy, d.policy) || !bytes.Equal(r.PolicySigs, d.policySigs) {
		t.Fatalf("version %d: answer %+v, want the bundle %q, signatures %q, policy %q and policy signatures %q of that version",
			v, r, d.bundle, d.bundleSigs, d.policy, d.policySigs)
	}
	if r.DirectoryVersion != 0 || len(r.Custody) != 0 {
		t.Fatalf("version %d: the answer carries current state: directory %d, custody %v", v, r.DirectoryVersion, r.Custody)
	}
}

// TestAdminTrustVersion: GET /api/v1/admin/trust/{version} (04-07) serves
// an installed bundle of any version from 1 to the current one with the
// documents of that version, and refuses what it cannot serve.
func TestAdminTrustVersion(t *testing.T) {
	t.Run("serves_installed_version", func(t *testing.T) {
		e, docs := trustVersionEnv(t)
		seen := map[string]bool{}
		for _, v := range []uint64{1, 2} {
			rec := trustVersionGet(t, e, strconv.FormatUint(v, 10))
			r := decodeTrust(t, rec)
			wantDocs(t, r, v, docs[v])
			if rec.Header().Get(serverclient.CustodyHeader) == "" {
				t.Fatalf("version %d: no custody header on the answer", v)
			}
			seen[string(r.Policy)], seen[string(r.PolicySigs)] = true, true
		}
		// The fixture gives every version documents of its own; this checks
		// that it still does, so the comparison above can tell versions apart.
		if len(seen) != 4 {
			t.Fatalf("the two earlier versions share a policy or policy signatures (%d distinct documents, want 4)", len(seen))
		}
		if n := e.fake.count("GetBundle"); n != 2 {
			t.Fatalf("GetBundle called %d times for two earlier versions, want 2", n)
		}
	})
	t.Run("serves_current_version", func(t *testing.T) {
		e, docs := trustVersionEnv(t)
		wantDocs(t, decodeTrust(t, trustVersionGet(t, e, "3")), 3, docs[3])
		if n := e.fake.count("GetBundle"); n != 0 {
			t.Fatalf("the current version cost %d signer reads, want 0 (the status holds it)", n)
		}
	})
	t.Run("version_above_installed_not_found", func(t *testing.T) {
		e, _ := trustVersionEnv(t)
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
		e, _ := trustVersionEnv(t)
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
	// The three 503 answers that follow a signer read are logged, with the
	// version and the reason; the status failing is answered 503 without a
	// log line, as the other admin routes answer it (handleTrust,
	// handleHostsStatus).
	logged := func(t *testing.T, e *agentEnv, version float64, reason string) {
		t.Helper()
		var found bool
		for _, l := range e.log.Lines() {
			var rec map[string]any
			if json.Unmarshal([]byte(l), &rec) != nil || rec["msg"] != "admin trust bundle" {
				continue
			}
			found = true
			if rec["level"] != "WARN" || rec["version"] != version || !strings.Contains(l, reason) {
				t.Errorf("log line %s: want level WARN, version %v and %q", l, version, reason)
			}
		}
		if !found {
			t.Errorf("no \"admin trust bundle\" line in the log:\n%s", e.log.String())
		}
	}
	t.Run("signer_answers_other_version_503", func(t *testing.T) {
		e, docs := trustVersionEnv(t)
		d := docs[3]
		e.fake.mu.Lock()
		e.fake.bundles[2] = &wire.GetBundleResponse{Version: 3, Bundle: d.bundle, BundleSigs: d.bundleSigs, Policy: d.policy, PolicySigs: d.policySigs}
		e.fake.mu.Unlock()
		if rec := trustVersionGet(t, e, "2"); rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("the signer's answer for version 2 is version 3: %d %s", rec.Code, rec.Body.String())
		}
		logged(t, e, 2, "the signer answered bundle version 3 for version 2")
	})
	t.Run("signer_policy_not_parsing_503", func(t *testing.T) {
		e, docs := trustVersionEnv(t)
		e.fake.mu.Lock()
		e.fake.bundles[2] = &wire.GetBundleResponse{Version: 2, Bundle: docs[2].bundle, BundleSigs: docs[2].bundleSigs, Policy: []byte("not a policy")}
		e.fake.mu.Unlock()
		if rec := trustVersionGet(t, e, "2"); rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("an unparsable policy: %d %s", rec.Code, rec.Body.String())
		}
		logged(t, e, 2, "policy:")
	})
	t.Run("signer_failure_503", func(t *testing.T) {
		e, _ := trustVersionEnv(t)
		e.fake.dropBundle(1)
		if rec := trustVersionGet(t, e, "1"); rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("a bundle the signer does not have: %d %s", rec.Code, rec.Body.String())
		}
		logged(t, e, 1, "not_found")
		// The status read failing is the same refusal, before any bundle read.
		e, _ = trustVersionEnv(t)
		e.fake.setStatus(nil, errNotFound)
		e.s.dropStatus()
		if rec := trustVersionGet(t, e, "1"); rec.Code != http.StatusServiceUnavailable || e.fake.count("GetBundle") != 0 {
			t.Fatalf("no status: %d %s, GetBundle %d times", rec.Code, rec.Body.String(), e.fake.count("GetBundle"))
		}
	})
	t.Run("requires_admin", func(t *testing.T) {
		e, _ := trustVersionEnv(t)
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
	// The route takes the admin limiter's burst, after which it answers 429
	// with Retry-After and reads nothing from the signer.
	t.Run("admin_limiter_429", func(t *testing.T) {
		e := newAdminEnv(t, Limits{})
		e.fake.serveBundle(1, 1, []byte("bundle 1"))
		st := *e.fake.statusNow()
		st.BundleVersion = 2
		e.fake.setStatus(&st, nil)
		path := serverclient.AdminTrustPath + "/1"
		get := func() *httptest.ResponseRecorder {
			return serve(e.s.Handler(), signedReq(t, e.admin, http.MethodGet, path, path, nil, e.clock.Now()))
		}
		for i := range defaultAdminBurst {
			if res := get(); res.Code != http.StatusOK {
				t.Fatalf("GET %d = %d %s, want 200 (within the burst)", i+1, res.Code, res.Body)
			}
		}
		calls := e.fake.count("GetBundle")
		res := get()
		if res.Code != http.StatusTooManyRequests || res.Header().Get("Retry-After") == "" {
			t.Fatalf("GET burst+1 = %d %s (Retry-After %q), want 429 with Retry-After", res.Code, res.Body, res.Header().Get("Retry-After"))
		}
		if n := e.fake.count("GetBundle"); n != calls {
			t.Fatalf("the refused request cost %d signer reads, want none", n-calls)
		}
	})
}
