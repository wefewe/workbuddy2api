package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"workbuddy2api/internal/auth"
)

func TestRealmIsolationAcrossStatusChatAndSearch(t *testing.T) {
	auth.SetGlobalEnabled(false)
	t.Cleanup(func() { auth.SetGlobalEnabled(true) })
	g := &auth.Auth{UID: "global-1", Domain: "www.workbuddy.ai", AccessToken: "international", ExpiresAt: 4102444800}
	cf := newRealmFake(t)
	p := testPoolWith(g)
	h := NewHandler(Config{Pool: p, Upstream: cf.up, GlobalEnabled: true})
	get := func(path string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest("GET", path, nil))
		return rec
	}
	if res := get("/healthz"); res.Code != http.StatusServiceUnavailable {
		t.Fatalf("health status %d: %s", res.Code, res.Body)
	}
	var status struct {
		Healthy, Disabled int
		Realms            map[string]map[string]int `json:"realm_totals"`
		Accounts          []struct {
			Realm       string
			Unavailable bool `json:"realm_unavailable"`
			Disabled    bool
		}
	}
	if err := json.Unmarshal(get("/status").Body.Bytes(), &status); err != nil || status.Healthy != 0 ||
		status.Disabled != 1 || status.Realms["cn"]["total"] != 0 || status.Realms["global"]["disabled"] != 1 ||
		len(status.Accounts) != 1 || !status.Accounts[0].Unavailable || status.Accounts[0].Realm != "global" || status.Accounts[0].Disabled {
		t.Fatalf("incorrect realm status: %+v err=%v", status, err)
	}
	for _, model := range []string{"m", "cn:m", "global:m"} {
		res := postWithReserve(h, policyChat, strings.Replace(reserveChatBody, "glm-5.2", model, 1))
		if res.Code != http.StatusServiceUnavailable {
			t.Fatalf("disabled account admitted for model %q: status=%d", model, res.Code)
		}
	}
	if cf.path != "" || cf.authz != "" || len(h.probeCandidates()) != 0 {
		t.Fatal("disabled account was sent or offered for a task probe")
	}
	rec := &searchRecorder{}
	search := newSearchHandler(newSearchUpstream(t, rec, searchOK), g)
	for _, body := range []string{`{"query":"test"}`, `{"query":"test","realm":"cn"}`, `{"query":"test","realm":"global"}`} {
		res := postWithReserve(search, policySearch, body)
		if res.Code != http.StatusServiceUnavailable || rec.callCount() != 0 {
			t.Fatalf("search admitted unavailable credential: status=%d calls=%d", res.Code, rec.callCount())
		}
	}
	auth.SetGlobalEnabled(true)
	if get("/healthz").Code != http.StatusOK {
		t.Fatal("health did not recover after region was reenabled")
	}
	if res := postWithReserve(h, policyChat, reserveChatBody); res.Code != http.StatusServiceUnavailable {
		t.Fatal("global-only pool incorrectly accepted domestic request")
	}
	res := postWithReserve(h, policyChat, strings.Replace(reserveChatBody, "glm-5.2", "global:m", 1))
	if res.Code != http.StatusOK || cf.authz != "Bearer international" {
		t.Fatalf("international route did not recover: status=%d", res.Code)
	}
}
