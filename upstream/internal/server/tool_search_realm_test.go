package server

import (
	"net/http/httptest"
	"strings"
	"testing"
	"workbuddy2api/internal/auth"
)

func TestToolSearchRestrictedRealm(t *testing.T) {
	const endpoint = "/v1/tools/search"
	for _, tc := range []struct {
		path, body, only, account string
		status                    int
	}{
		{"/cn", `{"query":"x","realm":"cn"}`, "", "cn-user1", 200},
		{"/global", `{"query":"x","realm":"global"}`, "", "gl-user2", 200},
		{"", `{"query":"x","realm":"global"}`, "", "gl-user2", 200},
		{"/global", `{"query":"x","realm":"global"}`, "cn", "", 503},
		{"/cn", `{"query":"x","realm":"cn"}`, "global", "", 503},
		{"/cn", `{"query":"x","realm":"global"}`, "", "", 400},
		{"/global", `{"query":"x"}`, "", "", 400},
		{"/global", `{"query":"x","realm":null}`, "", "", 400},
		{"/other", `{"query":"x","realm":"other"}`, "", "", 400},
		{"", `{"query":"x","realm":" cn "}`, "", "", 400},
		{"/cn", `{"query":"x","realm":"cn"}{"query":"y"}`, "", "", 400},
	} {
		rec := &searchRecorder{}
		var auths []*auth.Auth
		if tc.only != "global" {
			auths = append(auths, &auth.Auth{UID: "cn-user1-private", AccessToken: "t", ExpiresAt: 9999999999})
		}
		if tc.only != "cn" {
			auths = append(auths, &auth.Auth{UID: "gl-user2-private", Domain: "www.workbuddy.ai", AccessToken: "t", ExpiresAt: 9999999999})
		}
		h := newSearchHandler(newSearchUpstream(t, rec, searchOK), auths...)
		req := httptest.NewRequest("POST", endpoint+tc.path, strings.NewReader(tc.body))
		req.Header.Set("X-WB-Want-Account", "1")
		res := httptest.NewRecorder()
		h.ServeHTTP(res, req)
		if got := res.Header().Get("X-WB-Group-Account"); res.Code != tc.status || got != tc.account || (rec.callCount() == 1) != (tc.account != "") || rec.callCount() > 1 {
			t.Fatalf("path=%s body=%s only=%s got status=%d account=%q calls=%d", tc.path, tc.body, tc.only, res.Code, got, rec.callCount())
		}
		for _, b := range rec.requestBodies() {
			if _, exists := b["realm"]; exists {
				t.Fatal("realm forwarded")
			}
		}
	}
}

func TestToolSearchScopeRejectsDowngradeAndHidesIdentifiers(t *testing.T) {
	rec := &searchRecorder{}
	h := newSearchHandler(newSearchUpstream(t, rec, `{"code":15001,"msg":"private-data"}`, searchOK),
		&auth.Auth{UID: "a-private", AccessToken: "t", ExpiresAt: 9999999999}, &auth.Auth{UID: "b-private", AccessToken: "t", ExpiresAt: 9999999999},
		&auth.Auth{UID: "c-private", Domain: "www.workbuddy.ai", AccessToken: "t", ExpiresAt: 9999999999})
	h.cfg.APIKey = "local"
	for _, status := range []int{401, 429} {
		req := httptest.NewRequest("POST", "/v1/tools/search/cn", strings.NewReader(`{"query":"x","realm":"cn"}`))
		if status != 401 {
			req.Header.Set("Authorization", "Bearer local")
		}
		res := httptest.NewRecorder()
		h.ServeHTTP(res, req)
		if res.Code != status || res.Header().Get("X-WB-Group-Account") != "" || strings.Contains(res.Body.String(), "private") {
			t.Fatalf("got %d, %s", res.Code, res.Body)
		}
	}
	if rec.callCount() != 1 {
		t.Fatalf("calls=%d", rec.callCount())
	}
	req := searchReq("{}")
	req.Header.Set("X-WB-Want-Account", "1")
	res := httptest.NewRecorder()
	setSearchAccount(res, req, "uid")
	setSearchAccount(res, req, "a\r\nb")
	if res.Header().Get("X-WB-Group-Account") != "" {
		t.Fatal("unsafe account label")
	}
}

func TestToolSearchSingleAttemptOnLegacyRoute(t *testing.T) {
	rec := &searchRecorder{}
	h := newSearchHandler(newSearchUpstream(t, rec, `{"code":15001,"msg":"private"}`, searchOK),
		&auth.Auth{UID: "a", AccessToken: "t", ExpiresAt: 9999999999}, &auth.Auth{UID: "b", AccessToken: "t", ExpiresAt: 9999999999})
	req := searchReq(`{"query":"x"}`)
	req.Header.Set("X-WB-Search-Attempts", "1")
	res := httptest.NewRecorder()
	h.ServeHTTP(res, req)
	if res.Code != 429 || rec.callCount() != 1 || strings.Contains(res.Body.String(), "private") {
		t.Fatalf("code=%d calls=%d", res.Code, rec.callCount())
	}
}
