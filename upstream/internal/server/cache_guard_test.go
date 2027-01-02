package server

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"

	"workbuddy2api/internal/auth"
	"workbuddy2api/internal/pool"
)

func TestCacheGuardAdminAndChat641(t *testing.T) {
	p := testPoolWith(&auth.Auth{UID: "u1", AccessToken: "test-access", ExpiresAt: 9999999999})
	calls := 0
	low := strings.Replace(sseOK, `"prompt_tokens":1`, `"prompt_tokens":4000,"prompt_cache_hit_tokens":20,"prompt_cache_miss_tokens":1980`, 1)
	reply := low
	cfg := Config{Pool: p, APIKey: "test-admin",
		Upstream: newFakeUpstream(t, func(string) (int, string, bool) { calls++; return 200, reply, true })}
	h := NewHandler(cfg)
	req := func(method, url, body string, auth bool, want int) string {
		t.Helper()
		r := httptest.NewRequest(method, url, strings.NewReader(body))
		if auth {
			r.Header.Set("Authorization", "Bearer test-admin")
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("%s %s: got %d want %d %s", method, url, w.Code, want, w.Body.String())
		}
		if strings.Contains(w.Body.String(), "test-access") {
			t.Fatal("credential leaked")
		}
		return w.Body.String()
	}
	const route = "/admin/cache-guard"
	const policy = `{"enabled":true,"threshold":1,"consecutive":2,"min_tokens":1000}`
	req("GET", route, "", true, 404)
	req("PUT", route, policy, true, 404)
	cfg.AdminEnabled = true
	h = NewHandler(cfg)
	req("PUT", route, policy, false, 401)
	for _, bad := range []string{policy + "{}", `{"enabled":true}`, strings.Replace(policy, "true", "null", 1), strings.Replace(policy, ":2,", ":1,", 1), strings.Replace(policy, ":1,", ":100,", 1)} {
		req("PUT", route, bad, true, 400)
	}
	req("PUT", route, policy, true, 200)
	const chat = "/v1/chat/completions"
	const nonstream = `{"model":"glm-5.2","messages":[{"role":"user","content":"hi"}]}`
	const stream = `{"model":"glm-5.2","stream":true,"messages":[{"role":"user","content":"hi"}]}`
	req("POST", chat, nonstream, true, 200)
	reply = strings.Replace(low, `"prompt_cache_hit_tokens":20,`, "", 1)
	req("POST", chat, stream, true, 200)
	if len(p.CacheGuardStatus().Accounts) != 0 {
		t.Fatal("missing hit treated as zero")
	}
	reply = strings.Replace(low, "data: [DONE]", `data: {"error":{"message":"broken"}}`, 1)
	req("POST", chat, stream, true, 200)
	if len(p.CacheGuardStatus().Accounts) != 0 {
		t.Fatal("failed stream counted")
	}
	reply = "data: {\"choices\":[{\"delta\":{\"content\":\"partial\"}}],\"usage\":{\"prompt_cache_hit_tokens\":0,\"prompt_cache_miss_tokens\":2000}}\n\n"
	req("POST", chat, nonstream, true, 200)
	if len(p.CacheGuardStatus().Accounts) != 0 {
		t.Fatal("partial non-stream response counted")
	}
	reply = low
	req("POST", chat, nonstream, true, 200)
	if body := req("POST", chat, stream, true, 200); !strings.Contains(body, "[DONE]") {
		t.Fatal("trigger response altered")
	}
	if calls != 6 {
		t.Fatalf("replay %d", calls)
	}
	var s pool.CacheGuardStatus
	result := req("GET", route, "", true, 200)
	if json.Unmarshal([]byte(result), &s) != nil || len(s.Accounts) != 1 || s.Accounts[0].PauseID == "" || s.Accounts[0].Hit != 20 || s.Accounts[0].Miss != 1980 {
		t.Fatalf("invalid status %s", result)
	}
	req("POST", chat, stream, true, 503)
	if calls != 6 {
		t.Fatal("still dispatched")
	}
	review := `{"pause_id":"` + s.Accounts[0].PauseID + `"}`
	req("POST", route+"/resume", review, true, 200)
	req("POST", route+"/resume", review, true, 409)
	req("POST", chat, nonstream, true, 200)
}
