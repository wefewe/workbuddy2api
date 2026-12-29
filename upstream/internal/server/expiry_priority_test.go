package server

import (
	"net/http"
	"testing"
	"time"
)

func TestExpiringFirstNeverReplaysARefusal(t *testing.T) {
	for _, api := range []struct{ path, body string }{
		{policyChat, reserveChatBody}, {policySearch, reserveSearchBody},
		{policyImage, policyImageBody}, {policyVideo, policyVideoBody},
	} {
		for _, status := range []int{401, 403, 429} {
			calls := 0
			uid := ""
			client := policyClient(func(r *http.Request) *http.Response {
				calls++
				uid = r.Header.Get("X-User-Id")
				res := policyReply(status, "", "")
				if status == 429 {
					res.Header.Set("Retry-After", "120")
				}
				return res
			})
			a, b := reserveAuth("rich", 0), reserveAuth("due", 0)
			h := newSearchHandler(client, a, b)
			p := h.cfg.Pool
			p.SetExpiryPolicy(3*24*time.Hour, true)
			p.SetCredits(a.UID, 10000)
			p.SetRandomSource(func(int64) int64 { return 0 })
			q, ok := p.BeginBalanceFor(b)
			if !ok || !p.ApplyBalanceFor(b, 100, 30, b.AccessUnchanged(), q.WithExpiry(time.Now().Add(time.Hour).Unix(), 30)) {
				t.Fatal("expiry setup")
			}
			res := postWithReserve(h, api.path, api.body)
			if calls != 1 || uid != b.UID || res.Code < 400 {
				t.Fatalf("%s refusal %d: calls=%d uid=%q status=%d", api.path, status, calls, uid, res.Code)
			}
			if status == 429 && (res.Code != 429 || res.Header().Get("Retry-After") == "") {
				t.Fatalf("%s lost rate-limit details", api.path)
			}
			p.Close()
		}
	}
}
