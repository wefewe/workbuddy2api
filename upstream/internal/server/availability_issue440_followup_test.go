package server

import (
	"fmt"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestIssue440BusySlotOmitsOtherMembersWait(t *testing.T) {
	for _, limit := range []int{0, 2} {
		t.Run(fmt.Sprintf("limit=%d", limit), func(t *testing.T) {
			a, b := reserveAuth("busy-cn", 0), reserveAuth("waiting-cn", 0)
			var calls atomic.Int32
			client := policyClient(func(req *http.Request) *http.Response {
				calls.Add(1)
				if req.Header.Get("Authorization") != "Bearer "+a.AccessToken {
					t.Error("a request reached a waiting account")
				}
				resp := policyReply(200, sseOK, "")
				resp.Header.Set("Content-Type", "text/event-stream")
				return resp
			})
			h := newSearchHandler(client, a, b)
			p := h.cfg.Pool
			p.SetMaxInFlight(1)
			p.SetAccountPolicy(false, limit)
			if p.PickExcludingForRealm(nil, "glm-5.2", "cn") == nil {
				t.Fatal("initial selection failed")
			}
			release := p.Lease(a)
			if release == nil {
				t.Fatal("failed to occupy a slot")
			}
			defer release()
			p.CooldownSoftRate(b.UID, time.Minute, time.Now().Add(3*time.Hour), "429 rate limit")
			res := postWithReserve(h, policyChat, reserveChatBody)
			assertJSONErrorCode(t, res.Body.String(), "no_healthy_account")
			if res.Code != http.StatusServiceUnavailable || !strings.Contains(res.Body.String(), `"reason":"unavailable"`) ||
				p.ServableForRealm("cn") || calls.Load() != 0 {
				t.Fatalf("blocked: status=%d calls=%d body=%s", res.Code, calls.Load(), res.Body)
			}
			if wait := res.Header().Get("Retry-After"); wait != "" {
				t.Errorf("another member's deadline blocked the entire pool for %s seconds", wait)
			}
			release()
			res = postWithReserve(h, policyChat, reserveChatBody)
			if res.Code != http.StatusOK || !p.ServableForRealm("cn") || calls.Load() != 1 {
				t.Fatalf("released: status=%d calls=%d body=%s", res.Code, calls.Load(), res.Body)
			}
		})
	}
}

func TestIssue440TimeoutCannotInvalidateAccount(t *testing.T) {
	for _, code := range []int{401, 12153} {
		t.Run(fmt.Sprint(code), func(t *testing.T) {
			var calls atomic.Int32
			client := policyClient(func(*http.Request) *http.Response {
				calls.Add(1)
				return policyReply(http.StatusRequestTimeout, fmt.Sprintf(`{"code":%d,"message":"private-marker"}`, code), "")
			})
			a := reserveAuth("timeout-cn", 0)
			h := newSearchHandler(client, a, reserveAuth("standby-cn", 0))
			p := h.cfg.Pool
			p.SetSingleAccount(true)
			p.SetCredits(a.UID, 4000)
			for attempt := int32(1); attempt <= 3; attempt++ {
				res := postWithReserve(h, policyChat, reserveChatBody)
				st, _ := p.Status(a.UID)
				if res.Code != http.StatusServiceUnavailable || calls.Load() != attempt || strings.Contains(res.Body.String(), "private-marker") ||
					st.Disabled || st.AuthFailures != 0 || st.InFlight != 0 || !p.ServableForRealm("cn") {
					t.Fatalf("attempt=%d status=%d calls=%d authFailures=%d disabled=%t reason=%q body=%s",
						attempt, res.Code, calls.Load(), st.AuthFailures, st.Disabled, st.DisabledReason, res.Body)
				}
				assertJSONErrorCode(t, res.Body.String(), "auth_gateway_unavailable")
			}
		})
	}
}
