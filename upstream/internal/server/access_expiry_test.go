package server

import (
	"context"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"workbuddy2api/internal/auth"
)

func earlyExpiryAccount() *auth.Auth {
	a := reserveAuth("early-expiry", 0)
	a.RefreshToken = "private-refresh"
	return a
}

func earlyExpiryReply() *http.Response {
	return policyReply(401, `{"error":"invalid_token","error_description":"access token expired"}`,
		`Bearer error="invalid_token", error_description="the access token has expired"`)
}

func earlyExpiryRenewal() *http.Response {
	return policyReply(200, `{"code":0,"data":{"accessToken":"fresh-local","refreshToken":"rotated-refresh","expiresIn":3600}}`, "")
}

func earlyExpiryChat(body string) *http.Response {
	res := policyReply(200, body, "")
	res.Header.Set("Content-Type", "text/event-stream")
	return res
}

func TestEarlyAccessExpiryNextIndependentRequest(t *testing.T) {
	for _, tc := range []struct {
		path, request, ok string
		frame             bool
	}{
		{policyChat, reserveChatBody, sseOK, false},
		{policyChat, reserveChatBody, sseOK, true},
		{policyImage, policyImageBody, imageOK, false},
		{policyVideo, policyVideoBody, videoSubmitOK, false},
		{policySearch, reserveSearchBody, searchOK, false},
	} {
		t.Run(tc.path, func(t *testing.T) {
			a := earlyExpiryAccount()
			var protected, exchanges atomic.Int32
			h := newSearchHandler(policyClient(func(r *http.Request) *http.Response {
				if strings.HasSuffix(r.URL.Path, "/token/refresh") {
					exchanges.Add(1)
					return earlyExpiryRenewal()
				}
				if protected.Add(1) == 1 {
					if tc.frame {
						return earlyExpiryChat("data: " + `{"error":{"code":"token_expired","message":"access token expired"}}` + "\n\ndata: [DONE]\n\n")
					}
					return earlyExpiryReply()
				}
				if !strings.Contains(r.Header.Get("Authorization"), "fresh-local") {
					t.Error("reused an expired credential")
				}
				if tc.path == policyChat {
					return earlyExpiryChat(tc.ok)
				}
				return policyReply(200, tc.ok, "")
			}), a)
			first := postWithReserve(h, tc.path, tc.request)
			st, _ := h.cfg.Pool.Status(a.UID)
			if first.Code != 503 || !strings.Contains(first.Body.String(), `"code":"token_expired"`) || exchanges.Load() != 0 || protected.Load() != 1 ||
				st.AuthFailures != 0 || st.Disabled || st.InFlight != 0 || !h.cfg.Pool.PendingAccessRefresh(a, a.RefreshSnapshot()) {
				t.Fatalf("expiry response=%d body=%s exchanges=%d requests=%d state=%+v", first.Code, first.Body, exchanges.Load(), protected.Load(), st)
			}
			next := postWithReserve(h, tc.path, tc.request)
			st, _ = h.cfg.Pool.Status(a.UID)
			if next.Code != 200 || exchanges.Load() != 1 || protected.Load() != 2 || st.Disabled || st.InFlight != 0 || h.cfg.Pool.PendingAccessRefresh(a, a.RefreshSnapshot()) {
				t.Fatalf("next response=%d body=%s exchanges=%d requests=%d state=%+v", next.Code, next.Body, exchanges.Load(), protected.Load(), st)
			}
		})
	}
}

func TestConcurrentEarlyAccessExpirySharesRefresh(t *testing.T) {
	const requests = 5
	a := earlyExpiryAccount()
	var stale, fresh, exchanges atomic.Int32
	barrier := make(chan struct{})
	h := newSearchHandler(policyClient(func(r *http.Request) *http.Response {
		if strings.HasSuffix(r.URL.Path, "/token/refresh") {
			exchanges.Add(1)
			return earlyExpiryRenewal()
		}
		if strings.Contains(r.Header.Get("Authorization"), "fresh-local") {
			fresh.Add(1)
			return earlyExpiryChat(sseOK)
		}
		if stale.Add(1) == requests {
			close(barrier)
		}
		select {
		case <-barrier:
		case <-time.After(5 * time.Second):
			t.Error("not all concurrent requests reached the protected endpoint")
		}
		return earlyExpiryReply()
	}), a)
	for _, want := range []int{503, 200} {
		codes := make(chan int, requests)
		for range requests {
			go func() { codes <- postWithReserve(h, policyChat, reserveChatBody).Code }()
		}
		for range requests {
			if code := <-codes; code != want {
				t.Errorf("response=%d want=%d", code, want)
			}
		}
		st, _ := h.cfg.Pool.Status(a.UID)
		if st.Disabled || st.AuthFailures != 0 || st.InFlight != 0 || stale.Load() != requests || (want == 503 && exchanges.Load() != 0) {
			t.Fatalf("status=%d stale=%d exchanges=%d state=%+v", want, stale.Load(), exchanges.Load(), st)
		}
	}
	if fresh.Load() != requests || exchanges.Load() != 1 {
		t.Fatalf("fresh=%d exchanges=%d", fresh.Load(), exchanges.Load())
	}
}

func TestEarlyAccessExpiryIgnoresReplacement(t *testing.T) {
	for _, when := range []string{"in place", "before response", "after response"} {
		t.Run(when, func(t *testing.T) {
			a, b := earlyExpiryAccount(), earlyExpiryAccount()
			b.RefreshToken = "replacement"
			p := testPoolWith(a)
			var protected, exchanges atomic.Int32
			client := policyClient(func(r *http.Request) *http.Response {
				if strings.HasSuffix(r.URL.Path, "/token/refresh") {
					exchanges.Add(1)
					return earlyExpiryRenewal()
				}
				if protected.Add(1) > 1 {
					return earlyExpiryChat(sseOK)
				}
				switch when {
				case "in place":
					a.Lock()
					a.RefreshToken = b.RefreshToken
					a.Unlock()
				case "before response":
					p.SyncToDir([]*auth.Auth{b})
				}
				return earlyExpiryReply()
			})
			h := NewHandler(Config{Pool: p, Upstream: client})
			first := postWithReserve(h, policyChat, reserveChatBody)
			if when == "after response" {
				p.SyncToDir([]*auth.Auth{b})
			}
			current := p.AuthByUID(a.UID)
			if first.Code != 503 || current.RefreshTokenValue() != b.RefreshToken || p.PendingAccessRefresh(current, current.RefreshSnapshot()) {
				t.Fatalf("an old failure followed the new login, response=%d", first.Code)
			}
			next := postWithReserve(h, policyChat, reserveChatBody)
			st, _ := p.Status(a.UID)
			if next.Code != 200 || exchanges.Load() != 0 || protected.Load() != 2 || st.AuthFailures != 0 || st.Disabled {
				t.Fatalf("response=%d exchanges=%d requests=%d state=%+v", next.Code, exchanges.Load(), protected.Load(), st)
			}
		})
	}
}

func TestEarlyAccessExpiryWaitAndRejection(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
		body   string
		wait   bool
	}{
		{"wait", 401, `{"code":"token_expired"}`, true},
		{"refresh revoked", 401, `{"code":"token_revoked"}`, false},
		{"refresh denied", 401, `{"code":12153}`, false},
		{"refresh rate", 429, `{"message":"too many requests"}`, false},
		{"refresh unavailable", 503, `{"message":"temporarily unavailable"}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := earlyExpiryAccount()
			var exchanges, protected atomic.Int32
			h := newSearchHandler(policyClient(func(r *http.Request) *http.Response {
				if strings.HasSuffix(r.URL.Path, "/token/refresh") {
					exchanges.Add(1)
				} else {
					protected.Add(1)
					if !tc.wait {
						return earlyExpiryReply()
					}
				}
				res := policyReply(tc.status, tc.body, "")
				if tc.wait || tc.status == 429 || tc.status == 503 {
					res.Header.Set("Retry-After", "120")
				}
				return res
			}), a)
			first := postWithReserve(h, policyChat, reserveChatBody)
			if first.Code != 503 || exchanges.Load() != 0 || tc.wait && first.Header().Get("Retry-After") == "" {
				t.Fatalf("first=%d retry=%s exchanges=%d", first.Code, first.Header().Get("Retry-After"), exchanges.Load())
			}
			want := int32(1)
			if tc.wait {
				want = 0
			}
			for range 2 {
				res := postWithReserve(h, policyChat, reserveChatBody)
				st, _ := h.cfg.Pool.Status(a.UID)
				if (res.Code != 503 && res.Code != 429) || exchanges.Load() != want || protected.Load() != 1 || st.InFlight != 0 {
					t.Fatalf("status=%d exchanges=%d requests=%d state=%+v", res.Code, exchanges.Load(), protected.Load(), st)
				}
			}
		})
	}
}

func TestEarlyAccessExpiryCannotForceRepeatedExchange(t *testing.T) {
	a := earlyExpiryAccount()
	var protected, exchanges atomic.Int32
	h := newSearchHandler(policyClient(func(r *http.Request) *http.Response {
		if strings.HasSuffix(r.URL.Path, "/token/refresh") {
			exchanges.Add(1)
			return earlyExpiryRenewal()
		}
		protected.Add(1)
		return earlyExpiryReply()
	}), a)
	for range 3 {
		res := postWithReserve(h, policyChat, reserveChatBody)
		if res.Code != 503 {
			t.Errorf("response=%d", res.Code)
		}
	}
	if exchanges.Load() != 1 || protected.Load() != 2 {
		t.Fatalf("exchanges=%d requests=%d", exchanges.Load(), protected.Load())
	}
}

func TestConcurrentEarlyAccessExpiryUnchangedAccess(t *testing.T) {
	for _, tc := range []struct{ name, body, refresh string }{
		{"rotated refresh", `{"code":0,"data":{"accessToken":"test-early-expiry","refreshToken":"rotated-only","expiresIn":3600}}`, "rotated-only"},
		{"timestamp only", `{"code":0,"data":{"accessToken":"test-early-expiry","expiresIn":3600}}`, "private-refresh"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := earlyExpiryAccount()
			var protected, exchanges atomic.Int32
			h := newSearchHandler(policyClient(func(r *http.Request) *http.Response {
				if strings.HasSuffix(r.URL.Path, "/token/refresh") {
					exchanges.Add(1)
					return policyReply(200, tc.body, "")
				}
				protected.Add(1)
				return earlyExpiryReply()
			}), a)
			assertConcurrentEarlyExpiryStops(t, h)
			if exchanges.Load() != 1 || protected.Load() != 1 || a.RefreshTokenValue() != tc.refresh {
				t.Fatalf("exchanges=%d requests=%d retained RT=%v", exchanges.Load(), protected.Load(), a.RefreshTokenValue() == tc.refresh)
			}
		})
	}
}

func TestConcurrentEarlyAccessExpiryRejectedOnce(t *testing.T) {
	a := earlyExpiryAccount()
	var protected, exchanges atomic.Int32
	h := newSearchHandler(policyClient(func(r *http.Request) *http.Response {
		if strings.HasSuffix(r.URL.Path, "/token/refresh") {
			exchanges.Add(1)
			return policyReply(401, `{"code":12153}`, "")
		}
		protected.Add(1)
		return earlyExpiryReply()
	}), a)
	assertConcurrentEarlyExpiryStops(t, h)
	st, _ := h.cfg.Pool.Status(a.UID)
	if exchanges.Load() != 1 || protected.Load() != 1 || st.AuthFailures != 1 || st.Disabled || st.InFlight != 0 {
		t.Fatalf("exchanges=%d requests=%d state=%+v", exchanges.Load(), protected.Load(), st)
	}
}

func assertConcurrentEarlyExpiryStops(t *testing.T, h *Handler) {
	t.Helper()
	first := postWithReserve(h, policyChat, reserveChatBody)
	if first.Code != 503 {
		t.Fatalf("first=%d", first.Code)
	}
	const n = 20
	codes := make(chan int, n)
	start := make(chan struct{})
	for range n {
		go func() { <-start; codes <- postWithReserve(h, policyChat, reserveChatBody).Code }()
	}
	close(start)
	for range n {
		if code := <-codes; code != 503 {
			t.Errorf("unexpected code=%d", code)
		}
	}
}

func TestEarlyAccessExpiryKnownVideoOwner(t *testing.T) {
	a := earlyExpiryAccount()
	var polls, exchanges atomic.Int32
	h := newSearchHandler(policyClient(func(r *http.Request) *http.Response {
		switch {
		case strings.HasSuffix(r.URL.Path, "/token/refresh"):
			exchanges.Add(1)
			return earlyExpiryRenewal()
		case strings.HasSuffix(r.URL.Path, "/videos/generations"):
			return policyReply(200, videoSubmitOK, "")
		}
		if polls.Add(1) == 1 {
			return earlyExpiryReply()
		}
		if !strings.Contains(r.Header.Get("Authorization"), "fresh-local") {
			t.Error("video poll sent an expired credential")
		}
		return policyReply(200, videoTaskDone, "")
	}), a)
	submitAsync(t, h)
	first := getVideo(t, h, videoTestTaskID)
	if first.Code != 503 || polls.Load() != 1 || exchanges.Load() != 0 {
		t.Fatalf("first=%d body=%s polls=%d exchanges=%d", first.Code, first.Body, polls.Load(), exchanges.Load())
	}
	h.queryVideoTask(context.Background(), videoTestTaskID, a, false)
	if polls.Load() != 1 || exchanges.Load() != 0 {
		t.Fatal("a follow-on poll or probe used an expired credential")
	}
	h.videoLedger.mu.Lock()
	h.videoLedger.m[videoTestTaskID].LastQueryAt = time.Time{}
	h.videoLedger.mu.Unlock()
	next := getVideo(t, h, videoTestTaskID)
	if next.Code != 200 || polls.Load() != 2 || exchanges.Load() != 1 {
		t.Fatalf("next=%d body=%s polls=%d exchanges=%d", next.Code, next.Body, polls.Load(), exchanges.Load())
	}
}

func TestEarlyAccessExpiryDuringBalancePreflight(t *testing.T) {
	a := earlyExpiryAccount()
	a.CreditReserve = 5
	var checks, work, exchanges atomic.Int32
	h := newSearchHandler(policyClient(func(r *http.Request) *http.Response {
		if strings.HasSuffix(r.URL.Path, "/token/refresh") {
			exchanges.Add(1)
			return earlyExpiryRenewal()
		}
		if strings.Contains(r.URL.Path, "/billing/") {
			if checks.Add(1) == 1 {
				return earlyExpiryReply()
			}
			return policyReply(200, `{"code":0,"data":{"Packages":[{"PackageCode":"test","CapacityUnit":"credits","CycleTotalCapacity":80,"CycleUsedCapacity":0,"CycleRemainCapacity":80}]}}`, "")
		}
		work.Add(1)
		return policyReply(200, searchOK, "")
	}), a)
	first := postWithReserve(h, policySearch, reserveSearchBody)
	if first.Code != 503 || exchanges.Load() != 0 || checks.Load() != 1 || work.Load() != 0 {
		t.Fatalf("first=%d body=%s exchanges=%d checks=%d work=%d", first.Code, first.Body, exchanges.Load(), checks.Load(), work.Load())
	}
	next := postWithReserve(h, policySearch, reserveSearchBody)
	if next.Code != 200 || exchanges.Load() != 1 || checks.Load() != 2 || work.Load() != 1 {
		t.Fatalf("next=%d body=%s exchanges=%d checks=%d work=%d", next.Code, next.Body, exchanges.Load(), checks.Load(), work.Load())
	}
}
