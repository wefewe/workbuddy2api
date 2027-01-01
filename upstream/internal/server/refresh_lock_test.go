package server

import (
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"workbuddy2api/internal/auth"
	"workbuddy2api/internal/session"
)

func TestRefreshLockContentionKeepsStickyAndReleasesLease(t *testing.T) {
	a, b := reserveAuth("primary", 0), reserveAuth("second", 0)
	a.ExpiresAt, a.RefreshToken = 1, "test-refresh"
	a.FilePath = filepath.Join(t.TempDir(), "workbuddy-primary.json")
	if err := a.SaveAtomic(); err != nil {
		t.Fatal(err)
	}
	release, err := auth.TryRefreshLock(a.FilePath)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	client := policyClient(func(*http.Request) *http.Response {
		t.Fatal("contention must not initiate a refresh, generation or another account request")
		return nil
	})
	store := newBindStore()
	sess := session.New(session.Config{TTL: time.Minute, Store: store, Available: func() []string { return []string{a.UID, b.UID} }})
	h := NewHandler(Config{Pool: testPoolWith(a, b), Session: sess, Upstream: client})
	sess.Bind("conv-1", a.UID)
	res := postWithReserve(h, policyChat, reserveChatBody)
	if uid, ok := store.lastUID("conv-1"); !ok || uid != a.UID || res.Code != http.StatusServiceUnavailable {
		t.Fatalf("unexpected contention response: sticky=%q status=%d", uid, res.Code)
	}
	assertJSONErrorCode(t, res.Body.String(), "refresh_busy")
	st, _ := h.cfg.Pool.Status(a.UID)
	if st.InFlight != 0 || st.AuthFailures != 0 || st.ErrTotal != 0 || st.Disabled || st.Cooling {
		t.Fatalf("contention changed account state: %+v", st)
	}
}

func TestRefreshBackoffDoesNotSwitchOrTripBreaker(t *testing.T) {
	a, b := reserveAuth("primary", 0), reserveAuth("second", 0)
	a.ExpiresAt, a.RefreshToken = 1, "test-refresh"
	calls := 0
	client := policyClient(func(r *http.Request) *http.Response {
		calls++
		if !strings.HasSuffix(r.URL.Path, "/token/refresh") || r.Header.Get("X-Refresh-Token") != "test-refresh" {
			t.Fatal("refresh failure initiated a different request")
		}
		resp := policyReply(503, "temporary outage private-marker", "")
		resp.Header.Set("Retry-After", "125")
		return resp
	})
	store := newBindStore()
	sess := session.New(session.Config{TTL: time.Minute, Store: store, Available: func() []string { return []string{a.UID, b.UID} }})
	h := NewHandler(Config{Pool: testPoolWith(a, b), Session: sess, Upstream: client, MaxRotate: 3})
	sess.Bind("conv-1", a.UID)
	for i := 0; i < 5; i++ {
		res := postWithReserve(h, policyChat, reserveChatBody)
		wait, err := strconv.Atoi(res.Header().Get("Retry-After"))
		if err != nil || wait <= 60 || wait > 125 || res.Code != 503 || calls != 1 || strings.Contains(res.Body.String(), "private") {
			t.Fatalf("status=%d wait=%d calls=%d body=%s", res.Code, wait, calls, res.Body)
		}
		assertJSONErrorCode(t, res.Body.String(), "refresh_unavailable")
	}
	if uid, ok := store.lastUID("conv-1"); !ok || uid != a.UID {
		t.Fatal("temporary refresh outage unbound the conversation")
	}
	for _, uid := range []string{a.UID, b.UID} {
		st, _ := h.cfg.Pool.Status(uid)
		if st.InFlight != 0 || st.AuthFailures != 0 || st.ErrTotal != 0 || st.BreakerFails != 0 || st.Disabled || st.Cooling {
			t.Fatalf("transient outage penalized account: %+v", st)
		}
	}
}
