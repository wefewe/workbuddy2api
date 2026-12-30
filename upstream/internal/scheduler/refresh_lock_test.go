package scheduler

import (
	"net/http"
	"net/http/httptest"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"workbuddy2api/internal/auth"
)

func TestRefreshLockSkipsScheduledTasksWithoutChangingAuthStreak(t *testing.T) {
	a, path := writeAuthFile(t, "one", 1, time.Now())
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("overlapping refresh or disk adoption unexpectedly contacted upstream")
	}))
	defer srv.Close()
	s := newKeepaliveScheduler(t, srv, a)
	s.cfg.Pool.NoteSessionDead(a.UID)
	release, err := auth.TryRefreshLock(path)
	if err != nil {
		t.Fatal(err)
	}
	s.RunKeepaliveNow()
	out, err := s.CheckinAll()
	release()
	if err != nil || len(out) != 1 || out[0].Status != CheckinSkipped {
		t.Fatalf("checkin during refresh: %+v err=%v", out, err)
	}
	if st, _ := s.cfg.Pool.Status(a.UID); st.AuthFailures != 1 || st.Disabled {
		t.Fatalf("contention recorded a login failure: %+v", st)
	}
	// 单纯读到外部文件变化不能当作上游成功，不能解除原有连续失败。
	raw := []byte(`{"uid":"one","accessToken":"new-at","refreshToken":"new-rt","expiresAt":4102444800}`)
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	s.RunKeepaliveNow()
	if st, _ := s.cfg.Pool.Status(a.UID); st.AuthFailures != 1 || a.AccessTokenValue() != "new-at" {
		t.Fatalf("disk adoption changed authentication status: %+v", st)
	}
}

func TestRefreshBackoffSharedByScheduledAndManualCheckin(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer srv.Close()
	a, _ := writeAuthFile(t, "one", 1, time.Now())
	s := newKeepaliveScheduler(t, srv, a)
	s.RunKeepaliveNow()
	out, err := s.CheckinAll()
	s.RunKeepaliveNow()
	if err != nil || len(out) != 1 || out[0].Status != CheckinSkipped || calls.Load() != 1 {
		t.Fatalf("calls=%d checkin=%+v err=%v", calls.Load(), out, err)
	}
	if st, _ := s.cfg.Pool.Status(a.UID); st.AuthFailures != 0 || st.Disabled || st.RefreshRisk != nil {
		t.Fatalf("transient outage recorded an authentication problem: %+v", st)
	}
}
