package scheduler

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"workbuddy2api/internal/auth"
	"workbuddy2api/internal/upstream"
)

func TestCheckinStopsAfterDefinitiveRefusal(t *testing.T) {
	for _, phase := range []string{"refresh", "checkin-activity-status", "daily-checkin", "get-user-resource-summary"} {
		for _, restricted := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/restricted=%t", phase, restricted), func(t *testing.T) {
				var refused atomic.Bool
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if refused.Load() {
						t.Error("contacted upstream again after refusal")
					}
					if phase != "checkin-activity-status" && r.URL.Path == "/v2/billing/meter/checkin-activity-status" {
						fmt.Fprint(w, openCheckinActivity)
						return
					}
					if strings.HasSuffix(r.URL.Path, "/"+phase) {
						refused.Store(true)
						w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token", error_description="token revoked, private-fixture"`)
						w.WriteHeader(401)
						if restricted {
							fmt.Fprint(w, `{"msg":"账号访问受限，您的账号因安全策略限制，当前无法访问"}`)
						}
						return
					}
					fmt.Fprint(w, `{"code":0,"data":{}}`)
				}))
				defer srv.Close()
				expiry := time.Now().Add(48 * time.Hour)
				if phase == "refresh" {
					expiry = time.Now().Add(time.Minute)
				}
				a, _ := writeAuthFile(t, "one", expiry.Unix(), time.Now())
				s := newKeepaliveScheduler(t, srv, a)
				out, err := s.CheckinAll()
				if err != nil || len(out) != 1 || out[0].Status != CheckinFail || !refused.Load() {
					t.Fatalf("checkin=%+v err=%v", out, err)
				}
				kind := upstream.ErrTokenRevoked
				if restricted {
					kind = upstream.ErrAccountRestricted
				}
				st, _ := s.cfg.Pool.Status(a.UID)
				if !st.Disabled || st.DisabledReason != upstream.AuthFailureReason(kind) ||
					strings.Contains(out[0].Detail, "private-fixture") || out[0].Credits != nil {
					t.Fatalf("status=%+v output=%+v", st, out)
				}
			})
		}
	}
}

func TestCheckinSuccessfulRefreshBreaksAuthFailureStreak(t *testing.T) {
	stub := &checkinStub{checkinBody: `{"code":0,"data":{}}`, resourceRemain: 34}
	srv := stub.server()
	defer srv.Close()
	a, _ := writeAuthFile(t, "one", 1, time.Now())
	s := newKeepaliveScheduler(t, srv, a)
	p := s.cfg.Pool
	p.NoteSessionDead(a.UID)
	p.NoteSessionDead(a.UID)
	out, err := s.CheckinAll()
	if err != nil || len(out) != 1 || out[0].Status != CheckinOK || stub.refreshCalls.Load() != 1 {
		t.Fatalf("checkin=%+v err=%v", out, err)
	}
	if p.NoteSessionDead(a.UID) {
		t.Fatal("refresh success failed to interrupt the rejection streak")
	}
}

func TestCheckinDiscardsBalanceAfterReplacement(t *testing.T) {
	a := &auth.Auth{UID: "one", AccessToken: "old", RefreshToken: "old-rt", ExpiresAt: 9999999999}
	b := &auth.Auth{UID: a.UID, AccessToken: "new", RefreshToken: "new-rt", ExpiresAt: 9999999999}
	var s *Scheduler
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v2/billing/meter/checkin-activity-status" {
			fmt.Fprint(w, openCheckinActivity)
			return
		}
		if strings.HasSuffix(r.URL.Path, "/get-user-resource-summary") {
			p := s.cfg.Pool
			p.SyncToDir([]*auth.Auth{b})
			p.SetCredits(b.UID, 41)
			p.NoteSessionDead(b.UID)
			p.NoteSessionDead(b.UID)
			p.NoteRefreshSuccessFor(a)
			p.PauseRefreshRateLimitedFor(a, time.Hour)
			fmt.Fprint(w, `{"code":0,"data":{"Response":{"Data":{"Accounts":[{"CycleCapacitySize":1000,"CycleCapacityRemain":70}]}}}}`)
			return
		}
		fmt.Fprint(w, `{"code":0,"data":{}}`)
	}))
	defer srv.Close()
	s = newKeepaliveScheduler(t, srv, a)
	out, err := s.CheckinAll()
	p := s.cfg.Pool
	st, _ := p.Status(a.UID)
	if err != nil || len(out) != 1 || out[0].Credits != nil || out[0].Status != CheckinSkipped ||
		st.Credits != 41 || p.TaskCurrent(a) || !p.TaskCurrent(b) || p.RiskPaused(a.UID) {
		t.Fatalf("late response changed new session: status=%+v out=%+v err=%v", st, out, err)
	}
	if !p.NoteSessionDead(b.UID) {
		t.Fatal("late response cleared the new session's failure streak")
	}
}
