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
	"workbuddy2api/internal/pool"
)

func TestCheckinEnterpriseBalance(t *testing.T) {
	for _, tc := range []struct {
		name, checkin, usage string
		status               CheckinStatus
		wantNumeric          bool
	}{
		{"unlimited", `{"code":0,"data":{}}`, `{"limitNum":-1,"credit":0}`, CheckinOK, false},
		{"unlimited already signed in", `{"code":14001,"msg":"今天已签到"}`, `{"limitNum":-1,"credit":0}`, CheckinAlready, false},
		{"limited", `{"code":0,"data":{}}`, `{"limitNum":300,"credit":50}`, CheckinOK, true},
		{"missing usage", `{"code":0,"data":{}}`, `{"limitNum":300}`, CheckinFail, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/v2/billing/meter/checkin-activity-status":
					fmt.Fprint(w, openCheckinActivity)
				case "/v2/billing/meter/daily-checkin":
					fmt.Fprint(w, tc.checkin)
				case "/v2/billing/meter/get-enterprise-user-usage":
					calls.Add(1)
					fmt.Fprintf(w, `{"code":0,"data":%s}`, tc.usage)
				default:
					t.Errorf("unexpected request %s", r.URL.Path)
					http.NotFound(w, r)
				}
			}))
			defer srv.Close()
			a := &auth.Auth{UID: "one", EnterpriseID: "team", AccessToken: "at", RefreshToken: "rt", ExpiresAt: 9999999999}
			s := newKeepaliveScheduler(t, srv, a)
			p := s.cfg.Pool
			defer p.Close()
			p.SetCreditsDetailed(a.UID, 29, 11)
			older, ok := p.BeginBalanceFor(a)
			if !ok {
				t.Fatal("could not start earlier balance request")
			}
			out, err := s.CheckinAll()
			st, _ := p.Status(a.UID)
			if err != nil || len(out) != 1 || out[0].Status != tc.status || calls.Load() != 1 {
				t.Fatalf("out=%+v calls=%d err=%v", out, calls.Load(), err)
			}
			if tc.wantNumeric {
				if out[0].Credits == nil || *out[0].Credits != 250 || st.Credits != 250 {
					t.Fatal("did not apply remaining enterprise allowance")
				}
			} else if out[0].Credits != nil || st.Credits != 29 {
				t.Fatal("unverified or unlimited enterprise quota became a number")
			}
			if tc.status != CheckinFail && (out[0].Detail != "" || p.ApplyBalanceFor(a, 70, 0, a.AccessUnchanged(), older)) {
				t.Fatal("confirmed enterprise quota reported as an error or left stale query active")
			}
		})
	}
}

// The billing response has already been assembled, but another request
// changes the balance before its bytes reach the scheduled check-in.
func TestCheckinDiscardsSupersededResourceSnapshot(t *testing.T) {
	for _, tc := range []struct {
		name       string
		intervene  func(*pool.Pool, *auth.Auth)
		want       int64
		creditHold bool
	}{
		{"hard credit hold", func(p *pool.Pool, a *auth.Auth) {
			p.Cooldown(a.UID, pool.CoolHard, time.Hour, "余额不足", pool.ScopeOf(a))
		}, 29, true},
		{"short credit hold", func(p *pool.Pool, a *auth.Auth) {
			p.SetCreditExhausted(time.Hour)
			p.CooldownUntilTomorrow4AM(a.UID, "余额不足", pool.ScopeOf(a))
		}, 29, true},
		{"newer confirmation", func(p *pool.Pool, a *auth.Auth) {
			q, ok := p.BeginBalanceFor(a)
			if !ok || !p.ApplyBalanceFor(a, 14, 6, a.AccessUnchanged(), q) {
				t.Error("newer confirmation failed")
			}
		}, 14, false},
		{"new charge", func(p *pool.Pool, a *auth.Auth) {
			p.NoteMediaCost(a.UID, "image", 7, 0, pool.ScopeOf(a))
		}, 22, false},
		{"refresh", func(p *pool.Pool, a *auth.Auth) {
			a.Lock()
			a.AccessToken = "renewed"
			a.Unlock()
		}, 29, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			intervene := make(chan func(), 1)
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/v2/billing/meter/checkin-activity-status" {
					fmt.Fprint(w, openCheckinActivity)
					return
				}
				if !strings.HasSuffix(r.URL.Path, "/get-user-resource-summary") {
					fmt.Fprint(w, `{"code":0,"data":{}}`)
					return
				}
				const snapshot = `{"code":0,"data":{"Response":{"Data":{"Accounts":[{"CycleCapacitySize":1000,"CycleCapacityRemain":70}]}}}}`
				select {
				case action := <-intervene:
					action()
				default:
				}
				fmt.Fprint(w, snapshot)
			}))
			defer srv.Close()
			a := &auth.Auth{UID: "one", AccessToken: "old", RefreshToken: "fixture", ExpiresAt: 9999999999}
			s := newKeepaliveScheduler(t, srv, a)
			p := s.cfg.Pool
			p.SetCreditsDetailed(a.UID, 29, 11)
			intervene <- func() { tc.intervene(p, a) }
			out, err := s.CheckinAll()
			st, _ := p.Status(a.UID)
			if err != nil || len(out) != 1 || out[0].Credits != nil || out[0].Status != CheckinSkipped ||
				st.Credits != tc.want || st.Cooling != tc.creditHold || len(intervene) != 0 {
				t.Fatalf("stale response applied: out=%+v status=%+v err=%v", out, st, err)
			}
			if tc.creditHold && (p.Pick("other") != nil || st.CoolRemaining < 3598) {
				t.Fatalf("credit hold cleared early: %+v", st)
			}
			// A new billing query can still prove balance recovery.
			out, err = s.CheckinAll()
			st, _ = p.Status(a.UID)
			if err != nil || len(out) != 1 || out[0].Credits == nil || *out[0].Credits != 70 ||
				st.Credits != 70 || st.Cooling {
				t.Fatalf("fresh check-in not applied: out=%+v status=%+v err=%v", out, st, err)
			}
		})
	}
}
