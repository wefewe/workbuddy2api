package scheduler

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"workbuddy2api/internal/auth"
	"workbuddy2api/internal/pool"
	"workbuddy2api/internal/upstream"
)

// 两个版本同轮调度。国际版没有明确的活动许可，不能发起签到或补查余额。
func TestCheckinResultsByRealm633(t *testing.T) {
	var cnStatus, globalStatus, submitted, balances atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v2/billing/meter/checkin-activity-status":
			cnStatus.Add(1)
			fmt.Fprint(w, openCheckinActivity)
		case "/billing/meter/checkin-activity-status":
			globalStatus.Add(1)
			fmt.Fprint(w, `{"code":0,"data":{"today_checked_in":false},"msg":"private-upstream"}`)
		case "/v2/billing/meter/daily-checkin":
			submitted.Add(1)
			fmt.Fprint(w, `{"code":0,"data":{}}`)
		case "/billing/meter/get-user-resource-summary":
			balances.Add(1)
			fmt.Fprint(w, `{"code":0,"data":{"Response":{"Data":{"Accounts":[{"CycleCapacitySize":100,"CycleCapacityRemain":100}]}}}}`)
		default:
			t.Errorf("unexpected request %s", r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	p := pool.New("")
	defer p.Close()
	cn := &auth.Auth{UID: "private-cn", Nickname: "private-name", AccessToken: "private-at", RefreshToken: "private-rt", ExpiresAt: 9999999999}
	global := &auth.Auth{UID: "private-global", Domain: "www.workbuddy.ai", Nickname: "private-name", AccessToken: "private-at", RefreshToken: "private-rt", ExpiresAt: 9999999999}
	p.Add(cn)
	p.Add(global)
	u := &upstream.Client{HTTP: srv.Client(), BillingBaseCN: srv.URL, BillingBaseGlobal: srv.URL, GlobalEnabled: true}
	var logs bytes.Buffer
	defer log.SetOutput(log.Writer())
	log.SetOutput(&logs)
	before := time.Now().Unix()
	out, err := New(Config{Pool: p, Upstream: u}).CheckinAll()
	if err != nil || len(out) != 2 || out[0].Realm != "cn" || out[0].CheckinStatus != CheckinOK ||
		out[1].Realm != "global" || out[1].CheckinStatus != CheckinSkipped ||
		cnStatus.Load() != 1 || globalStatus.Load() != 1 || submitted.Load() != 1 || balances.Load() != 1 {
		t.Fatalf("unexpected outcome or request count: %+v err=%v", out, err)
	}
	c, _ := p.Status(cn.UID)
	g, _ := p.Status(global.UID)
	if c.CheckinAt < before || c.CheckinAt > time.Now().Unix() || c.CheckinScope == "" || c.Credits != 100 ||
		g.CheckinAt != 0 || g.CheckinScope != "" {
		t.Fatal("confirmation or credits attributed to the wrong account")
	}
	raw := logs.String()
	if strings.Contains(raw, "private-") || strings.Count(raw, "checkin done:") != 2 ||
		!strings.Contains(raw, fmt.Sprintf("checkin realm=global uid_sha256=%x: ", sha256.Sum256([]byte(global.UID)))) ||
		!strings.Contains(raw, "checkin done: realm=cn total=1 ok=1 already=0 fail=0 skipped=0 fail_checkin=0 fail_resource=0") ||
		!strings.Contains(raw, "checkin done: realm=global total=1 ok=0 already=0 fail=0 skipped=1 fail_checkin=0 fail_resource=0") {
		t.Fatalf("incorrect or unsafe realm log: %s", raw)
	}
}

// 余额失败只改变旧的整轮状态。签到成功、活动明确已签和明确拒绝分别保留。
func TestCheckinIndependentOfBalance633(t *testing.T) {
	for _, tc := range []struct {
		name, activity, summary string
		want                    CheckinStatus
		writes, reads           int32
	}{
		{"success", openCheckinActivity, "ok=1 already=0 fail=0 skipped=0 fail_checkin=0 fail_resource=1", CheckinOK, 1, 1},
		{"already", `{"code":0,"data":{"active":true,"today_checked_in":true}}`, "ok=0 already=1 fail=0 skipped=0 fail_checkin=0 fail_resource=1", CheckinAlready, 0, 1},
		{"refused", `{"code":429,"msg":"private-upstream"}`, "ok=0 already=0 fail=1 skipped=0 fail_checkin=1 fail_resource=0", CheckinFail, 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var statuses, writes, reads atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/v2/billing/meter/checkin-activity-status":
					statuses.Add(1)
					if tc.name == "refused" {
						w.Header().Set("Retry-After", "90")
						w.WriteHeader(http.StatusTooManyRequests)
					}
					fmt.Fprint(w, tc.activity)
				case "/v2/billing/meter/daily-checkin":
					writes.Add(1)
					fmt.Fprint(w, `{"code":0,"data":{}}`)
				case "/billing/meter/get-user-resource-summary":
					reads.Add(1)
					w.WriteHeader(http.StatusServiceUnavailable)
					fmt.Fprint(w, `{"code":503,"msg":"private-upstream"}`)
				default:
					t.Errorf("unexpected request %s", r.URL.Path)
					http.NotFound(w, r)
				}
			}))
			defer srv.Close()
			a := &auth.Auth{UID: "private-uid", AccessToken: "private-at", RefreshToken: "private-rt", ExpiresAt: 9999999999}
			s := newKeepaliveScheduler(t, srv, a)
			s.cfg.Pool.SetCredits(a.UID, 23)
			var logs bytes.Buffer
			defer log.SetOutput(log.Writer())
			log.SetOutput(&logs)
			out, err := s.CheckinAll()
			st, _ := s.cfg.Pool.Status(a.UID)
			if err != nil || len(out) != 1 || out[0].Status != CheckinFail || out[0].CheckinStatus != tc.want ||
				out[0].ResourceFailed != (tc.reads > 0) || out[0].Credits != nil || st.Credits != 23 ||
				(st.CheckinAt != 0) != (tc.want != CheckinFail) || statuses.Load() != 1 || writes.Load() != tc.writes || reads.Load() != tc.reads {
				t.Fatalf("unexpected outcome or request count: %+v err=%v", out, err)
			}
			raw := logs.String()
			if strings.Contains(raw, "private-") || !strings.Contains(raw, "checkin done: realm=cn total=1 "+tc.summary) ||
				(tc.reads > 0 && !strings.Contains(raw, fmt.Sprintf("user-resource realm=cn uid_sha256=%x: ", sha256.Sum256([]byte(a.UID))))) {
				t.Fatalf("wrong status or leaked identity: %s", raw)
			}
		})
	}
}

func TestCheckinDiscardsLateConfirmation633(t *testing.T) {
	a := &auth.Auth{UID: "one", AccessToken: "old", RefreshToken: "old-rt", ExpiresAt: 9999999999}
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if strings.HasSuffix(r.URL.Path, "/checkin-activity-status") {
			fmt.Fprint(w, openCheckinActivity)
			return
		}
		if !strings.HasSuffix(r.URL.Path, "/daily-checkin") {
			t.Errorf("unexpected request %s", r.URL.Path)
		}
		a.Lock()
		a.RefreshToken = "new-rt"
		a.Unlock()
		fmt.Fprint(w, `{"code":0,"data":{}}`)
	}))
	defer srv.Close()
	s := newKeepaliveScheduler(t, srv, a)
	out, err := s.CheckinAll()
	st, _ := s.cfg.Pool.Status(a.UID)
	if err != nil || len(out) != 1 || out[0].CheckinStatus != CheckinSkipped || st.CheckinAt != 0 || calls.Load() != 2 {
		t.Fatalf("late confirmation after rotation: %+v err=%v", out, err)
	}
}
