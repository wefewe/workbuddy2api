package scheduler

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"workbuddy2api/internal/auth"
	"workbuddy2api/internal/pool"
	"workbuddy2api/internal/upstream"
)

func TestIssue440RepeatedTransientBillingAcrossRestart(t *testing.T) {
	const rounds = 3
	var calls atomic.Int32
	outcomes := []struct {
		status int
		age    string
		body   string
	}{
		{401, "99", `{"code":12153}`},
		{302, "", `{"code":12153}`},
		{404, "", `{"code":401}`},
		{405, "", `{"code":12153}`},
		{408, "", `{"code":12153}`},
		{401, "", `{"code":429,"retry_after":90}`},
		{401, "", `{"code":6020,"retry_after":90}`},
		{200, "99", `{"code":0,"data":{"limitNum":300,"credit":50}}`},
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v2/billing/meter/checkin-activity-status":
			fmt.Fprint(w, openCheckinActivity)
		case "/v2/billing/meter/daily-checkin":
			fmt.Fprint(w, `{"code":0,"data":{}}`)
		case "/v2/billing/meter/get-enterprise-user-usage":
			n := int(calls.Add(1)) - 1
			if n == rounds*len(outcomes) {
				w.WriteHeader(401)
				fmt.Fprint(w, `{"code":12153,"detail":"private-marker"}`)
				return
			}
			tc := outcomes[n%len(outcomes)]
			if tc.age != "" {
				w.Header().Set("Age", tc.age)
			}
			w.WriteHeader(tc.status)
			fmt.Fprint(w, tc.body)
		default:
			t.Errorf("unexpected %s", r.URL.Path)
		}
	}))
	defer srv.Close()
	state := filepath.Join(t.TempDir(), "state.json")
	for i := range rounds {
		a := &auth.Auth{UID: "cn", EnterpriseID: "team", AccessToken: "t", RefreshToken: "r", ExpiresAt: 9999999999}
		p := pool.New(state)
		p.Add(a)
		p.SetSingleAccount(true)
		if i == 0 {
			p.SetCredits(a.UID, 17)
		}
		if p.PickExcludingForRealm(nil, "m", "cn") != a {
			t.Fatal("account unavailable after restart")
		}
		s := New(Config{Pool: p, Upstream: &upstream.Client{HTTP: srv.Client(), ChatBaseCN: srv.URL, BillingBaseCN: srv.URL}})
		for j := range outcomes {
			out, err := s.CheckinAll()
			st, _ := p.Status(a.UID)
			if err != nil || len(out) != 1 || out[0].Status != CheckinFail || out[0].Credits != nil ||
				st.Credits != 17 || st.AuthFailures != 0 || st.Disabled || !p.ServableForRealm("cn") || p.SingleStatus().CN.State != "ready" ||
				int(calls.Load()) != i*len(outcomes)+j+1 {
				t.Fatalf("round=%d step=%d status=%+v results=%+v err=%v", i, j, st, out, err)
			}
		}
		if i == rounds-1 {
			out, err := s.CheckinAll()
			st, _ := p.Status(a.UID)
			if err != nil || len(out) != 1 || strings.Contains(out[0].Detail, "private-marker") ||
				!st.Disabled || p.ServableForRealm("cn") || p.SingleStatus().CN.Reason != "reauth" {
				t.Fatal("real rejection lost")
			}
		}
		p.Close()
	}
}
