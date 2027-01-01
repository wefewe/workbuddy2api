package scheduler

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// A resource may reject the access token long before the local date. Remember
// the evidence across tasks. Do not introduce extra background renewals.
func TestScheduledEarlyAccessExpiry(t *testing.T) {
	for _, phase := range []string{"checkin", "travel", "activity"} {
		t.Run(phase, func(t *testing.T) {
			var requests, refreshes atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				if strings.HasSuffix(r.URL.Path, "/token/refresh") {
					refreshes.Add(1)
				}
				w.WriteHeader(401)
				fmt.Fprint(w, `{"error":"invalid_token","error_description":"access token expired"}`)
			}))
			defer srv.Close()
			s, p := newTravelScheduler(t, srv, "one")
			a := p.AuthByUID("one")
			switch phase {
			case "checkin":
				s.RunCheckinNow()
			case "travel":
				s.RunTravelNow()
			case "activity":
				s.cfg.ActivityReportCount = 1
				s.runActivity(context.Background())
			}
			if !p.PendingAccessRefresh(a, a.RefreshSnapshot()) || requests.Load() != 1 || refreshes.Load() != 0 {
				t.Fatalf("pending=%t requests=%d refreshes=%d", p.PendingAccessRefresh(a, a.RefreshSnapshot()), requests.Load(), refreshes.Load())
			}
			s.RunTravelNow()
			out, err := s.CheckinAll()
			st, _ := p.Status(a.UID)
			if err != nil || len(out) != 1 || out[0].Status != CheckinSkipped || requests.Load() != 1 || st.AuthFailures != 0 || st.Disabled {
				t.Fatalf("out=%v error=%v requests=%d state=%+v", out, err, requests.Load(), st)
			}
			a.Lock()
			a.RefreshToken = "new-login"
			a.Unlock()
			if !s.taskAccessReady(a) {
				t.Fatal("a new login inherited old expiry evidence")
			}
		})
	}
}
