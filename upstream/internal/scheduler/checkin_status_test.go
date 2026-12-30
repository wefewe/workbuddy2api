package scheduler

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"workbuddy2api/internal/auth"
)

const openCheckinActivity = `{"code":0,"data":{"active":true,"today_checked_in":false}}`

func TestCheckinActivityPermissionIsRechecked(t *testing.T) {
	for _, scenario := range []string{"account-replaced", "status-unavailable", "not-active", "malformed", "refused"} {
		t.Run(scenario, func(t *testing.T) {
			var s *Scheduler
			var calls atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if r.URL.Path != "/v2/billing/meter/checkin-activity-status" {
					t.Errorf("unexpected follow-up %s", r.URL.Path)
					return
				}
				switch scenario {
				case "account-replaced":
					s.cfg.Pool.SyncToDir([]*auth.Auth{{UID: "one", AccessToken: "new", ExpiresAt: 9999999999}})
					w.Write([]byte(openCheckinActivity))
				case "status-unavailable":
					w.WriteHeader(503)
				case "not-active":
					w.Write([]byte(`{"code":0,"data":{"active":false,"todayCheckedIn":false}}`))
				case "malformed":
					w.Write([]byte(`{"code":0,"data":{}}`))
				case "refused":
					w.WriteHeader(429)
				}
			}))
			defer srv.Close()
			a := &auth.Auth{UID: "one", AccessToken: "at", RefreshToken: "rt", ExpiresAt: 9999999999}
			s = newKeepaliveScheduler(t, srv, a)
			out, err := s.CheckinAll()
			if err != nil || len(out) != 1 || out[0].Status == CheckinOK || out[0].Credits != nil || calls.Load() != 1 {
				t.Fatalf("result=%+v err=%v calls=%d", out, err, calls.Load())
			}
			if (scenario == "not-active" || scenario == "account-replaced") && out[0].Status != CheckinSkipped {
				t.Fatalf("expected skip, got %+v", out)
			}
		})
	}
}
