package scheduler

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"workbuddy2api/internal/auth"
)

func TestCheckinExpiryFirstUsesExistingBillingResponse(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		switch r.URL.Path {
		case "/v2/billing/meter/checkin-activity-status":
			fmt.Fprint(w, openCheckinActivity)
		case "/v2/billing/meter/daily-checkin":
			fmt.Fprint(w, `{"code":0,"data":{}}`)
		case "/billing/meter/get-user-resource-summary":
			fmt.Fprintf(w, `{"code":0,"data":{"packages":[{"PackageCode":"known","CycleRemainCapacity":13,"CycleEndTime":%d}]}}`,
				time.Now().Add(24*time.Hour).Unix())
		default:
			t.Errorf("unexpected request %s", r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	due := &auth.Auth{UID: "due", AccessToken: "at", RefreshToken: "rt", ExpiresAt: 9999999999}
	s := newKeepaliveScheduler(t, srv, due)
	s.cfg.ExpiringSoonWindow = 7 * 24 * time.Hour
	p := s.cfg.Pool
	defer p.Close()
	p.SetExpiryPolicy(s.cfg.ExpiringSoonWindow, true)
	p.SetRandomSource(func(int64) int64 { return 0 })
	out, err := s.CheckinAll()
	if err != nil || len(out) != 1 || out[0].Status != CheckinOK || out[0].Credits == nil || *out[0].Credits != 13 || calls.Load() != 3 {
		t.Fatalf("check-in calls=%d err=%v", calls.Load(), err)
	}
	p.Add(&auth.Auth{UID: "rich", AccessToken: "other"})
	p.SetCredits("rich", 9999)
	if p.WeightedPickAmong([]string{"rich", "due"}, "m") != "due" || p.PickExcludingForRealm(nil, "m", "cn") != due || calls.Load() != 3 {
		t.Fatalf("did not use scheduled balance for both paths, calls=%d", calls.Load())
	}
}
