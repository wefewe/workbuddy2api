package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"workbuddy2api/internal/auth"
	"workbuddy2api/internal/pool"
)

func TestStatusCapacityUnderAccountPolicy623(t *testing.T) {
	full := reserveAuth("reserved", 1)
	p := testPoolWith(full, reserveAuth("paused", 0), reserveAuth("risk", 0), reserveAuth("spare", 0))
	p.SetMaxInFlight(4)
	done := p.Lease(full) // A reserved account is full at one, regardless of the pool default.
	if done == nil {
		t.Fatal("fixture could not acquire lease")
	}
	defer done()
	p.Cooldown("paused", pool.CoolSoft, time.Hour, "temporary")
	p.SetManualDisabled("paused", true, "maintenance")
	p.PauseRefreshRateLimited("risk", time.Hour)
	for _, policy := range []struct {
		single bool
		limit  int
	}{{false, 0}, {false, 1}, {true, 1}} {
		p.SetAccountPolicy(policy.single, policy.limit)
		s := p.StatusSnapshot()
		total, healthy, cooling, disabled, fullCount := p.CountsDetailed()
		want := pool.StatusCounts{Total: total, Healthy: healthy, Cooling: cooling, Disabled: disabled, InFlightFull: fullCount}
		if s.Counts != want || s.CN != want || s.Global != (pool.StatusCounts{}) ||
			s.Counts.InFlightFull != 1 || s.Counts.Disabled != 1 || s.Counts.Cooling != 1 ||
			s.Active != p.ActiveStatus() || s.Single.Enabled != policy.single {
			t.Fatalf("policy=%+v counts=%+v want=%+v cn=%+v global=%+v", policy, s.Counts, want, s.CN, s.Global)
		}
	}
}

func TestStatusSnapshotDuringDirectoryReload623(t *testing.T) {
	for _, change := range []string{"load", "remove", "disable"} {
		t.Run(change, func(t *testing.T) {
			files := []*auth.Auth{
				reserveAuth("one", 0), reserveAuth("two", 0), reserveAuth("three", 0),
				reserveAuth("four", 0), reserveAuth("five", 0),
			}
			p := testPoolWith()
			if change != "load" {
				p = testPoolWith(files...)
			}
			// Place a directory update between handler operations without relying on
			// scheduling. Either complete state is valid; a mixed response is not.
			h := NewHandler(Config{Pool: p, AdminEnabled: true, StickyCount: func() int {
				switch change {
				case "load":
					p.SyncToDir(files)
				case "remove":
					p.SyncToDir(nil)
				case "disable":
					p.Disable("one", "401 token revoked")
				}
				return 7
			}})
			w := httptest.NewRecorder()
			h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/status", nil))
			var got struct {
				Accounts    []pool.Status             `json:"accounts"`
				Total       int                       `json:"total"`
				Healthy     int                       `json:"healthy"`
				Cooling     int                       `json:"cooling"`
				Disabled    int                       `json:"disabled"`
				RealmTotals map[string]map[string]int `json:"realm_totals"`
				Sticky      int                       `json:"sticky_sessions"`
			}
			if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || w.Code != http.StatusOK || got.Sticky != 7 {
				t.Fatalf("status HTTP %d, sticky=%d, decode error: %v", w.Code, got.Sticky, err)
			}
			if got.Accounts == nil || len(got.Accounts) != got.Total {
				t.Fatalf("total=%d but accounts contains %d rows", got.Total, len(got.Accounts))
			}
			disabled := 0
			for _, row := range got.Accounts {
				if !row.SessionSync {
					t.Fatal("admin session confirmation capability missing")
				}
				if row.Disabled {
					disabled++
				}
			}
			cn := got.RealmTotals["cn"]
			if got.Disabled != disabled || got.Healthy+got.Cooling+got.Disabled != got.Total ||
				cn["total"] != got.Total || cn["disabled"] != disabled || cn["healthy"] != got.Healthy {
				t.Fatalf("inconsistent status: disabled rows=%d, counts=%d/%d/%d, cn=%v",
					disabled, got.Healthy, got.Cooling, got.Disabled, cn)
			}
		})
	}
}
