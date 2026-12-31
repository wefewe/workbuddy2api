package scheduler

import (
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"workbuddy2api/internal/auth"
)

func TestKeepaliveRefreshTimingSources(t *testing.T) {
	now := time.Unix(1_750_000_000, 0)
	secs := func(delta time.Duration) int64 { return now.Add(delta).Unix() }
	for _, tc := range []struct {
		name               string
		expires, refreshed int64
		mtime              time.Time
		want               bool
	}{
		{"short fresh", secs(time.Hour), now.Unix(), now.Add(-20 * testDay), false},
		{"short just before", secs(721 * time.Second), secs(-2879 * time.Second), now, false},
		{"short at boundary", secs(720 * time.Second), secs(-2880 * time.Second), now, true},
		{"expired despite write", secs(-time.Second), secs(-time.Hour), now, true},
		{"at expiry despite marker", now.Unix(), now.Unix(), now, true},
		{"future marker", secs(time.Hour), secs(time.Minute), now, true},
		{"marker past expiry", secs(time.Hour), secs(2 * time.Hour), now, true},
		{"long original lead", secs(72 * time.Hour), secs(-13 * testDay), now, true},
		{"rotation not yet due", secs(45 * testDay), secs(-14*testDay + time.Second), now.Add(-25 * testDay), false},
		{"rotation due", secs(45 * testDay), secs(-14 * testDay), now, true},
		{"clock rollback keeps rotation cap", secs(45 * testDay), secs(time.Hour), now.Add(-15 * testDay), true},
		{"rotation without file", secs(45 * testDay), secs(-15 * testDay), time.Time{}, true},
		{"unknown recent", 0, secs(-testDay + time.Second), now.Add(-2 * testDay), false},
		{"unknown due", 0, secs(-testDay), now, true},
		{"unknown future marker", 0, secs(time.Hour), now, true},
		{"legacy unknown recent", 0, 0, now.Add(-12 * time.Hour), false},
		{"legacy unknown stale", 0, 0, now.Add(-25 * time.Hour), true},
		{"legacy unknown future write", 0, 0, now.Add(time.Hour), true},
		{"legacy unknown missing", 0, 0, time.Time{}, true},
		{"legacy stale", secs(45 * testDay), 0, now.Add(-15 * testDay), true},
		{"legacy missing", secs(45 * testDay), 0, time.Time{}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := &auth.Auth{ExpiresAt: tc.expires, RefreshSucceededAt: tc.refreshed}
			if !tc.mtime.IsZero() {
				_, a.FilePath = writeAuthFile(t, "timing", tc.expires, tc.mtime)
			}
			if got := keepaliveRefreshDue(a, now); got != tc.want {
				t.Fatalf("due=%v want=%v at %v", got, tc.want, now)
			}
		})
	}
}

func TestKeepaliveWeightEditDoesNotPostponeRotation(t *testing.T) {
	now := time.Now()
	issued := now.Add(-15 * testDay).Unix()
	dir := t.TempDir()
	path := filepath.Join(dir, "workbuddy-weight.json")
	for _, weight := range []int{1, 3} {
		raw := fmt.Sprintf(`{"auth":{"realm":"cn","accessToken":"fixture","refreshToken":"fixture-rt","expiresAt":%d},"account":{"uid":"weight"},"weight":%d,"refresh_succeeded_at":%d}`, now.Add(45*testDay).Unix(), weight, issued)
		if err := os.WriteFile(path, []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(path, now, now); err != nil {
			t.Fatal(err)
		}
		accounts, err := auth.LoadDir(dir)
		if err != nil || len(accounts) != 1 || accounts[0].Weight != float64(weight) {
			t.Fatalf("reloaded account count=%d err=%v", len(accounts), err)
		}
		if !keepaliveRefreshDue(accounts[0], now) {
			t.Fatalf("weight %d hid a due rotation", weight)
		}
	}
}

func TestSuccessfulKeepaliveDoesNotImmediatelyRenewAgain(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		expiry     int64
		known      bool
	}{
		{"short", `{"code":0,"data":{"accessToken":"updated","refreshToken":"new-rt","expiresIn":120}}`, time.Now().Add(-time.Hour).Unix(), true},
		{"unknown", `{"code":0,"data":{"accessToken":"updated","refreshToken":"new-rt"}}`, 0, false},
		{"expired to unknown", `{"code":0,"data":{"accessToken":"updated","refreshToken":"new-rt"}}`, time.Now().Add(-time.Hour).Unix(), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, calls := newRefreshRecorder(t, http.StatusOK, tc.body)
			a, path := writeAuthFile(t, "timing", tc.expiry, time.Now().Add(-2*testDay))
			s := newKeepaliveScheduler(t, srv, a)
			s.RunKeepaliveNow()
			s.RunKeepaliveNow()
			if calls.Load() != 1 || a.RefreshSucceededAtValue() <= 0 || a.NeedsRefresh(checkinRefreshSkew) {
				t.Fatalf("calls=%d timing=%+v", calls.Load(), a.RefreshTiming())
			}
			if (a.ExpiresAtValue() > 0) != tc.known {
				t.Fatalf("wrong expiry recorded for the new access token: %+v", a.RefreshTiming())
			}
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			restored, err := auth.Parse(raw)
			if err != nil {
				t.Fatal(err)
			}
			if restored.RefreshTiming() != a.RefreshTiming() || restored.NeedsRefresh(10*time.Minute) ||
				keepaliveRefreshDue(restored, time.Now()) {
				t.Fatal("refresh debounce lost on restart")
			}
		})
	}
}
