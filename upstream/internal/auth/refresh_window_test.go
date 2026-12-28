package auth

import (
	"math"
	"sync"
	"testing"
	"time"
)

func TestRefreshTimingLeadBoundaries(t *testing.T) {
	issued := time.Unix(1_750_000_000, 0)
	for _, tc := range []struct {
		name              string
		ttl, within, lead time.Duration
	}{
		{"short", time.Minute, 10 * time.Minute, 12 * time.Second},
		{"hour", time.Hour, 72 * time.Hour, 12 * time.Minute},
		{"day", 24 * time.Hour, 72 * time.Hour, 4*time.Hour + 48*time.Minute},
		{"long", 60 * 24 * time.Hour, 72 * time.Hour, 72 * time.Hour},
		{"smaller caller window", time.Hour, 10 * time.Minute, 10 * time.Minute},
		{"round down", 14 * time.Second, time.Minute, 2 * time.Second},
		{"one second floor", 4 * time.Second, time.Minute, time.Second},
		{"one second lifetime", time.Second, time.Minute, 0},
		{"subsecond caller", time.Minute, 300 * time.Millisecond, 300 * time.Millisecond},
		{"exact expiry", time.Minute, 0, 0},
		{"negative window", time.Minute, -time.Minute, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			expiry := issued.Add(tc.ttl)
			timing := RefreshTiming{ExpiresAt: expiry.Unix(), SucceededAt: issued.Unix()}
			boundary := expiry.Add(-tc.lead)
			if timing.Due(issued, tc.within) || timing.Due(boundary.Add(-time.Nanosecond), tc.within) {
				t.Fatal("refreshed before the allowed window")
			}
			if !timing.Due(boundary, tc.within) || !timing.Due(expiry, tc.within) || !timing.Due(expiry.Add(time.Second), tc.within) {
				t.Fatal("missed refresh deadline")
			}
		})
	}
}

func TestRefreshTimingUntrustedAndUnknownTimes(t *testing.T) {
	now := time.Unix(1_750_000_000, 0)
	expiry := now.Add(30 * time.Second).Unix()
	for _, last := range []int64{-1, 0, now.Unix() + 1, expiry, expiry + 1, math.MaxInt64} {
		timing := RefreshTiming{ExpiresAt: expiry, SucceededAt: last}
		if !timing.Due(now, time.Minute) || timing.Due(now, 0) {
			t.Fatalf("bad timestamp %d should leave the configured lead intact", last)
		}
		timing.ExpiresAt = now.Unix()
		if !timing.Due(now, 0) {
			t.Fatalf("timestamp %d masked expiry", last)
		}
		timing.ExpiresAt = 0
		if !timing.Due(now, time.Minute) {
			t.Fatalf("timestamp %d delayed an unknown-expiry refresh", last)
		}
	}
	unknown := RefreshTiming{SucceededAt: now.Unix()}
	if unknown.Due(now, time.Hour) || unknown.Due(now.Add(24*time.Hour-time.Nanosecond), time.Hour) ||
		!unknown.Due(now.Add(24*time.Hour), time.Hour) || !unknown.Due(now.Add(-time.Second), time.Hour) {
		t.Fatal("unknown expiry must use one day after a confirmed refresh and reject clock rollback")
	}
	huge := RefreshTiming{ExpiresAt: math.MaxInt64, SucceededAt: 1}
	if huge.Due(now, 72*time.Hour) {
		t.Fatal("large timestamp overflowed the refresh window")
	}
}

func TestNeedsRefreshHonorsRecentSuccessWithoutInventingExpiry(t *testing.T) {
	now := time.Now().Unix()
	a := &Auth{ExpiresAt: now + 120, RefreshSucceededAt: now}
	if a.NeedsRefresh(10 * time.Minute) {
		t.Fatal("short-lived token immediately refreshed again")
	}
	a.ExpiresAt = 0
	for i := 0; i < 5; i++ {
		if a.NeedsRefresh(10*time.Minute) || a.ExpiresAtValue() != 0 {
			t.Fatal("unknown-expiry token with a fresh marker was refreshed or extended")
		}
	}
	a.ExpiresAt = now - 1
	if !a.NeedsRefresh(0) {
		t.Fatal("fresh marker cannot override a known expired credential")
	}
}

func TestRefreshTimingIsASingleSnapshot(t *testing.T) {
	one := RefreshTiming{ExpiresAt: 200, SucceededAt: 100}
	two := RefreshTiming{ExpiresAt: 800, SucceededAt: 300}
	a := &Auth{ExpiresAt: one.ExpiresAt, RefreshSucceededAt: one.SucceededAt}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 1000; i++ {
			r := one
			if i%2 == 0 {
				r = two
			}
			a.Lock()
			a.ExpiresAt, a.RefreshSucceededAt = r.ExpiresAt, r.SucceededAt
			a.Unlock()
		}
	}()
	for i := 0; i < 1000; i++ {
		if r := a.RefreshTiming(); r != one && r != two {
			t.Errorf("interleaved token versions: %+v", r)
			break
		}
	}
	wg.Wait()
}
