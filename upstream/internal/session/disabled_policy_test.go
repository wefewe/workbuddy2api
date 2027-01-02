package session

import (
	"testing"
	"time"
)

func TestDisabledAffinitySkipsAvailabilityAndBinding(t *testing.T) {
	calls := 0
	r := New(Config{AvailableForModel: func(string) []string {
		calls++
		return []string{"a"}
	}})
	check := func(on bool, ttl time.Duration) {
		t.Helper()
		r.SetPolicy(on, ttl)
		r.Bind("session", "a")
		if _, ok := r.ResolveForModel("session", "m"); ok || calls != 0 || r.Count() != 0 {
			t.Fatal("disabled affinity performed work")
		}
	}
	check(false, time.Hour)
	check(true, 0)
	r.SetPolicy(true, time.Hour)
	if v, ok := r.ResolveForModel("session", "m"); !ok || v != "a" {
		t.Fatal("did not enable sticky routing")
	}
}
