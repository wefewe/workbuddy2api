package auth

import "testing"

func TestAccessUnchangedIncludesRefreshGeneration(t *testing.T) {
	if (*Auth)(nil).AccessUnchanged()() {
		t.Fatal("missing credentials must never match")
	}
	a := &Auth{UID: "owner", AccessToken: "access", RefreshToken: "refresh", ExpiresAt: 12345, RefreshSucceededAt: 1}
	for _, change := range []func(){
		func() { a.RefreshToken = "rotated" },
		func() { a.ExpiresAt++ },
		func() { a.RefreshSucceededAt++ },
	} {
		current := a.AccessUnchanged()
		if !current() {
			t.Fatal("unchanged credential invalidated")
		}
		change()
		if current() {
			t.Fatal("late response matched a newer credential generation")
		}
	}
}
