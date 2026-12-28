package upstream

import (
	"errors"
	"testing"

	"workbuddy2api/internal/auth"
)

func TestRefreshWaitersShareClassificationNotFailureCount(t *testing.T) {
	a := &auth.Auth{UID: "one"}
	f := &refreshFlight{account: a, done: make(chan struct{}), err: &Error{Kind: ErrAuthRejected, Status: 401}}
	close(f.done)
	c := &Client{refreshInFlight: map[string]*refreshFlight{a.UID: f}}
	if SharedRefreshFailure(f.err) {
		t.Fatal("leader may record its one failure")
	}
	for i := 0; i < 6; i++ {
		err := c.RefreshToken(a)
		var up *Error
		if !SharedRefreshFailure(err) || !errors.As(err, &up) || up.Kind != ErrAuthRejected || up.Status != 401 {
			t.Fatalf("follower leaked or lost the shared result: %v", err)
		}
	}
	if err := c.RefreshToken(&auth.Auth{UID: a.UID}); !errors.Is(err, ErrRefreshSuperseded) {
		t.Fatalf("new login inherited previous failure: %v", err)
	}
	f.err = nil
	if err := c.RefreshToken(a); err != nil {
		t.Fatal(err)
	}
	if err := c.RefreshToken(&auth.Auth{UID: a.UID}); !errors.Is(err, ErrRefreshSuperseded) {
		t.Fatalf("new login inherited previous success: %v", err)
	}
}

func TestAuthPolicyIsSpecificToEvidenceAndOperation(t *testing.T) {
	for _, tc := range []struct {
		kind            ErrKind
		access, refresh bool
		reason          string
	}{
		{ErrAuthRejected, false, false, "401 auth rejected"},
		{ErrSessionDead, true, false, "12153 session dead"},
		{ErrTokenExpired, false, true, "401 token expired"},
		{ErrTokenRevoked, true, true, "401 token revoked"},
		{ErrAccountRestricted, true, true, "account restricted by upstream (policy restriction)"},
		{ErrSoftRate, false, false, ""},
		{ErrServer, false, false, ""},
	} {
		if ImmediateAuthFailure(tc.kind, true) != tc.refresh || ImmediateAuthFailure(tc.kind, false) != tc.access ||
			AuthFailureReason(tc.kind) != tc.reason || IsAuthFailure(tc.kind) != (tc.reason != "") {
			t.Errorf("unexpected policy for %s", tc.kind)
		}
	}
}
