package upstream

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"workbuddy2api/internal/auth"
)

func TestRefreshBackoffIsolationAndReset(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
		fault  error
	}{
		{"gateway", 401, nil},
		{"service", 502, nil},
		{"timeout", 0, context.DeadlineExceeded},
		{"short read", 0, io.ErrUnexpectedEOF},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			c := testClient(func(req *http.Request) (*http.Response, error) {
				calls.Add(1)
				if tc.fault != nil {
					return nil, tc.fault
				}
				return jsonResp(tc.status, "<html>APISIX private-marker</html>"), nil
			})
			a := &auth.Auth{UID: "u", AccessToken: "at", RefreshToken: "rt"}
			for i := 0; i < 4; i++ {
				err := c.RefreshToken(a)
				wait, cached := RefreshBackoff(err)
				if err == nil || strings.Contains(err.Error(), "private") || wait <= 0 || wait > time.Minute ||
					cached != (i > 0) || calls.Load() != 1 {
					t.Fatalf("attempt %d got err=%v wait=%v cached=%t calls=%d", i, err, wait, cached, calls.Load())
				}
				// 仅改权重产生新对象，不能重新打到同一枚凭据。
				a = &auth.Auth{UID: "u", AccessToken: "at", RefreshToken: "rt", Weight: 2}
			}
			a.RefreshToken = "login-rt"
			if wait, cached := RefreshBackoff(c.RefreshToken(a)); cached || wait != time.Minute || calls.Load() != 2 {
				t.Fatalf("login inherited old wait: %v, cached=%t calls=%d", wait, cached, calls.Load())
			}
		})
	}
}

func TestRefreshBackoffRespectsExplicitWaitAndExponentialLimit(t *testing.T) {
	c := &Client{}
	key := refreshKey(&auth.Auth{UID: "u", AccessToken: "at", RefreshToken: "rt"})
	now := time.Unix(1700000000, 0)
	for i, minutes := range []int{1, 2, 4, 8, 16, 30, 30} {
		ue := &Error{Kind: ErrServer, Status: http.StatusBadGateway}
		want := time.Duration(minutes) * time.Minute
		if i == 3 {
			ue.RetryAfter, want = 2*time.Hour, 2*time.Hour
		}
		if wait, cached := RefreshBackoff(c.finishRefresh(key, now, ue)); wait != want || cached {
			t.Fatalf("step %d wait=%v, want=%v", i, wait, want)
		}
		if wait, cached := RefreshBackoff(c.pendingRefresh(key, now.Add(time.Second))); !cached || wait != want-time.Second {
			t.Fatalf("step %d stale wait=%v cached=%t", i, wait, cached)
		}
		now = now.Add(want)
		if err := c.pendingRefresh(key, now); err != nil {
			t.Fatalf("expired wait still blocked: %v", err)
		}
	}
	c.finishRefresh(key, now, nil)
	if len(c.refreshDelays) != 0 {
		t.Fatal("success did not clear retry history")
	}
	for _, err := range []error{
		&Error{Status: 429, Kind: ErrSoftRate}, &Error{Status: 401, Kind: ErrSessionDead},
		&Error{Status: 401, Kind: ErrAuthRejected}, &Error{Status: 503, Kind: ErrAuthRealm},
		context.Canceled, ErrRefreshSuperseded,
	} {
		if got := c.finishRefresh(key, now, err); !errors.Is(got, err) || len(c.refreshDelays) != 0 {
			t.Fatalf("unrelated failure incorrectly delayed: %v", err)
		}
	}
}

func TestRefreshBackoffNeverBlocksNewDiskLogin(t *testing.T) {
	a, _ := refreshFileFixture(t)
	calls := 0
	c := testClient(func(*http.Request) (*http.Response, error) {
		calls++
		return jsonResp(503, "{}"), nil
	})
	if wait, _ := RefreshBackoff(c.RefreshToken(a)); wait != time.Minute {
		t.Fatalf("first wait = %v", wait)
	}
	login := []byte(`{"uid":"u1","accessToken":"new","refreshToken":"rt2","expiresAt":4102444800}`)
	if err := os.WriteFile(a.FilePath, login, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := c.RefreshToken(a); err != nil || a.AccessToken != "new" || calls != 1 || len(c.refreshDelays) != 0 {
		t.Fatalf("valid login blocked or replayed: %v calls=%d", err, calls)
	}
}

func TestRefreshBackoffLateFailureCannotAffectNewSession(t *testing.T) {
	a := &auth.Auth{UID: "one", AccessToken: "old-at", RefreshToken: "old-rt"}
	c := testClient(func(*http.Request) (*http.Response, error) {
		a.Lock()
		a.AccessToken, a.RefreshToken = "new-at", "new-rt"
		a.Unlock()
		return jsonResp(502, "{}"), nil
	})
	if err := c.RefreshToken(a); !errors.Is(err, ErrRefreshSuperseded) || len(c.refreshDelays) != 0 {
		t.Fatalf("late failure recorded against replacement: %v", err)
	}
}

func TestRefreshBackoffConcurrentFollowersDoNotExtendWait(t *testing.T) {
	var calls atomic.Int32
	c := testClient(func(*http.Request) (*http.Response, error) {
		calls.Add(1)
		return jsonResp(503, "{}"), nil
	})
	a := &auth.Auth{UID: "one", AccessToken: "at", RefreshToken: "rt"}
	results := make(chan error, 32)
	for i := 0; i < cap(results); i++ {
		go func() { results <- c.RefreshToken(a) }()
	}
	for i := 0; i < cap(results); i++ {
		err := <-results
		if wait, _ := RefreshBackoff(err); wait <= 0 || wait > time.Minute {
			t.Fatalf("concurrent refresh wait=%v, err=%v", wait, err)
		}
	}
	if calls.Load() != 1 {
		t.Fatalf("concurrent calls sent %d requests", calls.Load())
	}
}

func TestRefreshBackoffBoundsAndSeparatesAccounts(t *testing.T) {
	c := &Client{}
	now := time.Unix(1700000000, 0)
	for i := 0; i < refreshBackoffLimit+5; i++ {
		a := &auth.Auth{UID: fmt.Sprint(i), AccessToken: "same", RefreshToken: "same"}
		key := refreshKey(a)
		if c.pendingRefresh(key, now) != nil {
			t.Fatal("another account inherited the delay")
		}
		c.finishRefresh(key, now, context.DeadlineExceeded)
	}
	if len(c.refreshDelays) != refreshBackoffLimit {
		t.Fatalf("unexpected delay cache size: %d", len(c.refreshDelays))
	}
}
