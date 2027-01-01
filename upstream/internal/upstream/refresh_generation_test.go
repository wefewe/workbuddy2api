package upstream

import (
	"bytes"
	"errors"
	"fmt"
	"net/http"
	"os"
	"testing"
	"time"

	"workbuddy2api/internal/auth"
)

func TestRefreshExpiredEchoBacksOffWithCommittedToken(t *testing.T) {
	for _, rt := range []string{"", "old-rt", "new-rt"} {
		t.Run("reply-"+rt, func(t *testing.T) {
			a, _ := refreshFileFixture(t)
			before, err := auth.ReadAuthFile(a.FilePath)
			if err != nil {
				t.Fatal(err)
			}
			expectedRT := "old-rt"
			if rt != "" {
				expectedRT = rt
			}
			sent, successes := 0, 0
			c := testClient(func(r *http.Request) (*http.Response, error) {
				sent++
				if sent == 1 {
					fields := `"accessToken":"old-at"`
					if rt != "" {
						fields += fmt.Sprintf(`,"refreshToken":%q`, rt)
					}
					return jsonResp(200, `{"code":0,"data":{`+fields+`}}`), nil
				}
				if r.Header.Get("X-Refresh-Token") != expectedRT {
					t.Fatal("retried with the wrong refresh credential")
				}
				return jsonResp(200, `{"code":0,"data":{"accessToken":"live","expiresIn":60}}`), nil
			})
			c.OnRefreshSuccess = func(*auth.Auth) { successes++ }
			first := c.RefreshToken(a)
			var cause *Error
			if errors.As(first, &cause) && IsAuthFailure(cause.Kind) {
				t.Fatal("expired echo was classified as a permanent login failure")
			}
			if wait, cached := RefreshBackoff(first); !errors.Is(first, auth.ErrRefreshAccessExpired) ||
				cached || wait != time.Minute || successes != 0 || !a.NeedsRefresh(0) {
				t.Fatalf("expired access treated as recovered: err=%v wait=%v", first, wait)
			}
			after, err := auth.ReadAuthFile(a.FilePath)
			if err != nil {
				t.Fatal(err)
			}
			if expectedRT == "old-rt" && !bytes.Equal(before, after) {
				t.Fatal("unchanged expired credentials modified the account file")
			}
			reloaded, err := auth.Parse(after)
			if err != nil || reloaded.RefreshToken != expectedRT || reloaded.RefreshSucceededAt != 0 || !a.SameRefreshSession(reloaded) {
				t.Fatal("did not persist just the rotated refresh token")
			}
			reloaded.FilePath = a.FilePath
			retry := c.RefreshToken(reloaded)
			if wait, cached := RefreshBackoff(retry); wait <= 0 || !cached || sent != 1 || successes != 0 ||
				!errors.As(retry, &cause) || cause.Kind != ErrServer {
				t.Fatalf("reload escaped backoff: wait=%v cached=%v sent=%d", wait, cached, sent)
			}
			// Advance both cached deadlines. The next successful request must use
			// the saved RT and honor the shorter lifetime of the returned AT.
			key := refreshKey(reloaded)
			delay := c.refreshDelays[key.owner]
			delay.until = time.Now().Add(-time.Second)
			c.refreshDelays[key.owner] = delay
			expireSharedRefreshWait(t, reloaded)
			if err := c.RefreshToken(reloaded); err != nil || sent != 2 || successes != 1 ||
				reloaded.NeedsRefresh(10*time.Minute) || len(c.refreshDelays) != 0 {
				t.Fatalf("no recovery after waiting: err=%v sent=%d successes=%d", err, sent, successes)
			}
		})
	}
}

func TestRefreshDiskVersionAndExpiry(t *testing.T) {
	now := time.Now().Unix()
	previous, expiry := now-60, now+60
	for _, tc := range []struct {
		name, at, rt     string
		success, expires int64
		adopt            bool
	}{
		{"older-pair", "past-at", "past-rt", previous - 1, now + 120, false},
		{"older-same-pair", "old-at", "old-rt", previous - 1, now + 120, false},
		{"older-rt", "old-at", "past-rt", previous - 1, now + 120, false},
		{"rt-not-confirmed", "old-at", "next-rt", 0, now + 120, false},
		{"rt-future-marker", "old-at", "next-rt", now + 3600, now + 7200, false},
		{"rt-expired", "old-at", "next-rt", now - 3, now - 1, false},
		{"same-second-rt", "old-at", "next-rt", previous, expiry, true},
		{"same-second-pair", "next-at", "next-rt", previous, expiry, true},
		{"same-second-extension", "old-at", "old-rt", previous, now + 120, true},
		{"confirmed-extension", "old-at", "old-rt", now, now + 120, true},
		{"confirmed-rt", "old-at", "next-rt", now, expiry, true},
		{"login-without-marker", "login-at", "login-rt", 0, now + 120, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, _ := refreshFileFixture(t)
			a.RefreshSucceededAt, a.ExpiresAt = previous, expiry
			raw := []byte(fmt.Sprintf(`{"account":{"uid":"u1"},"auth":{"accessToken":%q,"refreshToken":%q,"expiresAt":%d},"refresh_succeeded_at":%d}`, tc.at, tc.rt, tc.expires, tc.success))
			if err := os.WriteFile(a.FilePath, raw, 0600); err != nil {
				t.Fatal(err)
			}
			c := refreshMustNotSend(t)
			c.OnRefreshSuccess = func(*auth.Auth) { t.Fatal("disk sync counted as a new refresh") }
			err := c.RefreshToken(a)
			var cause *Error
			if errors.As(err, &cause) || len(c.refreshDelays) != 0 {
				t.Fatal("disk sync became an upstream failure or backoff")
			}
			if tc.adopt {
				if err != nil || a.AccessToken != tc.at || a.RefreshToken != tc.rt ||
					a.RefreshSucceededAt != tc.success || a.ExpiresAt != tc.expires {
					t.Fatalf("valid updated session not adopted: %v", err)
				}
			} else if !errors.Is(err, ErrRefreshSuperseded) || a.AccessToken != "old-at" ||
				a.RefreshToken != "old-rt" || a.RefreshSucceededAt != previous || a.ExpiresAt != expiry {
				t.Fatalf("unexpected session replaced active credentials: %v", err)
			}
		})
	}
}
