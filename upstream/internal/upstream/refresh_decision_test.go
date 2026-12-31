package upstream

import (
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"workbuddy2api/internal/auth"
)

func TestRefreshDecisionLateArrivalReusesOneGeneration(t *testing.T) {
	for _, change := range []struct {
		name, body  string
		expectReuse bool
	}{
		{"both", `{"accessToken":"new-at","refreshToken":"new-rt","expiresIn":600}`, true},
		{"only-refresh", `{"accessToken":"old-at","refreshToken":"new-rt","expiresIn":600}`, true},
		{"only-expiry", `{"accessToken":"old-at","expiresIn":600}`, true},
		{"unknown-expiry", `{"accessToken":"new-at","refreshToken":"new-rt"}`, false},
	} {
		t.Run(change.name, func(t *testing.T) {
			a, _ := refreshFileFixture(t)
			first, queued := a.RefreshSnapshot(), a.RefreshSnapshot()
			if !first.NeedsRefresh(time.Minute) || !queued.NeedsRefresh(time.Minute) {
				t.Fatal("fixture must require refresh in both callers")
			}
			calls, successes := 0, 0
			c := testClient(func(r *http.Request) (*http.Response, error) {
				calls++
				if calls != 1 || r.Header.Get("X-Refresh-Token") != "old-rt" {
					t.Fatal("a queued decision replayed the newly issued credential")
				}
				return jsonResp(200, change.body), nil
			})
			callback := func(*auth.Auth) { successes++ }
			if err := c.RefreshTokenIfCurrent(a, first, callback); err != nil {
				t.Fatal(err)
			}
			// The queued caller observed a due token before the leader started,
			// but reached singleflight after the leader and all waiters left.
			err := c.RefreshTokenIfCurrent(a, queued, callback)
			if (change.expectReuse && err != nil) || (!change.expectReuse && !errors.Is(err, ErrRefreshSuperseded)) || calls != 1 || successes != 1 {
				t.Fatalf("stale decision: err=%v calls=%d success=%d", err, calls, successes)
			}
		})
	}
}

func TestRefreshDecisionRejectsReplacementAndLateResponses(t *testing.T) {
	for _, mutate := range []func(*auth.Auth){
		func(a *auth.Auth) { a.ProxyName = "changed" },
		func(a *auth.Auth) { a.EnterpriseID = "other" },
		func(a *auth.Auth) { a.DeviceToken = "changed" },
		func(a *auth.Auth) { a.RefreshToken = "changed" },
	} {
		a := &auth.Auth{UID: "id", AccessToken: "old-at", RefreshToken: "old-rt", ExpiresAt: 1}
		before := a.RefreshSnapshot()
		mutate(a)
		if err := refreshMustNotSend(t).RefreshTokenIfCurrent(a, before, nil); !errors.Is(err, ErrRefreshSuperseded) {
			t.Fatalf("stale decision accepted: %v", err)
		}
	}
	for _, status := range []int{200, 401, 429, 503} {
		a := &auth.Auth{UID: "id", AccessToken: "old-at", RefreshToken: "old-rt", ExpiresAt: 1}
		extended := time.Now().Unix() + 3600
		c := testClient(func(*http.Request) (*http.Response, error) {
			a.Lock()
			a.ExpiresAt, a.RefreshSucceededAt = extended, time.Now().Unix()
			a.Unlock()
			return jsonResp(status, `{"accessToken":"unexpected","expiresIn":20}`), nil
		})
		c.OnRefreshRateLimit = func(*auth.Auth, time.Duration) { t.Fatal("late rate callback") }
		c.OnRefreshSuccess = func(*auth.Auth) { t.Fatal("late commit") }
		if err := c.RefreshToken(a); !errors.Is(err, ErrRefreshSuperseded) || a.AccessToken != "old-at" || a.ExpiresAt != extended || len(c.refreshDelays) != 0 {
			t.Fatalf("HTTP %d old decision affected the current generation: %v", status, err)
		}
	}
}

func TestRefreshLateRejectionFromExternalGeneration(t *testing.T) {
	for _, code := range []string{"token_revoked", "token_expired", "401"} {
		a, _ := refreshFileFixture(t)
		sent := 0
		c := testClient(func(*http.Request) (*http.Response, error) {
			sent++
			raw := []byte(fmt.Sprintf(`{"uid":"u1","accessToken":"login-at","refreshToken":"login-rt","expiresAt":%d}`, time.Now().Unix()+600))
			if err := os.WriteFile(a.FilePath, raw, 0600); err != nil {
				t.Fatal(err)
			}
			return jsonResp(401, fmt.Sprintf(`{"code":%q}`, code)), nil
		})
		if err := c.RefreshToken(a); !errors.Is(err, ErrRefreshSuperseded) || a.AccessToken != "login-at" || sent != 1 {
			t.Fatalf("rejection from prior login leaked into replacement: %s err=%v", code, err)
		}
	}
}

func TestRefreshBrokenRepliesBackOff(t *testing.T) {
	for _, tc := range []struct {
		status    int
		body, age string
		fault     error
	}{
		{200, "", "", nil}, {200, "<html>private-marker</html>", "", nil}, {200, `{"data":{}`, "", nil},
		{200, `{"accessToken":"from-cache"}`, "5", nil}, {302, "", "", nil}, {408, "", "", nil},
		{0, "", "", errors.New("connection reset private-marker")},
	} {
		a := &auth.Auth{UID: "fixture", AccessToken: "old-at", RefreshToken: "old-rt"}
		calls := 0
		c := testClient(func(*http.Request) (*http.Response, error) {
			calls++
			if tc.fault != nil {
				return nil, tc.fault
			}
			resp := jsonResp(tc.status, tc.body)
			resp.Header.Set("Age", tc.age)
			return resp, nil
		})
		for i := 0; i < 3; i++ {
			err := c.RefreshToken(a)
			wait, cached := RefreshBackoff(err)
			if wait <= 0 || cached != (i > 0) || calls != 1 || a.AccessToken != "old-at" || a.RefreshToken != "old-rt" || strings.Contains(err.Error(), "private-marker") {
				t.Fatalf("status=%d i=%d err=%v wait=%v calls=%d", tc.status, i, err, wait, calls)
			}
		}
	}
}

func TestRefreshWriteRejectsChangedDiskGeneration(t *testing.T) {
	for _, edit := range []string{
		`"refresh_succeeded_at":1`, `"proxy":"new-route"`, `"device_token":"new-device"`,
	} {
		a, _ := refreshFileFixture(t)
		raw := []byte(`{"uid":"u1","accessToken":"old-at","refreshToken":"old-rt","expiresAt":1,` + edit + `}`)
		calls := 0
		c := testClient(func(*http.Request) (*http.Response, error) {
			calls++
			if err := os.WriteFile(a.FilePath, raw, 0600); err != nil {
				t.Fatal(err)
			}
			return jsonResp(200, `{"accessToken":"new","refreshToken":"rotated","expiresIn":900}`), nil
		})
		for i := 0; i < 2; i++ {
			if err := c.RefreshToken(a); !errors.Is(err, ErrRefreshSuperseded) || calls != 1 || a.AccessToken != "old-at" {
				t.Fatalf("stale response overwritten or replayed: %s calls=%d err=%v", edit, calls, err)
			}
		}
		after, err := os.ReadFile(a.FilePath)
		if err != nil || string(after) != string(raw) {
			t.Fatal("newer account file was overwritten")
		}
	}
}

func TestRefreshWritePreservesUnrelatedPolicyChanges(t *testing.T) {
	a, _ := refreshFileFixture(t)
	c := testClient(func(*http.Request) (*http.Response, error) {
		raw := []byte(`{"uid":"u1","accessToken":"old-at","refreshToken":"old-rt","expiresAt":1,"weight":42}`)
		if err := os.WriteFile(a.FilePath, raw, 0600); err != nil {
			t.Fatal(err)
		}
		return jsonResp(200, `{"accessToken":"new","refreshToken":"rotated","expiresIn":900}`), nil
	})
	if err := c.RefreshToken(a); err != nil {
		t.Fatal(err)
	}
	disk, err := a.ReadRefreshSession()
	if err != nil || disk.RefreshToken != "rotated" || disk.Weight != 42 {
		t.Fatalf("could not merge unrelated policy edit: %v", err)
	}
}

func TestRefreshReaderCanCommitAfterPeerBackfillsRealm(t *testing.T) {
	owner, reader := refreshFileFixture(t)
	calls := 0
	client := testClient(func(req *http.Request) (*http.Response, error) {
		calls++
		if got := req.Header.Get("X-Refresh-Token"); (calls == 1 && got != "old-rt") || (calls == 2 && got != "rt-1") {
			t.Fatal("wrong refresh generation submitted")
		}
		return jsonResp(200, fmt.Sprintf(`{"accessToken":"at-%d","refreshToken":"rt-%d","expiresIn":600}`, calls, calls)), nil
	})
	if err := client.RefreshToken(owner); err != nil {
		t.Fatal(err)
	}
	if err := refreshMustNotSend(t).RefreshToken(reader); err != nil || reader.RefreshToken != "rt-1" {
		t.Fatalf("could not adopt rotation from another process: %v", err)
	}
	if err := client.RefreshToken(reader); err != nil || calls != 2 || reader.RefreshToken != "rt-2" {
		t.Fatalf("next refresh could not save after implicit realm was backfilled: calls=%d err=%v", calls, err)
	}
}

func TestRefreshCrossProcessDriftStopsBeforeSubmission(t *testing.T) {
	for _, raw := range []string{
		`{"uid":"u1","accessToken":"old-at","refreshToken":"old-rt","expiresAt":9}`,
		`{"uid":"u1","accessToken":"old-at","refreshToken":"old-rt","expiresAt":1,"domain":"www.workbuddy.cn"}`,
	} {
		a, _ := refreshFileFixture(t)
		if err := os.WriteFile(a.FilePath, []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
		if err := refreshMustNotSend(t).RefreshToken(a); !errors.Is(err, ErrRefreshSuperseded) {
			t.Fatalf("unexpected result for changed file: %v", err)
		}
	}
}
