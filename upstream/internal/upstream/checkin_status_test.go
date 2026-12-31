package upstream

import (
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"workbuddy2api/internal/auth"
)

const openCheckinFixture = `{"code":0,"data":{"active":true,"today_checked_in":false}}`

func TestCheckinStatusGate(t *testing.T) {
	for _, tc := range []struct {
		name   string
		global bool
		status int
		body   string
		want   string
	}{
		{"cn", false, 200, `{"code":0,"data":{"today_checked_in":false}}`, "submit"},
		{"global", true, 200, `{"code":200,"data":{"active":true,"todayCheckedIn":false}}`, "submit"},
		{"global-no-active", true, 200, `{"code":0,"data":{"todayCheckedIn":false}}`, "stop"},
		{"inactive", false, 200, `{"code":0,"data":{"active":false,"today_checked_in":false}}`, "stop"},
		{"already", false, 200, `{"code":0,"data":{"today_checked_in":true}}`, "already"},
		{"missing", false, 200, `{"code":0,"data":{}}`, "stop"},
		{"wrong-type", false, 200, `{"code":0,"data":{"today_checked_in":"false"}}`, "stop"},
		{"conflict", false, 200, `{"code":0,"data":{"today_checked_in":false,"todayCheckedIn":true}}`, "stop"},
		{"duplicate", false, 200, `{"code":0,"data":{"today_checked_in":true,"today_checked_in":false}}`, "stop"},
		{"duplicate-code", false, 200, `{"code":429,"code":0,"data":{"today_checked_in":false}}`, "stop"},
		{"nested-denial", true, 200, `{"code":0,"data":{"active":true,"todayCheckedIn":false,"error":"refused"}}`, "stop"},
		{"no-code", false, 200, `{"data":{"today_checked_in":false}}`, "stop"},
		{"failed", false, 200, `{"code":0,"success":false,"data":{"today_checked_in":false}}`, "stop"},
		{"denied", false, 200, `{"code":11140,"msg":"private-fixture"}`, "stop"},
		{"rate", false, 429, openCheckinFixture, "stop"},
		{"expired", true, 401, openCheckinFixture, "stop"},
		{"unsupported", true, 404, openCheckinFixture, "stop"},
		{"not-allowed", false, 405, openCheckinFixture, "stop"},
		{"bad", false, 200, `not-json`, "stop"},
		{"untrusted-already", false, 200, `{"code":10001,"msg":"already checked in, private-fixture"}`, "stop"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := "/v2/billing/meter/checkin-activity-status"
			a := &auth.Auth{UID: "one", AccessToken: "fixture"}
			if tc.global {
				a.Domain = "www.workbuddy.ai"
				path = "/billing/meter/checkin-activity-status"
			}
			var paths []string
			c := testClient(func(r *http.Request) (*http.Response, error) {
				body, _ := io.ReadAll(r.Body)
				if r.Method != http.MethodPost || string(body) != "{}" {
					t.Errorf("request %s %s", r.Method, body)
				}
				paths = append(paths, r.URL.Path)
				if r.URL.Path == path {
					return jsonResp(tc.status, tc.body), nil
				}
				if r.URL.Path != dailyCheckinPathV2 {
					t.Fatalf("unexpected request %v", paths)
				}
				return jsonResp(200, `{"code":200}`), nil
			})
			c.GlobalEnabled = true
			c.BillingBaseGlobal = "https://global.example"
			err := c.DailyCheckin(a)
			if err != nil && strings.Contains(err.Error(), "private-fixture") {
				t.Fatalf("raw response leaked: %v", err)
			}
			switch tc.want {
			case "submit":
				if err != nil || len(paths) != 2 || paths[0] != path {
					t.Fatalf("expected status then submit: %v %v", paths, err)
				}
			case "already":
				if !IsAlreadyCheckin(err) || len(paths) != 1 {
					t.Fatalf("already: %v %v", paths, err)
				}
			default:
				if !errors.Is(err, ErrCheckinStatus) || IsAlreadyCheckin(err) || len(paths) != 1 {
					t.Fatalf("stop: %v %v", paths, err)
				}
			}
		})
	}
}

func TestCheckinStatusCacheScopeAndConcurrency(t *testing.T) {
	var reads, writes atomic.Int32
	c := testClient(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path == dailyCheckinPathV2 {
			writes.Add(1)
			return jsonResp(200, `{"code":0}`), nil
		}
		reads.Add(1)
		return jsonResp(200, openCheckinFixture), nil
	})
	a := &auth.Auth{UID: "one", AccessToken: "at", FilePath: "a/workbuddy-one.json"}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := c.DailyCheckin(a); err != nil && !IsAlreadyCheckin(err) {
				t.Errorf("checkin: %v", err)
			}
		}()
	}
	wg.Wait()
	if reads.Load() != 1 || writes.Load() != 1 {
		t.Fatalf("reads=%d writes=%d", reads.Load(), writes.Load())
	}
	for _, other := range []*auth.Auth{
		{UID: "one", AccessToken: "at", FilePath: "b/workbuddy-one.json"},
		{UID: "one", AccessToken: "new", FilePath: a.FilePath},
	} {
		if err := c.DailyCheckin(other); err != nil {
			t.Fatal(err)
		}
	}
	if reads.Load() != 3 || writes.Load() != 3 {
		t.Fatal("cache shared between accounts")
	}
}

func TestCheckinDoesNotRepeatFailedWriteOrCountCachedRefusal(t *testing.T) {
	for _, status := range []int{401, 404, 429} {
		var calls int
		c := testClient(func(r *http.Request) (*http.Response, error) {
			calls++
			if r.URL.Path == dailyCheckinPathV2 {
				return jsonResp(status, `{"code":10001,"message":"private-fixture"}`), nil
			}
			return jsonResp(200, openCheckinFixture), nil
		})
		a := &auth.Auth{UID: "one", AccessToken: "at", Domain: "www.workbuddy.ai"}
		c.GlobalEnabled = true
		c.BillingBaseGlobal = "https://global.example"
		if err := c.DailyCheckin(a); err == nil || IsAlreadyCheckin(err) || strings.Contains(err.Error(), "private-fixture") || calls != 2 {
			t.Fatalf("status=%d err=%v calls=%d", status, err, calls)
		}
		if status != 404 {
			var ue *Error
			if err := c.DailyCheckin(a); !errors.Is(err, ErrCheckinStatus) || errors.As(err, &ue) || calls != 2 {
				t.Fatal("replayed refusal")
			}
		}
	}
}

// 保活或设置更新不能触发额外提交。只有原登录可以使用正向回执，
// 同一访问令牌下的服务拒绝和等待，对整个原窗口仍然有效。
func TestCheckinCacheGeneration633(t *testing.T) {
	for _, result := range []string{"ok", "already", "refused", "rotated in flight"} {
		t.Run(result, func(t *testing.T) {
			a := &auth.Auth{UID: "one", AccessToken: "same-at", RefreshToken: "rt", ExpiresAt: 9999999999}
			calls := 0
			c := testClient(func(r *http.Request) (*http.Response, error) {
				calls++
				if r.URL.Path != dailyCheckinPathV2 {
					if result == "already" {
						return jsonResp(200, `{"code":0,"data":{"today_checked_in":true}}`), nil
					}
					return jsonResp(200, openCheckinFixture), nil
				}
				switch result {
				case "refused":
					return jsonResp(429, `{"code":429}`), nil
				case "rotated in flight":
					a.Lock()
					a.RefreshToken = "new-rt"
					a.Unlock()
				}
				return jsonResp(200, `{"code":0}`), nil
			})
			err := c.DailyCheckin(a)
			confirmed := result == "ok" || result == "already"
			if (err == nil || IsAlreadyCheckin(err)) != confirmed {
				t.Fatalf("unexpected initial result: %v", err)
			}
			next := a.RefreshSnapshot()
			next.Nickname, next.Weight = "edited", 2
			if err = c.DailyCheckin(next); IsAlreadyCheckin(err) != confirmed || err == nil {
				t.Fatalf("settings edit changed the result: %v", err)
			}
			for _, change := range []func(*auth.Auth){
				func(a *auth.Auth) { a.RefreshToken = "renewed-rt" },
				func(a *auth.Auth) { a.ExpiresAt++ },
				func(a *auth.Auth) { a.RefreshSucceededAt++ },
			} {
				changed := next.RefreshSnapshot()
				change(changed)
				if err = c.DailyCheckin(changed); !errors.Is(err, ErrCheckinStatus) || IsAlreadyCheckin(err) {
					t.Fatalf("new login inherited a confirmation: %v", err)
				}
			}
			want := 2
			if result == "already" {
				want = 1
			}
			if calls != want {
				t.Fatalf("unexpected replay: calls=%d want=%d", calls, want)
			}
		})
	}
}
