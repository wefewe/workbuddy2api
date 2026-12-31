package upstream

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"workbuddy2api/internal/auth"
)

func TestRefreshWaitKeyVectors(t *testing.T) {
	a := &auth.Auth{UID: "account", EnterpriseID: "org", AccessToken: "old-at", RefreshToken: "old-rt"}
	if refreshWaitKey(a, false) != "9e262bc16d55bf41d0a5f7e3c71eb3cc14142c2b22e05a20a2d1e2cb83e73505" ||
		refreshWaitKey(a, true) != "84ea943f3f505f3afe08733a2dc9445a9bda35662c8148fc47f9d235f95dd498" {
		t.Fatal("incompatible panel refresh wait key")
	}
}

func readWaitFixture(t *testing.T, a *auth.Auth) (*auth.RefreshWaitFile, refreshWaitRecord) {
	t.Helper()
	f, err := auth.OpenRefreshWait(a.FilePath)
	if err != nil {
		t.Fatal(err)
	}
	r, ok := parseRefreshWait(f.Bytes(), time.Now())
	if !ok {
		t.Fatal("missing or invalid shared wait")
	}
	return f, r
}

func expireSharedRefreshWait(t *testing.T, a *auth.Auth) {
	t.Helper()
	unlock, err := auth.TryRefreshLock(a.FilePath)
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	f, r := readWaitFixture(t, a)
	r.Until = time.Now().Add(-time.Second).UnixMilli()
	body, err := json.Marshal(r)
	if err != nil || f.Replace(body) != nil {
		t.Fatal("could not advance shared deadline")
	}
}

func TestRefreshRejectsAmbiguousFileBeforeNetwork(t *testing.T) {
	for _, raw := range []string{
		`{"uid":"u1","accessToken":"old-at","refreshToken":"shadow","refreshToken":"old-rt","expiresAt":1}`,
		`{"uid":"u1","AccessToken":"shadow","accessToken":"old-at","refreshToken":"old-rt","expiresAt":1}`,
		`{"uid":"u1","accessToken":"old-at","refresh_token":"shadow","refreshToken":"old-rt","expiresAt":1}`,
		`{"account":{"uid":"u1"},"auth":{"accessToken":"old-at","expiresAt":1},"auth":{"refreshToken":"old-rt"}}`,
	} {
		a, _ := refreshFileFixture(t)
		if err := os.WriteFile(a.FilePath, []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
		if err := refreshMustNotSend(t).RefreshToken(a); !errors.Is(err, ErrRefreshSuperseded) || strings.Contains(err.Error(), "shadow") {
			t.Fatal("unsafe refresh accepted or echoed credentials")
		}
		after, err := os.ReadFile(a.FilePath)
		if err != nil || string(after) != raw {
			t.Fatal("rejected credential file changed")
		}
	}
}

func TestSharedRefreshWaitCrashLease(t *testing.T) {
	a, b := refreshFileFixture(t)
	unlock, err := auth.TryRefreshLock(a.FilePath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if unlock != nil {
			unlock()
		}
	}()
	shared, err := readSharedRefreshWait(a.FilePath, a, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := shared.begin(a); err != nil {
		t.Fatal(err)
	}
	// Simulate the process exiting between the request and the response.
	unlock()
	unlock = nil
	if wait, hit := RefreshBackoff(refreshMustNotSend(t).RefreshToken(b)); !hit || wait < 29*time.Minute {
		t.Fatalf("lost crash lease: %v hit=%v", wait, hit)
	}
	expireSharedRefreshWait(t, b)
	c := testClient(func(*http.Request) (*http.Response, error) { return jsonResp(503, "{}"), nil })
	if wait, hit := RefreshBackoff(c.RefreshToken(b)); hit || wait != time.Minute {
		t.Fatalf("expired lease counted as previous failure: %v hit=%v", wait, hit)
	}
}

func TestSharedRefreshWaitRejectsMalformedOrUnsafeFiles(t *testing.T) {
	a, _ := refreshFileFixture(t)
	unlock, err := auth.TryRefreshLock(a.FilePath)
	if err != nil {
		t.Fatal(err)
	}
	unlock()
	p := refreshWaitPathForTest(t, a)
	valid := fmt.Sprintf(`{"v":1,"state":"wait","key":"%s","step":60,"until":1}`, refreshWaitKey(a, false))
	for i, data := range []string{
		"", valid + strings.Repeat(" ", 513-len(valid)), valid + "{}", valid[:len(valid)-1] + `,"step":60}`,
		valid[:len(valid)-1] + `,"other":"ignored"}`, strings.Replace(valid, `"v":1`, `"v":true`, 1),
		strings.Replace(valid, `"step":60,`, "", 1), strings.Replace(valid, "step", "Step", 1),
		strings.Replace(valid, "60,", "null,", 1), strings.Replace(valid, "60,", "61,", 1),
		strings.Replace(valid, "wait", "pending", 1), strings.Replace(valid, "wait", "unsaved", 1),
		strings.Replace(valid, "wait", "throttle", 1), strings.Replace(valid, "wait", "unknown", 1), strings.Replace(valid, `"key":"`, `"key":"XYZ`, 1),
		strings.Replace(valid, `"until":1`, `"until":9999999999999`, 1),
	} {
		if err := os.WriteFile(p, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		if err := refreshMustNotSend(t).RefreshToken(a); !errors.Is(err, errRefreshWaitUnsafe) {
			t.Fatalf("fixture %d: %v", i, err)
		}
	}
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	source := p + ".original"
	if err := os.WriteFile(source, []byte(valid), 0600); err != nil {
		t.Fatal(err)
	}
	for name, link := range map[string]func(string, string) error{"symlink": os.Symlink, "hardlink": os.Link} {
		t.Run(name, func(t *testing.T) {
			if err := link(source, p); err != nil {
				t.Skipf("filesystem does not support %s: %v", name, err)
			}
			defer os.Remove(p)
			if err := refreshMustNotSend(t).RefreshToken(a); !errors.Is(err, errRefreshWaitUnsafe) {
				t.Fatalf("unsafe wait accepted: %v", err)
			}
			if body, err := os.ReadFile(source); err != nil || string(body) != valid {
				t.Fatal("modified linked file")
			}
		})
	}
}

func TestSharedRefreshWaitDoesNotClobberNewGeneration(t *testing.T) {
	for _, status := range []int{401, 503} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			a, _ := refreshFileFixture(t)
			var replacement string
			c := testClient(func(*http.Request) (*http.Response, error) {
				next := &auth.Auth{UID: "u1", AccessToken: "next-at", RefreshToken: "next-rt"}
				replacement = fmt.Sprintf(`{"v":1,"state":"unsaved","key":"%s","step":0,"until":0}`, refreshWaitKey(next, true))
				if err := os.WriteFile(refreshWaitPathForTest(t, a), []byte(replacement), 0600); err != nil {
					t.Fatal(err)
				}
				return jsonResp(status, "{}"), nil
			})
			if err := c.RefreshToken(a); err == nil {
				t.Fatal("missing upstream error")
			}
			if got, err := os.ReadFile(refreshWaitPathForTest(t, a)); err != nil || replacement == "" || string(got) != replacement {
				t.Fatal("late response cleared or replaced newer marker")
			}
		})
	}
}

func TestSharedRefreshWaitAfterPartialRotation(t *testing.T) {
	a, _ := refreshFileFixture(t)
	prior := testClient(func(*http.Request) (*http.Response, error) { return jsonResp(503, "{}"), nil })
	if err := prior.RefreshToken(a); err == nil {
		t.Fatal("missing prior service error")
	}
	expireSharedRefreshWait(t, a)
	c := testClient(func(*http.Request) (*http.Response, error) {
		return jsonResp(200, `{"accessToken":"old-at","refreshToken":"next-rt"}`), nil
	})
	if err := c.RefreshToken(a); !errors.Is(err, auth.ErrRefreshAccessExpired) {
		t.Fatalf("partial rotation: %v", err)
	}
	raw, err := auth.ReadAuthFile(a.FilePath)
	if err != nil {
		t.Fatal(err)
	}
	next, err := auth.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	next.FilePath = a.FilePath
	_, r := readWaitFixture(t, next)
	if r.Key != refreshWaitKey(next, false) || next.RefreshToken != "next-rt" || r.Step != 60 {
		t.Fatal("delay stayed on exhausted credential")
	}
	if wait, hit := RefreshBackoff(refreshMustNotSend(t).RefreshToken(next)); !hit || wait <= 0 {
		t.Fatal("restart lost delay for new RT")
	}
}

func refreshWaitPathForTest(t *testing.T, a *auth.Auth) string {
	t.Helper()
	paths, err := filepath.Glob(filepath.Join(filepath.Dir(a.FilePath), ".wb-refresh-*.lock"))
	if err != nil || len(paths) != 1 {
		t.Fatal("expected one side lock")
	}
	return strings.TrimSuffix(paths[0], ".lock") + ".wait"
}

func TestSharedRefreshWaitRestoresDelay(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
		body   string
		kind   ErrKind
		state  string
	}{
		{"gateway", 401, "<html>APISIX Bad Gateway</html>", ErrAuthGateway, "gateway"},
		{"unqualified", 401, `{"code":401}`, ErrAuthGateway, "gateway"},
		{"unknown", 403, `{"code":403}`, ErrServer, "wait"},
		{"proxy", 407, `{}`, ErrServer, "wait"},
		{"business", 200, `{"code":503}`, ErrServer, "wait"},
		{"unavailable", 503, `{"code":503}`, ErrServer, "wait"},
		{"unconfirmed", 200, `{"code":0,"data":{}}`, ErrServer, "wait"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, b := refreshFileFixture(t)
			c := testClient(func(*http.Request) (*http.Response, error) {
				_, r := readWaitFixture(t, a)
				if r.State != "pending" || r.Key != refreshWaitKey(a, true) || time.Until(time.UnixMilli(r.Until)) < 29*time.Minute {
					t.Fatal("request sent without a pending lease")
				}
				resp := jsonResp(tc.status, tc.body)
				if tc.status == 503 {
					resp.Header = http.Header{"Retry-After": {"3600"}}
				}
				return resp, nil
			})
			first := c.RefreshToken(a)
			want := time.Minute
			if tc.status == 503 {
				want = time.Hour
			}
			if wait, hit := RefreshBackoff(first); wait != want || hit {
				t.Fatalf("initial wait=%s hit=%v", wait, hit)
			}
			f, r := readWaitFixture(t, a)
			if r.State != tc.state || r.Step != 60 || r.Key != refreshWaitKey(a, false) ||
				strings.Contains(string(f.Bytes()), "old-") || strings.Contains(string(f.Bytes()), "Bad Gateway") {
				t.Fatal("wrong shared wait or exposed sensitive data")
			}
			if info, err := os.Stat(refreshWaitPathForTest(t, a)); err != nil || runtime.GOOS != "windows" && info.Mode().Perm() != 0600 {
				t.Fatal("missing or public wait file")
			}
			retry := refreshMustNotSend(t).RefreshToken(b)
			var ue *Error
			if wait, hit := RefreshBackoff(retry); !hit || wait < want-5*time.Second || wait > want+time.Millisecond ||
				!errors.As(retry, &ue) || ue.Kind != tc.kind {
				t.Fatalf("restart lost wait: %s hit=%v err=%v", wait, hit, retry)
			}
			expireSharedRefreshWait(t, b)
			next := testClient(func(*http.Request) (*http.Response, error) { return jsonResp(503, "{}"), nil })
			if wait, hit := RefreshBackoff(next.RefreshToken(b)); hit || wait != 2*time.Minute {
				t.Fatalf("restart skipped second step: %s hit=%v", wait, hit)
			}
			expireSharedRefreshWait(t, b)
			success := testClient(func(*http.Request) (*http.Response, error) {
				return jsonResp(200, `{"accessToken":"valid","refreshToken":"rotated","expiresIn":3600}`), nil
			})
			if err := success.RefreshToken(b); err != nil {
				t.Fatal(err)
			}
			if _, err := os.Lstat(refreshWaitPathForTest(t, b)); !os.IsNotExist(err) {
				t.Fatal("success left an active lease")
			}
		})
	}
}

func TestSharedRefreshWaitDoesNotOwnIdentityFailures(t *testing.T) {
	for _, tc := range []struct {
		status int
		body   string
		kind   ErrKind
	}{
		{401, `{"code":12153}`, ErrSessionDead},
		{401, `{"error":"invalid_grant","externalRevocation":true}`, ErrTokenRevoked},
		{401, `{"code":"expired_token"}`, ErrTokenExpired},
		{403, `{"code":"account_restricted","data":{"code":429}}`, ErrAccountRestricted},
	} {
		t.Run(tc.kind.String(), func(t *testing.T) {
			a, _ := refreshFileFixture(t)
			c := testClient(func(*http.Request) (*http.Response, error) {
				resp := jsonResp(tc.status, tc.body)
				resp.Header.Set("Retry-After", "1200")
				return resp, nil
			})
			c.OnRefreshRateLimit = func(*auth.Auth, time.Duration) { t.Fatal("identity failure became a throttle") }
			err := c.RefreshToken(a)
			var ue *Error
			if !errors.As(err, &ue) || ue.Status != tc.status || ue.Kind != tc.kind {
				t.Fatalf("lost refusal: err=%v", err)
			}
			if wait, hit := RefreshBackoff(err); wait > 0 || hit {
				t.Fatal("identity response became a transient wait")
			}
			if _, err := os.Lstat(refreshWaitPathForTest(t, a)); !os.IsNotExist(err) {
				t.Fatal("identity response left pending lease")
			}
		})
	}
}

func TestSharedRefreshThrottle(t *testing.T) {
	for _, tc := range []struct {
		status       int
		body, header string
		seconds      int
	}{
		{429, `{}`, "", 300},
		{429, `{"code":12153}`, "86400", 86400},
		{401, `{"code":429,"data":{"retry_after":"987"}}`, "", 987},
		{400, `{"code":6020,"retry_policy":{"retry_after":720}}`, "", 720},
		{403, `{"error":{"code":429,"retry_after":321}}`, "", 321},
		{200, `{"data":{"errcode":"6020","retry_after":3600}}`, "", 3600},
		{200, `{"code":429,"data":{"retry_after":910}}`, "43200", 43200},
	} {
		t.Run(fmt.Sprintf("http%d_wait%d", tc.status, tc.seconds), func(t *testing.T) {
			a, b := refreshFileFixture(t)
			calls, signals := 0, 0
			c := testClient(func(*http.Request) (*http.Response, error) {
				calls++
				resp := jsonResp(tc.status, tc.body)
				resp.Header.Set("Retry-After", tc.header)
				return resp, nil
			})
			want := time.Duration(tc.seconds) * time.Second
			onRate := func(account *auth.Auth, d time.Duration) {
				signals++
				if !a.SameRefreshSession(account) || d != want {
					t.Fatalf("wrong throttle wait %v", d)
				}
			}
			c.OnRefreshRateLimit = onRate
			restarted := refreshMustNotSend(t)
			restarted.OnRefreshRateLimit = onRate
			var first refreshWaitRecord
			for i, client := range []*Client{c, c, restarted, restarted} {
				err := client.RefreshToken(b)
				var ue *Error
				wait, hit := RefreshBackoff(err)
				if !errors.As(err, &ue) || ue.Kind != ErrSoftRate || ue.Status != 429 || hit != (i > 0) || ue.RetryAfter != wait ||
					wait < want-5*time.Second || wait > want+time.Millisecond || signals != 1 || calls != 1 {
					t.Fatalf("attempt %d: %v wait=%v cached=%v calls=%d callbacks=%d", i, err, wait, hit, calls, signals)
				}
				_, r := readWaitFixture(t, a)
				if i == 0 {
					first = r
				}
				if r != first || r.Step != 0 || r.State != "throttle" || r.Key != refreshWaitKey(a, false) {
					t.Fatal("wrong throttle scope or moved deadline")
				}
			}
			expireSharedRefreshWait(t, b)
			after := testClient(func(*http.Request) (*http.Response, error) { return jsonResp(503, "{}"), nil })
			if wait, hit := RefreshBackoff(after.RefreshToken(b)); hit || wait != time.Minute {
				t.Fatalf("expired throttle affected next temporary wait=%s cached=%v", wait, hit)
			}
		})
	}
}

func TestSharedRefreshThrottleAlreadyAppliesToAdoptedSession(t *testing.T) {
	old, _ := refreshFileFixture(t)
	raw := []byte(`{"uid":"u1","accessToken":"signed-in","refreshToken":"new-rt","expiresAt":4102444800}`)
	if err := os.WriteFile(old.FilePath, raw, 0600); err != nil {
		t.Fatal(err)
	}
	current, err := auth.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	current.FilePath = old.FilePath
	owner := testClient(func(*http.Request) (*http.Response, error) { return jsonResp(429, `{}`), nil })
	if wait, _ := RefreshBackoff(owner.RefreshToken(current)); wait != 5*time.Minute {
		t.Fatal(wait)
	}
	result := refreshMustNotSend(t).RefreshToken(old)
	var ue *Error
	if wait, hit := RefreshBackoff(result); !hit || wait <= 0 || !errors.As(result, &ue) || ue.Kind != ErrSoftRate || !old.SameRefreshSession(current) {
		t.Fatal("adopting a newer login ignored its existing throttle")
	}
}

func TestSharedRefreshThrottleLateLogin(t *testing.T) {
	a, _ := refreshFileFixture(t)
	raw := []byte(`{"uid":"u1","accessToken":"signed-in","refreshToken":"new-rt","expiresAt":4102444800}`)
	c := testClient(func(*http.Request) (*http.Response, error) {
		if err := os.WriteFile(a.FilePath, raw, 0600); err != nil {
			t.Fatal(err)
		}
		return jsonResp(429, `{"retry_after":1200}`), nil
	})
	c.OnRefreshRateLimit = func(*auth.Auth, time.Duration) { t.Fatal("stale response paused a newer login") }
	if wait, hit := RefreshBackoff(c.RefreshToken(a)); hit || wait != 20*time.Minute {
		t.Fatalf("lost original wait %s", wait)
	}
	current, err := auth.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := readSharedRefreshWait(a.FilePath, current, time.Now()); err != nil {
		t.Fatalf("current login inherited old wait: %v", err)
	}
	if err := c.pendingRefresh(refreshKey(current), time.Now()); err != nil {
		t.Fatal(err)
	}
}

func TestSharedRefreshWaitConcurrentChangeDoesNotReleaseOldRT(t *testing.T) {
	for _, change := range []struct{ label, fields string }{
		{"access", `"accessToken":"new-at","expiresAt":1`},
		{"expiry", `"accessToken":"old-at","expiresAt":120`},
		{"proxy", `"accessToken":"old-at","expiresAt":1,"proxy":"another-route"`},
	} {
		for _, loaded := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/loaded=%v", change.label, loaded), func(t *testing.T) {
				a, _ := refreshFileFixture(t)
				raw := []byte(`{"uid":"u1","refreshToken":"old-rt",` + change.fields + `}`)
				peer, err := auth.Parse(raw)
				if err != nil {
					t.Fatal(err)
				}
				peer.FilePath = a.FilePath
				c := testClient(func(*http.Request) (*http.Response, error) {
					if err := os.WriteFile(a.FilePath, raw, 0600); err != nil {
						t.Fatal(err)
					}
					if loaded {
						// 模拟同一轮外部更新也已进入内存。旧回执不能覆盖它，更不能释放已消费的 RT。
						a.Lock()
						a.AccessToken, a.ExpiresAt, a.ProxyName = peer.AccessToken, peer.ExpiresAt, peer.ProxyName
						a.Unlock()
					}
					return jsonResp(200, `{"accessToken":"issued-at","refreshToken":"rotated","expiresIn":3600}`), nil
				})
				if err := c.RefreshToken(a); !errors.Is(err, errRotationUnsaved) {
					t.Fatalf("lost consumed RT after concurrent update: %v", err)
				}
				_, r := readWaitFixture(t, peer)
				if r.State != "unsaved" || r.Key != refreshWaitKey(peer, true) {
					t.Fatal("missing persistent hold")
				}
				if err := refreshMustNotSend(t).RefreshToken(peer); !errors.Is(err, errRotationUnsaved) {
					t.Fatalf("reloaded client lost old RT hold: %v", err)
				}
				got, err := os.ReadFile(peer.FilePath)
				if err != nil || string(got) != string(raw) {
					t.Fatal("concurrent edit was overwritten")
				}
			})
		}
	}
}

func TestSharedRefreshWaitUnsavedRotationSurvivesReload(t *testing.T) {
	for _, rotated := range []bool{true, false} {
		t.Run(fmt.Sprint(rotated), func(t *testing.T) {
			a, b := refreshFileFixture(t)
			disabled := a.FilePath + ".disabled"
			c := testClient(func(*http.Request) (*http.Response, error) {
				if err := os.Rename(a.FilePath, disabled); err != nil {
					t.Fatal(err)
				}
				if rotated {
					return jsonResp(200, `{"accessToken":"valid","refreshToken":"rotated","expiresIn":3600}`), nil
				}
				return jsonResp(200, `{"accessToken":"valid","refreshToken":"old-rt","expiresIn":3600}`), nil
			})
			if err := c.RefreshToken(a); !errors.Is(err, ErrRefreshSuperseded) || errors.Is(err, errRotationUnsaved) != rotated {
				t.Fatalf("wrong save failure: %v", err)
			}
			if err := os.Rename(disabled, a.FilePath); err != nil {
				t.Fatal(err)
			}
			if !rotated {
				if _, err := os.Lstat(refreshWaitPathForTest(t, b)); !os.IsNotExist(err) {
					t.Fatal("unchanged RT incorrectly marked unsaved")
				}
				return
			}
			_, r := readWaitFixture(t, b)
			if r.State != "unsaved" || r.Key != refreshWaitKey(b, true) {
				t.Fatal("missing consumed RT indicator")
			}
			if err := refreshMustNotSend(t).RefreshToken(b); !errors.Is(err, errRotationUnsaved) {
				t.Fatalf("reload lost consumed RT protection: %v", err)
			}
			for _, rt := range []string{"old-rt", "new-login-rt"} {
				raw := []byte(fmt.Sprintf(`{"uid":"u1","accessToken":"other-at","refreshToken":%q,"expiresAt":1}`, rt))
				if err := os.WriteFile(b.FilePath, raw, 0600); err != nil {
					t.Fatal(err)
				}
				login, err := auth.Parse(raw)
				if err != nil {
					t.Fatal(err)
				}
				login.FilePath = b.FilePath
				if rt == "old-rt" {
					if err := refreshMustNotSend(t).RefreshToken(login); !errors.Is(err, errRotationUnsaved) {
						t.Fatal("AT change released old RT")
					}
					continue
				}
				renew := testClient(func(*http.Request) (*http.Response, error) {
					return jsonResp(200, `{"accessToken":"valid","expiresIn":3600}`), nil
				})
				if err := renew.RefreshToken(login); err != nil {
					t.Fatalf("new login inherited hold: %v", err)
				}
			}
		})
	}
}
