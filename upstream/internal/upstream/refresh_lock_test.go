package upstream

import (
	"bytes"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"workbuddy2api/internal/auth"
)

func refreshFileFixture(t *testing.T) (*auth.Auth, *auth.Auth) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "workbuddy-1.json")
	raw := []byte(`{"auth":{"accessToken":"old-at","refreshToken":"old-rt","expiresAt":1},"account":{"uid":"u1"},"weight":3,"extension":{"v":42}}`)
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	read := func() *auth.Auth {
		a, err := auth.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		a.FilePath = path
		return a
	}
	return read(), read()
}

func refreshMustNotSend(t *testing.T) *Client {
	t.Helper()
	return testClient(func(*http.Request) (*http.Response, error) {
		t.Fatal("unexpected refresh request")
		return nil, nil
	})
}

func TestRefreshLockCoversRequestAndSave(t *testing.T) {
	for _, response := range []string{
		`{"accessToken":"at2","refreshToken":"rt2","expiresIn":3600}`,
		`{"accessToken":"at2","expiresIn":3600}`,
	} {
		owner, stale := refreshFileFixture(t)
		started := time.Now().Unix()
		other := refreshMustNotSend(t)
		sent, committed := 0, 0
		c := testClient(func(req *http.Request) (*http.Response, error) {
			sent++
			if req.Header.Get("X-Refresh-Token") != "old-rt" {
				t.Fatal("unexpected credential on first refresh")
			}
			if err := other.RefreshToken(stale); !errors.Is(err, ErrRefreshSuperseded) || !errors.Is(err, auth.ErrRefreshLockBusy) {
				t.Fatalf("concurrent client did not skip: %v", err)
			}
			return jsonResp(200, `{"code":0,"data":`+response+`}`), nil
		})
		var committedFile []byte
		c.OnRefreshSuccess = func(a *auth.Auth) {
			committed++
			if a != owner {
				t.Fatal("success reported for a different account")
			}
			release, err := auth.TryRefreshLock(a.FilePath)
			if release != nil {
				release()
			}
			if !errors.Is(err, auth.ErrRefreshLockBusy) {
				t.Fatalf("lock released before completion: %v", err)
			}
			committedFile, err = auth.ReadAuthFile(a.FilePath)
			if err != nil {
				t.Fatal(err)
			}
			disk, err := auth.Parse(committedFile)
			if err != nil || !a.SameRefreshSession(disk) || disk.AccessToken != "at2" ||
				disk.RefreshSucceededAt < started || disk.RefreshSucceededAt > time.Now().Unix() ||
				disk.RefreshSucceededAt != a.RefreshSucceededAtValue() || disk.Weight != 3 ||
				!bytes.Contains(committedFile, []byte(`"extension"`)) {
				t.Fatal("success signalled before credentials, metadata and policy were committed together")
			}
		}
		if err := c.RefreshToken(owner); err != nil || sent != 1 || committed != 1 {
			t.Fatalf("refresh result %v requests=%d commits=%d", err, sent, committed)
		}
		if err := other.RefreshToken(stale); err != nil || !owner.SameRefreshSession(stale) ||
			owner.RefreshSucceededAtValue() != stale.RefreshSucceededAtValue() {
			t.Fatalf("stale reader did not reuse valid credentials: %v", err)
		}
		if after, err := auth.ReadAuthFile(owner.FilePath); err != nil || !bytes.Equal(committedFile, after) {
			t.Fatal("reusing a valid session must not change its file")
		}
	}
}

func TestRefreshLockStopsUntrustedOrRemovedAccount(t *testing.T) {
	for _, tc := range []struct{ name, replacement string }{
		{"missing", ""},
		{"disabled", ""},
		{"disabled sibling", ""},
		{"malformed", "{"},
		{"expired rotation", `{"uid":"u1","accessToken":"at2","refreshToken":"rt2","expiresAt":1}`},
		{"expired milliseconds", `{"uid":"u1","accessToken":"at2","refreshToken":"rt2","expiresAt":1600000000000}`},
		{"unknown expiry", `{"uid":"u1","accessToken":"at2","refreshToken":"rt2"}`},
		{"unchanged access", `{"uid":"u1","accessToken":"old-at","refreshToken":"rt2","expiresAt":4102444800}`},
		{"wrong user", `{"uid":"u2","accessToken":"at2","refreshToken":"rt2","expiresAt":4102444800}`},
		{"wrong enterprise", `{"uid":"u1","enterpriseId":"other","accessToken":"at2","refreshToken":"rt2","expiresAt":4102444800}`},
		{"wrong realm", `{"uid":"u1","realm":"global","accessToken":"at2","refreshToken":"rt2","expiresAt":4102444800}`},
		{"changed route", `{"uid":"u1","proxy":"other","accessToken":"old-at","refreshToken":"old-rt"}`},
		{"changed device", `{"uid":"u1","device_token":"other","accessToken":"old-at","refreshToken":"old-rt"}`},
		{"invalid access", `{"uid":"u1","accessToken":"bad token","refreshToken":"rt2","expiresAt":4102444800}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, _ := refreshFileFixture(t)
			path := a.FilePath
			var err error
			switch tc.name {
			case "missing":
				err = os.Remove(path)
			case "disabled":
				err = os.Rename(path, path+".disabled")
			case "disabled sibling":
				err = os.WriteFile(path+".disabled", nil, 0o600)
			default:
				err = os.WriteFile(path, []byte(tc.replacement), 0o600)
			}
			if err != nil {
				t.Fatal(err)
			}
			if err := refreshMustNotSend(t).RefreshToken(a); !errors.Is(err, ErrRefreshSuperseded) ||
				a.AccessToken != "old-at" || a.RefreshSucceededAt != 0 {
				t.Fatalf("unsafe account not skipped: %v", err)
			}
		})
	}
}

func TestRefreshNoReplayAfterSessionRejection(t *testing.T) {
	for _, replaced := range []bool{true, false} {
		a, _ := refreshFileFixture(t)
		sent := 0
		c := testClient(func(*http.Request) (*http.Response, error) {
			sent++
			if replaced {
				// 旧外部程序未使用共享锁，恰好在请求期间写回了仍有效的新凭据。
				raw := []byte(fmt.Sprintf(`{"uid":"u1","accessToken":"at2","refreshToken":"rt2","expiresAt":%d}`, time.Now().Add(time.Hour).Unix()))
				if err := os.WriteFile(a.FilePath, raw, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			return jsonResp(401, `{"code":12153,"msg":"session expired"}`), nil
		})
		err := c.RefreshToken(a)
		var ue *Error
		if sent != 1 || a.RefreshSucceededAt != 0 {
			t.Fatal("request replayed or fabricated a refresh success")
		}
		if replaced {
			if !errors.Is(err, ErrRefreshSuperseded) || a.AccessToken != "at2" || a.RefreshToken != "rt2" {
				t.Fatalf("must adopt external credentials without treating the refusal as success: %v", err)
			}
		} else if !errors.As(err, &ue) || ue.Kind != ErrSessionDead {
			t.Fatalf("real session failure lost: %v", err)
		}
	}
}

func TestRefreshCannotOverwriteConcurrentLogin(t *testing.T) {
	a, _ := refreshFileFixture(t)
	other := []byte(`{"uid":"u1","accessToken":"login-at","refreshToken":"login-rt","expiresAt":4102444800}`)
	c := testClient(func(*http.Request) (*http.Response, error) {
		if err := os.WriteFile(a.FilePath, other, 0o600); err != nil {
			t.Fatal(err)
		}
		return jsonResp(200, `{"code":0,"data":{"accessToken":"lost-at","refreshToken":"lost-rt","expiresIn":3600}}`), nil
	})
	c.OnRefreshSuccess = func(*auth.Auth) { t.Fatal("success published after write conflict") }
	if err := c.RefreshToken(a); !errors.Is(err, ErrRefreshSuperseded) {
		t.Fatalf("old write should be superseded, got %v", err)
	}
	if data, err := auth.ReadAuthFile(a.FilePath); err != nil || !bytes.Equal(other, data) {
		t.Fatal("new login overwritten")
	}
	if a.AccessToken != "old-at" || a.RefreshToken != "old-rt" || a.RefreshSucceededAt != 0 {
		t.Fatal("uncommitted rotation leaked into memory")
	}
	if err := refreshMustNotSend(t).RefreshToken(a); err != nil || a.AccessToken != "login-at" {
		t.Fatalf("could not adopt the superseding login: %v", err)
	}
}

func TestRefreshWriteFailureStopsReplay(t *testing.T) {
	a, _ := refreshFileFixture(t)
	disabled := a.FilePath + ".disabled"
	c := testClient(func(*http.Request) (*http.Response, error) {
		if err := os.Rename(a.FilePath, disabled); err != nil {
			t.Fatal(err)
		}
		return jsonResp(200, `{"code":0,"data":{"accessToken":"new-at","refreshToken":"new-rt","expiresIn":3600}}`), nil
	})
	if err := c.RefreshToken(a); !errors.Is(err, ErrRefreshSuperseded) {
		t.Fatalf("disabled account write should fail: %v", err)
	}
	if _, err := os.Stat(a.FilePath); !os.IsNotExist(err) {
		t.Fatal("recreated a disabled account")
	}
	if err := os.Rename(disabled, a.FilePath); err != nil {
		t.Fatal(err)
	}
	if err := refreshMustNotSend(t).RefreshToken(a); !errors.Is(err, ErrRefreshSuperseded) {
		t.Fatalf("reused an already consumed refresh credential: %v", err)
	}
}

func TestRefreshUnknownExpiryPersistsPerAccessToken(t *testing.T) {
	for _, at := range []string{"old-at", "new-at"} {
		a, _ := refreshFileFixture(t)
		c := testClient(func(*http.Request) (*http.Response, error) {
			return jsonResp(200, fmt.Sprintf(`{"code":0,"data":{"accessToken":%q,"refreshToken":"new-rt"}}`, at)), nil
		})
		refreshErr := c.RefreshToken(a)
		if at == "old-at" {
			if !errors.Is(refreshErr, auth.ErrRefreshAccessExpired) {
				t.Fatalf("expired AT reported as renewed: %v", refreshErr)
			}
		} else if refreshErr != nil {
			t.Fatal(refreshErr)
		}
		raw, err := auth.ReadAuthFile(a.FilePath)
		if err != nil {
			t.Fatal(err)
		}
		disk, err := auth.Parse(raw)
		var want int64
		if at == "old-at" {
			want = 1
		}
		if err != nil || disk.ExpiresAt != want || a.ExpiresAt != want || disk.RefreshToken != "new-rt" ||
			(disk.RefreshSucceededAt > 0) != (at == "new-at") || disk.RefreshSucceededAt != a.RefreshSucceededAt {
			t.Fatalf("incorrect expiry after refresh without TTL, want %d: %v", want, err)
		}
	}
}
