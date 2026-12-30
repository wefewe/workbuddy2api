package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type loginTransport func(*http.Request) (*http.Response, error)

func (f loginTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
func loginReply(status int, body string) *http.Response {
	return &http.Response{StatusCode: status, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body))}
}

func expectRejected(t *testing.T, run func()) {
	t.Helper()
	prevExit, prevOutput := exitFunc, os.Stderr
	capture, err := os.CreateTemp(t.TempDir(), "stderr")
	if err != nil {
		t.Fatal(err)
	}
	exitFunc = func(code int) { panic(code) }
	os.Stderr = capture
	defer func() {
		exitFunc, os.Stderr = prevExit, prevOutput
		_ = capture.Close()
		if recover() != 1 {
			t.Fatal("login did not fail closed")
		}
		raw, err := os.ReadFile(capture.Name())
		if err != nil || len(raw) == 0 || bytes.Contains(raw, []byte("SENTINEL")) {
			t.Fatal("missing or unsafe failure diagnostic")
		}
	}()
	run()
}

func TestRequireFreshLoginEnvelope(t *testing.T) {
	for _, body := range []string{
		`{"data":{"uid":"old"}}`, `{"code":null,"data":{"uid":"old"}}`,
		`{"code":false,"data":{"uid":"old"}}`, `{"code":0.5,"data":{"uid":"old"}}`,
		`{"code":1,"msg":"SENTINEL","data":{"uid":"old"}}`,
		`{"code":1,"code":0,"data":{"uid":"old"}}`,
		`{"code":0,"data":{"uid":"old","UID":"new"}}`,
		`{"code":0,"expires_at":1800003600,"data":{"accessToken":"stale"}}`,
		`{"code":0,"access_token":"old","data":{"accessToken":"new"}}`,
		`{"code":0,"data":{"code":12153,"uid":"old"}}`,
		`{"code":0,"data":{"uid":"old"},"success":false}`,
		`{"code":0,"data":{"uid":"old"},"error":{"message":"SENTINEL"}}`,
		`{"code":0,"data":[]}`, `{"code":0,"data":null}`,
		`{"code":0,"data":{}}`, `{"code":0,"data":{"uid":"old"}}garbage`, `<HTML>SENTINEL</HTML>`,
	} {
		data, err := loginData([]byte(body))
		if len(data) != 0 || err == nil || strings.Contains(err.Error(), "SENTINEL") {
			t.Fatalf("accepted invalid envelope %s", body)
		}
	}
	for _, s := range []string{`{"code":0,"data":{"uid":"u1"}}`, `{"code":"0","data":{"uid":"u1"}}`} {
		if _, err := loginData([]byte(s)); err != nil {
			t.Fatal(err)
		}
	}
}

func TestLoginRejectsFailedAccountWithoutOutput(t *testing.T) {
	const token = `{"code":0,"data":{"accessToken":"SENTINEL","uid":"u1"}}`
	const valid = `{"code":0,"data":{"uid":"u1"}}`
	for _, tc := range []struct {
		name   string
		status int
		body   string
	}{
		{"redirect", 302, valid}, {"denied", 401, valid}, {"limited", 429, valid}, {"server", 503, valid},
		{"business", 200, `{"code":11140,"msg":"SENTINEL","data":{"uid":"u1"}}`},
		{"plain", 200, `SENTINEL`}, {"no uid", 200, `{"code":0,"data":{"nickname":"n1"}}`},
		{"empty uid", 200, `{"code":0,"data":{"uid":""}}`},
		{"other uid", 200, `{"code":0,"data":{"uid":"u2"}}`},
		{"other state", 200, `{"code":0,"data":{"uid":"u1","state":"another"}}`},
		{"cached", 200, valid}, {"replaced", 200, valid},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "state.json")
			if err := saveState(path, []byte(`{"state":"SENTINEL+&scope=bad"}`)); err != nil {
				t.Fatal(err)
			}
			calls := 0
			client := &http.Client{Transport: loginTransport(func(r *http.Request) (*http.Response, error) {
				calls++
				if r.URL.Query().Get("state") != "SENTINEL+&scope=bad" || len(r.URL.Query()) != 1 {
					t.Error("state changed in transit")
				}
				if calls == 1 {
					return loginReply(200, token), nil
				}
				if strings.TrimSpace(r.Header.Get("Authorization")) != "Bearer SENTINEL" {
					t.Error("missing authorization")
				}
				response := loginReply(tc.status, tc.body)
				switch tc.name {
				case "cached":
					response.Header.Set("Age", "15")
				case "redirect":
					response.Header.Set("Location", "https://elsewhere.invalid/SENTINEL")
				case "replaced":
					if err := saveState(path, []byte(`{"state":"replacement"}`)); err != nil {
						t.Error(err)
					}
				}
				return response, nil
			})}
			var out bytes.Buffer
			expectRejected(t, func() { runPoll(upstreamBaseCN, originRefererCN, realmCN, path, client, &out) })
			if calls != 2 || out.Len() != 0 || !fileExists(path) {
				t.Fatalf("requests=%d bytes=%d; unauthorized output or consumed state", calls, out.Len())
			}
		})
	}
}

func TestLoginInputValidation(t *testing.T) {
	for _, uid := range []string{"", "../a", "a/b", `a\b`, "1:stream", "a.b", " abc ", "a\n", "a\x00", "中", strings.Repeat("z", 81)} {
		raw, _ := json.Marshal(map[string]string{"uid": uid})
		if _, ok := parseLoginAccount(raw, "s", ""); ok {
			t.Errorf("accepted invalid UID %q", uid)
		}
	}
	if _, ok := parseLoginAccount([]byte(`{"uid":"a-B_2","nickname":"林 美☀️"}`), "s", ""); !ok {
		t.Fatal("valid UID rejected")
	}
	for _, raw := range []string{
		`{"accessToken":""}`, `{"accessToken":"x y"}`, `{"accessToken":"x\r\nX-Server: y"}`,
		`{"accessToken":"x","refreshToken":"y\n"}`, `{"accessToken":"x","domain":" x"}`,
		`{"accessToken":"x","expiresIn":-1}`, `{"accessToken":"x","expiresIn":315360000}`,
		`{"accessToken":"x","expiresIn":0}`, `{"accessToken":"x","expiresIn":1.3}`,
		`{"accessToken":"x","uid":"../x"}`, `{"accessToken":"x","state":"old"}`,
	} {
		if _, _, ok := parseLoginToken([]byte(raw), "s"); ok {
			t.Errorf("accepted invalid token payload: %s", raw)
		}
	}
	for raw, seconds := range map[string]int64{`{"accessToken":"x"}`: 0, `{"accessToken":"x","expiresIn":"3600"}`: 3600} {
		got, _, ok := parseLoginToken([]byte(raw), "s")
		if !ok || got.ReceivedAt <= 0 || max(int64(0), got.ExpiresAt-got.ReceivedAt) != seconds || got.RefreshToken != "" {
			t.Error("legacy token failed")
		}
	}
}

func TestLoginExpiryFromGrant(t *testing.T) {
	const received = 1800000000
	for raw, want := range map[string]int64{
		`{"accessToken":"a"}`:                                            0,
		`{"expires_in":"120"}`:                                           received + 120,
		`{"expiresAt":"1800003600999"}`:                                  received + 3600,
		`{"expiresAt":"1800003600999","expires_at":1800003600}`:          received + 3600,
		`{"expiresIn":"3600","expires_in":3600,"expires_at":1800003580}`: received + 3580,
		`{"expiresIn":3600,"expiresAt":1800003610}`:                      received + 3600,
	} {
		fields, ok := loginObject([]byte(raw))
		if got, valid := loginExpiry(fields, received); !ok || !valid || got != want {
			t.Errorf("expiry=%d valid=%t for %s, want %d", got, valid, raw, want)
		}
	}
	for _, raw := range []string{
		`{"expiresAt":1800000000}`, `{"expires_at":1799999999999,"expiresIn":3600}`,
		`{"expiresAt":1800003600,"expires_at":1800003601000}`,
		`{"expiresIn":300,"expires_in":3600}`, `{"expiresAt":1800003600,"expires_in":3631}`,
		`{"expiresAt":"1800003600000000"}`, `{"expiresAt":"9223372036854775808"}`,
		`{"expiresIn":"-1"}`, `{"expiresAt":1.8e9}`, `{"expires_at":true}`, `{"expiresAt":null}`,
	} {
		fields, _ := loginObject([]byte(raw))
		if _, valid := loginExpiry(fields, received); valid {
			t.Errorf("accepted %s", raw)
		}
	}
}

func TestLoginWireAliasesAndBinding(t *testing.T) {
	for _, raw := range []string{
		`{"accessToken":"a","access_token":"other"}`,
		`{"access_token":"a","refreshToken":"r","refresh_token":null}`,
		`{"accessToken":"a","refreshToken":"r","refresh_token":"different"}`,
		`{"accessToken":"a","uid":"one","user_id":"two"}`,
		`{"access_token":"a","state":null}`, `{"access_token":"a","uid":""}`,
		`{"accessToken":"a","ACCESStoken":"a"}`,
	} {
		if _, _, ok := parseLoginToken([]byte(raw), "s"); ok {
			t.Errorf("accepted %s", raw)
		}
	}
	for _, raw := range []string{
		`{"uid":"one","enterprise_id":"team","enterpriseId":"other"}`,
		`{"userId":"one","uid":"two"}`, `{"user_id":"one","nickname":"a","nick_name":"b"}`,
	} {
		if _, ok := parseLoginAccount([]byte(raw), "s", "one"); ok {
			t.Errorf("accepted %s", raw)
		}
	}
}

func TestPollLoginTimingAndIdentity(t *testing.T) {
	for _, tc := range []struct {
		name, token, account string
		wantCalls            int
	}{
		{"unknown", `{"access_token":"a","accessToken":"a","refresh_token":"r","user_id":"one","enterpriseId":"team"}`, `{"uid":"one","enterprise_id":"team","nick_name":"n"}`, 2},
		{"realm", `{"access_token":"a","realm":"global"}`, "", 1},
		{"domain", `{"access_token":"a","domain":"www.codebuddy.ai"}`, "", 1},
		{"url", `{"access_token":"a","domain":"https://example.invalid"}`, "", 1},
		{"tenant", `{"access_token":"a","enterprise_id":"team"}`, `{"uid":"one","enterpriseId":"another"}`, 2},
		{"account realm", `{"access_token":"a"}`, `{"uid":"one","realm":"global"}`, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "state.json")
			started := time.Now().Add(-10 * time.Second).UnixNano()
			state, _ := json.Marshal(loginState{State: "s", Realm: realmCN, StartedAtNS: started})
			if err := saveState(path, state); err != nil {
				t.Fatal(err)
			}
			calls := 0
			client := &http.Client{Transport: loginTransport(func(r *http.Request) (*http.Response, error) {
				calls++
				body := tc.token
				if calls == 2 {
					body = tc.account
				}
				return loginReply(200, `{"code":0,"data":`+body+`}`), nil
			})}
			var out bytes.Buffer
			poll := func() { runPoll(upstreamBaseCN, originRefererCN, realmCN, path, client, &out) }
			if tc.name == "unknown" {
				start := time.Now().Unix()
				poll()
				var reply map[string]json.RawMessage
				if err := json.Unmarshal(out.Bytes(), &reply); err != nil {
					t.Fatal(err)
				}
				var success, grant int64
				if json.Unmarshal(reply["refresh_succeeded_at"], &success) != nil || success < start || success > time.Now().Unix() ||
					json.Unmarshal(reply["started_at_ns"], &grant) != nil || grant != started ||
					string(reply["expires_in"]) != "0" || string(reply["expires_at"]) != "0" ||
					string(reply["enterprise_id"]) != `"team"` || string(reply["nickname"]) != `"n"` || fileExists(path) {
					t.Fatal("login did not preserve timing and account metadata")
				}
			} else {
				expectRejected(t, poll)
				if out.Len() != 0 || !fileExists(path) {
					t.Fatal("invalid grant consumed or emitted")
				}
			}
			if calls != tc.wantCalls {
				t.Errorf("requests=%d, want %d", calls, tc.wantCalls)
			}
		})
	}
}

func TestLoginURLAndStateSafety(t *testing.T) {
	for _, raw := range []string{"http://www.codebuddy.cn", "https://www.codebuddy.cn.invalid", "https://evilworkbuddy.cn", "https://user@www.codebuddy.cn", "https://.workbuddy.cn", "https://www.workbuddy.cn:9999", "https://www.workbuddy.cn/a?state=old", "https://www.workbuddy.cn/\n", "javascript:alert(1)", `https://www.workbuddy.cn\path`} {
		if trustedLoginURL(raw, upstreamBaseCN, "s") {
			t.Errorf("accepted unsafe URL: %q", raw)
		}
	}
	for _, raw := range []string{"https://www.workbuddy.ai/login", "https://www.codebuddy.cn/?state=s", "https://copilot.tencent.com/", "https://workbuddy.cn:443/a"} {
		if !trustedLoginURL(raw, upstreamBaseCN, "s") {
			t.Errorf("valid URL rejected: %q", raw)
		}
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "state")
	if err := saveState(path, []byte(`{"state":"SENTINEL"}`)); err != nil {
		t.Fatal(err)
	}
	if _, err := readState(path); err != nil {
		t.Fatal("legacy state rejected")
	}
	old := time.Now().Add(-loginTTL - time.Minute)
	if err := os.Chtimes(path, old, old); err != nil {
		t.Fatal(err)
	}
	if _, err := readState(path); err == nil {
		t.Fatal("stale state accepted")
	}
	stale, _ := json.Marshal(loginState{State: "s", StartedAtNS: old.UnixNano()})
	if err := saveState(path, stale); err != nil {
		t.Fatal(err)
	}
	if _, err := readState(path); err == nil {
		t.Fatal("rewriting the file extended an expired authorization")
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(path, link); err == nil {
		if err := saveState(link, []byte("overwrite")); err == nil {
			t.Fatal("overwrote state via symlink")
		}
		if _, err := readState(link); err == nil {
			t.Fatal("read state via symlink")
		}
	}
}

func TestLoginDoesNotLeakFailedState(t *testing.T) {
	for _, mode := range []string{"network", "business", "plain", "unsafe", "too large", "redirect"} {
		t.Run(mode, func(t *testing.T) {
			client := &http.Client{Transport: loginTransport(func(*http.Request) (*http.Response, error) {
				switch mode {
				case "network":
					return nil, errors.New("private SENTINEL")
				case "business":
					return loginReply(200, `{"code":123,"msg":"SENTINEL","data":{"state":"old","authUrl":"https://workbuddy.cn"}}`), nil
				case "plain":
					return loginReply(200, "SENTINEL"), nil
				case "unsafe":
					return loginReply(200, `{"code":0,"data":{"state":"SENTINEL","authUrl":"https://x.invalid"}}`), nil
				case "too large":
					return loginReply(200, strings.Repeat(" ", 1<<20)+"SENTINEL"), nil
				default:
					return loginReply(301, "SENTINEL"), nil
				}
			})}
			path := filepath.Join(t.TempDir(), "state.json")
			var out bytes.Buffer
			expectRejected(t, func() { runURL(upstreamBaseCN, originRefererCN, realmCN, path, client, &out) })
			if out.Len() != 0 || fileExists(path) {
				t.Fatal("invalid authorization published")
			}
		})
	}
}
