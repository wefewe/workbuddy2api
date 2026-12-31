package server

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"workbuddy2api/internal/auth"
	"workbuddy2api/internal/prompt"
)

func TestModelPromptsOnWire(t *testing.T) {
	for _, tc := range []struct {
		mode                   string
		client, custom, global bool
	}{
		{"append", true, true, false}, {"custom", false, true, false},
		{"passthrough", true, false, false}, {"inherit", true, false, true},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			var rules prompt.ModelRules
			if tc.mode != "inherit" {
				r := prompt.Rule{Mode: tc.mode}
				if tc.custom {
					r.Text = "MODEL_MARK"
				}
				rules.Store("append", "GLOBAL_MARK", prompt.Rules{"glm-5.2": r})
			}
			var sent string
			up := newFakeUpstream(t, func(string) (int, string, bool) { return 400, `{"code":11115,"msg":"prompt is too long"}`, false })
			orig := up.HTTP.Transport
			up.HTTP.Transport = roundTripFunc(func(req *http.Request) (*http.Response, error) {
				buf, err := io.ReadAll(req.Body)
				if err != nil {
					return nil, err
				}
				sent = string(buf)
				req.Body = io.NopCloser(strings.NewReader(sent))
				return orig.RoundTrip(req)
			})
			p := testPoolWith(&auth.Auth{UID: "a", AccessToken: "fake", ExpiresAt: 9999999999})
			h := NewHandler(Config{Pool: p, Upstream: up, ModelRules: &rules, PromptMode: "append", PromptText: "GLOBAL_MARK"})
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, httptest.NewRequest("POST", "/v1/chat/completions", strings.NewReader(`{"model":"glm-5.2","messages":[{"role":"system","content":"CLIENT_MARK"},{"role":"user","content":"USER_MARK"}]}`)))
			for marker, want := range map[string]bool{"USER_MARK": true, "CLIENT_MARK": tc.client, "MODEL_MARK": tc.custom, "GLOBAL_MARK": tc.global} {
				if strings.Contains(sent, marker) != want || strings.Count(sent, marker) > 1 {
					t.Fatalf("%s: got %s, status %d", marker, sent, rec.Code)
				}
			}
		})
	}
}

// Reuse the same live handler: changing the default must not fall back to
// startup data, duplicate a system message, or override a model rule.
func TestGlobalPromptSwapOnWire(t *testing.T) {
	var rules prompt.ModelRules
	var sent string
	up := newFakeUpstream(t, func(string) (int, string, bool) { return 200, sseOK, true })
	orig := up.HTTP.Transport
	up.HTTP.Transport = roundTripFunc(func(req *http.Request) (*http.Response, error) {
		buf, err := io.ReadAll(req.Body)
		if err != nil {
			return nil, err
		}
		sent = string(buf)
		req.Body = io.NopCloser(strings.NewReader(sent))
		return orig.RoundTrip(req)
	})
	p := testPoolWith(&auth.Auth{UID: "a", AccessToken: "fake", ExpiresAt: 9999999999})
	h := NewHandler(Config{Pool: p, Upstream: up, ModelRules: &rules, PromptMode: "append", PromptText: "START_MARK"})
	for _, mode := range []string{"append", "custom", "passthrough"} {
		text := "GLOBAL_MARK"
		if mode == "passthrough" {
			text = ""
		}
		rules.Store(mode, text, prompt.Rules{"deepseek-v4.1-flash": {Mode: "append", Text: "MODEL_MARK"}})
		for _, model := range []string{"deepseek-v4.1-flash", "cn:deepseek-v4-flash", "cn:glm-5.3-flash"} {
			rec := httptest.NewRecorder()
			sent = ""
			h.ServeHTTP(rec, httptest.NewRequest("POST", "/v1/chat/completions", strings.NewReader(`{"model":"`+model+`","messages":[{"role":"system","content":"CLIENT_MARK"},{"role":"user","content":"USER_MARK"}]}`)))
			if rec.Code != 200 {
				t.Fatalf("status %d", rec.Code)
			}
			special := model == "deepseek-v4.1-flash"
			for marker, want := range map[string]bool{"CLIENT_MARK": special || mode != "custom", "USER_MARK": true, "START_MARK": false, "MODEL_MARK": special, "GLOBAL_MARK": !special && mode != "passthrough"} {
				if strings.Contains(sent, marker) != want || strings.Count(sent, marker) > 1 {
					t.Fatalf("%s %s: %s", mode, model, sent)
				}
			}
		}
	}
}
