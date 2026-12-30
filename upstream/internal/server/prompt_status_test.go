package server

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"workbuddy2api/internal/prompt"
)

// The panel can discover the watcher and its health without ever seeing
// filenames, rule keys, or text through the read-only status endpoint.
func TestPromptWatcherStatus(t *testing.T) {
	var rules prompt.ModelRules
	rules.Store("custom", "private-default", prompt.Rules{"private-key": {Mode: "custom", Text: "private-body"}})
	p := testPoolWith(reserveAuth("alpha001", 0))
	h := NewHandler(Config{Pool: p, ModelRules: &rules, PromptReload: true})
	check := func(wantEnabled, wantFailed bool) {
		t.Helper()
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/status", nil))
		var state map[string]any
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &state) != nil ||
			state["prompt_reload"] != wantEnabled || state["prompt_reload_error"] != wantFailed ||
			strings.Contains(w.Body.String(), "private-") {
			t.Fatalf("unexpected watcher state or disclosure, HTTP %d", w.Code)
		}
	}
	check(true, false)
	rules.SetReloadFailed(true)
	check(true, true)
	rules.SetReloadFailed(false)
	check(true, false)
	h = NewHandler(Config{Pool: p, ModelRules: &rules})
	check(false, false)
	h = NewHandler(Config{Pool: p})
	check(false, false)
}

func TestSingleAccountAndModelPromptReload(t *testing.T) {
	a, b := reserveAuth("alpha001", 0), reserveAuth("bravo002", 0)
	p := testPoolWith(a, b)
	p.SetSingleAccount(true)
	var rules prompt.ModelRules
	up := newFakeUpstream(t, func(string) (int, string, bool) { return 200, sseOK, true })
	orig := up.HTTP.Transport
	var sent string
	up.HTTP.Transport = roundTripFunc(func(req *http.Request) (*http.Response, error) {
		raw, err := io.ReadAll(req.Body)
		if err != nil {
			return nil, err
		}
		sent = string(raw)
		req.Body = io.NopCloser(strings.NewReader(sent))
		return orig.RoundTrip(req)
	})
	h := NewHandler(Config{Pool: p, Upstream: up, ModelRules: &rules, PromptReload: true})
	rules.Store("append", "DEFAULT_MARK", prompt.Rules{
		"glm-5.2":    {Mode: "append", Text: "BASE_MARK"},
		"cn:glm-5.2": {Mode: "custom", Text: "CN_MARK"},
	})
	var chosen string
	check := func(model, want string, keepClient bool) {
		t.Helper()
		sent = ""
		body := `{"model":"` + model + `","messages":[{"role":"system","content":"CLIENT_MARK"},{"role":"user","content":"USER_MARK"}]}`
		w := postWithReserve(h, "/v1/chat/completions", body)
		if w.Code != 200 || !strings.Contains(sent, "USER_MARK") ||
			strings.Contains(sent, "CLIENT_MARK") != keepClient {
			t.Fatalf("unexpected result for %s, HTTP %d", model, w.Code)
		}
		for _, key := range []string{"DEFAULT_MARK", "BASE_MARK", "CN_MARK", "EDIT_MARK"} {
			if (strings.Contains(sent, key) != (key == want)) || strings.Count(sent, key) > 1 {
				t.Fatalf("wrong rule selected for %s (%s)", model, key)
			}
		}
		slot := p.SingleStatus().CN
		if slot.UID == "" || chosen != "" && slot.UID != chosen {
			t.Fatal("prompt update changed the selected account")
		}
		chosen = slot.UID
	}
	check("cn:glm-5.2", "CN_MARK", false)
	check("glm-5.2", "BASE_MARK", true)
	check("cn:glm-5.3-flash", "DEFAULT_MARK", true)
	rules.Store("passthrough", "", prompt.Rules{"glm-5.2": {Mode: "append", Text: "EDIT_MARK"}})
	check("cn:glm-5.2", "EDIT_MARK", true)
	check("cn:glm-5.3-flash", "", true)
}
