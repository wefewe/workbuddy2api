package server

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"workbuddy2api/internal/auth"
	"workbuddy2api/internal/upstream"
)

func TestToolChoiceRejectedBeforeAccountOrUpstream(t *testing.T) {
	up := newFakeUpstream(t, func(string) (int, string, bool) {
		t.Fatal("invalid choice reached upstream")
		return 500, "", false
	})
	// 没有一个账号时也应先报告客户端错误。
	h := NewHandler(Config{Pool: testPoolWith(), Upstream: up})
	const declarations = `[{"type":"function","function":{"name":"read"}},{"type":"function","function":{"name":"read"}}]`
	for _, choice := range []string{
		`{"type":"unknown"}`, `[]`, `" "`, `1`,
		`{"type":"function","function":{}}`, `{"type":"function","name":"auto"}`,
		`{"type":"function","name":"sensitive","function":{"name":"read"}}`,
		`{"type":"auto","disable_parallel_tool_use":"true"}`,
		`{"type":"allowed_tools","mode":"required","tools":[]}`,
		`{"type":"allowed_tools","mode":"auto","tools":[{"type":"function","name":"read"}]}`,
		`{"type":"allowed_tools","mode":"auto","tools":[{"type":"function","name":"sensitive"}]}`,
		`{"type":"allowed_tools","allowed_tools":{"mode":"required","tools":[{"type":"unknown"}]}}`,
		`{"type":"allowed_tools","mode":"invalid","tools":[{"type":"function","name":"read"}]}`,
		`{"type":"allowed_tools","mode":null,"tools":[{"type":"function","name":"read"}]}`,
		`{"type":"allowed_tools","tools":[],"allowed_tools":{"mode":"auto","tools":[]}}`,
	} {
		body := `{"model":"m","tool_choice":` + choice + `,"tools":` + declarations + `}`
		w := httptest.NewRecorder()
		h.chatCompletions(w, httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(body)))
		if w.Code != http.StatusBadRequest || strings.Contains(w.Body.String(), "sensitive") {
			t.Fatalf("%s: status=%d, body=%s", choice, w.Code, w.Body.String())
		}
		assertJSONErrorCode(t, w.Body.String(), "invalid_tool_choice")
		// 直接使用 Go Client 也不能把无效选择转换成自动选择后再发送。
		_, status, _, err := up.ChatStream(&auth.Auth{UID: "test"}, []byte(body), "", upstream.ChatMeta{})
		if status != http.StatusBadRequest || err == nil {
			t.Fatalf("direct chat: choice=%s status=%d err=%v", choice, status, err)
		}
	}
}

func TestToolChoiceAllowedToolsOnWire(t *testing.T) {
	var sent []map[string]any
	up := newFakeUpstream(t, nil)
	up.HTTP.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			return nil, err
		}
		sent = append(sent, body)
		return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"text/event-stream"}},
			Body: io.NopCloser(strings.NewReader(sseOK))}, nil
	})
	p := testPoolWith(&auth.Auth{UID: "test", AccessToken: "test", ExpiresAt: 9999999999})
	h := NewHandler(Config{Pool: p, Upstream: up})
	body := `{"model":"glm-5.2","messages":[{"role":"user","content":"hello"}],
		"tools":[{"type":"function","function":{"name":"read"}},{"type":"function","function":{"name":"write"}}],
		"tool_choice":{"type":"allowed_tools","allowed_tools":{"mode":"required","tools":[{"type":"function","function":{"name":"read"}}]}}}`
	w := httptest.NewRecorder()
	h.chatCompletions(w, httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(body)))
	if w.Code != 200 || len(sent) != 1 || sent[0]["tool_choice"] != "required" {
		t.Fatalf("status=%d sent=%v", w.Code, sent)
	}
	tools, _ := sent[0]["tools"].([]any)
	if len(tools) != 1 || tools[0].(map[string]any)["function"].(map[string]any)["name"] != "read" {
		t.Fatalf("unexpected tools %v", tools)
	}
}

func TestModelDeclarationsOverrideStaleEfforts(t *testing.T) {
	auth.SetGlobalEnabled(true)
	resetModelsCache()
	t.Cleanup(resetModelsCache)
	const catalog = `{"code":0,"data":{"models":[
		{"id":"glm-5.2","maxInputTokens":8192,"maxOutputTokens":1024,"supportsReasoning":false,
		 "onlyReasoning":true,"supportsToolCall":false,"supportsImages":false,
		 "reasoning":{"supportedEfforts":["high"],"defaultEffort":"high","summary":"auto","effort":"high"}},
		{"id":"missing","maxInputTokens":8192,"maxOutputTokens":1024},
		{"id":"known","maxInputTokens":8192,"maxOutputTokens":1024,"supportsImages":true,
		 "supportsToolCall":true,"supportsReasoning":true,"reasoning":{"supportedEfforts":["low"],"defaultEffort":"high"}}
	],"agents":[{"name":"cli","models":["glm-5.2","missing","known"]}]}}`
	up := newFakeUpstream(t, func(string) (int, string, bool) { return 200, catalog, false })
	up.GlobalEnabled = true
	up.ChatBaseGlobal = up.ChatBaseCN
	p := testPoolWith(&auth.Auth{UID: "cn", AccessToken: "local", ExpiresAt: 9999999999},
		&auth.Auth{UID: "gl", AccessToken: "global", Domain: "www.workbuddy.ai", ExpiresAt: 9999999999})
	h := NewHandler(Config{Pool: p, Upstream: up, GlobalEnabled: true})
	items := make(map[string]map[string]any)
	for _, item := range h.modelList() {
		items[item["id"].(string)] = item
	}
	for _, prefix := range []string{"cn:", "global:"} {
		off, unknown, known := items[prefix+"glm-5.2"], items[prefix+"missing"], items[prefix+"known"]
		if off == nil || unknown == nil || known == nil {
			t.Fatalf("missing %s metadata: %v", prefix, items)
		}
		for _, key := range []string{"supports_images", "supports_tool_call", "supports_reasoning"} {
			if off[key] != false || unknown[key] != nil || known[key] != true {
				t.Errorf("%s%s: false=%v missing=%v true=%v", prefix, key, off[key], unknown[key], known[key])
			}
		}
		for _, key := range []string{"only_reasoning", "reasoning_summary", "reasoning_effort",
			"reasoning_supported_efforts", "reasoning_default_effort", "supported_reasoning_levels"} {
			if _, ok := off[key]; ok {
				t.Errorf("%s%s: stale metadata %v", prefix, key, off[key])
			}
		}
		if known["reasoning_default_effort"] != nil || known["supported_reasoning_levels"] == nil {
			t.Errorf("%s invalid default advertised or supported levels lost: %v", prefix, known)
		}
	}
}
