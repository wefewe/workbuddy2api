package upstream

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"workbuddy2api/internal/auth"
)

// 一次拒绝不得影响后续独立请求的路径或把替代路径的模型缺失误记到账号上。
func TestGlobalChatDoesNotRememberAlternativeEndpoint(t *testing.T) {
	var paths []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.Path)
		if strings.Contains(r.URL.Path, "/console/chat/completions") {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"code":11102,"msg":"model [deepseek-v4.1-flash] service info not found"}`))
			return
		}
		if len(paths) == 1 {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(channelBody))
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("data: {\"choices\":[{\"delta\":{\"content\":\"ok\"}}]}\n\ndata: [DONE]\n\n"))
	}))
	defer srv.Close()

	c := New()
	c.GlobalEnabled = true
	c.ChatBaseGlobal = srv.URL
	acct := &auth.Auth{UID: "g1", AccessToken: "at", ExpiresAt: 9999999999,
		Domain: "www.workbuddy.ai"}
	if _, status, raw, err := c.ChatStream(acct, []byte(`{"model":"m","messages":[]}`), "", ChatMeta{}); err == nil || status != 400 || string(raw) != channelBody {
		t.Fatalf("unexpected first response: status=%d err=%v", status, err)
	}

	body, status, raw, err := c.ChatStream(acct,
		[]byte(`{"model":"deepseek-v4.1-flash","messages":[{"role":"user","content":"hi"}]}`), "", ChatMeta{})
	if err != nil {
		t.Fatalf("旧判据把 /console 首位的 11102 升级成 model_blocked：status=%d err=%v body=%s paths=%v",
			status, err, raw, paths)
	}
	if status != http.StatusOK {
		t.Fatalf("status=%d body=%s paths=%v", status, raw, paths)
	}
	if body != nil {
		body.Close()
	}
	if len(paths) != 2 || paths[0] != chatCompletionsPath || paths[1] != chatCompletionsPath {
		t.Fatalf("unexpected fallback: %v", paths)
	}
}
