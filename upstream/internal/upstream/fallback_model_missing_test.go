package upstream

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"workbuddy2api/internal/auth"
)

// 首次拒绝后不再探测可能缺少该模型的其它路径。
func TestChannelRefusalDoesNotProbeAnAlternativeModelPath(t *testing.T) {
	var paths []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.Path)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		if strings.Contains(r.URL.Path, "/console/chat/completions") {
			_, _ = w.Write([]byte(`{"code":11102,"msg":"model [deepseek-v4.1-flash] service info not found"}`))
			return
		}
		_, _ = w.Write([]byte(channelBody))
	}))
	defer srv.Close()

	c := New()
	c.ChatBaseCN = srv.URL
	acct := &auth.Auth{UID: "u1", AccessToken: "at", ExpiresAt: 9999999999}
	_, status, raw, err := c.ChatStream(acct,
		[]byte(`{"model":"deepseek-v4.1-flash","messages":[{"role":"user","content":"hi"}]}`), "", ChatMeta{})
	if status != http.StatusBadRequest {
		t.Fatalf("status=%d body=%s", status, raw)
	}
	ue, ok := err.(*Error)
	if !ok {
		t.Fatalf("应返回分类信封，got %T (%v)", err, err)
	}
	if ue.Kind != ErrAccountFault || string(raw) != channelBody {
		t.Fatalf("应保留主路径的渠道拒绝，不让备用路径缺模型覆盖原始原因，got %v raw=%s", ue.Kind, raw)
	}
	if len(paths) != 1 || paths[0] != chatCompletionsPath {
		t.Fatalf("unexpected retry: %v", paths)
	}
}

// 主路径自己报 11102 仍是 (账号,模型) 负缓存：那是「该后端确实没有这个模型」的
// 确定性答复，与回退路径的语义不同。这条用例防止把降级写宽了。
func TestPrimaryPathModelMissingStaysModelBlocked(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"code":11102,"msg":"model [glm-5.2] service info not found"}`))
	}))
	defer srv.Close()

	c := New()
	c.ChatBaseCN = srv.URL
	acct := &auth.Auth{UID: "u1", AccessToken: "at", ExpiresAt: 9999999999}
	_, _, _, err := c.ChatStream(acct,
		[]byte(`{"model":"glm-5.2","messages":[{"role":"user","content":"hi"}]}`), "", ChatMeta{})
	ue, ok := err.(*Error)
	if !ok {
		t.Fatalf("应返回分类信封，got %T (%v)", err, err)
	}
	if ue.Kind != ErrModelBlocked {
		t.Fatalf("主路径的 11102 应保持 ErrModelBlocked，got %v", ue.Kind)
	}
}
