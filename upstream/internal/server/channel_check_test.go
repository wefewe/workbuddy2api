package server

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"workbuddy2api/internal/auth"
	"workbuddy2api/internal/upstream"
)

// 渠道拒绝直接返回原始分类，不换接口，也不当作账号失效。

// channelCheckBody 一次渠道校验的封套。业务码拼接构造，避免手抄整串出错。
func channelCheckBody() string {
	code := "1" + "1" + "1" + "2" + "8"
	return `{"code":` + code + `,"msg":"request illegal","requestId":"x",` +
		`"displayTips":{"zh":"这次调用没通过渠道校验，可能不是官方客户端发出的。",` +
		`"en":"This call failed channel verification, possibly because it was not sent from an official client."}}`
}

func sseResponse(status int, body string) *http.Response {
	ct := "application/json"
	if status == 200 {
		ct = "text/event-stream"
	}
	return &http.Response{
		StatusCode: status,
		Header:     http.Header{"Content-Type": []string{ct}},
		Body:       io.NopCloser(strings.NewReader(body)),
	}
}

func TestChatChannelCheckStopsAtPrimaryPath(t *testing.T) {
	var paths []string
	up := &upstream.Client{
		HTTP: &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			paths = append(paths, r.URL.Path)
			if strings.Contains(r.URL.Path, "/v2/chat/completions") {
				return sseResponse(400, channelCheckBody()), nil
			}
			return sseResponse(200, sseOK), nil
		})},
		ChatBaseCN:    "https://fake.example",
		BillingBaseCN: "https://fake.example",
	}
	p := testPoolWith(&auth.Auth{UID: "u1", AccessToken: "at1", ExpiresAt: 9999999999})
	h := NewHandler(Config{Pool: p, Upstream: up, SoftCooldown: 600 * time.Second})

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("POST", "/v1/chat/completions",
		strings.NewReader(`{"model":"glm-5.2","stream":true,"messages":[{"role":"user","content":"hi"}]}`)))
	if rec.Code != 400 || !strings.Contains(rec.Body.String(), "channel_check_rejected") || len(paths) != 1 || paths[0] != "/v2/chat/completions" {
		t.Fatalf("unexpected retry: status=%d paths=%v", rec.Code, paths)
	}
	if st, _ := p.Status("u1"); st.Disabled || st.Cooling {
		t.Fatal("channel rejection should not impair account availability")
	}
}

func TestChatChannelCheckNeverDisables(t *testing.T) {
	up := &upstream.Client{
		HTTP: &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			return sseResponse(400, channelCheckBody()), nil
		})},
		ChatBaseCN:    "https://fake.example",
		BillingBaseCN: "https://fake.example",
	}
	p := testPoolWith(&auth.Auth{UID: "u1", AccessToken: "at1", ExpiresAt: 9999999999})
	h := NewHandler(Config{Pool: p, Upstream: up, SoftCooldown: 600 * time.Second})

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("POST", "/v1/chat/completions",
		strings.NewReader(`{"model":"glm-5.2","stream":true,"messages":[{"role":"user","content":"hi"}]}`)))
	st, _ := p.Status("u1")
	if st.Disabled {
		t.Fatalf("渠道校验**绝不能**禁用账号（用户报告的症状）：reason=%q", st.DisabledReason)
	}
	if st.Cooling || rec.Code != http.StatusBadRequest {
		t.Fatalf("渠道拒绝应仅影响当前请求：status=%d account=%+v", rec.Code, st)
	}
}

func TestChannelRejectionDoesNotBlockModel(t *testing.T) {
	up := &upstream.Client{
		HTTP: &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if strings.Contains(r.URL.Path, "/console/chat/completions") {
				return sseResponse(400, `{"code":11102,"msg":"model [glm-5.2] service info not found"}`), nil
			}
			return sseResponse(400, channelCheckBody()), nil
		})},
		ChatBaseCN:    "https://fake.example",
		BillingBaseCN: "https://fake.example",
	}
	p := testPoolWith(&auth.Auth{UID: "u1", AccessToken: "at1", ExpiresAt: 9999999999})
	h := NewHandler(Config{Pool: p, Upstream: up, SoftCooldown: 600 * time.Second})

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("POST", "/v1/chat/completions",
		strings.NewReader(`{"model":"glm-5.2","stream":true,"messages":[{"role":"user","content":"hi"}]}`)))
	if rec.Code != 400 || !strings.Contains(rec.Body.String(), "11128") {
		t.Fatalf("missing original rejection: %s", rec.Body)
	}

	st, _ := p.Status("u1")
	if len(st.RateLimitedModels) != 0 {
		t.Errorf("回退路径的 11102 不该写模型冷却，got %+v", st.RateLimitedModels)
	}
	if st.ConsecutiveFails != 0 {
		t.Errorf("失败的是路径不是账号，不该喂连败计数，got %d", st.ConsecutiveFails)
	}
	if st.Cooling || st.Disabled {
		t.Errorf("账号不该被冷却/禁用: cooling=%v disabled=%v", st.Cooling, st.Disabled)
	}
}

func TestChatChannelCheckKeepsSystemMessageAndStops(t *testing.T) {
	var bodies []string
	up := &upstream.Client{
		HTTP: &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			b, _ := io.ReadAll(r.Body)
			bodies = append(bodies, string(b))
			if systemHasPersona(b) {
				return sseResponse(400, channelCheckBody()), nil
			}
			return sseResponse(200, sseOK), nil
		})},
		ChatBaseCN:    "https://fake.example",
		BillingBaseCN: "https://fake.example",
	}
	p := testPoolWith(&auth.Auth{UID: "u1", AccessToken: "at1", ExpiresAt: 9999999999})
	h := NewHandler(Config{Pool: p, Upstream: up, PromptMode: "passthrough", SoftCooldown: 600 * time.Second})

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("POST", "/v1/chat/completions",
		strings.NewReader(`{"model":"glm-5.2","stream":true,"messages":[`+
			`{"role":"system","content":"PERSONA-SAFE"},`+
			`{"role":"user","content":"hi"}]}`)))
	if rec.Code != 400 || len(bodies) != 1 || !systemHasPersona([]byte(bodies[0])) {
		t.Fatalf("channel rejection must preserve system message and stop: code=%d requests=%d", rec.Code, len(bodies))
	}
	st, _ := p.Status("u1")
	if st.Cooling || st.Disabled {
		t.Fatalf("内容问题不该罚账号：cooling=%v disabled=%v", st.Cooling, st.Disabled)
	}
}

// systemHasPersona 判断请求体里是否还有「原始 system 内容」（persona 标记仍在
// system 通道）。出站前 client 会 normalize 重排消息字段，所以按 JSON 解析判断，
// 不依赖字段顺序。
func systemHasPersona(body []byte) bool {
	var req struct {
		Messages []struct {
			Role    string `json:"role"`
			Content string `json:"content"`
		} `json:"messages"`
	}
	if json.Unmarshal(body, &req) != nil {
		return false
	}
	for _, m := range req.Messages {
		if m.Role == "system" && strings.Contains(m.Content, "PERSONA") {
			return true
		}
	}
	return false
}
