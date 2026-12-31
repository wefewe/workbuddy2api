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

func TestModelsListGlobalMediaEntriesAndChatFiltering(t *testing.T) {
	resetModelsCache()
	t.Cleanup(resetModelsCache)
	catalog := `{"code":0,"data":{"models":[
		{"id":"glm-5.2","maxInputTokens":200000,"maxOutputTokens":32000},
		{"id":"hy-image-3.5","tags":["text-to-image"]},
		{"id":"minimax-video-h3","tags":["text-to-video","image-to-video"]},
		{"id":"hunyuan-image-alpha","tags":["text-to-image"]},
		{"id":"unknown-video-v9","tags":["text-to-video"]}],
		"agents":[{"name":"cli","models":["glm-5.2","hy-image-3.5","minimax-video-h3"]}]}}`
	up := &upstream.Client{
		HTTP: &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": []string{"application/json"}},
				Body: io.NopCloser(strings.NewReader(catalog))}, nil
		})},
		ChatBaseCN: "https://cn.example", BillingBaseCN: "https://cn.example",
		ChatBaseGlobal: "https://global.example", BillingBaseGlobal: "https://global.example", GlobalEnabled: true,
	}
	h := NewHandler(Config{GlobalEnabled: true, Pool: testPoolWith(&auth.Auth{UID: "g1", AccessToken: "at", ExpiresAt: 9999999999, Domain: "www.workbuddy.ai"}), Upstream: up})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/v1/models", nil))
	if rec.Code != 200 {
		t.Fatalf("code=%d body=%s", rec.Code, rec.Body)
	}
	var resp struct {
		Data []map[string]any `json:"data"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &resp)
	counts := map[string]int{}
	for _, m := range resp.Data {
		counts[asString(m["id"])]++
	}
	for _, id := range []string{"global:hy-image-3.5", "global:minimax-video-h3", "global:unknown-video-v9", "global:glm-5.2"} {
		if counts[id] != 1 {
			t.Fatalf("%s 应恰出现一次，实际 %d：%+v", id, counts[id], resp.Data)
		}
	}
	if counts["global:hunyuan-image-alpha"] != 0 {
		t.Fatalf("已知只在 cn 有路由的图片模型不该出现在 global：%+v", resp.Data)
	}
	for _, m := range resp.Data {
		id := asString(m["id"])
		if id == "global:hy-image-3.5" && m["image_generation"] != true {
			t.Fatalf("hy-image 条目=%v", m)
		}
		if id == "global:minimax-video-h3" && m["video_generation"] != true {
			t.Fatalf("minimax 条目=%v", m)
		}
		if id == "global:glm-5.2" && (m["image_generation"] != nil || m["video_generation"] != nil) {
			t.Fatalf("聊天模型不该带媒体标记：%v", m)
		}
	}
}
