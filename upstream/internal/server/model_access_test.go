package server

import (
	"net/http/httptest"
	"strings"
	"testing"
)

func TestNormalizeModelAccessLists(t *testing.T) {
	hidden := normalizeHiddenModels([]string{" glm-5.2 ", "cn:secret", " "})
	for _, key := range []string{"cn:glm-5.2", "global:glm-5.2", "cn:secret"} {
		if _, ok := hidden[key]; !ok {
			t.Fatalf("hidden 缺少 %s：%v", key, hidden)
		}
	}
	if _, ok := hidden["global:secret"]; ok {
		t.Fatal("cn: 前缀不应作用于 global")
	}
	allowed, enabled := normalizeAllowedModels([]string{" glm-5.2 ", "global:hy-image-3.5"})
	if !enabled {
		t.Fatal("非空白白名单应启用")
	}
	for _, key := range []string{"cn:glm-5.2", "global:glm-5.2", "global:hy-image-3.5"} {
		if _, ok := allowed[key]; !ok {
			t.Fatalf("allowed 缺少 %s：%v", key, allowed)
		}
	}
	if _, ok := allowed["cn:hy-image-3.5"]; ok {
		t.Fatal("global: 前缀不应作用于 cn")
	}
	if _, enabled := normalizeAllowedModels([]string{" ", ""}); enabled {
		t.Fatal("全空白名单应视为未启用")
	}
}

func TestChatModelAccessControl(t *testing.T) {
	calls := 0
	up := newFakeUpstream(t, func(string) (int, string, bool) {
		calls++
		return 200, sseOK, true
	})
	h := NewHandler(Config{Pool: imagePool(), Upstream: up, ModelsHidden: []string{"cn:glm-5.2"}})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("POST", "/v1/chat/completions",
		strings.NewReader(`{"model":"cn:glm-5.2","messages":[{"role":"user","content":"hi"}]}`)))
	if rec.Code != 400 || calls != 0 || !strings.Contains(rec.Body.String(), "hidden") {
		t.Fatalf("隐藏聊天模型应本地拒绝：code=%d calls=%d body=%s", rec.Code, calls, rec.Body)
	}
}

func TestVideosModelAccessControl(t *testing.T) {
	t.Run("hidden", func(t *testing.T) {
		f := &videoFake{on: func(videoCall) (int, string) { return 200, videoSubmitOK }}
		h := NewHandler(Config{Pool: imagePool(), Upstream: f.client(), ModelsHidden: []string{"cn:minimax-video-h3"}})
		rec := postVideo(t, h, `{"model":"cn:minimax-video-h3","prompt":"x","seconds":4}`)
		if rec.Code != 400 || len(f.snapshot()) != 0 || !strings.Contains(rec.Body.String(), "hidden") {
			t.Fatalf("code=%d calls=%d body=%s", rec.Code, len(f.snapshot()), rec.Body)
		}
	})
	t.Run("known image model rejected", func(t *testing.T) {
		f := &catalogImageFake{postBody: videoSubmitOK}
		h := NewHandler(Config{Pool: imagePool(), Upstream: f.client()})
		seedImageAccessCatalog(t, h)
		rec := postVideo(t, h, `{"model":"cn:hunyuan-image-alpha","prompt":"x","seconds":4}`)
		if rec.Code != 400 || len(f.bodies) != 0 || !strings.Contains(rec.Body.String(), "不是视频模型") {
			t.Fatalf("code=%d posts=%d body=%s", rec.Code, len(f.bodies), rec.Body)
		}
	})
}

func TestMediaModelAccessDoesNotExpandChatRealms(t *testing.T) {
	const model = "deepseek-v4.1-flash"
	h, _ := newCrossRealmTestHandler(t, "merge")
	h.modelHidden = normalizeHiddenModels([]string{"global:" + model})
	if realm, _, mode := h.ResolveEffectiveModel(model); realm != "cn" || mode != "" {
		t.Fatalf("hidden global model must not enter merged pool: %q %q", realm, mode)
	}
	h.modelHidden = nil
	h.modelAllowed, h.modelAllowlist = normalizeAllowedModels([]string{"global:" + model})
	if realm, _, mode := h.ResolveEffectiveModel(model); realm != "global" || mode != "" {
		t.Fatalf("global-only allowlist: %q %q", realm, mode)
	}
}
