package server

import (
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"workbuddy2api/internal/auth"
	"workbuddy2api/internal/upstream"
)

const imageAccessCatalog = `{"code":0,"data":{"models":[
	{"id":"glm-5.2","maxInputTokens":200000,"maxOutputTokens":32000},
	{"id":"hunyuan-image-alpha","tags":["text-to-image"]},
	{"id":"hunyuan-image-alpha-edit","tags":["image-to-image"]},
	{"id":"other-image","tags":["text-to-image"]},
	{"id":"minimax-video-h3","tags":["text-to-video","image-to-video"]}],
	"agents":[{"name":"cli","models":["glm-5.2","hunyuan-image-alpha","other-image","minimax-video-h3"]}]}}`

type catalogImageFake struct {
	bodies   []string
	postBody string
}

func (f *catalogImageFake) client() *upstream.Client {
	return &upstream.Client{
		HTTP: &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			body := imageAccessCatalog
			if r.Method == http.MethodPost {
				raw, _ := io.ReadAll(r.Body)
				f.bodies = append(f.bodies, string(raw))
				body = f.postBody
			}
			return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": []string{"application/json"}},
				Body: io.NopCloser(strings.NewReader(body))}, nil
		})},
		ChatBaseCN: "https://cn.example", BillingBaseCN: "https://cn.example", GlobalEnabled: true,
	}
}

func seedImageAccessCatalog(t *testing.T, h *Handler) {
	t.Helper()
	a := h.cfg.Pool.AuthByUID("c1")
	if a == nil {
		t.Fatal("missing cn account")
	}
	if _, err := h.cfg.Upstream.FetchModels(a); err != nil {
		t.Fatalf("seed catalog: %v", err)
	}
}

func TestImagesModelAccessControl(t *testing.T) {
	t.Run("allowlist rejects named model", func(t *testing.T) {
		f := &catalogImageFake{postBody: imageOK}
		h := NewHandler(Config{Pool: imagePool(), Upstream: f.client(), ModelsAllowed: []string{"cn:other-image"}})
		seedImageAccessCatalog(t, h)
		rec := postImage(t, h, `{"model":"cn:hunyuan-image-alpha","prompt":"x"}`)
		if rec.Code != 400 || len(f.bodies) != 0 || !strings.Contains(rec.Body.String(), "allowlist") {
			t.Fatalf("code=%d posts=%d body=%s", rec.Code, len(f.bodies), rec.Body)
		}
	})

	t.Run("hidden rejects named model", func(t *testing.T) {
		f := &catalogImageFake{postBody: imageOK}
		h := NewHandler(Config{Pool: imagePool(), Upstream: f.client(), ModelsHidden: []string{"cn:hunyuan-image-alpha"}})
		seedImageAccessCatalog(t, h)
		rec := postImage(t, h, `{"model":"cn:hunyuan-image-alpha","prompt":"x"}`)
		if rec.Code != 400 || len(f.bodies) != 0 || !strings.Contains(rec.Body.String(), "hidden") {
			t.Fatalf("code=%d posts=%d body=%s", rec.Code, len(f.bodies), rec.Body)
		}
	})

	t.Run("default model falls back to allowed image", func(t *testing.T) {
		f := &catalogImageFake{postBody: imageOK}
		h := NewHandler(Config{Pool: imagePool(), Upstream: f.client(), ModelsAllowed: []string{"cn:other-image"}})
		seedImageAccessCatalog(t, h)
		rec := postImage(t, h, `{"prompt":"x"}`)
		if rec.Code != 200 || len(f.bodies) != 1 {
			t.Fatalf("code=%d posts=%d body=%s", rec.Code, len(f.bodies), rec.Body)
		}
		var sent map[string]any
		_ = json.Unmarshal([]byte(f.bodies[0]), &sent)
		if sent["model"] != "other-image" {
			t.Fatalf("缺省模型应回落到白名单图片模型，实际 %v", sent["model"])
		}
	})

	t.Run("known video model rejected by image endpoint", func(t *testing.T) {
		f := &catalogImageFake{postBody: imageOK}
		h := NewHandler(Config{Pool: imagePool(), Upstream: f.client()})
		seedImageAccessCatalog(t, h)
		rec := postImage(t, h, `{"model":"cn:minimax-video-h3","prompt":"x"}`)
		if rec.Code != 400 || len(f.bodies) != 0 || !strings.Contains(rec.Body.String(), "不是图片模型") {
			t.Fatalf("code=%d posts=%d body=%s", rec.Code, len(f.bodies), rec.Body)
		}
	})
}

func TestModelsListHonorsAccessControl(t *testing.T) {
	resetModelsCache()
	t.Cleanup(resetModelsCache)
	f := &catalogImageFake{postBody: imageOK}
	h := NewHandler(Config{
		Pool: imagePool(), Upstream: f.client(),
		ModelsAllowed: []string{"cn:other-image", "cn:minimax-video-h3"},
		ModelsHidden:  []string{"cn:other-image"},
	})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/v1/models", nil))
	if rec.Code != 200 {
		t.Fatalf("code=%d body=%s", rec.Code, rec.Body)
	}
	var resp struct {
		Data []map[string]any `json:"data"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &resp)
	if len(resp.Data) != 1 || resp.Data[0]["id"] != "cn:minimax-video-h3" {
		t.Fatalf("白名单∩黑名单过滤错：%+v", resp.Data)
	}
}

func TestImagesBodyLimitIncludesMultipart(t *testing.T) {
	old := imageMaxBody
	imageMaxBody = 16
	t.Cleanup(func() { imageMaxBody = old })
	f := &imageFake{status: 200, body: imageOK}
	h := NewHandler(Config{Pool: imagePool(), Upstream: f.client()})

	rec := postImage(t, h, `{"prompt":"`+strings.Repeat("x", 32)+`"}`)
	if rec.Code != http.StatusRequestEntityTooLarge || len(f.paths) != 0 {
		t.Fatalf("JSON 超限 code=%d calls=%d", rec.Code, len(f.paths))
	}

	var buf strings.Builder
	mw := multipart.NewWriter(&buf)
	_ = mw.WriteField("prompt", strings.Repeat("x", 32))
	_ = mw.Close()
	req := httptest.NewRequest("POST", "/v1/images/edits", strings.NewReader(buf.String()))
	req.Header.Set("Content-Type", mw.FormDataContentType())
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusRequestEntityTooLarge || len(f.paths) != 0 {
		t.Fatalf("multipart 超限 code=%d calls=%d", rec.Code, len(f.paths))
	}
}

func TestImagesModelBlockedRotatesAccount(t *testing.T) {
	calls := 0
	up := &upstream.Client{
		HTTP: &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			calls++
			if strings.Contains(r.Header.Get("Authorization"), "at-bad") {
				return &http.Response{StatusCode: 400, Header: http.Header{"Content-Type": []string{"application/json"}},
					Body: io.NopCloser(strings.NewReader(`{"code":11158,"msg":"model [hunyuan-image-alpha] is not allowed for user type"}`))}, nil
			}
			return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": []string{"application/json"}},
				Body: io.NopCloser(strings.NewReader(imageOK))}, nil
		})},
		ChatBaseCN: "https://cn.example", BillingBaseCN: "https://cn.example",
	}
	p := testPoolWith(
		&auth.Auth{UID: "bad", AccessToken: "at-bad", ExpiresAt: 9999999999, Domain: "www.codebuddy.cn"},
		&auth.Auth{UID: "good", AccessToken: "at-good", ExpiresAt: 9999999999, Domain: "www.codebuddy.cn"},
	)
	h := NewHandler(Config{Pool: p, Upstream: up})
	rec := postImage(t, h, `{"model":"cn:hunyuan-image-alpha","prompt":"x"}`)
	if rec.Code != 200 || calls != 2 {
		t.Fatalf("11158 应轮转到有权限账号：code=%d calls=%d body=%s", rec.Code, calls, rec.Body)
	}
	if requestLevelFailFastKind(upstream.ErrModelBlocked) {
		t.Fatal("11158 不能作为请求级 fail-fast")
	}
	bad, _ := p.Status("bad")
	if len(bad.RateLimitedModels) != 1 {
		t.Fatalf("11158 应写入 (账号,模型) 避让：%+v", bad)
	}
}
