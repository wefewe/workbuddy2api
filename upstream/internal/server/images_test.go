package server

import (
	"encoding/base64"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"workbuddy2api/internal/auth"
	"workbuddy2api/internal/pool"
	"workbuddy2api/internal/upstream"
)

type imageFake struct {
	mu     sync.Mutex
	paths  []string
	hosts  []string
	bodies []string
	status int
	body   string
}

func (f *imageFake) client() *upstream.Client {
	return &upstream.Client{
		HTTP: &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			raw, _ := io.ReadAll(r.Body)
			f.mu.Lock()
			f.paths = append(f.paths, r.URL.Path)
			f.hosts = append(f.hosts, r.URL.Host)
			f.bodies = append(f.bodies, string(raw))
			status, body := f.status, f.body
			f.mu.Unlock()
			return &http.Response{
				StatusCode: status,
				Header:     http.Header{"Content-Type": []string{"application/json"}},
				Body:       io.NopCloser(strings.NewReader(body)),
			}, nil
		})},
		ChatBaseCN:     "https://cn.example",
		BillingBaseCN:  "https://cn.example",
		ChatBaseGlobal: "https://global.example",
		GlobalEnabled:  true,
	}
}

const imageOK = `{"code":0,"msg":"OK","data":{"created":1791104365,"data":[{"url":"https://cos.example/img.png?sig=x"}],` +
	`"usage":{"input_tokens":336,"output_tokens":518,"total_tokens":854,"credit":5.71}}}`

func imagePool() *pool.Pool {
	return testPoolWith(
		&auth.Auth{UID: "c1", AccessToken: "at", ExpiresAt: 9999999999, Domain: "www.codebuddy.cn"},
		&auth.Auth{UID: "g1", AccessToken: "at", ExpiresAt: 9999999999, Domain: "www.workbuddy.ai"},
	)
}

func postImage(t *testing.T, h *Handler, body string) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("POST", "/v1/images/generations", strings.NewReader(body)))
	return rec
}

func TestImagesGenerations(t *testing.T) {
	f := &imageFake{status: 200, body: imageOK}
	h := NewHandler(Config{Pool: imagePool(), Upstream: f.client()})

	rec := postImage(t, h, `{"model":"cn:hunyuan-image-alpha","prompt":"一只猫","n":1,"size":"1024x1024"}`)
	if rec.Code != 200 {
		t.Fatalf("code=%d body=%s", rec.Code, rec.Body.String())
	}
	if f.paths[0] != "/v2/images/generations" || f.hosts[0] != "cn.example" {
		t.Fatalf("落点 %s%s", f.hosts[0], f.paths[0])
	}
	var sent map[string]any
	_ = json.Unmarshal([]byte(f.bodies[0]), &sent)
	if sent["model"] != "hunyuan-image-alpha" || sent["size"] != "1024x1024" {
		t.Fatalf("上游 body=%v", sent)
	}
	if !strings.Contains(rec.Body.String(), "https://cos.example/img.png") || !strings.Contains(rec.Body.String(), `"credit":5.71`) {
		t.Fatalf("回程应保留 URL 与 usage：%s", rec.Body.String())
	}

	f.paths, f.hosts, f.bodies = nil, nil, nil
	if rec := postImage(t, h, `{"model":"global:hy-image-3.5","prompt":"a cat"}`); rec.Code != 200 {
		t.Fatalf("global 出图 code=%d body=%s", rec.Code, rec.Body.String())
	}
	if f.hosts[0] != "global.example" {
		t.Fatalf("global 应走 ChatBaseGlobal，实际 %s", f.hosts[0])
	}

	f.status, f.body = 400, `{"code":14401,"msg":"Create image failed with error: Image model [hunyuan-image-alpha] route config not found"}`
	rec = postImage(t, h, `{"model":"global:hunyuan-image-alpha","prompt":"a cat"}`)
	if rec.Code != 400 || !strings.Contains(rec.Body.String(), "14401") {
		t.Fatalf("上游错误应透传状态与原文：code=%d body=%s", rec.Code, rec.Body.String())
	}
	if rec := postImage(t, h, `{"model":"cn:hunyuan-image-alpha"}`); rec.Code != 400 {
		t.Fatalf("缺 prompt 应 400，实际 %d", rec.Code)
	}
	f.status, f.body = 200, imageOK
	f.paths, f.bodies = nil, nil
	if rec := postImage(t, h, `{"prompt":"一只猫"}`); rec.Code != 200 {
		t.Fatalf("缺省模型应可用：%d %s", rec.Code, rec.Body.String())
	}
	var def map[string]any
	_ = json.Unmarshal([]byte(f.bodies[0]), &def)
	if def["model"] != "hunyuan-image-alpha" {
		t.Fatalf("缺省模型=%v", def["model"])
	}
}

func TestImagesGenerationsNoAccountForRealm(t *testing.T) {
	f := &imageFake{status: 200, body: imageOK}
	p := testPoolWith(&auth.Auth{UID: "c1", AccessToken: "at", ExpiresAt: 9999999999, Domain: "www.codebuddy.cn"})
	h := NewHandler(Config{Pool: p, Upstream: f.client()})
	rec := postImage(t, h, `{"model":"global:hy-image-3.5","prompt":"a cat"}`)
	if rec.Code != http.StatusServiceUnavailable || len(f.paths) != 0 {
		t.Fatalf("code=%d calls=%d want 503 + 0 calls", rec.Code, len(f.paths))
	}
}

func TestImagesChargeRecordedPerTier(t *testing.T) {
	cases := []struct {
		name  string
		model string
		realm string
		bare  string
		body  string
		resp  string
		size  string
		qual  string
		last  float64
		toks  int64
	}{
		{
			name: "global 回执自带 size/quality", model: "global:hy-image-3.5", realm: "global", bare: "hy-image-3.5",
			body: `{"model":"global:hy-image-3.5","prompt":"a cat","size":"512x512"}`,
			resp: `{"code":0,"data":{"created":1,"size":"1024x1024","quality":"high","data":[{"b64_json":"AAA"}],"usage":{"output_image_tokens":35333,"output_image_counts":1,"credit":4.84}}}`,
			size: "1024x1024", qual: "high", last: 4.84, toks: 35333,
		},
		{
			name: "CN 回落请求 size", model: "cn:hunyuan-image-alpha", realm: "cn", bare: "hunyuan-image-alpha",
			body: `{"model":"cn:hunyuan-image-alpha","prompt":"a cat","size":"512x512"}`,
			resp: `{"code":0,"data":{"created":1,"data":[{"url":"https://cos/x.png"}],"usage":{"input_tokens":334,"output_tokens":1118,"total_tokens":1452,"output_image_counts":1,"credit":5.71}}}`,
			size: "512x512", last: 5.71,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := &imageFake{status: 200, body: c.resp}
			up := f.client()
			h := NewHandler(Config{Pool: imagePool(), Upstream: up})
			rec := postImage(t, h, c.body)
			if rec.Code != 200 {
				t.Fatalf("code=%d body=%s", rec.Code, rec.Body.String())
			}
			got := up.ImageCharges(c.realm, c.bare)
			if len(got) != 1 || got[0].Size != c.size || got[0].Quality != c.qual || got[0].Last != c.last || got[0].LastTokens != c.toks {
				t.Fatalf("分档=%+v", got)
			}
			uid := "c1"
			if c.realm == "global" {
				uid = "g1"
			}
			st, _ := h.cfg.Pool.Status(uid)
			if len(st.ModelCosts) != 1 || st.ModelCosts[0].Samples != 1 {
				t.Fatalf("图片实扣应进入 ModelCosts（即使 token 少于聊天门槛）：%+v", st.ModelCosts)
			}
		})
	}
}

func TestImagesEdits(t *testing.T) {
	f := &imageFake{status: 200, body: imageOK}
	h := NewHandler(Config{Pool: imagePool(), Upstream: f.client()})

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("POST", "/v1/images/edits",
		strings.NewReader(`{"model":"cn:hunyuan-image-alpha-edit","prompt":"改成蓝色","image":"data:image/png;base64,AAAA"}`)))
	if rec.Code != 200 || f.paths[0] != "/v2/images/edits" {
		t.Fatalf("code=%d path=%s body=%s", rec.Code, f.paths[0], rec.Body.String())
	}
	var sent map[string]any
	_ = json.Unmarshal([]byte(f.bodies[0]), &sent)
	imgs, _ := sent["image"].([]any)
	if len(imgs) != 1 || imgs[0] != "data:image/png;base64,AAAA" {
		t.Fatalf("image 应归一成数组：%v", sent["image"])
	}

	var buf strings.Builder
	mw := multipart.NewWriter(&buf)
	_ = mw.WriteField("model", "cn:hunyuan-image-alpha-edit")
	_ = mw.WriteField("prompt", "改成蓝色")
	_ = mw.WriteField("n", "1")
	fw, _ := mw.CreateFormFile("image", "in.png")
	_, _ = fw.Write([]byte("PNGDATA"))
	_ = mw.Close()
	f.paths, f.bodies = nil, nil
	rd := httptest.NewRequest("POST", "/v1/images/edits", strings.NewReader(buf.String()))
	rd.Header.Set("Content-Type", mw.FormDataContentType())
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, rd)
	if rec.Code != 200 {
		t.Fatalf("multipart code=%d body=%s", rec.Code, rec.Body.String())
	}
	_ = json.Unmarshal([]byte(f.bodies[0]), &sent)
	imgs, _ = sent["image"].([]any)
	if len(imgs) != 1 || !strings.HasPrefix(imgs[0].(string), "data:") || !strings.Contains(imgs[0].(string), ";base64,UE5HREFUQQ==") {
		t.Fatalf("multipart image 应转 data URL：%v", sent["image"])
	}
	if sent["n"] != float64(1) || sent["prompt"] != "改成蓝色" {
		t.Fatalf("multipart 字段透传错：%v", sent)
	}

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("POST", "/v1/images/edits",
		strings.NewReader(`{"model":"cn:hunyuan-image-alpha-edit","prompt":"x"}`)))
	if rec.Code != 400 {
		t.Fatalf("缺 image 应 400，实际 %d", rec.Code)
	}
}

func TestImagesRateLimitStopsDispatch(t *testing.T) {
	calls := 0
	up := &upstream.Client{
		HTTP: &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			calls++
			if strings.Contains(r.Header.Get("Authorization"), "at-bad") {
				return &http.Response{StatusCode: 429, Header: http.Header{"Content-Type": []string{"application/json"}},
					Body: io.NopCloser(strings.NewReader(`{"code":6004,"msg":"rate limited"}`))}, nil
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
	rec := postImage(t, h, `{"model":"cn:hunyuan-image-alpha","prompt":"一只猫"}`)
	if rec.Code != 429 || calls != 1 {
		t.Fatalf("图片限流后不得重发：code=%d calls=%d body=%s", rec.Code, calls, rec.Body.String())
	}
	bad, _ := p.Status("bad")
	// 6004 是模型级限流：只锁 hunyuan-image-alpha，不能把整个账号（其它模型）
	// 连带冷却；同模型请求/选号必须跳过 bad。
	if bad.Cooling || !bad.Until.IsZero() || len(bad.RateLimitedModels) != 1 ||
		bad.RateLimitedModels[0].Model != "hunyuan-image-alpha" {
		t.Fatalf("6004 应只锁模型（不冷却整号）：%+v", bad)
	}
	if got := p.PickExcludingForRealm(nil, "hunyuan-image-alpha", ""); got == nil || got.UID != "good" {
		t.Fatalf("模型限流后同模型应换到 good，got %+v", got)
	}
	if got := p.PickExcludingForRealm(map[string]bool{"good": true}, "other-model", ""); got == nil || got.UID != "bad" {
		t.Fatalf("6004 模型级限流不得影响其它模型，got %+v", got)
	}
}

func TestImagesFailFastOnAccountIndependentErrors(t *testing.T) {
	for _, tc := range []struct{ name, model, body string }{
		{"14401", "global:hunyuan-image-alpha", `{"code":14401,"msg":"route config not found"}`},
		{"11101", "cn:hunyuan-image-alpha", `{"code":11101,"msg":"Unmarshal chat params failed"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := &imageFake{status: 400, body: tc.body}
			p := testPoolWith(
				&auth.Auth{UID: "a1", AccessToken: "at", ExpiresAt: 9999999999},
				&auth.Auth{UID: "a2", AccessToken: "at", ExpiresAt: 9999999999},
			)
			if strings.HasPrefix(tc.model, "global:") {
				p = testPoolWith(
					&auth.Auth{UID: "a1", AccessToken: "at", ExpiresAt: 9999999999, Domain: "www.workbuddy.ai"},
					&auth.Auth{UID: "a2", AccessToken: "at", ExpiresAt: 9999999999, Domain: "www.workbuddy.ai"},
				)
			}
			h := NewHandler(Config{Pool: p, Upstream: f.client()})
			rec := postImage(t, h, `{"model":"`+tc.model+`","prompt":"a cat"}`)
			if rec.Code != 400 || len(f.paths) != 1 {
				t.Fatalf("code=%d calls=%d body=%s", rec.Code, len(f.paths), rec.Body.String())
			}
		})
	}
}

func TestImagesRejectsNMoreThanOne(t *testing.T) {
	f := &imageFake{status: 200, body: imageOK}
	h := NewHandler(Config{Pool: imagePool(), Upstream: f.client()})
	if rec := postImage(t, h, `{"model":"cn:hunyuan-image-alpha","prompt":"x","n":2}`); rec.Code != 400 || len(f.paths) != 0 {
		t.Fatalf("n=2 应本地拒绝：code=%d calls=%d", rec.Code, len(f.paths))
	}
	if rec := postImage(t, h, `{"model":"cn:hunyuan-image-alpha","prompt":"x","n":1}`); rec.Code != 200 {
		t.Fatalf("n=1 应成功：%d %s", rec.Code, rec.Body.String())
	}
}

func TestImagesB64JSONConversion(t *testing.T) {
	allowMediaLoopback(t)
	png := []byte("\x89PNG\r\n\x1a\n-fake-png-bytes")
	cdn := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(png) }))
	defer cdn.Close()
	f := &imageFake{status: 200, body: `{"code":0,"data":{"created":1,"data":[{"url":"` + cdn.URL + `/i.png"}],"usage":{"credit":5.71}}}`}
	h := NewHandler(Config{Pool: imagePool(), Upstream: f.client()})
	rec := postImage(t, h, `{"model":"cn:hunyuan-image-alpha","prompt":"x","response_format":"b64_json"}`)
	if rec.Code != 200 {
		t.Fatalf("code=%d body=%s", rec.Code, rec.Body.String())
	}
	var out struct {
		Data []map[string]any `json:"data"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	if len(out.Data) != 1 || out.Data[0]["url"] != nil {
		t.Fatalf("b64 响应不该保留 url：%v", out.Data)
	}
	raw, _ := base64.StdEncoding.DecodeString(asString(out.Data[0]["b64_json"]))
	if string(raw) != string(png) {
		t.Fatalf("b64 内容=%q", raw)
	}
}

func allowMediaLoopback(t *testing.T) {
	t.Helper()
	old := mediaHostSuffixes
	mediaHostSuffixes = []string{"127.0.0.1"}
	t.Cleanup(func() { mediaHostSuffixes = old })
}
