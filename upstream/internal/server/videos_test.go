package server

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"workbuddy2api/internal/auth"
	"workbuddy2api/internal/upstream"
)

const (
	videoTestTaskID  = "1312831544-WandVideo-abc123"
	videoSubmitOK    = `{"code":0,"msg":"OK","data":{"id":"` + videoTestTaskID + `","status":"queued","created_at":1793801279,"request_id":"rid1"}}`
	videoTaskRunning = `{"code":0,"msg":"OK","data":{"id":"` + videoTestTaskID + `","status":"running","created_at":1793801279}}`
	videoTaskDone    = `{"code":0,"msg":"OK","data":{"id":"` + videoTestTaskID + `","status":"completed",` +
		`"created_at":1793801279,"completed_at":1793801403,"data":[{"url":"https://cos.example/v.mp4?sig=x"}],` +
		`"usage":{"output_video_duration":4,"output_video_tokens":200000,"total_tokens":200000,"output_video_coefficient":1,"credit":57.14},"size":"768P"}}`
	videoTaskFailed  = `{"code":0,"msg":"OK","data":{"id":"` + videoTestTaskID + `","status":"failed","msg":"content blocked"}}`
	videoBadDuration = `{"code":14407,"msg":"Create video failed with error: unsupported video duration: 1 seconds, supported range: 4-15 seconds"}`
)

type videoCall struct {
	Path, Host, Body string
}

type videoFake struct {
	mu    sync.Mutex
	calls []videoCall
	on    func(c videoCall) (int, string)
}

func (f *videoFake) client() *upstream.Client {
	return &upstream.Client{
		HTTP: &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			raw, _ := io.ReadAll(r.Body)
			c := videoCall{Path: r.URL.Path, Host: r.URL.Host, Body: string(raw)}
			f.mu.Lock()
			f.calls = append(f.calls, c)
			f.mu.Unlock()
			status, body := 200, ""
			if f.on != nil {
				status, body = f.on(c)
			}
			return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": []string{"application/json"}},
				Body: io.NopCloser(strings.NewReader(body))}, nil
		})},
		ChatBaseCN: "https://cn.example", BillingBaseCN: "https://cn.example",
		ChatBaseGlobal: "https://global.example", GlobalEnabled: true,
	}
}

func (f *videoFake) snapshot() []videoCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]videoCall, len(f.calls))
	copy(out, f.calls)
	return out
}

func (f *videoFake) count(path string) int {
	n := 0
	for _, c := range f.snapshot() {
		if c.Path == path {
			n++
		}
	}
	return n
}

func fastVideoPoll(t *testing.T) {
	t.Helper()
	old := videoPollInterval
	videoPollInterval = time.Millisecond
	t.Cleanup(func() { videoPollInterval = old })
}

func postVideo(t *testing.T, h *Handler, body string) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("POST", "/v1/videos/generations", strings.NewReader(body)))
	return rec
}

func getVideo(t *testing.T, h *Handler, id string) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/v1/videos/"+id, nil))
	return rec
}

func TestVideoUpstreamBody(t *testing.T) {
	got, err := videoUpstreamBody(map[string]any{
		"prompt": "一只猫在草地上奔跑", "seconds": float64(4), "aspect_ratio": "16:9",
		"enable_audio": false, "resolution": "768P", "image": "https://cos.example/first.png",
		"last_image": "https://cos.example/last.png", "wait": false, "timeout_seconds": float64(600),
		"negative_prompt": "模糊", "seed": float64(42),
	}, "minimax-video-h3")
	if err != nil {
		t.Fatal(err)
	}
	if got["model"] != "minimax-video-h3" || got["image_url"] == nil || got["last_image_url"] == nil {
		t.Fatalf("body=%v", got)
	}
	for _, k := range []string{"image", "last_image", "wait", "timeout_seconds"} {
		if _, ok := got[k]; ok {
			t.Fatalf("%s 不该下发：%v", k, got)
		}
	}
	if got["watermark"] != true || got["seed"] != float64(42) || got["negative_prompt"] != "模糊" {
		t.Fatalf("透传/默认值错：%v", got)
	}
	extra, _ := got["extra_parameters"].(map[string]any)
	if extra["aspect_ratio"] != "16:9" || extra["enable_audio"] != false || extra["resolution"] != "768P" {
		t.Fatalf("extra=%v", extra)
	}
	got2, _ := videoUpstreamBody(map[string]any{"prompt": "x", "watermark": false}, "m")
	if got2["watermark"] != false {
		t.Fatalf("显式 watermark=false 被覆盖：%v", got2)
	}
}

func TestVideoUpstreamReferenceMaterials(t *testing.T) {
	var req map[string]any
	body := `{"prompt":"x","reference_images":["https://a/1.png",{"image_url":"https://a/2.png"},""],
	          "reference_videos":["https://a/1.mp4",{"url":"https://a/2.mp4"},{"audio_url":"错键"}],
	          "reference_audios":"https://a/1.wav","seed":7}`
	if err := json.Unmarshal([]byte(body), &req); err != nil {
		t.Fatal(err)
	}
	got, err := videoUpstreamBody(req, "m")
	if err != nil {
		t.Fatal(err)
	}
	imgs, _ := got["reference_images"].([]map[string]any)
	if len(imgs) != 2 || imgs[0]["image_url"] != "https://a/1.png" || imgs[1]["image_url"] != "https://a/2.png" {
		t.Fatalf("reference_images=%v", got["reference_images"])
	}
	vids, _ := got["reference_videos"].([]map[string]any)
	if len(vids) != 2 || vids[1]["video_url"] != "https://a/2.mp4" {
		t.Fatalf("reference_videos=%v", got["reference_videos"])
	}
	if _, ok := got["reference_audios"]; ok {
		t.Fatalf("非数组 reference_audios 必须丢掉：%v", got)
	}
	if got["seed"] != float64(7) {
		t.Fatalf("未知字段应透传：%v", got)
	}
}

func TestVideosSubmitAsync(t *testing.T) {
	f := &videoFake{on: func(c videoCall) (int, string) {
		if c.Path == "/v2/videos/generations" {
			return 200, videoSubmitOK
		}
		return 404, `{"code":404,"msg":"unexpected"}`
	}}
	h := NewHandler(Config{Pool: imagePool(), Upstream: f.client()})
	rec := postVideo(t, h, `{"prompt":"一只猫在草地上奔跑","seconds":4,"aspect_ratio":"16:9","wait":false}`)
	if rec.Code != 200 {
		t.Fatalf("code=%d body=%s", rec.Code, rec.Body.String())
	}
	var got map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &got)
	if got["id"] != videoTestTaskID || got["task_id"] != videoTestTaskID || got["status"] != "queued" {
		t.Fatalf("回执=%v", got)
	}
	calls := f.snapshot()
	if len(calls) != 1 || calls[0].Path != "/v2/videos/generations" || calls[0].Host != "cn.example" {
		t.Fatalf("calls=%+v", calls)
	}
	var sent map[string]any
	_ = json.Unmarshal([]byte(calls[0].Body), &sent)
	if sent["model"] != "minimax-video-h3" || sent["prompt"] != "一只猫在草地上奔跑" || sent["seconds"] != float64(4) {
		t.Fatalf("sent=%v", sent)
	}
	if _, ok := sent["wait"]; ok {
		t.Fatalf("wait 不该下发：%v", sent)
	}
}

func TestVideosSubmitDefaultsToAsync(t *testing.T) {
	f := &videoFake{on: func(c videoCall) (int, string) {
		if c.Path == "/v2/videos/generations" {
			return 200, videoSubmitOK
		}
		return 200, videoTaskDone
	}}
	h := NewHandler(Config{Pool: imagePool(), Upstream: f.client()})
	for _, body := range []string{
		`{"prompt":"x","seconds":4}`,
		`{"prompt":"x","seconds":4,"timeout_seconds":600}`,
	} {
		rec := postVideo(t, h, body)
		var got map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &got)
		if rec.Code != 200 || got["task_id"] != videoTestTaskID || got["status"] != "queued" {
			t.Fatalf("body=%s code=%d resp=%v", body, rec.Code, got)
		}
	}
	if f.count("/v2/videos/tasks") != 0 {
		t.Fatalf("缺省异步不应轮询：%d", f.count("/v2/videos/tasks"))
	}
}

func TestVideosSyncWaitsForCompletion(t *testing.T) {
	fastVideoPoll(t)
	polls := 0
	f := &videoFake{on: func(c videoCall) (int, string) {
		switch c.Path {
		case "/v2/videos/generations":
			return 200, videoSubmitOK
		case "/v2/videos/tasks":
			polls++
			if polls == 1 {
				return 200, videoTaskRunning
			}
			return 200, videoTaskDone
		}
		return 404, `{"code":404,"msg":"unexpected"}`
	}}
	p := imagePool()
	h := NewHandler(Config{Pool: p, Upstream: f.client()})
	rec := postVideo(t, h, `{"prompt":"x","seconds":4,"wait":true}`)
	if rec.Code != 200 {
		t.Fatalf("code=%d body=%s", rec.Code, rec.Body.String())
	}
	var got map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &got)
	if got["status"] != "completed" || got["size"] != "768P" || got["seconds"] != "4" {
		t.Fatalf("回执=%v", got)
	}
	usage, _ := got["usage"].(map[string]any)
	if usage["credit"] != 57.14 {
		t.Fatalf("usage=%v", usage)
	}
	st, _ := p.Status("c1")
	if len(st.ModelCosts) != 1 || st.ModelCosts[0].Samples != 1 {
		t.Fatalf("视频成本未记账：%+v", st.ModelCosts)
	}
	if rec := getVideo(t, h, videoTestTaskID); rec.Code != 200 {
		t.Fatalf("再查 code=%d body=%s", rec.Code, rec.Body.String())
	}
	st2, _ := p.Status("c1")
	if st2.ModelCosts[0].Samples != 1 {
		t.Fatalf("重复查询不得重复记账：%+v", st2.ModelCosts)
	}
}

func TestVideosFailedTaskReturns502(t *testing.T) {
	fastVideoPoll(t)
	f := &videoFake{on: func(c videoCall) (int, string) {
		if c.Path == "/v2/videos/generations" {
			return 200, videoSubmitOK
		}
		return 200, videoTaskFailed
	}}
	p := imagePool()
	h := NewHandler(Config{Pool: p, Upstream: f.client()})
	rec := postVideo(t, h, `{"prompt":"x","seconds":4,"wait":true}`)
	if rec.Code != http.StatusBadGateway || !strings.Contains(rec.Body.String(), "content blocked") {
		t.Fatalf("code=%d body=%s", rec.Code, rec.Body.String())
	}
	if st, _ := p.Status("c1"); len(st.ModelCosts) != 0 {
		t.Fatalf("失败任务不该记账：%+v", st.ModelCosts)
	}
}

func TestVideosBadDurationFailsFast(t *testing.T) {
	f := &videoFake{on: func(videoCall) (int, string) { return 400, videoBadDuration }}
	p := testPoolWith(
		&auth.Auth{UID: "c1", AccessToken: "at", ExpiresAt: 9999999999, Domain: "www.codebuddy.cn"},
		&auth.Auth{UID: "c2", AccessToken: "at", ExpiresAt: 9999999999, Domain: "www.codebuddy.cn"},
	)
	h := NewHandler(Config{Pool: p, Upstream: f.client()})
	rec := postVideo(t, h, `{"prompt":"x","seconds":1}`)
	if rec.Code != 400 || !strings.Contains(rec.Body.String(), "supported range: 4-15") || f.count("/v2/videos/generations") != 1 {
		t.Fatalf("code=%d calls=%d body=%s", rec.Code, f.count("/v2/videos/generations"), rec.Body.String())
	}
	for _, uid := range []string{"c1", "c2"} {
		st, _ := p.Status(uid)
		if st.Cooling || st.Disabled || st.ErrTotal != 0 || st.BreakerFails != 0 || st.ConsecutiveFails != 0 {
			t.Fatalf("%s 被处罚：%+v", uid, st)
		}
	}
}

func TestVideosMissingPrompt(t *testing.T) {
	f := &videoFake{}
	h := NewHandler(Config{Pool: imagePool(), Upstream: f.client()})
	rec := postVideo(t, h, `{"seconds":4}`)
	if rec.Code != 400 || !strings.Contains(rec.Body.String(), "prompt is required") || len(f.snapshot()) != 0 {
		t.Fatalf("code=%d calls=%d body=%s", rec.Code, len(f.snapshot()), rec.Body.String())
	}
}

func TestVideosUnknownTask(t *testing.T) {
	f := &videoFake{on: func(videoCall) (int, string) { return 404, `{"code":404,"msg":"task not found"}` }}
	h := NewHandler(Config{Pool: imagePool(), Upstream: f.client()})
	rec := getVideo(t, h, "nonexistent-task")
	if rec.Code != 404 || !strings.Contains(rec.Body.String(), "gateway_hint") || f.count("/v2/videos/tasks") == 0 {
		t.Fatalf("code=%d calls=%d body=%s", rec.Code, f.count("/v2/videos/tasks"), rec.Body.String())
	}
}

func TestVideosTaskLedger(t *testing.T) {
	s := newVideoTaskStore()
	s.put("t1", "c1", "cn", "minimax-video-h3")
	o, ok := s.get("t1")
	if !ok || o.UID != "c1" || o.Realm != "cn" || o.Model != "minimax-video-h3" {
		t.Fatalf("put/get=%+v ok=%v", o, ok)
	}
	if !s.claimCharge("t1") || s.claimCharge("t1") {
		t.Fatal("claimCharge 应只成功一次")
	}
	s.adopt("t2", "g1", "global", "kling-video-v3", false)
	s.adopt("t2", "c9", "cn", "x", false)
	if o, _ := s.get("t2"); o.UID != "g1" {
		t.Fatalf("adopt 覆盖了已有条目：%+v", o)
	}
}

func TestModelsListMediaEntries(t *testing.T) {
	resetModelsCache()
	t.Cleanup(resetModelsCache)
	catalog := `{"code":0,"data":{"models":[
		{"id":"glm-5.2","maxInputTokens":200000,"maxOutputTokens":32000},
		{"id":"minimax-video-h3","name":"MiniMax-H3","tags":["text-to-video","image-to-video"]},
		{"id":"kling-video-v3","name":"Kling-V3","tags":["text-to-video","image-to-video"]},
		{"id":"hunyuan-image-alpha","name":"Hunyuan Image","tags":["text-to-image"]},
		{"id":"hunyuan-image-alpha-edit","name":"Hunyuan Edit","tags":["image-to-image"]},
		{"id":"unknown-video-v9","tags":["text-to-video"]}],
		"agents":[{"name":"cli","models":["glm-5.2"]}]}}`
	up := &upstream.Client{
		HTTP: &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": []string{"application/json"}},
				Body: io.NopCloser(strings.NewReader(catalog))}, nil
		})},
		ChatBaseCN: "https://cn.example", BillingBaseCN: "https://cn.example", GlobalEnabled: true,
	}
	h := NewHandler(Config{Pool: testPoolWith(&auth.Auth{UID: "u1", AccessToken: "at", ExpiresAt: 9999999999}), Upstream: up})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/v1/models", nil))
	if rec.Code != 200 {
		t.Fatalf("code=%d body=%s", rec.Code, rec.Body.String())
	}
	var resp struct {
		Data []map[string]any `json:"data"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &resp)
	byID := map[string]map[string]any{}
	for _, m := range resp.Data {
		byID[asString(m["id"])] = m
	}
	for _, id := range []string{"cn:minimax-video-h3", "cn:kling-video-v3", "cn:unknown-video-v9"} {
		m := byID[id]
		if m == nil || m["video_generation"] != true || m["image_generation"] != nil {
			t.Fatalf("视频条目 %s=%v", id, m)
		}
		mod, _ := m["modalities"].(map[string]any)
		out, _ := mod["output"].([]any)
		if len(out) != 1 || out[0] != "video" {
			t.Fatalf("视频 modalities=%v", m["modalities"])
		}
	}
	for _, id := range []string{"cn:hunyuan-image-alpha", "cn:hunyuan-image-alpha-edit"} {
		m := byID[id]
		if m == nil || m["image_generation"] != true || m["video_generation"] != nil {
			t.Fatalf("图片条目 %s=%v", id, m)
		}
		mod, _ := m["modalities"].(map[string]any)
		out, _ := mod["output"].([]any)
		if len(out) != 1 || out[0] != "image" {
			t.Fatalf("图片 modalities=%v", m["modalities"])
		}
	}
	if byID["cn:glm-5.2"] == nil {
		t.Fatal("普通聊天模型应保留")
	}
}

const videoTaskDoneNoUsage = `{"id":"` + videoTestTaskID + `","status":"completed","created_at":1793801279,` +
	`"completed_at":1793801403,"data":[{"url":"https://cos.example/out.mp4?sig=y"}]}`

func TestVideoRepeatPollKeepsUsage(t *testing.T) {
	fastVideoPoll(t)
	polls := 0
	f := &videoFake{on: func(c videoCall) (int, string) {
		switch c.Path {
		case "/v2/videos/generations":
			return 200, videoSubmitOK
		case "/v2/videos/tasks":
			polls++
			if polls == 1 {
				return 200, videoTaskDone
			}
			return 200, videoTaskDoneNoUsage
		}
		return 404, `{"code":404,"msg":"unexpected"}`
	}}
	h := NewHandler(Config{Pool: imagePool(), Upstream: f.client()})
	rec := postVideo(t, h, `{"prompt":"x","seconds":4,"wait":false}`)
	var sub map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &sub)
	taskID := asString(sub["task_id"])
	var first, second map[string]any
	_ = json.Unmarshal(getVideo(t, h, taskID).Body.Bytes(), &first)
	_ = json.Unmarshal(getVideo(t, h, taskID).Body.Bytes(), &second)
	use, _ := first["usage"].(map[string]any)
	use2, _ := second["usage"].(map[string]any)
	if use == nil || use["credit"] != 57.14 || use2 == nil || use2["credit"] != 57.14 {
		t.Fatalf("first=%v second=%v", first, second)
	}
	if second["size"] != "768P" || second["seconds"] != "4" {
		t.Fatalf("重复查询应补齐 size/seconds：%v", second)
	}
	st, _ := h.cfg.Pool.Status("c1")
	if len(st.ModelCosts) != 1 || st.ModelCosts[0].Samples != 1 {
		t.Fatalf("应只记一次账：%+v", st.ModelCosts)
	}
}

func TestVideoRepeatPollDoesNotDoubleMetricsCredit(t *testing.T) {
	resetMetricsForTest(t)
	f := &videoFake{on: func(c videoCall) (int, string) {
		if c.Path == "/v2/videos/generations" {
			return 200, videoSubmitOK
		}
		return 200, videoTaskDone
	}}
	h := NewHandler(Config{Pool: imagePool(), Upstream: f.client()})
	submitAsync(t, h)
	if rec := getVideo(t, h, videoTestTaskID); rec.Code != 200 {
		t.Fatalf("首次查询 code=%d body=%s", rec.Code, rec.Body)
	}
	if rec := getVideo(t, h, videoTestTaskID); rec.Code != 200 {
		t.Fatalf("复查 code=%d body=%s", rec.Code, rec.Body)
	}
	if got := MetricsSnapshotOf().Total.Credit; got != 57.14 {
		t.Fatalf("重复轮询不该重复累计 metrics credit：%v", got)
	}
}

func TestClipTextRuneSafe(t *testing.T) {
	s := strings.Repeat("上游提交回执缺少任务 id", 30)
	for _, n := range []int{1, 2, 3, 5, 7, 200, 199} {
		got := clipText(s, n)
		if !utf8.ValidString(got) || !strings.HasSuffix(got, "…") {
			t.Fatalf("n=%d 切出非法文本: %q", n, got)
		}
	}
	if got := clipText("短", 200); got != "短" {
		t.Fatalf("未超限不该改动: %q", got)
	}
}
