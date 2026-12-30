package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"workbuddy2api/internal/upstream"
)

func setMediaLimits(t *testing.T, video, image int64) {
	t.Helper()
	ov, oi := videoContentMax, mediaFetchMax
	videoContentMax, mediaFetchMax = video, image
	t.Cleanup(func() { videoContentMax, mediaFetchMax = ov, oi })
}

func captureLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(io.Discard) })
	return &buf
}

func chunkedBody(w http.ResponseWriter, n, size int) {
	for i := 0; i < n; i++ {
		_, _ = w.Write(bytes.Repeat([]byte("v"), size))
		w.(http.Flusher).Flush()
	}
}

func postB64Image(ctx context.Context, t *testing.T, url string) map[string]any {
	t.Helper()
	f := &imageFake{status: 200, body: `{"code":0,"msg":"OK","data":{"created":1,"data":[{"url":"` + url +
		`"}],"usage":{"credit":5.71}}}`}
	h := NewHandler(Config{Pool: imagePool(), Upstream: f.client()})
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("POST", "/v1/images/generations",
		strings.NewReader(`{"model":"cn:hunyuan-image-alpha","prompt":"一只猫","response_format":"b64_json"}`)).WithContext(ctx)
	h.ServeHTTP(rec, req)
	var obj struct {
		Data []map[string]any `json:"data"`
	}
	if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &obj) != nil || len(obj.Data) != 1 {
		t.Fatalf("code=%d body=%s", rec.Code, rec.Body)
	}
	return obj.Data[0]
}

func wantURLKept(t *testing.T, it map[string]any) {
	t.Helper()
	if it["url"] == nil || it["b64_json"] != nil {
		t.Fatalf("应保留 url、不给 b64_json：%v", it)
	}
}

func TestB64JSONRefusesNonProductHost(t *testing.T) {
	var hits atomic.Int32
	cdn := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte("png"))
	}))
	defer cdn.Close()
	wantURLKept(t, postB64Image(context.Background(), t, cdn.URL+"/i.png"))
	if hits.Load() != 0 {
		t.Fatalf("白名单外主机不该被访问：%d", hits.Load())
	}
}

func TestB64JSONDoesNotFollowRedirect(t *testing.T) {
	allowMediaLoopback(t)
	var hits atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte("secret"))
	}))
	defer target.Close()
	cdn := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"/x", http.StatusFound)
	}))
	defer cdn.Close()
	wantURLKept(t, postB64Image(context.Background(), t, cdn.URL+"/i.png"))
	if hits.Load() != 0 {
		t.Fatalf("重定向目标不该被访问：%d", hits.Load())
	}
}

func TestB64JSONCanceledByRequestContext(t *testing.T) {
	allowMediaLoopback(t)
	started, gone, release := make(chan struct{}), make(chan struct{}), make(chan struct{})
	cdn := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		select {
		case <-r.Context().Done():
			close(gone)
		case <-release:
		}
	}))
	defer cdn.Close()
	defer close(release)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { postB64Image(ctx, t, cdn.URL+"/i.png"); close(done) }()
	<-started
	cancel()
	for _, c := range []chan struct{}{gone, done} {
		select {
		case <-c:
		case <-time.After(3 * time.Second):
			t.Fatal("请求 ctx 取消后取图没有中止")
		}
	}
}

func TestB64JSONKeepsURLOverLimit(t *testing.T) {
	allowMediaLoopback(t)
	setMediaLimits(t, 1<<20, 16)
	cases := map[string]http.HandlerFunc{
		"known":   func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(bytes.Repeat([]byte("p"), 64)) },
		"chunked": func(w http.ResponseWriter, r *http.Request) { chunkedBody(w, 2, 32) },
	}
	for name, hd := range cases {
		t.Run(name, func(t *testing.T) {
			buf := captureLog(t)
			cdn := httptest.NewServer(hd)
			defer cdn.Close()
			wantURLKept(t, postB64Image(context.Background(), t, cdn.URL+"/i.png"))
			if !strings.Contains(buf.String(), "上限") {
				t.Fatalf("应记录超限原因：%q", buf.String())
			}
		})
	}
}

func TestMediaFetchBusyProtection(t *testing.T) {
	allowMediaLoopback(t)
	var hits atomic.Int32
	cdn := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte("x"))
	}))
	defer cdn.Close()
	for i := 0; i < cap(mediaFetchSlots); i++ {
		mediaFetchSlots <- struct{}{}
	}
	defer func() {
		for i := 0; i < cap(mediaFetchSlots); i++ {
			<-mediaFetchSlots
		}
	}()
	oldWait := mediaBusyWait
	mediaBusyWait = 10 * time.Millisecond
	t.Cleanup(func() { mediaBusyWait = oldWait })
	if _, err := fetchMedia(context.Background(), cdn.URL+"/x", 1024); !errors.Is(err, errMediaBusy) {
		t.Fatalf("并发已满应返回 errMediaBusy：%v", err)
	}
	if hits.Load() != 0 {
		t.Fatalf("忙碌保护生效前不该访问成品域：%d", hits.Load())
	}
}

type contentRig struct {
	h   *Handler
	f   *videoFake
	cdn *httptest.Server
}

func newContentRig(t *testing.T, cdnHandler http.HandlerFunc) *contentRig {
	t.Helper()
	allowMediaLoopback(t)
	rig := &contentRig{cdn: httptest.NewServer(cdnHandler)}
	t.Cleanup(rig.cdn.Close)
	rig.f = &videoFake{on: func(c videoCall) (int, string) {
		if c.Path == "/v2/videos/tasks" {
			return 200, videoDoneBody(rig.cdn.URL + "/v.mp4?sig=x")
		}
		return 404, videoNotMine
	}}
	rig.h = NewHandler(Config{Pool: probePool(1, ""), Upstream: rig.f.client()})
	rig.h.videoLedger.put(videoTestTaskID, "a01", "cn", "minimax-video-h3")
	rig.h.videoLedger.noteState(videoTestTaskID, videoTaskStateFromSubmit("queued"))
	return rig
}

func videoDoneBody(url string) string {
	return `{"code":0,"msg":"OK","data":{"id":"` + videoTestTaskID + `","status":"completed",` +
		`"created_at":1793801279,"completed_at":1793801403,"data":[{"url":"` + url + `"}],` +
		`"usage":{"output_video_duration":4,"output_video_tokens":200000,"total_tokens":200000,"output_video_coefficient":1,"credit":57.14},"size":"768P"}}`
}

func (r *contentRig) finish() {
	r.h.videoLedger.noteState(videoTestTaskID, upstream.VideoTaskState{
		ID: videoTestTaskID, Status: "completed", URLs: []string{r.cdn.URL + "/v.mp4?sig=x"},
	})
}

func serveBytes(body string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "video/mp4")
		_, _ = io.WriteString(w, body)
	}
}

func getContent(h *Handler, id string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/v1/videos/"+id+"/content", nil))
	return rec
}

func TestVideoContentQueriesOwnerWhenSnapshotStale(t *testing.T) {
	rig := newContentRig(t, serveBytes("MP4DATA"))
	rec := getContent(rig.h, videoTestTaskID)
	if rec.Code != 200 || rec.Body.String() != "MP4DATA" {
		t.Fatalf("code=%d body=%q", rec.Code, rec.Body.String())
	}
	if rec := getContent(rig.h, videoTestTaskID); rec.Code != 200 {
		t.Fatalf("第二次取字节 code=%d", rec.Code)
	}
	if rec := getVideo(t, rig.h, videoTestTaskID); rec.Code != 200 || !strings.Contains(rec.Body.String(), `"credit":57.14`) {
		t.Fatalf("查任务 code=%d body=%s", rec.Code, rec.Body)
	}
	if n := rig.f.count("/v2/videos/tasks"); n != 1 {
		t.Fatalf("应只问一次所属账号：%d", n)
	}
	st, _ := rig.h.cfg.Pool.Status("a01")
	if len(st.ModelCosts) != 1 || st.ModelCosts[0].Samples != 1 {
		t.Fatalf("首次出片应恰好记一次账：%+v", st.ModelCosts)
	}
}

func TestVideoContentNotReadyAndUnknown(t *testing.T) {
	rig := newContentRig(t, serveBytes("MP4DATA"))
	rig.f.on = func(videoCall) (int, string) { return 200, videoTaskRunning }
	if rec := getContent(rig.h, videoTestTaskID); rec.Code != http.StatusConflict {
		t.Fatalf("code=%d body=%s", rec.Code, rec.Body)
	}
	before := len(rig.f.snapshot())
	if rec := getContent(rig.h, "no-such-task"); rec.Code != http.StatusNotFound {
		t.Fatalf("未知 id code=%d", rec.Code)
	}
	if n := len(rig.f.snapshot()); n != before {
		t.Fatalf("未知 id 不该探测上游：%d → %d", before, n)
	}
}

func TestVideoContentOverLimitKnownLengthFailsBeforeHeaders(t *testing.T) {
	setMediaLimits(t, 16, 1<<20)
	rig := newContentRig(t, serveBytes(strings.Repeat("v", 64)))
	rig.finish()
	rec := getContent(rig.h, videoTestTaskID)
	if rec.Code != http.StatusBadGateway || strings.Contains(rec.Body.String(), "vvvv") || rec.Header().Get("Content-Type") == "video/mp4" {
		t.Fatalf("code=%d ct=%q body=%q", rec.Code, rec.Header().Get("Content-Type"), rec.Body.String())
	}
}

func TestVideoContentOverLimitUnknownLengthAborts(t *testing.T) {
	setMediaLimits(t, 16, 1<<20)
	rig := newContentRig(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "video/mp4")
		chunkedBody(w, 2, 32)
	})
	rig.finish()
	srv := httptest.NewServer(rig.h)
	defer srv.Close()
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Get(srv.URL + "/v1/videos/" + videoTestTaskID + "/content")
	if err == nil {
		defer resp.Body.Close()
		if resp.Header.Get("Content-Length") != "" {
			t.Fatalf("长度未知时不发 Content-Length：%q", resp.Header.Get("Content-Length"))
		}
		if _, err = io.ReadAll(resp.Body); err == nil {
			t.Fatal("超限未知长度成品必须以错误收尾")
		}
	}
	if ne, ok := err.(interface{ Timeout() bool }); ok && ne.Timeout() {
		t.Fatalf("应被网关掐断而不是客户端超时：%v", err)
	}
}

func TestVideoContentHeadDoesNotReadBody(t *testing.T) {
	rig := newContentRig(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "video/mp4")
		w.Header().Set("Content-Length", "1048576")
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	})
	rig.finish()
	srv := httptest.NewServer(rig.h)
	defer srv.Close()
	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Head(srv.URL + "/v1/videos/" + videoTestTaskID + "/content")
	if err != nil {
		t.Fatalf("HEAD 应立刻回头部：%v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 || resp.Header.Get("Content-Length") != "1048576" {
		t.Fatalf("HEAD code=%d length=%q", resp.StatusCode, resp.Header.Get("Content-Length"))
	}
}

func TestVideoContentRefusesOffHostAndRedirect(t *testing.T) {
	t.Run("off-host", func(t *testing.T) {
		var hits atomic.Int32
		rig := newContentRig(t, func(w http.ResponseWriter, r *http.Request) { hits.Add(1); _, _ = w.Write([]byte("x")) })
		rig.finish()
		mediaHostSuffixes = []string{".myqcloud.com"}
		if rec := getContent(rig.h, videoTestTaskID); rec.Code != http.StatusBadGateway || hits.Load() != 0 {
			t.Fatalf("code=%d hits=%d", rec.Code, hits.Load())
		}
	})
	t.Run("redirect", func(t *testing.T) {
		var hits atomic.Int32
		target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1); _, _ = w.Write([]byte("secret")) }))
		defer target.Close()
		rig := newContentRig(t, func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, target.URL+"/x", http.StatusFound) })
		rig.finish()
		if rec := getContent(rig.h, videoTestTaskID); rec.Code != http.StatusBadGateway || hits.Load() != 0 || strings.Contains(rec.Body.String(), "secret") {
			t.Fatalf("code=%d hits=%d body=%s", rec.Code, hits.Load(), rec.Body)
		}
	})
}

func TestVideoContentErrorOmitsSignedURL(t *testing.T) {
	rig := newContentRig(t, serveBytes("x"))
	rig.finish()
	rig.cdn.Close()
	rec := getContent(rig.h, videoTestTaskID)
	if rec.Code != http.StatusBadGateway || strings.Contains(rec.Body.String(), "sig=x") {
		t.Fatalf("code=%d body=%s", rec.Code, rec.Body)
	}
}

func TestVideoContentFailedTaskIs409(t *testing.T) {
	rig := newContentRig(t, serveBytes("x"))
	rig.f.on = func(videoCall) (int, string) { return 200, videoTaskFailed }
	rec := getContent(rig.h, videoTestTaskID)
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "失败") {
		t.Fatalf("code=%d body=%s", rec.Code, rec.Body)
	}
}
