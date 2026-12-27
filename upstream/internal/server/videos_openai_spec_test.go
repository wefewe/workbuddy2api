package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"workbuddy2api/internal/upstream"
)

func TestVideoPayloadMatchesOpenAISpec(t *testing.T) {
	cases := []struct {
		state  upstream.VideoTaskState
		status string
	}{
		{upstream.VideoTaskState{Status: "queued"}, "queued"},
		{upstream.VideoTaskState{Status: "running"}, "in_progress"},
		{upstream.VideoTaskState{Status: "succeeded"}, "completed"},
		{upstream.VideoTaskState{Status: "completed"}, "completed"},
		{upstream.VideoTaskState{Status: "failed", ErrorText: "内容审核未通过"}, "failed"},
	}
	for _, c := range cases {
		got := videoTaskPayload("t1", c.state, "cn:minimax-video-h3", &videoTaskStore{})
		if got["status"] != c.status || got["object"] != "video" {
			t.Fatalf("state=%q payload=%v", c.state.Status, got)
		}
		if _, ok := got["progress"].(int); !ok {
			t.Fatalf("progress 必须是数字：%#v", got["progress"])
		}
		if got["remixed_from_video_id"] != nil || got["expires_at"] != nil {
			t.Fatalf("未知字段应给 null：%#v", got)
		}
	}
	done := videoTaskPayload("t2", upstream.VideoTaskState{
		Status: "completed", Duration: 4, Size: "768P", Credit: 57.14, URLs: []string{"https://cos.example/v.mp4"},
	}, "cn:minimax-video-h3", &videoTaskStore{})
	if done["seconds"] != "4" || done["progress"] != 100 || done["error"] != nil {
		t.Fatalf("done=%v", done)
	}
	failed := videoTaskPayload("t3", upstream.VideoTaskState{Status: "failed", ErrorText: "boom"}, "", &videoTaskStore{})
	e, ok := failed["error"].(map[string]any)
	if !ok || e["message"] != "boom" {
		t.Fatalf("failed error=%#v", failed["error"])
	}
}

func TestVideoOpenAIPathAcceptsSpecBody(t *testing.T) {
	fastVideoPoll(t)
	f := &videoFake{on: func(c videoCall) (int, string) {
		switch c.Path {
		case "/v2/videos/generations":
			return 200, `{"code":0,"data":{"id":"task-1","status":"queued"}}`
		case "/v2/videos/tasks":
			return 200, `{"code":0,"data":{"id":"task-1","status":"completed","video_url":"https://cos.example/v.mp4","usage":{"credit":57.14}}}`
		}
		return 404, videoNotMine
	}}
	h := NewHandler(Config{Pool: probePool(2, ""), Upstream: f.client()})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("POST", "/v1/videos", strings.NewReader(
		`{"model":"cn:minimax-video-h3","prompt":"一只猫","seconds":"4","size":"1280x720",`+
			`"input_reference":{"image_url":"https://img.example/a.png"},"wait":true}`)))
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"status":"completed"`) {
		t.Fatalf("code=%d body=%s", rec.Code, rec.Body)
	}
	var sent map[string]any
	for _, c := range f.snapshot() {
		if c.Path == "/v2/videos/generations" {
			_ = json.Unmarshal([]byte(c.Body), &sent)
		}
	}
	if sent["seconds"] != float64(4) || sent["image_url"] != "https://img.example/a.png" {
		t.Fatalf("OpenAI 字段转换错：%v", sent)
	}
	if _, bad := sent["size"]; bad {
		t.Fatalf("size 不该下发：%v", sent)
	}
	ep, _ := sent["extra_parameters"].(map[string]any)
	if ep["aspect_ratio"] != "16:9" {
		t.Fatalf("extra_parameters=%v", sent["extra_parameters"])
	}
}

func TestVideoContentEndpoint(t *testing.T) {
	mp4 := []byte("\x00\x00\x00\x18ftypmp42fake-bytes")
	allowMediaLoopback(t)
	cdn := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "video/mp4")
		_, _ = w.Write(mp4)
	}))
	defer cdn.Close()
	h := NewHandler(Config{Pool: probePool(1, ""), Upstream: (&videoFake{on: func(videoCall) (int, string) { return 200, videoTaskRunning }}).client()})
	h.videoLedger.put("done-1", "a01", "cn", "minimax-video-h3")
	h.videoLedger.noteState("done-1", upstream.VideoTaskState{Status: "completed", URLs: []string{cdn.URL + "/v.mp4"}})
	h.videoLedger.put("run-1", "a01", "cn", "minimax-video-h3")
	h.videoLedger.noteState("run-1", upstream.VideoTaskState{Status: "running"})

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/v1/videos/done-1/content", nil))
	if rec.Code != 200 || rec.Body.String() != string(mp4) || rec.Header().Get("Content-Type") != "video/mp4" {
		t.Fatalf("code=%d ct=%q body=%q", rec.Code, rec.Header().Get("Content-Type"), rec.Body.String())
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/v1/videos/run-1/content", nil))
	if rec.Code != http.StatusConflict {
		t.Fatalf("没出片 code=%d body=%s", rec.Code, rec.Body)
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/v1/videos/ghost/content", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("未知任务 code=%d body=%s", rec.Code, rec.Body)
	}
}

func TestVideoTaskPathUnaffectedByContent(t *testing.T) {
	f := &videoFake{on: func(videoCall) (int, string) {
		return 200, `{"code":0,"data":{"id":"task-9","status":"running"}}`
	}}
	h := NewHandler(Config{Pool: probePool(1, ""), Upstream: f.client()})
	h.videoLedger.put("task-9", "a01", "cn", "minimax-video-h3")
	rec := getVideo(t, h, "task-9")
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"id":"task-9"`) {
		t.Fatalf("code=%d body=%s", rec.Code, rec.Body)
	}
}
