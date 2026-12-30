package upstream

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"workbuddy2api/internal/auth"
)

func TestMediaClientPathsAndBodies(t *testing.T) {
	type seen struct{ path, body string }
	var calls []seen
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		calls = append(calls, seen{r.URL.Path, string(raw)})
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case imagesPath:
			_, _ = w.Write([]byte(`{"code":0,"data":{"created":1,"data":[{"url":"https://cos.example/i.png"}],"usage":{"credit":5.71}}}`))
		case editsPath:
			_, _ = w.Write([]byte(`{"code":0,"data":{"created":1,"data":[{"url":"https://cos.example/e.png"}],"usage":{"credit":5.71}}}`))
		case videoGenerationsPath:
			_, _ = w.Write([]byte(`{"code":0,"data":{"id":"task-1","status":"queued"}}`))
		case videoTasksPath:
			_, _ = w.Write([]byte(`{"code":0,"data":{"id":"task-1","status":"completed","data":[{"url":"https://cos.example/v.mp4"}],"usage":{"credit":57.14}}}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	c := New()
	c.HTTP = srv.Client()
	c.ChatBaseCN, c.BillingBaseCN = srv.URL, srv.URL
	a := &auth.Auth{UID: "u1", AccessToken: "at", ExpiresAt: 9999999999, Domain: "www.codebuddy.cn"}

	if raw, err := c.ImageGenerations(a, map[string]any{"model": "hunyuan-image-alpha", "prompt": "cat"}); err != nil || !json.Valid(raw) {
		t.Fatalf("ImageGenerations raw=%s err=%v", raw, err)
	}
	if raw, err := c.ImageEdits(a, map[string]any{"model": "hunyuan-image-alpha-edit", "image": []string{"data:image/png;base64,AA"}}); err != nil || !json.Valid(raw) {
		t.Fatalf("ImageEdits raw=%s err=%v", raw, err)
	}
	if raw, err := c.VideoGenerations(a, map[string]any{"model": "minimax-video-h3", "seconds": 4}); err != nil {
		t.Fatalf("VideoGenerations err=%v", err)
	} else if id, _ := ParseVideoSubmit(raw); id != "task-1" {
		t.Fatalf("submit id=%q raw=%s", id, raw)
	}
	if raw, err := c.VideoTask(a, "task-1"); err != nil {
		t.Fatalf("VideoTask err=%v", err)
	} else if st := ParseVideoTask(raw); !st.Succeeded() || st.Credit != 57.14 {
		t.Fatalf("task state=%+v", st)
	}
	want := []string{imagesPath, editsPath, videoGenerationsPath, videoTasksPath}
	if len(calls) != len(want) {
		t.Fatalf("calls=%+v", calls)
	}
	for i, path := range want {
		if calls[i].path != path || !json.Valid([]byte(calls[i].body)) {
			t.Fatalf("call[%d]=%+v want path=%s JSON body", i, calls[i], path)
		}
	}
	var taskBody map[string]any
	_ = json.Unmarshal([]byte(calls[3].body), &taskBody)
	if taskBody["task_id"] != "task-1" {
		t.Fatalf("task query body=%v", taskBody)
	}
}
