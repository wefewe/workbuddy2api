package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestMediaRoutesRequireAPIKey(t *testing.T) {
	h := NewHandler(Config{APIKey: "secret", Pool: imagePool(), Upstream: (&videoFake{}).client()})
	routes := []struct{ method, path string }{
		{"POST", "/v1/images/generations"},
		{"POST", "/v1/images/edits"},
		{"POST", "/v1/videos"},
		{"POST", "/v1/videos/generations"},
		{"POST", "/v1/videos/tasks"},
		{"GET", "/v1/videos/task-1"},
		{"GET", "/v1/videos/task-1/content"},
	}
	for _, rt := range routes {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(rt.method, rt.path, strings.NewReader(`{}`)))
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("%s %s code=%d want 401", rt.method, rt.path, rec.Code)
		}
	}
}

func TestMediaRoutesAuthenticatedReachHandler(t *testing.T) {
	f := &videoFake{}
	h := NewHandler(Config{APIKey: "secret", Pool: imagePool(), Upstream: f.client()})
	for _, rt := range []struct{ method, path, body string }{
		{"POST", "/v1/images/generations", `{}`},
		{"POST", "/v1/images/edits", `{}`},
		{"POST", "/v1/videos", `{}`},
		{"POST", "/v1/videos/generations", `{}`},
		{"POST", "/v1/videos/tasks", `{}`},
	} {
		req := httptest.NewRequest(rt.method, rt.path, strings.NewReader(rt.body))
		req.Header.Set("Authorization", "Bearer secret")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code == http.StatusUnauthorized || rec.Code == http.StatusNotFound {
			t.Fatalf("%s %s 未到达 handler：%d %s", rt.method, rt.path, rec.Code, rec.Body)
		}
	}
}

func TestVideoTasksPostAndGetShareLookup(t *testing.T) {
	f := &videoFake{on: func(videoCall) (int, string) { return 200, videoTaskRunning }}
	h := NewHandler(Config{Pool: probePool(1, ""), Upstream: f.client()})
	h.videoLedger.put("task-post", "a01", "cn", "minimax-video-h3")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("POST", "/v1/videos/tasks", strings.NewReader(`{"task_id":"task-post"}`)))
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"id":"task-post"`) {
		t.Fatalf("POST 查询 code=%d body=%s", rec.Code, rec.Body)
	}
	if rec := getVideo(t, h, "task-post"); rec.Code != 200 {
		t.Fatalf("GET 查询 code=%d body=%s", rec.Code, rec.Body)
	}
}
