package server

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"workbuddy2api/internal/upstream"
)

func TestVideoSyncWaitStopsWhenClientGone(t *testing.T) {
	fastVideoPoll(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	f := &videoFake{on: func(c videoCall) (int, string) {
		switch c.Path {
		case "/v2/videos/generations":
			return 200, videoSubmitOK
		case "/v2/videos/tasks":
			cancel()
			return 200, videoTaskRunning
		}
		return 404, `{"code":404,"msg":"unexpected"}`
	}}
	h := NewHandler(Config{Pool: imagePool(), Upstream: f.client()})
	req := httptest.NewRequest("POST", "/v1/videos/generations",
		strings.NewReader(`{"prompt":"x","seconds":4,"wait":true,"timeout_seconds":60}`)).WithContext(ctx)
	done := make(chan struct{})
	go func() {
		h.ServeHTTP(httptest.NewRecorder(), req)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("客户端断开后同步等待没有停下")
	}
	polls := f.count("/v2/videos/tasks")
	time.Sleep(50 * time.Millisecond)
	if got := f.count("/v2/videos/tasks"); got != polls {
		t.Fatalf("handler 返回后仍在轮询：%d → %d", polls, got)
	}
	if _, ok := h.videoLedger.get(videoTestTaskID); !ok {
		t.Fatal("任务已提交，应留在台账里")
	}
}

func TestVideoSyncWaitCancelsInFlightQuery(t *testing.T) {
	fastVideoPoll(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	started := make(chan struct{})
	up := &upstream.Client{
		HTTP: &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if r.URL.Path == "/v2/videos/generations" {
				return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": []string{"application/json"}},
					Body: io.NopCloser(strings.NewReader(videoSubmitOK))}, nil
			}
			close(started)
			<-r.Context().Done()
			return nil, r.Context().Err()
		})},
		ChatBaseCN: "https://cn.example", BillingBaseCN: "https://cn.example",
	}
	h := NewHandler(Config{Pool: probePool(1, ""), Upstream: up})
	req := httptest.NewRequest("POST", "/v1/videos/generations",
		strings.NewReader(`{"prompt":"x","seconds":4,"wait":true,"timeout_seconds":60}`)).WithContext(ctx)
	done := make(chan struct{})
	go func() { h.ServeHTTP(httptest.NewRecorder(), req); close(done) }()
	<-started
	cancel()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("客户端取消后，在途上游查询没有随 context 终止")
	}
	if _, ok := h.videoLedger.get(videoTestTaskID); !ok {
		t.Fatal("任务已提交，应留在台账里")
	}
}
