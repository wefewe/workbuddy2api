package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

type pollModeFake struct {
	mu   sync.Mutex
	mode string
}

func (p *pollModeFake) set(mode string) {
	p.mu.Lock()
	p.mode = mode
	p.mu.Unlock()
}

func (p *pollModeFake) get() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.mode
}

func newPollModeFake(mode string) (*pollModeFake, *videoFake) {
	m := &pollModeFake{mode: mode}
	f := &videoFake{on: func(c videoCall) (int, string) {
		switch c.Path {
		case "/v2/videos/generations":
			return 200, videoSubmitOK
		case "/v2/videos/tasks":
			switch m.get() {
			case "limit":
				return http.StatusTooManyRequests, `{"code":14003,"msg":"Too many requests. Please retry after a while"}`
			case "done":
				return 200, videoTaskDone
			default:
				return 200, videoTaskRunning
			}
		}
		return 404, `{"code":404,"msg":"unexpected"}`
	}}
	return m, f
}

func submitAsync(t *testing.T, h *Handler) {
	t.Helper()
	rec := postVideo(t, h, `{"prompt":"x","seconds":4,"wait":false}`)
	if rec.Code != 200 {
		t.Fatalf("提交失败 code=%d body=%s", rec.Code, rec.Body)
	}
}

func ageQuery(h *Handler, id string, d time.Duration) {
	h.videoLedger.mu.Lock()
	defer h.videoLedger.mu.Unlock()
	if o, ok := h.videoLedger.m[id]; ok {
		o.LastQueryAt = time.Now().Add(-d)
	}
}

func TestVideoPollSingleFlight(t *testing.T) {
	_, f := newPollModeFake("running")
	inner := f.on
	f.on = func(c videoCall) (int, string) {
		if c.Path == "/v2/videos/tasks" {
			time.Sleep(60 * time.Millisecond)
		}
		return inner(c)
	}
	h := NewHandler(Config{Pool: imagePool(), Upstream: f.client()})
	submitAsync(t, h)
	const n = 4
	var wg sync.WaitGroup
	codes := make([]int, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, httptest.NewRequest("GET", "/v1/videos/"+videoTestTaskID, nil))
			codes[i] = rec.Code
		}(i)
	}
	wg.Wait()
	for i, code := range codes {
		if code != 200 {
			t.Fatalf("并发查询 #%d code=%d", i, code)
		}
	}
	if got := f.count("/v2/videos/tasks"); got != 1 {
		t.Fatalf("并发同一任务只该打一次上游，实际 %d 次", got)
	}
}

func TestVideoPollThrottle(t *testing.T) {
	_, f := newPollModeFake("running")
	h := NewHandler(Config{Pool: imagePool(), Upstream: f.client()})
	submitAsync(t, h)
	if rec := getVideo(t, h, videoTestTaskID); rec.Code != 200 {
		t.Fatalf("首次查询 code=%d body=%s", rec.Code, rec.Body)
	}
	if rec := getVideo(t, h, videoTestTaskID); rec.Code != 200 {
		t.Fatalf("护栏内查询 code=%d body=%s", rec.Code, rec.Body)
	}
	if n := f.count("/v2/videos/tasks"); n != 1 {
		t.Fatalf("最小间隔内第二次查询不该打上游：%d", n)
	}
	ageQuery(h, videoTestTaskID, 2*videoTaskMinPoll)
	if rec := getVideo(t, h, videoTestTaskID); rec.Code != 200 {
		t.Fatalf("过护栏 code=%d body=%s", rec.Code, rec.Body)
	}
	if n := f.count("/v2/videos/tasks"); n != 2 {
		t.Fatalf("过最小间隔应再打一次：%d", n)
	}
}

func TestVideoCompletedServedFromLedger(t *testing.T) {
	_, f := newPollModeFake("done")
	h := NewHandler(Config{Pool: imagePool(), Upstream: f.client()})
	submitAsync(t, h)
	first := getVideo(t, h, videoTestTaskID)
	if first.Code != 200 {
		t.Fatalf("首次查询 code=%d body=%s", first.Code, first.Body)
	}
	var got map[string]any
	_ = json.Unmarshal(first.Body.Bytes(), &got)
	usage, _ := got["usage"].(map[string]any)
	if got["status"] != "completed" || usage["credit"] != 57.14 {
		t.Fatalf("首次回执=%v", got)
	}
	second := getVideo(t, h, videoTestTaskID)
	var got2 map[string]any
	_ = json.Unmarshal(second.Body.Bytes(), &got2)
	usage2, _ := got2["usage"].(map[string]any)
	if second.Code != 200 || usage2["credit"] != 57.14 || got2["size"] != "768P" {
		t.Fatalf("复查回执=%v", got2)
	}
	if n := f.count("/v2/videos/tasks"); n != 1 {
		t.Fatalf("出片后复查不该打上游：%d", n)
	}
	st, _ := h.cfg.Pool.Status("c1")
	if len(st.ModelCosts) != 1 || st.ModelCosts[0].Samples != 1 {
		t.Fatalf("只该记一次账：%+v", st.ModelCosts)
	}
}

func TestVideoRateLimitedServedFromCache(t *testing.T) {
	m, f := newPollModeFake("running")
	h := NewHandler(Config{Pool: imagePool(), Upstream: f.client()})
	submitAsync(t, h)
	if rec := getVideo(t, h, videoTestTaskID); rec.Code != 200 {
		t.Fatalf("先查一次 code=%d body=%s", rec.Code, rec.Body)
	}
	m.set("limit")
	ageQuery(h, videoTestTaskID, 2*videoTaskMinPoll)
	rec := getVideo(t, h, videoTestTaskID)
	if rec.Code != 200 {
		t.Fatalf("限流时应回缓存 200：%d %s", rec.Code, rec.Body)
	}
	var got map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &got)
	if got["status"] != "in_progress" {
		t.Fatalf("缓存状态=%v", got["status"])
	}
	calls := f.count("/v2/videos/tasks")
	if rec := getVideo(t, h, videoTestTaskID); rec.Code != 200 {
		t.Fatalf("冷却窗口内 code=%d body=%s", rec.Code, rec.Body)
	}
	if n := f.count("/v2/videos/tasks"); n != calls {
		t.Fatalf("冷却窗口内不该打上游：%d → %d", calls, n)
	}
}

func TestVideoRateLimitUnknownTask(t *testing.T) {
	_, f := newPollModeFake("limit")
	h := NewHandler(Config{Pool: imagePool(), Upstream: f.client()})
	rec := getVideo(t, h, "1312831544-WandVideo-not-ours")
	if rec.Code != http.StatusTooManyRequests || !strings.Contains(rec.Body.String(), "gateway_hint") {
		t.Fatalf("code=%d body=%s", rec.Code, rec.Body)
	}
}
