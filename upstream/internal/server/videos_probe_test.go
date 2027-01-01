package server

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"workbuddy2api/internal/auth"
	"workbuddy2api/internal/pool"
)

const videoNotMine = `{"code":404,"msg":"task not found"}`

func probePool(n int, globalUID string) *pool.Pool {
	var auths []*auth.Auth
	for i := 1; i <= n; i++ {
		a := &auth.Auth{UID: fmt.Sprintf("a%02d", i), AccessToken: "at", ExpiresAt: 9999999999, Domain: "www.codebuddy.cn"}
		if a.UID == globalUID {
			a.Domain = "www.workbuddy.ai"
		}
		auths = append(auths, a)
	}
	return testPoolWith(auths...)
}

func expireQuietPeriod(h *Handler, id string) {
	h.videoProbe.mu.Lock()
	if h.videoProbe.miss[id] != nil {
		h.videoProbe.miss[id].retryAt = time.Now().Add(-time.Second)
	}
	h.videoProbe.mu.Unlock()
}

func TestVideoProbeBoundedPerRequest(t *testing.T) {
	f := &videoFake{on: func(videoCall) (int, string) { return 404, videoNotMine }}
	h := NewHandler(Config{Pool: probePool(12, ""), Upstream: f.client()})
	for i := 0; i < 3; i++ {
		rec := getVideo(t, h, "ghost")
		if rec.Code != 404 {
			t.Fatalf("code=%d body=%s", rec.Code, rec.Body)
		}
		if i > 0 && !strings.Contains(rec.Body.String(), "近期刚探测过") {
			t.Fatalf("静默期提示缺失：%s", rec.Body)
		}
	}
	if n := f.count("/v2/videos/tasks"); n != videoProbeMax {
		t.Fatalf("3 次查询共打上游 %d 次，want %d", n, videoProbeMax)
	}
}

func TestVideoProbeCursorAdvancesAndAdopts(t *testing.T) {
	f := &videoFake{on: func(c videoCall) (int, string) {
		if c.Host == "global.example" {
			return 200, videoTaskDone
		}
		return 404, videoNotMine
	}}
	h := NewHandler(Config{Pool: probePool(12, "a08"), Upstream: f.client()})
	if rec := getVideo(t, h, videoTestTaskID); rec.Code != 404 {
		t.Fatalf("首次应 404：%d %s", rec.Code, rec.Body)
	}
	expireQuietPeriod(h, videoTestTaskID)
	if rec := getVideo(t, h, videoTestTaskID); rec.Code != 200 {
		t.Fatalf("游标重试应命中 a08：%d %s", rec.Code, rec.Body)
	}
	o, ok := h.videoLedger.get(videoTestTaskID)
	if !ok || o.UID != "a08" || o.Realm != "global" || !o.Charged {
		t.Fatalf("收养状态=%+v ok=%v", o, ok)
	}
	before := f.count("/v2/videos/tasks")
	getVideo(t, h, videoTestTaskID)
	if n := f.count("/v2/videos/tasks"); n != before {
		t.Fatalf("收养终态后不该再探测：%d → %d", before, n)
	}
}

func TestVideoProbeAdoptsRunningTaskUncharged(t *testing.T) {
	f := &videoFake{on: func(videoCall) (int, string) { return 200, videoTaskRunning }}
	h := NewHandler(Config{Pool: probePool(3, ""), Upstream: f.client()})
	if rec := getVideo(t, h, videoTestTaskID); rec.Code != 200 {
		t.Fatalf("code=%d body=%s", rec.Code, rec.Body)
	}
	o, ok := h.videoLedger.get(videoTestTaskID)
	if !ok || o.UID != "a01" || o.Realm != "cn" || o.Charged {
		t.Fatalf("收养状态=%+v ok=%v", o, ok)
	}
}

func TestVideoProbeGlobalBudget(t *testing.T) {
	f := &videoFake{on: func(videoCall) (int, string) { return 404, videoNotMine }}
	h := NewHandler(Config{Pool: probePool(12, ""), Upstream: f.client()})
	skipped := 0
	for i := 0; i < 50; i++ {
		rec := getVideo(t, h, fmt.Sprintf("ghost-%d", i))
		if rec.Code != 404 {
			t.Fatalf("code=%d", rec.Code)
		}
		if strings.Contains(rec.Body.String(), "额度已用尽") {
			skipped++
		}
	}
	if n := f.count("/v2/videos/tasks"); n != videoProbeBudget {
		t.Fatalf("探测 %d 次 want %d", n, videoProbeBudget)
	}
	if skipped == 0 {
		t.Fatal("额度用尽后应带提示")
	}
}

func TestVideoProbe429PausesWithoutCoolingAccounts(t *testing.T) {
	_, f := newPollModeFake("limit")
	p := probePool(12, "")
	h := NewHandler(Config{Pool: p, Upstream: f.client()})
	avail := len(p.AvailableUIDsForRealm("cn"))
	if rec := getVideo(t, h, "ghost-429"); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("code=%d body=%s", rec.Code, rec.Body)
	}
	if n := f.count("/v2/videos/tasks"); n != 1 {
		t.Fatalf("遇限流应立即停手：%d", n)
	}
	if n := len(p.AvailableUIDsForRealm("cn")); n != avail {
		t.Fatalf("探测 429 不该冷却账号：%d → %d", avail, n)
	}
	getVideo(t, h, "ghost-other")
	if n := f.count("/v2/videos/tasks"); n != 1 {
		t.Fatalf("暂停期内仍在探测：%d", n)
	}
}

func TestVideoKnownTaskOwnerGoneDoesNotProbe(t *testing.T) {
	f := &videoFake{on: func(videoCall) (int, string) { return 200, videoTaskRunning }}
	h := NewHandler(Config{Pool: probePool(3, ""), Upstream: f.client()})
	h.videoLedger.put("orphan", "removed-uid", "cn", "minimax-video-h3")
	if rec := getVideo(t, h, "orphan"); rec.Code != 404 {
		t.Fatalf("code=%d body=%s", rec.Code, rec.Body)
	}
	if n := f.count("/v2/videos/tasks"); n != 0 {
		t.Fatalf("所属账号不在池里时不该探测：%d", n)
	}
}

func TestVideoAdoptedCompletedTaskNotChargedAgain(t *testing.T) {
	f := &videoFake{on: func(videoCall) (int, string) { return 200, videoTaskDone }}
	p := probePool(2, "")
	h := NewHandler(Config{Pool: p, Upstream: f.client()})
	if rec := getVideo(t, h, videoTestTaskID); rec.Code != 200 {
		t.Fatalf("code=%d body=%s", rec.Code, rec.Body)
	}
	if st, _ := p.Status("a01"); len(st.ModelCosts) != 0 {
		t.Fatalf("重启后收养已完成任务不应重复记账：%+v", st.ModelCosts)
	}
}

func TestVideoAdoptedRunningTaskChargedOnce(t *testing.T) {
	polls := 0
	f := &videoFake{on: func(c videoCall) (int, string) {
		if c.Path != "/v2/videos/tasks" {
			return 404, videoNotMine
		}
		polls++
		if polls == 1 {
			return 200, videoTaskRunning
		}
		return 200, videoTaskDone
	}}
	p := probePool(2, "")
	h := NewHandler(Config{Pool: p, Upstream: f.client()})
	getVideo(t, h, videoTestTaskID)
	ageQuery(h, videoTestTaskID, 2*videoTaskMinPoll)
	if rec := getVideo(t, h, videoTestTaskID); rec.Code != 200 {
		t.Fatalf("code=%d body=%s", rec.Code, rec.Body)
	}
	st, _ := p.Status("a01")
	if len(st.ModelCosts) != 1 || st.ModelCosts[0].Samples != 1 {
		t.Fatalf("收养的运行中任务应只记一次：%+v", st.ModelCosts)
	}
}

func TestVideoPollFailureDoesNotCoolAccount(t *testing.T) {
	f := &videoFake{on: func(videoCall) (int, string) { return 500, `{"code":500,"msg":"boom"}` }}
	p := probePool(2, "")
	h := NewHandler(Config{Pool: p, Upstream: f.client()})
	getVideo(t, h, "ghost-500")
	for _, uid := range []string{"a01", "a02"} {
		st, _ := p.Status(uid)
		if st.Cooling || st.Disabled || st.ErrTotal != 0 {
			t.Fatalf("探测失败不该罚号 %s：%+v", uid, st)
		}
	}
}
