package scheduler

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"workbuddy2api/internal/auth"
	"workbuddy2api/internal/pool"
	"workbuddy2api/internal/upstream"
)

func progressAccount(uid string) *auth.Auth {
	return &auth.Auth{UID: uid, AccessToken: "access-fixture-" + uid, RefreshToken: "refresh-fixture-" + uid,
		ExpiresAt: 9999999999, FilePath: "workbuddy-" + uid + ".json"}
}

// 模拟独立进程。复用 Client 会保留签到缓存，掩盖重复派发。
func freshClient(up *upstream.Client) *upstream.Client {
	return &upstream.Client{HTTP: up.HTTP, ChatBaseCN: up.ChatBaseCN, BillingBaseCN: up.BillingBaseCN}
}

func progressScheduler(t *testing.T) (*Scheduler, *fakeUpstream, time.Time) {
	t.Helper()
	f := &fakeUpstream{resourceRemain: 321}
	srv := f.server()
	t.Cleanup(srv.Close)
	cfg := jitterScheduler(60).cfg
	cfg.Pool = pool.New("")
	for _, uid := range []string{"first-account", "second-account"} {
		cfg.Pool.Add(progressAccount(uid))
	}
	cfg.Upstream = &upstream.Client{HTTP: srv.Client(), ChatBaseCN: srv.URL, BillingBaseCN: srv.URL}
	cfg.StateFile = filepath.Join(t.TempDir(), "data", "custom-state.json")
	cfg.AccountDelayMinSeconds, cfg.AccountDelayMaxSeconds = 30, 30
	s := New(cfg)
	planned, _ := s.nextWake(time.Date(2026, 10, 14, 0, 0, 0, 0, cstZone))
	oldNow, oldGrace := nowFunc, wakeupGraceDelay
	t.Cleanup(func() { nowFunc, wakeupGraceDelay = oldNow, oldGrace })
	nowFunc = func() time.Time { return planned }
	wakeupGraceDelay = 0
	return s, f, planned
}

func readProgress(t *testing.T, path string) *scheduleProgress {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, plain := range []string{"access-fixture", "refresh-fixture", "first-account", "second-account", "workbuddy-", "synthetic-deployment"} {
		if strings.Contains(string(raw), plain) {
			t.Fatalf("progress disclosed %s", plain)
		}
	}
	p := &scheduleProgress{path: path}
	if err = json.Unmarshal(raw, p); err != nil {
		t.Fatal(err)
	}
	return p
}

// 用墙钟驱动真实 Run；只有第二个账号已进入等待且截止时刻已经落盘才模拟关机。
func stopDuringAccountGap(t *testing.T, s *Scheduler, planned time.Time, k taskKind) time.Time {
	t.Helper()
	path := s.cfg.StateFile + ".schedule.json"
	ctx, stop := context.WithTimeout(context.Background(), 3*time.Second)
	defer stop()
	initial := true
	nowFunc = func() time.Time {
		if initial {
			initial = false
			return planned.Add(-time.Second)
		}
		if raw, err := os.ReadFile(path); err == nil {
			var state scheduleProgress
			if json.Unmarshal(raw, &state) == nil && !state.Tasks[k].NotBefore.IsZero() {
				stop()
			}
		}
		return planned
	}
	s.Run(ctx)
	if ctx.Err() != context.Canceled {
		t.Fatal("did not reach the second account's wait")
	}
	entry := readProgress(t, path).Tasks[k]
	delay := 30 * time.Second
	if k == taskKeepalive {
		delay += 2 * time.Second
	}
	if len(entry.Pending) != 1 || !entry.NotBefore.Equal(planned.Add(delay)) {
		t.Fatalf("wrong pending count or deadline: %d, %s", len(entry.Pending), entry.NotBefore)
	}
	return entry.NotBefore
}

func TestScheduleProgressSurvivesEditsAndRepeatedRestart(t *testing.T) {
	s, f, planned := progressScheduler(t)
	deadline := stopDuringAccountGap(t, s, planned, taskCheckin)
	if n := f.checkinCalls.Load(); n != 1 {
		t.Fatalf("calls before restart=%d", n)
	}
	cfg := s.cfg
	cfg.Upstream = freshClient(cfg.Upstream)
	cfg.CheckinHours = []int{12}
	cfg.RandomDelayMinutes = 0
	cfg.AccountDelayMinSeconds, cfg.AccountDelayMaxSeconds = 0, 0
	cfg.Pool = pool.New("")
	for _, uid := range []string{"first-account", "second-account", "third-account"} {
		cfg.Pool.Add(progressAccount(uid))
	}
	nowFunc = func() time.Time { return deadline.Add(-time.Second) }
	ctx, stop := context.WithTimeout(context.Background(), 20*time.Millisecond)
	New(cfg).Run(ctx)
	stop()
	saved := readProgress(t, cfg.StateFile+".schedule.json").Tasks[taskCheckin]
	if f.checkinCalls.Load() != 1 || !saved.NotBefore.Equal(deadline) {
		t.Fatal("restart discarded or redrew the old delay")
	}
	nowFunc = func() time.Time { return deadline }
	cfg.Upstream = freshClient(cfg.Upstream)
	ctx, stop = context.WithTimeout(context.Background(), 150*time.Millisecond)
	New(cfg).Run(ctx)
	stop()
	if n := f.checkinCalls.Load(); n != 2 {
		t.Fatalf("calls after restart=%d", n)
	}
	for uid, want := range map[string]int64{"first-account": 0, "second-account": 321, "third-account": 0} {
		if st, _ := cfg.Pool.Status(uid); st.Credits != want {
			t.Fatalf("wrong resumed account: %s credits=%d", uid, st.Credits)
		}
	}
	cfg.Upstream = freshClient(cfg.Upstream)
	again := New(cfg)
	p := again.resumeScheduled(context.Background(), deadline)
	// 同小时重新抽到更晚时间，或多次重启，不能重发。另一个配置小时不受影响。
	again.runSlot(context.Background(), p, planned.Add(time.Minute), []taskKind{taskCheckin})
	if f.checkinCalls.Load() != 2 {
		t.Fatal("same slot replayed")
	}
	again.runSlot(context.Background(), p, planned.Add(3*time.Hour), []taskKind{taskCheckin})
	if f.checkinCalls.Load() != 5 {
		t.Fatal("independent later slot was lost")
	}
}

func TestScheduleProgressDoesNotReviveDisabledChangedOrExpiredWork(t *testing.T) {
	for _, reason := range []string{"task", "account", "session", "owner", "skip", "removed", "expired"} {
		t.Run(reason, func(t *testing.T) {
			s, f, planned := progressScheduler(t)
			now := stopDuringAccountGap(t, s, planned, taskCheckin)
			cfg := s.cfg
			cfg.Upstream = freshClient(cfg.Upstream)
			a := progressAccount("second-account")
			switch reason {
			case "task":
				cfg.CheckinDisabled = true
			case "account":
				cfg.Pool.Disable(a.UID, "stopped")
			case "session":
				a.AccessToken = "replacement"
				cfg.Pool.Add(a)
			case "owner":
				a.EnterpriseID = "other"
				cfg.Pool.Add(a)
			case "skip":
				a.SkipTasks = true
				cfg.Pool.Add(a)
			case "removed":
				cfg.Pool = pool.New("")
			case "expired":
				now = now.AddDate(0, 0, 1)
			}
			nowFunc = func() time.Time { return now }
			p := New(cfg).resumeScheduled(context.Background(), now)
			if f.checkinCalls.Load() != 1 || len(p.Tasks[taskCheckin].Pending) != 0 {
				t.Fatal("invalid pending task was not discarded")
			}
			// 恢复原计划、账号和登录信息后亦不能再触发被取消的旧批次。
			s.resumeScheduled(context.Background(), now)
			if f.checkinCalls.Load() != 1 {
				t.Fatal("discarded account revived")
			}
		})
	}
}

func TestScheduleProgressScriptResumeAndBulk(t *testing.T) {
	for _, k := range []taskKind{taskSchool, taskCat} {
		s, _, _ := progressScheduler(t)
		f := installFakeExec(t)
		s.cfg.CheckinDisabled = true
		s.cfg.SchoolDisabled = k != taskSchool
		s.cfg.CatDisabled = k != taskCat
		planned, _ := s.nextWake(time.Date(2026, 10, 14, 0, 0, 0, 0, cstZone))
		deadline := stopDuringAccountGap(t, s, planned, k)
		if f.runN != 1 || f.lastArgs[1] != "workbuddy-first-account.json" || strings.Contains(strings.Join(f.lastArgs, " "), "--account-delay") {
			t.Fatalf("unexpected initial script: %d %v", f.runN, f.lastArgs)
		}
		s.cfg.AccountDelayMinSeconds, s.cfg.AccountDelayMaxSeconds = 0, 0
		nowFunc = func() time.Time { return deadline }
		resumed := New(s.cfg)
		p := resumed.resumeScheduled(context.Background(), deadline)
		if f.runN != 2 || f.lastArgs[1] != "workbuddy-second-account.json" {
			t.Fatalf("wrong resumed script: %d %v", f.runN, f.lastArgs)
		}
		resumed.runSlot(context.Background(), p, planned.Add(time.Hour), []taskKind{k})
		if f.runN != 3 || f.lastArgs[1] != "workbuddy-first-account.json" || f.lastArgs[2] != "workbuddy-second-account.json" {
			t.Fatalf("no spacing should retain one bulk invocation: %d %v", f.runN, f.lastArgs)
		}
	}
}

func TestScheduleProgressRemainingGoTasks(t *testing.T) {
	for _, k := range []taskKind{taskActivity, taskTravel, taskKeepalive} {
		s, server, _ := progressScheduler(t)
		s.cfg.CheckinDisabled = true
		var calls *atomic.Int32
		switch k {
		case taskActivity:
			fastActivity(t)
			s.cfg.ActivityDisabled = false
			stub := &reportStub{}
			srv := httptest.NewServer(stub.handler())
			t.Cleanup(srv.Close)
			s.cfg.Upstream = &upstream.Client{HTTP: srv.Client(), ChatBaseCN: srv.URL, BillingBaseCN: srv.URL}
			calls = &stub.calls
		case taskTravel:
			fastTravel(t)
			s.cfg.TravelDisabled = false
			stub := &travelStub{buddy: "null"}
			srv := stub.server()
			t.Cleanup(srv.Close)
			s.cfg.Upstream = &upstream.Client{HTTP: srv.Client(), ChatBaseCN: srv.URL, BillingBaseCN: srv.URL}
			calls = &stub.infoCalls
		case taskKeepalive:
			s.cfg.KeepaliveDisabled = false
			for _, uid := range []string{"first-account", "second-account"} {
				a := progressAccount(uid)
				a.ExpiresAt, a.FilePath, a.SkipTasks = 1, "", true
				s.cfg.Pool.Add(a)
			}
			calls = &server.refreshCalls
		}
		planned, _ := s.nextWake(time.Date(2026, 10, 14, 0, 0, 0, 0, cstZone))
		deadline := stopDuringAccountGap(t, s, planned, k)
		if calls.Load() != 1 {
			t.Fatalf("task %d started %d accounts before restart", k, calls.Load())
		}
		nowFunc = func() time.Time { return deadline }
		s.cfg.Upstream = freshClient(s.cfg.Upstream)
		New(s.cfg).resumeScheduled(context.Background(), deadline)
		New(s.cfg).resumeScheduled(context.Background(), deadline)
		if calls.Load() != 2 {
			t.Fatalf("task %d started %d accounts after restart", k, calls.Load())
		}
	}
}

func TestScheduleProgressCoincidentTasksAndCancelledQueue(t *testing.T) {
	s, f, planned := progressScheduler(t)
	fake := installFakeExec(t)
	s.cfg.SchoolDisabled = false
	s.cfg.RandomDelayMinutes = 0
	s.cfg.SchoolHours = s.cfg.CheckinHours
	planned = time.Date(planned.Year(), planned.Month(), planned.Day(), 9, 0, 0, 0, cstZone)
	deadline := stopDuringAccountGap(t, s, planned, taskCheckin)
	if fake.runN != 0 {
		t.Fatal("later staggered task ran before restart")
	}
	state := readProgress(t, s.cfg.StateFile+".schedule.json")
	if len(state.Tasks[taskSchool].Pending) != 2 {
		t.Fatal("not-yet-started task missing from same slot")
	}
	s.cfg.SchoolDisabled = true
	nowFunc = func() time.Time { return deadline }
	New(s.cfg).resumeScheduled(context.Background(), deadline)
	if f.checkinCalls.Load() != 2 || fake.runN != 0 {
		t.Fatal("disabled waiting task ran or active task dropped")
	}
	// 无间隔时，同槽位不同任务仍可并行写同一个进度文件。
	s.cfg.AccountDelayMinSeconds, s.cfg.AccountDelayMaxSeconds = 0, 0
	s.cfg.SchoolDisabled = false
	p := s.resumeScheduled(context.Background(), deadline)
	s.runSlot(context.Background(), p, planned.Add(time.Hour), []taskKind{taskCheckin, taskSchool})
	saved := readProgress(t, p.path)
	if fake.runN != 1 || len(saved.Tasks[taskSchool].Pending) != 0 || len(saved.Tasks[taskCheckin].Pending) != 0 {
		t.Fatal("concurrent updates lost or repeated")
	}
}

func TestScheduleProgressStorageErrorDoesNotReplay(t *testing.T) {
	s, f, planned := progressScheduler(t)
	p := s.resumeScheduled(context.Background(), planned)
	original := p.path
	p.Tasks[taskCheckin] = scheduledTask{Planned: planned, Pending: map[string]bool{pendingID(s.cfg.Pool.AuthByUID("first-account")): true}}
	if !p.persist() {
		t.Fatal("cannot prepare progress fixture")
	}
	// 已有待执行记录，写入失败不能发出请求，否则重启会把该账号再做一次。
	p.path = filepath.Join(original, "not-a-directory")
	s.dispatch(context.WithValue(context.Background(), progressKey{}, p), taskCheckin)
	if !p.failed || f.checkinCalls.Load() != 0 {
		t.Fatal("account was sent despite failed progress write")
	}
	restored := New(s.cfg)
	restored.resumeScheduled(context.Background(), planned)
	if f.checkinCalls.Load() != 1 {
		t.Fatal("old intact progress lost")
	}
	if err := os.WriteFile(original, []byte("{broken"), 0600); err != nil {
		t.Fatal(err)
	}
	invalid := restored.resumeScheduled(context.Background(), planned)
	restored.runSlot(context.Background(), invalid, planned.Add(time.Hour), []taskKind{taskCheckin})
	if raw, err := os.ReadFile(original); err != nil || string(raw) != "{broken" || !invalid.failed {
		t.Fatal("unreadable progress overwritten")
	}
	s.cfg.StateFile = ""
	if s.resumeScheduled(context.Background(), planned) != nil {
		t.Fatal("memory-only scheduler should not create files")
	}
}

func TestScheduleProgressWaitsForFirstDirectorySnapshot(t *testing.T) {
	s, f, planned := progressScheduler(t)
	now := stopDuringAccountGap(t, s, planned, taskCheckin)
	nowFunc = func() time.Time { return now }
	root := t.TempDir()
	dir := filepath.Join(root, "auths")
	loaded, stop, err := pool.NewWatched(s.cfg.StateFile, dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer loaded.Close()
	defer stop()
	s.cfg.Pool = loaded
	s.cfg.AuthDir = dir
	s.cfg.Upstream = freshClient(s.cfg.Upstream)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	New(s.cfg).Run(ctx)
	cancel()
	if n := len(readProgress(t, s.cfg.StateFile+".schedule.json").Tasks[taskCheckin].Pending); n != 1 || f.checkinCalls.Load() != 1 {
		t.Fatalf("missing directory lost or executed %d pending accounts", n)
	}
	stage := filepath.Join(root, "staging")
	if err := os.Mkdir(stage, 0700); err != nil {
		t.Fatal(err)
	}
	for _, uid := range []string{"first-account", "second-account", "third-account"} {
		a := progressAccount(uid)
		a.FilePath = filepath.Join(stage, a.FilePath)
		if err := a.SaveAtomic(); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Rename(stage, dir); err != nil {
		t.Fatal(err)
	}
	ctx, cancel = context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	progress := New(s.cfg).resumeScheduled(ctx, now)
	if progress == nil || f.checkinCalls.Load() != 2 || len(progress.Tasks[taskCheckin].Pending) != 0 {
		t.Fatal("late mount did not resume exactly the remaining account")
	}
}

func TestScheduleProgressSiblingAfterLocalRefresh(t *testing.T) {
	stub := &travelStub{buddy: "null"}
	srv := billingAndGrowthServer(stub)
	defer srv.Close()
	s, p := newTravelScheduler(t, srv, "synthetic")
	a := p.AuthByUID("synthetic")
	a.ExpiresAt = 1
	s.cfg.Upstream.OnRefreshSuccess = p.NoteRefreshSuccessFor
	s.cfg.AccountDelayMinSeconds, s.cfg.AccountDelayMaxSeconds = 1, 1
	s.cfg.StateFile = filepath.Join(t.TempDir(), "state.json")
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	now := time.Now()
	progress := s.resumeScheduled(ctx, now)
	s.runSlot(ctx, progress, now, []taskKind{taskCheckin, taskTravel})
	if a.RefreshSnapshot().AccessToken != "new" || stub.infoCalls.Load() != 1 {
		t.Fatalf("successful local refresh lost a sibling task: travel=%d", stub.infoCalls.Load())
	}
}

func TestScheduleProgressNeverResumesAcrossMidnight(t *testing.T) {
	s, f, _ := progressScheduler(t)
	now := time.Date(2026, 10, 14, 23, 59, 59, 0, cstZone)
	p := s.resumeScheduled(context.Background(), now)
	id := pendingID(s.cfg.Pool.AuthByUID("second-account"))
	p.Tasks[taskCheckin] = scheduledTask{Planned: now.Add(-time.Minute), Pending: map[string]bool{id: true},
		Started: true, NotBefore: now.Add(10 * time.Second)}
	s.cfg.CatDisabled = false
	p.Tasks[taskCat] = scheduledTask{Planned: now.Add(-time.Minute), Pending: map[string]bool{id: true}}
	if !p.persist() {
		t.Fatal("cannot prepare progress")
	}
	scripts := installFakeExec(t)
	nowFunc = func() time.Time { return now.Add(10 * time.Second) }
	restored := New(s.cfg).resumeScheduled(context.Background(), now)
	if f.checkinCalls.Load() != 0 || scripts.runN != 0 || len(restored.Tasks[taskCheckin].Pending) != 0 {
		t.Fatal("previous-day work was replayed after the day changed")
	}
}
