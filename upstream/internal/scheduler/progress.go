package scheduler

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"log"
	"os"
	"path/filepath"
	"sync"
	"time"

	"workbuddy2api/internal/auth"
	"workbuddy2api/internal/pool"
)

// 一个 Run 只派发一个时点，同刻的任务可并发。每类只保留最后一个
// 时点，处理完也保留日期和小时，防止修改随机窗口后又抽到本小时稍晚的时刻。
type scheduleProgress struct {
	Version int                        `json:"version"`
	Tasks   [taskCat + 1]scheduledTask `json:"tasks"`
	path    string
	mu      sync.Mutex
	failed  bool
}

type scheduledTask struct {
	Planned   time.Time       `json:"planned"`
	Pending   map[string]bool `json:"pending,omitempty"`
	Started   bool            `json:"started,omitempty"`
	NotBefore time.Time       `json:"not_before"`
	MinDelay  int             `json:"min_delay,omitempty"`
	MaxDelay  int             `json:"max_delay,omitempty"`
	resuming  bool
}

// 恢复时点与真实发出之间还可能跨零点。只限制重启续跑，保留原有休眠补跑语义。
func (t *scheduledTask) activeToday() bool {
	return !t.resuming || travelDay(t.Planned) == travelDay(nowFunc())
}

type progressKey struct{}
type batchKey struct{}
type accountBatch struct {
	progress *scheduleProgress
	task     *scheduledTask
}

func activeBatch(ctx context.Context) *accountBatch {
	b, _ := ctx.Value(batchKey{}).(*accountBatch)
	return b
}

func (b *accountBatch) contains(a *auth.Auth) bool {
	b.progress.mu.Lock()
	defer b.progress.mu.Unlock()
	return b.task.Pending[pendingID(a)]
}

// 签到可能先替同刻排队的旅行账号续期。只有本进程实际完成续期且账号
// 仍归原对象时才迁移其余待办，磁盘重登和失败的请求都不提供迁移依据。
func (s *Scheduler) refreshTaskAccount(ctx context.Context, a, before *auth.Auth) error {
	b := activeBatch(ctx)
	if b == nil {
		return s.cfg.Upstream.RefreshTokenIfCurrent(a, before, s.cfg.Pool.NoteRefreshSuccessFor)
	}
	return s.cfg.Upstream.RefreshTokenObserved(a, before, s.cfg.Pool.NoteRefreshSuccessFor, func(updated *auth.Auth) {
		if updated != a || !s.cfg.Pool.TaskCurrent(a) {
			return
		}
		after := a.RefreshSnapshot()
		if !pool.ScopeOf(before).Matches(after) || before.Domain != after.Domain ||
			after.RefreshSucceededAt <= before.RefreshSucceededAt || !before.CanAdoptLocked(after) {
			return
		}
		old, next := pendingID(before), pendingID(after)
		if old == next {
			return
		}
		b.progress.mu.Lock()
		defer b.progress.mu.Unlock()
		changed := false
		for i := range b.progress.Tasks {
			t := &b.progress.Tasks[i]
			if t.Planned.Equal(b.task.Planned) && t.Pending[old] {
				delete(t.Pending, old)
				t.Pending[next] = true
				changed = true
			}
		}
		if changed {
			b.progress.persist()
		}
	})
}

// 账号、企业、版本和登录会话共同确定一项。进度文件不得保存凭据、文件名或账号明文。
func pendingID(a *auth.Auth) string {
	if a == nil {
		return ""
	}
	v := a.RefreshSnapshot()
	raw, _ := json.Marshal([5]string{v.UID, v.NativeRealm(), v.EnterpriseID, v.AccessToken, v.RefreshToken})
	id := sha256.Sum256(raw)
	return hex.EncodeToString(id[:])
}

// 原有账号级「只转发」开关不影响令牌保活。手动摘除仅控制接单，
// TaskCurrent 另行检查任务开关之外的停用、安全暂停和账号域。
func (s *Scheduler) accountIDs(kind taskKind) map[string]bool {
	ids := make(map[string]bool)
	for _, st := range s.cfg.Pool.List() {
		a := s.cfg.Pool.AuthByUID(st.UID)
		if s.cfg.Pool.TaskCurrent(a) && (!a.SkipTasks || kind == taskKeepalive) {
			ids[pendingID(a)] = true
		}
	}
	return ids
}

// 先写同目录临时文件，完整落盘才替换。账号开始前写失败不能继续发请求，
// 否则旧文件仍把该账号列为未执行，重启可能造成重复写入。
func (p *scheduleProgress) persist() bool {
	if p.failed {
		return false
	}
	if err := p.write(); err != nil {
		log.Printf("WARN: schedule progress unavailable, pausing scheduled dispatch until restart: %v", err)
		p.failed = true
		return false
	}
	return true
}

func (p *scheduleProgress) write() error {
	dir := filepath.Dir(p.path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".schedule-*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	err = json.NewEncoder(f).Encode(p)
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), p.path)
}

// 只接续已经派发的批次。改小时或间隔不取消本批，明确关闭、过期和
// 更换会话则不再派发。启动游标仍从启动时刻起算，离线期间的新时点不回放。
func (s *Scheduler) resumeScheduled(ctx context.Context, now time.Time) *scheduleProgress {
	if s.cfg.StateFile == "" || s.cfg.Pool == nil {
		return nil
	}
	// 目录尚未挂载时，NewWatched 暂时返回空池。等到首次核对完成后
	// 再读取进度，避免把“未就绪”误判为“账号已删除”。
	if ready := s.cfg.Pool.AuthDirReady(); ready != nil {
		select {
		case <-ctx.Done():
			return nil
		case <-ready:
			now = nowFunc()
		}
	}
	if ctx.Err() != nil {
		return nil
	}
	p := &scheduleProgress{path: s.cfg.StateFile + ".schedule.json"}
	raw, err := os.ReadFile(p.path)
	if os.IsNotExist(err) {
		p.Version = 1
		// 首次使用且目录不可写，没有旧的待执行记录。保留原有的内存调度。
		if err := p.write(); err != nil {
			log.Printf("WARN: schedule progress unavailable, running without restart recovery: %v", err)
			return nil
		}
		return p
	}
	if err != nil || json.Unmarshal(raw, p) != nil || p.Version != 1 {
		// 无法判断哪些账号已经发起请求，不能用一份空进度覆盖现有文件。
		log.Print("WARN: schedule progress unreadable or incompatible, check the .schedule.json file before restarting scheduled tasks")
		return &scheduleProgress{failed: true}
	}
	var kinds []taskKind
	changed := false
	for _, sch := range s.schedules() {
		t := &p.Tasks[sch.kind]
		if t.Planned.After(now) {
			// 不接受来自未来的进度，也不能让其压住未来数日的正常排程。
			*t = scheduledTask{Planned: now}
			changed = true
			continue
		}
		if len(t.Pending) == 0 {
			continue
		}
		if sch.disabled || now.Sub(t.Planned) > catchupWindow ||
			travelDay(t.Planned) != travelDay(now) || t.MinDelay < 0 || t.MaxDelay < t.MinDelay ||
			t.MaxDelay > 600 || t.NotBefore.After(now.Add(11*time.Minute)) {
			t.Pending = nil
			changed = true
			continue
		}
		// 先取消已失效的剩余账号，再等第一项。否则等待中再次重启时，
		// 恰好被重新启用的账号可能接到已经取消的旧任务。
		current := s.accountIDs(sch.kind)
		for id := range t.Pending {
			if !current[id] {
				delete(t.Pending, id)
				changed = true
			}
		}
		if len(t.Pending) > 0 {
			t.resuming = true
			kinds = append(kinds, sch.kind)
		}
	}
	if changed && !p.persist() {
		return p
	}
	for _, k := range kinds {
		if ctx.Err() != nil || p.failed {
			break
		}
		log.Printf("resuming scheduled task %d: %d account(s) pending", k, len(p.Tasks[k].Pending))
		s.dispatch(context.WithValue(ctx, progressKey{}, p), k)
	}
	return p
}

func (s *Scheduler) runSlot(ctx context.Context, p *scheduleProgress, planned time.Time, kinds []taskKind) {
	if p == nil {
		s.runBatch(ctx, kinds)
		return
	}
	if ctx.Err() != nil || p.failed {
		return
	}
	var ready []taskKind
	for _, kind := range kinds {
		t := &p.Tasks[kind]
		if !t.Planned.IsZero() && t.Planned.In(planned.Location()).Format("2006-01-02-15") >= planned.Format("2006-01-02-15") {
			continue
		}
		*t = scheduledTask{Planned: planned, Pending: s.accountIDs(kind),
			MinDelay: s.cfg.AccountDelayMinSeconds, MaxDelay: s.cfg.AccountDelayMaxSeconds}
		ready = append(ready, kind)
	}
	if len(ready) == 0 || !p.persist() {
		return
	}
	// 同刻的全部排程在首个账号开始前一起落盘，包括错峰串行时还在排队的任务。
	s.runBatch(context.WithValue(ctx, progressKey{}, p), ready)
}

// 每类任务独立收尾，避免后面的同刻任务被取消时，重放本类跳过的账号。
func (b *accountBatch) finish(ctx context.Context) {
	b.progress.mu.Lock()
	defer b.progress.mu.Unlock()
	if ctx.Err() == nil && !b.progress.failed && len(b.task.Pending) > 0 {
		b.task.Pending = nil
		b.progress.persist()
	}
}

func (s *Scheduler) batchAccounts(ctx context.Context) []pool.Status {
	all := s.cfg.Pool.List()
	b := activeBatch(ctx)
	if b == nil {
		return all
	}
	out := all[:0]
	for _, st := range all {
		if b.contains(s.cfg.Pool.AuthByUID(st.UID)) {
			out = append(out, st)
		}
	}
	return out
}

// 保存的是绝对截止时间，重启只等剩余时长。若前一账号开始后尚未来得及
// 生成下一次间隔就停机，保守地从恢复时刻再等一个原配置的间隔。
func (s *Scheduler) waitAccount(ctx context.Context, first *bool, base time.Duration) bool {
	initial := *first
	*first = false
	b := activeBatch(ctx)
	if b == nil {
		return initial || sleepCtx(ctx, s.accountGap(ctx, base))
	}
	if !b.task.activeToday() {
		return false
	}
	if !b.task.Started {
		return ctx.Err() == nil
	}
	if b.task.NotBefore.IsZero() {
		b.progress.mu.Lock()
		b.task.NotBefore = nowFunc().Add(s.accountGap(ctx, base))
		ok := b.progress.persist()
		b.progress.mu.Unlock()
		if !ok {
			return false
		}
	}
	if b.task.resuming && travelDay(b.task.Planned) != travelDay(b.task.NotBefore) {
		return false
	}
	return waitForSlot(ctx, b.task.NotBefore)
}

// 目录监听每隔几秒才更新一次。面板可能刚把文件改名停用或更换登录，
// 等待结束时不能仅凭内存中的旧对象继续，更不能把同名的新文件传给脚本。
func (s *Scheduler) taskFileCurrent(a *auth.Auth) bool {
	if s.cfg.AuthDir == "" {
		return true
	}
	path, err := filepath.Abs(filepath.Join(s.cfg.AuthDir, filepath.Base(a.FilePath)))
	stored, pathErr := filepath.Abs(a.FilePath)
	if err != nil || pathErr != nil || stored != path {
		return false
	}
	disk, err := a.ReadStoredSession()
	return err == nil && a.SameLoadedFile(disk)
}

// 只恢复明确未开始的账号。在第一个外部请求前移出队列，无法确定结果的
// 在途操作不重发。派发时再次验证账号和会话，不能把旧批次交给新登录。
func (s *Scheduler) startAccount(ctx context.Context, a *auth.Auth) bool {
	b := activeBatch(ctx)
	if b == nil {
		return true
	}
	b.progress.mu.Lock()
	defer b.progress.mu.Unlock()
	id := pendingID(a)
	if ctx.Err() != nil || !b.task.Pending[id] || !s.cfg.Pool.TaskCurrent(a) || !s.taskFileCurrent(a) {
		return false
	}
	started, deadline := b.task.Started, b.task.NotBefore
	delete(b.task.Pending, id)
	b.task.Started = true
	b.task.NotBefore = time.Time{}
	if !b.progress.persist() {
		return false
	}
	if ctx.Err() != nil {
		// 写文件期间收到停机信号，此时可以确认尚未发起外部操作。
		b.task.Pending[id] = true
		b.task.Started, b.task.NotBefore = started, deadline
		b.progress.persist()
		return false
	}
	return b.task.activeToday()
}
