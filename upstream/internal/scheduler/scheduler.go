// Package scheduler 定时任务：签到 / 活跃上报 / 猫猫旅行 / token keepalive / 开学季 / 夜猫子 六类独立排程。
// 签到成功后重新查余额，余额 > 0 的冷却账号自动解冻。
package scheduler

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"log"
	"os"
	"sort"
	"sync"
	"time"

	"workbuddy2api/internal/auth"
	"workbuddy2api/internal/logfmt"
	"workbuddy2api/internal/pool"
	"workbuddy2api/internal/upstream"
)

// Config 调度器依赖。
//
// 任务开关用「禁用」命名而非「启用」：零值 Config 即六类任务都启用（hours 回落默认），
// 与引入开关前的行为逐字一致（老调用方/老测试无需改动）。
type Config struct {
	AuthDir                string // 脚本子进程与网关使用同一账号目录。
	StateFile              string // 账号池状态文件。排程进度使用独立的 .schedule.json 文件。
	AccountDelayMinSeconds int    // scheduled accounts only; zero range keeps existing pacing
	AccountDelayMaxSeconds int
	RandomDelayMinutes     int    // 0 = exact hours; 1..60 = randomized slot offset
	RandomDelaySeed        string // private stable deployment identity; never logged
	Pool                   *pool.Pool
	Upstream               *upstream.Client
	CheckinHours           []int // 默认 [9, 21]
	TravelHours            []int // 默认 [9,21]：一趟派出 + 一趟领奖闭环
	ActivityHours          []int // 默认 [10]
	KeepaliveHours         []int // 默认 [22]
	SchoolHours            []int // 默认 [12]：开学季任务（迁移自系统 crontab）
	CatHours               []int // 默认 [1]：夜猫子任务（迁移自系统 crontab）
	// ActivityReportCount 每号每次活跃上报的条数：领猫前置需 5 次对话，
	// 默认 5 条同一 conversationId 内多轮上报把 chat_5 刷满；0/缺省=1 兼容旧行为。
	ActivityReportCount int

	// ExpiringSoonWindow 快过期积分窗口：签到查余额时，把到期时间 <= now+window 的
	// 套餐余额标记为"快过期"（pool 据此优先消耗，见 entry.creditsExpiring）。
	// <=0 时禁用分桶（全部归长期，行为与引入前一致）。默认建议 7*24h。
	ExpiringSoonWindow time.Duration

	// CheckinDisabled 显式关闭签到排程（对应 config 的 schedule.checkin_enabled=false）。
	// 禁用后不再有任何签到时点。旅行不再搭签到便车（已剥离为独立排程）。
	CheckinDisabled bool
	// TravelDisabled 显式关闭猫猫旅行排程（schedule.travel_enabled=false）。
	TravelDisabled bool
	// ActivityDisabled 显式关闭活跃上报排程（schedule.activity_enabled=false）。
	ActivityDisabled bool
	// KeepaliveDisabled 显式关闭 token 保活排程（schedule.keepalive_enabled=false）。
	KeepaliveDisabled bool
	// SchoolDisabled 显式关闭开学季任务排程（schedule.school_enabled=false）。
	SchoolDisabled bool
	// CatDisabled 显式关闭夜猫子任务排程（schedule.cat_enabled=false）。
	CatDisabled bool
}

// Scheduler 调度器。
type Scheduler struct {
	cfg Config

	// 旅行巡检互斥。服务端要求等待时只暂停该账号的旅行任务。
	travelMu     sync.Mutex
	travelWait   map[string]time.Time
	activityMu   sync.Mutex
	activityWait map[pool.ReplyScope]time.Time
	mu           sync.Mutex

	// rewardClaimed 连登奖励按自然日（CST）领取标记：uid → 当日日期。已领/已尝试的账号
	// 当日不再重打 redeem（领取类写操作按天幂等，避免对上游重复写请求）；自然日 00:00
	// CST 重置（上游增长体系按 CST 自然日刷新，见 travelDay/cstZone）。进程重启即清零
	// （服务端幂等兜底：重启后当日重复 redeem 会拿 409 正常态，无副作用）。
	rewardClaimed map[string]string

	// checkinMu 串行化签到：定时入口与手动触发互斥，避免同一时刻重复打上游签到接口。
	checkinMu sync.Mutex
}

// New 构建。
func New(cfg Config) *Scheduler {
	if len(cfg.CheckinHours) == 0 {
		cfg.CheckinHours = []int{9, 21}
	}
	if len(cfg.TravelHours) == 0 {
		cfg.TravelHours = []int{9, 21}
	}
	if len(cfg.ActivityHours) == 0 {
		cfg.ActivityHours = []int{10}
	}
	if len(cfg.KeepaliveHours) == 0 {
		cfg.KeepaliveHours = []int{22}
	}
	if len(cfg.SchoolHours) == 0 {
		cfg.SchoolHours = []int{12}
	}
	if len(cfg.CatHours) == 0 {
		cfg.CatHours = []int{1}
	}
	// 0/缺省 = 1 条（兼容旧行为：每号每天 1 条上报点亮连登）。
	if cfg.ActivityReportCount <= 0 {
		cfg.ActivityReportCount = 1
	}
	return &Scheduler{cfg: cfg, travelWait: make(map[string]time.Time), activityWait: make(map[pool.ReplyScope]time.Time), rewardClaimed: make(map[string]string)}
}

// checkinRefreshSkew 签到前判定"token 是否临近过期"的时间窗口（10 分钟）。
// 长时间停机/容器长期停跑后 access token 往往已过期，不先刷新则签到必然 401 白跑。
const checkinRefreshSkew = auth.CheckinRefreshSkew

// CheckinStatus 单账号签到结果状态。
type CheckinStatus string

const (
	CheckinOK      CheckinStatus = "ok"      // 签到成功
	CheckinAlready CheckinStatus = "already" // 上游判定今天已签到（幂等重复，视为正常）
	CheckinFail    CheckinStatus = "fail"    // 刷新 token / 签到 / 余额查询失败
	CheckinSkipped CheckinStatus = "skipped" // 禁用账号或无有效凭证，未参与
)

// CheckinOutcome 单账号签到结果（供手动签到回执与日志汇总）。
type CheckinOutcome struct {
	UID            string        `json:"uid"`
	Nickname       string        `json:"nickname,omitempty"`
	Realm          string        `json:"realm"`
	Status         CheckinStatus `json:"status"` // 保留旧的整轮结果，含余额查询
	CheckinStatus  CheckinStatus `json:"checkin_status"`
	ResourceFailed bool          `json:"resource_failed,omitempty"`
	Credits        *int64        `json:"credits,omitempty"` // 签到后余额（余额查询成功才有值）
	Detail         string        `json:"detail,omitempty"`  // 失败/跳过原因
}

// ErrBusy 已有一次签到正在执行（手动入口与定时撞车）。
var ErrBusy = errors.New("checkin already running")

// nextFire 返回 now 之后最近的一个整点触发时间；hours 为本地小时（0-23）。
func nextFire(now time.Time, hours []int) time.Time {
	var earliest time.Time
	for _, h := range hours {
		t := time.Date(now.Year(), now.Month(), now.Day(), h, 0, 0, 0, now.Location())
		if !t.After(now) {
			t = t.Add(24 * time.Hour)
		}
		if earliest.IsZero() || t.Before(earliest) {
			earliest = t
		}
	}
	return earliest
}

// taskKind 调度任务类型。
type taskKind int

// slot 一个候选唤醒时刻（nextWake 的内部形状）。
type slot struct {
	at   time.Time
	kind taskKind
}

// schedule 一类任务的排程：小时表 + 该类的启用位。
type schedule struct {
	hours    []int
	kind     taskKind
	disabled bool
}

// schedules 六类任务的排程表（顺序即 kinds 的稳定顺序）。
func (s *Scheduler) schedules() []schedule {
	return []schedule{
		{s.cfg.CheckinHours, taskCheckin, s.cfg.CheckinDisabled},
		{s.cfg.TravelHours, taskTravel, s.cfg.TravelDisabled},
		{s.cfg.ActivityHours, taskActivity, s.cfg.ActivityDisabled},
		{s.cfg.KeepaliveHours, taskKeepalive, s.cfg.KeepaliveDisabled},
		{s.cfg.SchoolHours, taskSchool, s.cfg.SchoolDisabled},
		{s.cfg.CatHours, taskCat, s.cfg.CatDisabled},
	}
}

const (
	taskCheckin taskKind = iota
	taskTravel
	taskActivity
	taskKeepalive
	taskSchool
	taskCat
)

// nextWake 返回 now 之后最近的唤醒时刻，以及该时刻需要执行的全部任务。
// 多类任务若配到同一小时（如签到与旅行都含 9），该时刻多类任务需一并执行。
// 已显式禁用的任务不进候选（nextFire 对其零值返回零时间，nextWake 再跳过零时点）。
func (s *Scheduler) nextWake(now time.Time) (time.Time, []taskKind) {
	var slots []slot
	for _, sch := range s.schedules() {
		if sch.disabled {
			continue
		}
		slots = append(slots, slot{s.nextScheduledFire(now, sch), sch.kind})
	}
	var earliest time.Time
	for _, sl := range slots {
		if sl.at.IsZero() {
			continue
		}
		if earliest.IsZero() || sl.at.Before(earliest) {
			earliest = sl.at
		}
	}
	if earliest.IsZero() {
		return time.Time{}, nil
	}
	var kinds []taskKind
	for _, sl := range slots {
		if !sl.at.IsZero() && sl.at.Equal(earliest) {
			kinds = append(kinds, sl.kind)
		}
	}
	return earliest, kinds
}

// wakeupGraceDelay 迟到唤醒补跑的派发前网络宽限：Windows Modern Standby exit 后
// 网络栈/DNS 1-2s 才恢复（issue #152 实测 dial tcp lookup no such host 与
// Kernel-Power 507 standby exit ≤1s 重合），宽限 5s 覆盖 90%+ 唤醒场景。
// 只对迟到补跑生效（准点触发零延迟），零配置（分析报告裁定全套配置不成比例）。
// 测试可缩短（与 travelAccountDelay「测试可置 0」同口径）。
var wakeupGraceDelay = 5 * time.Second

// wakeupLateThreshold 迟到判定阈值：now 晚于槽位计划时刻超过 1s 才算迟到补跑。
// 毫秒级抖动（timer 正常触发的偏移量级）不算，避免准点触发被误宽限。
const wakeupLateThreshold = 1 * time.Second

// awaitWakeupGrace 迟到唤醒补跑派发前的网络宽限：槽位时刻已过点超过阈值
// （机器刚从睡眠唤醒）时先等满 wakeupGraceDelay 让网络栈/DNS 就绪再派发。
// 准点/阈值内抖动零延迟直接放行。ctx 取消立即返回 false（优雅停机不等宽限睡满，
// 本批放弃，下轮 nextWake 照旧从"现在"起算）。返回是否继续派发。
func awaitWakeupGrace(ctx context.Context, planned time.Time) bool {
	if late := time.Since(planned); late <= wakeupLateThreshold {
		return ctx.Err() == nil // 准点触发：零延迟放行
	}
	log.Printf("wakeup grace %s: late catch-up for slot %s", wakeupGraceDelay, planned.Format("15:04"))
	return sleepCtx(ctx, wakeupGraceDelay)
}

// ── 唤醒与补跑：睡眠 / 休眠跨过槽位 ─────────────────────────────
//
// 原实现用一个 `time.NewTimer(time.Until(next))` 直接睡到下一个槽位，而**定时器
// 走的是单调时钟，机器睡眠期间不推进**：睡眠结束后那个长 timer 只相当于「睡了
// 清醒时间的那么久」，槽位被整体顺延（macOS 实测：01:14 起睡 7h23m，09:00 的签到
// 到 15:02 仍没跑）；更糟的是 09:00 那一刻机器其实已经醒着，却因为没人再对一次
// **墙钟**而整段跳过 —— 一天里最重要的一次签到就这么没了。
//
// 两个对策：
//  1. waitForSlot 分段小睡（≤ slotPoll）并在每段醒来时重新对墙钟；
//  2. Run 用 cursor（已派发的最后一个槽位）而不是 time.Now() 作为起点，睡眠跨过的
//     多个槽位按时间顺序逐个补跑（超出 catchupWindow 的老槽位不补）。
var slotPoll = time.Minute

// nowFunc 取当前**墙钟**时间。抽成变量只为一件事：测试能拨表（模拟机器睡了一夜），
// 生产路径恒为 time.Now（与 wakeupGraceDelay 同口径：可注入、默认真实实现）。
var nowFunc = time.Now

// catchupWindow 补跑窗口：早于 now-catchupWindow 的槽位不再补跑（关机几天后不该把
// 几天的任务一次性全跑一遍）。
const catchupWindow = 24 * time.Hour

// waitForSlot 等到 planned（按**墙钟**判定）到点；ctx 取消返回 false。
//
// 为什么分段：见上方说明。Round(0) 去掉可能带上的单调读数，保证下面的差值是墙钟差。
func waitForSlot(ctx context.Context, planned time.Time) bool {
	planned = planned.Round(0)
	for {
		d := planned.Sub(nowFunc())
		if d <= 0 {
			return ctx.Err() == nil
		}
		if d > slotPoll {
			d = slotPoll
		}
		if !sleepCtx(ctx, d) {
			return false
		}
	}
}

// dueSlot 一个待补跑的槽位（时刻 + 同刻需要执行的全部任务）。
type dueSlot struct {
	planned time.Time
	kinds   []taskKind
}

// dueSlots 返回 (cursor, now] 之间的槽位，按时间升序；同一时刻的多类任务合并成
// 一批（与 nextWake 同口径）。cursor 是**已派发的最后一个槽位**，从它往后枚举才能
// 保证「睡过 21:00 与 01:00 之后，09:00 的签到仍在醒来时补上」。
func (s *Scheduler) dueSlots(cursor, now time.Time) []dueSlot {
	start := cursor.Round(0).Add(time.Nanosecond) // 严格晚于已派发的那个
	if !start.Before(now) {
		return nil
	}
	loc := now.Location()
	var out []dueSlot
	for day := time.Date(start.Year(), start.Month(), start.Day(), 0, 0, 0, 0, loc); !day.After(now); day = day.AddDate(0, 0, 1) {
		for _, sch := range s.schedules() {
			if sch.disabled {
				continue
			}
			for _, h := range sch.hours {
				t := s.scheduledSlot(day, h, sch.kind)
				if !t.After(cursor.Round(0)) || t.After(now) {
					continue
				}
				out = append(out, dueSlot{planned: t, kinds: []taskKind{sch.kind}})
			}
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].planned.Before(out[j].planned) })
	merged := make([]dueSlot, 0, len(out))
	for _, d := range out {
		if n := len(merged); n > 0 && merged[n-1].planned.Equal(d.planned) {
			merged[n-1].kinds = append(merged[n-1].kinds, d.kinds...)
			continue
		}
		merged = append(merged, d)
	}
	return merged
}

// Run 主循环，阻塞直到 ctx 取消。
func (s *Scheduler) Run(ctx context.Context) {
	// cursor：已派发的最后一个槽位（不是 time.Now()）。见上方「唤醒与补跑」。
	cursor := nowFunc()
	progress := s.resumeScheduled(ctx, cursor)
	for {
		// ① 先补齐睡眠 / 休眠期间跨过的槽位（可能不止一个，按时间顺序）。
		for _, d := range s.dueSlots(cursor, nowFunc()) {
			if late := nowFunc().Sub(d.planned); late > catchupWindow {
				log.Printf("skip stale slot %s (%.0fh late, beyond catch-up window)",
					d.planned.Format("15:04"), late.Hours())
				cursor = d.planned
				continue
			}
			log.Printf("catch-up slot %s: %d task(s) late by %s",
				d.planned.Format("15:04"), len(d.kinds), nowFunc().Sub(d.planned).Round(time.Second))
			// 迟到补跑前的网络宽限（见 awaitWakeupGrace）。
			if !awaitWakeupGrace(ctx, d.planned) {
				return
			}
			s.runSlot(ctx, progress, d.planned, d.kinds)
			cursor = d.planned
		}
		// ② 再等下一个槽位：分段小睡、每段重新对墙钟（睡眠跨过槽位也能按时发现）。
		next, kinds := s.nextWake(cursor)
		if next.IsZero() {
			// 六类任务全部禁用：不空转，只等退出信号。
			<-ctx.Done()
			return
		}
		if !waitForSlot(ctx, next) {
			return // ctx 取消
		}
		// 同一个窗口判定也要管到这一条：机器关机/离线一周后，睡前列的**那一个**
		// 槽位（next）同样是陈旧的，不能因为它走的是「正常等待」这条路就补跑。
		if late := nowFunc().Sub(next); late > catchupWindow {
			log.Printf("skip stale slot %s (%.0fh late, beyond catch-up window)",
				next.Format("15:04"), late.Hours())
			cursor = next
			continue
		}
		// 到点任务在排程时确定（不依赖唤醒时刻的小时数），迟到唤醒也不会漏跑。
		// 迟到唤醒（睡眠跨过槽位时刻）先等网络宽限：唤醒瞬间 DNS 未就绪，零宽限
		// 派发等于把唯一一次补跑机会打在注定失败的窗口里（issue #152）；准点触发
		// 零延迟不受影响。
		if !awaitWakeupGrace(ctx, next) {
			return // ctx 取消：放弃本批，优雅退出
		}
		s.runSlot(ctx, progress, next, kinds)
		cursor = next
	}
}

// runBatch 并行派发一批任务（同一唤醒时刻的多类任务），等全部完成返回。
// 供 Run 主循环与测试使用；ctx 取消时由各任务内部的 sleepCtx 快速收尾。
func (s *Scheduler) runBatch(ctx context.Context, kinds []taskKind) {
	// Account staggering also serializes coincident task types. Otherwise two
	// independent batches can operate on different accounts at the same time.
	if s.cfg.AccountDelayMaxSeconds > 0 {
		for _, kind := range kinds {
			if ctx.Err() != nil {
				return
			}
			s.dispatch(ctx, kind)
		}
		return
	}
	var wg sync.WaitGroup
	for _, k := range kinds {
		wg.Add(1)
		go func(k taskKind) {
			defer wg.Done()
			s.dispatch(ctx, k)
		}(k)
	}
	wg.Wait()
}

// dispatch 按任务类型分发到对应执行函数。脚本类（school/cat）失败只记 WARN、
// 不影响其余任务继续执行（与现有各任务"单账号失败不阻断遍历"同口径）。
// ctx 传导给带账号间限速的遍历（取消时立即放弃剩余账号），纯脚本类任务不感知。
func (s *Scheduler) dispatch(ctx context.Context, k taskKind) {
	ctx = context.WithValue(ctx, scheduledAccountKey{}, true)
	if progress, ok := ctx.Value(progressKey{}).(*scheduleProgress); ok {
		batch := &accountBatch{progress, &progress.Tasks[k]}
		ctx = context.WithValue(ctx, batchKey{}, batch)
		defer batch.finish(ctx)
	}
	switch k {
	case taskCheckin:
		s.runCheckinNow(ctx)
	case taskTravel:
		s.runTravel(ctx)
	case taskActivity:
		s.runActivity(ctx)
	case taskKeepalive:
		s.runKeepalive(ctx)
	case taskSchool:
		s.runSchool(ctx)
	case taskCat:
		s.runCat(ctx)
	}
}

// RunCheckinNow 定时触发的立即签到：逐账号结果由 CheckinAll 记日志，此处只兜住"撞车跳过"。
func (s *Scheduler) RunCheckinNow() { s.runCheckinNow(context.Background()) }

func (s *Scheduler) runCheckinNow(ctx context.Context) {
	if _, err := s.checkinAll(ctx); err != nil {
		log.Printf("scheduled checkin skipped: %v", err)
	}
}

// checkinAccountDelay 相邻账号之间的最小间隔（issue #256）。
//
// 12 个账号一轮里，3 个国内版的签到请求落在 3 秒窗口内，上游直接回
// `http 500 {"code":10001,"msg":"签到失败，请稍后重试"}`；同一批账号当天稍后
// 手动单独点击全部成功，因此不是账号问题而是短时并发被限流。串行 + 固定间隔
// 把一轮 12 个号摊到 30 秒以上，远低于上游限流窗口。
// 配置了 account-delay-min/max 的定时遍历会在此基础上再叠加随机抖动（accountGap）。
// 测试可置 0。
// 2026-12-17 风控复盘：签到不再只图快。旧值 3s 在几十个号时仍会形成持续
// 扫描；默认提高到 5s，配置了 account_delay_min/max 时 accountGap 还会在
// 这个基线上叠加随机抖动。测试仍可按既有方式把本变量临时置 0。
var checkinAccountDelay = 5 * time.Second

// checkinRetryDelays 签到遇到上游瞬时拒绝时的退避序列（issue #256）。
//
// 只对未携带等待要求或业务拒绝的 5xx 生效。测试可置空。
var checkinRetryDelays = []time.Duration{5 * time.Second, 15 * time.Second, 60 * time.Second}

// 任务是否可以继续和账号是否应被禁用是两个判断。网关的 5xx 有时带有
// 业务拒绝码；停止本轮任务，不以此判定当前凭据永久失效。
func taskRefused(err error) bool {
	var ue *upstream.Error
	if !errors.As(err, &ue) {
		return false
	}
	if ue.StopsReplay() || ue.RetryAfter > 0 {
		return true
	}
	switch ue.Code {
	case "401", "403", "429", "6020", "11140", "12153", "14017", "14018":
		return true
	}
	return false
}

func stopCheckin(err error) bool {
	var ue *upstream.Error
	return errors.Is(err, upstream.ErrCheckinStatus) || taskRefused(err) ||
		(errors.As(err, &ue) && ue.Code == "10001")
}

func checkinRetryable(err error) bool {
	var ue *upstream.Error
	return !stopCheckin(err) && errors.As(err, &ue) && ue.Status >= 500 && ue.Status <= 599
}

// dailyCheckinWithRetry 执行签到，仅遇到 HTTP 5xx 按 checkinRetryDelays 退避重试；
// ctx 取消立即返回最后一次错误。业务码 10001 的软拒绝不追打。
func (s *Scheduler) dailyCheckinWithRetry(ctx context.Context, a *auth.Auth, label string, current func() bool) error {
	err := s.cfg.Upstream.DailyCheckinIfCurrent(a, current)
	for i, delay := range checkinRetryDelays {
		if err == nil || upstream.IsAlreadyCheckin(err) || !checkinRetryable(err) || !current() {
			return err
		}
		log.Printf("checkin %s: %v — %s 后重试(%d/%d)", label, err, delay, i+1, len(checkinRetryDelays))
		if !sleepCtx(ctx, delay) || !current() {
			return err
		}
		err = s.cfg.Upstream.DailyCheckinIfCurrent(a, current)
	}
	return err
}

// CheckinAll 全量签到：按需刷新 token → 核实活动状态 → 必要时提交 → 查余额。
// 冷却中的账号也参与（签到就是为了解冻它们）；禁用的跳过。
// 同一时刻只允许一次签到在跑，重复调用返回 ErrBusy（防止手动触发与定时撞车重复打上游）。
//
// session dead 走 Pool.NoteSessionDead 的**连续计数**语义（与 keepalive 一致）：
// 一次刷新失败不再立即杀号，连续 sessionDeadThreshold 次才禁用，刷新成功清计数。
func (s *Scheduler) CheckinAll() ([]CheckinOutcome, error) {
	return s.checkinAll(context.Background())
}

// Only the owner of the refresh updates a streak. A single shared response
// otherwise counts once per waiting chat, check-in and keepalive.
func (s *Scheduler) noteAuthFailure(a *auth.Auth, err error, refresh bool, current func() bool, scope pool.ReplyScope) {
	var ue *upstream.Error
	if !errors.As(err, &ue) || !upstream.IsAuthFailure(ue.Kind) || upstream.SharedRefreshFailure(err) {
		return
	}
	if !refresh && ue.AccessExpired() && s.cfg.Pool.NoteAccessExpiry(a, current, ue.RetryAfter) {
		return
	}
	reason := upstream.AuthFailureReason(ue.Kind)
	if ue.Kind == upstream.ErrAccountRestricted {
		// 账号策略覆盖同一归属的凭据轮换或设置更新，但不能跨企业、跨版本回写。
		s.cfg.Pool.Disable(a.UID, reason, scope)
		return
	}
	if upstream.ImmediateAuthFailure(ue.Kind, refresh) {
		s.cfg.Pool.DisableFor(a, reason, current)
		return
	}
	s.cfg.Pool.NoteAuthFailureFor(a, reason, current)
}

func (s *Scheduler) checkinAll(ctx context.Context) ([]CheckinOutcome, error) {
	if !s.checkinMu.TryLock() {
		return nil, ErrBusy
	}
	defer s.checkinMu.Unlock()

	statuses := s.batchAccounts(ctx)
	out := make([]CheckinOutcome, 0, len(statuses))
	record := func(oc CheckinOutcome) {
		if oc.CheckinStatus == "" {
			oc.CheckinStatus = oc.Status
		}
		out = append(out, oc)
	}
	skipChanged := func(oc CheckinOutcome) {
		oc.Status, oc.Detail = CheckinSkipped, "account state changed"
		record(oc)
	}
	first := true
	for _, st := range statuses {
		oc := CheckinOutcome{UID: st.UID, Nickname: st.Nickname, Realm: st.Realm}
		if st.RealmUnavailable {
			oc.Status, oc.Detail = CheckinSkipped, "account region unavailable"
			record(oc)
			continue
		}
		if st.Disabled || s.cfg.Pool.RiskPaused(st.UID) {
			oc.Status, oc.Detail = CheckinSkipped, "disabled"
			record(oc)
			continue
		}
		a := s.cfg.Pool.AuthByUID(st.UID)
		if a == nil || a.RefreshTokenValue() == "" {
			oc.Status, oc.Detail = CheckinSkipped, "no credentials"
			record(oc)
			continue
		}
		if a.NativeRealm() != st.Realm {
			skipChanged(oc)
			continue
		}
		// 账号级「不参与任务」（issue #437）：企业账号没有个人成长体系，签到恒
		// 400/10001；它在池里照常转发，但成长任务都不该再打它。token 保活是例外
		// ——不续期的话「只转发」的账号两个月后必然 401（2026-11-28 审查）。
		if a.SkipTasks {
			oc.Status, oc.Detail = CheckinSkipped, "skip_tasks"
			record(oc)
			continue
		}
		// 签到对 CN 与 global 都执行：2026-12-16 官方 WorkBuddy AI 5.12.5 国际版抓包确认
		// POST /v2/billing/meter/daily-checkin 返回 200 code=0（+25 积分）。旅行/开学季/夜猫
		// 仍由各自循环按 realm 过滤，不在此处放行。
		if !s.waitAccount(ctx, &first, checkinAccountDelay) {
			return out, ctx.Err()
		}
		if ctx.Err() != nil {
			return out, ctx.Err()
		}
		// 排队期间可能重登、删除或出现安全暂停。旧快照不能再发起请求。
		if !s.cfg.Pool.TaskCurrent(a) || !s.startAccount(ctx, a) {
			skipChanged(oc)
			continue
		}
		// 停机跨过 token 有效期（关机过夜/容器长期停跑）时先补一次刷新，否则签到必然 401 白跑。
		label := fmt.Sprintf("realm=%s uid_sha256=%x", st.Realm, sha256.Sum256([]byte(st.UID)))
		if before := a.RefreshSnapshot(); before.NeedsRefresh(checkinRefreshSkew) {
			current := a.AccessUnchanged()
			scope := pool.ScopeOf(a)
			if err := s.refreshTaskAccount(ctx, a, before); err != nil {
				if _, waiting := upstream.RefreshBackoff(err); waiting {
					oc.Status, oc.Detail = CheckinSkipped, "waiting before retrying token refresh"
					record(oc)
					continue
				}
				if errors.Is(err, upstream.ErrRefreshSuperseded) {
					skipChanged(oc)
					continue
				}
				log.Printf("checkin %s: refresh: %v", label, err)
				// 临时刷新失败且访问令牌仍有效时保留原签到行为。明确拒绝和暂停立即停止。
				s.noteAuthFailure(a, err, true, current, scope)
				if taskRefused(err) || a.NeedsRefresh(0) || !current() {
					oc.Status, oc.Detail = CheckinFail, "refresh: "+err.Error()
					record(oc)
					continue
				}
			}
		}
		if !s.cfg.Pool.TaskCurrent(a) {
			skipChanged(oc)
			continue
		}
		if s.cfg.Pool.PendingAccessRefresh(a, a.RefreshSnapshot()) {
			oc.Status, oc.Detail = CheckinSkipped, "access token expired, waiting for renewal"
			record(oc)
			continue
		}
		// 状态查询、签到和余额读取绑定同一会话。重试不能跨越凭据轮换。
		current := a.AccessUnchanged()
		scope := pool.ScopeOf(a)
		active := func() bool {
			return ctx.Err() == nil && current() && scope.Matches(a) && s.taskAccessReady(a)
		}
		// 旧凭据的失败既不能累计，也不能让面板误报新会话掉线。只有账号级
		// 限制须按发起请求时的归属继续处理，由池校验适用范围。
		staleReply := func(err error) bool {
			var ue *upstream.Error
			return !active() && !(errors.As(err, &ue) && ue.Kind == upstream.ErrAccountRestricted)
		}
		if err := s.dailyCheckinWithRetry(ctx, a, label, active); err != nil {
			if staleReply(err) {
				skipChanged(oc)
				continue
			}
			if errors.Is(err, upstream.ErrCheckinInactive) {
				oc.Status, oc.Detail = CheckinSkipped, upstream.ErrCheckinInactive.Error()
				record(oc)
				continue
			}
			if upstream.IsAlreadyCheckin(err) {
				// "今天已签到"是幂等成功，不是错误：不填 detail，免得回执里
				// 出现一整段 400 报文、被误读成签到失败。
				oc.Status = CheckinAlready
			} else {
				oc.Status = CheckinFail
				oc.Detail = err.Error()
				log.Printf("checkin %s: %v", label, err)
				if stopCheckin(err) {
					s.noteAuthFailure(a, err, false, current, scope)
					// 状态无法核实且没有明确拒绝时，未发出签到请求。
					// 认证、限流等真实拒绝仍保留失败语义。
					var rejection *upstream.Error
					if errors.Is(err, upstream.ErrCheckinStatus) && !errors.As(err, &rejection) {
						oc.CheckinStatus = CheckinSkipped
					}
					record(oc)
					continue
				}
			}
		} else {
			oc.Status = CheckinOK
		}
		// 签到在余额核验之前独立确认。后续查询失败或被新查询取代，均不能抹掉已签事实。
		if oc.Status == CheckinOK || oc.Status == CheckinAlready {
			if ctx.Err() != nil || !s.cfg.Pool.NoteCheckinFor(a, current, scope) {
				skipChanged(oc)
				continue
			}
		}
		oc.CheckinStatus = oc.Status
		// 分桶查余额：快过期窗口内的积分单独标记，pool 优先消耗（issue:积分过期）。
		// ExpiringSoonWindow<=0 时退化为纯总量（与引入前一致）。
		balance, ok := s.cfg.Pool.BeginBalanceFor(a)
		if !ok || !active() {
			skipChanged(oc)
			continue
		}
		remain, buckets, err := s.cfg.Upstream.UserResourceDetailed(a, s.cfg.ExpiringSoonWindow)
		switch {
		case errors.Is(err, upstream.ErrUnlimitedEnterprise):
			// 不限量是有效查询结果，但无法表示为剩余积分。保留签到结果及空 Credits。
			if !s.cfg.Pool.NoteUnlimitedFor(a, current, balance) {
				skipChanged(oc)
				continue
			}
		case err != nil:
			if staleReply(err) {
				skipChanged(oc)
				continue
			}
			s.noteAuthFailure(a, err, false, current, scope)
			log.Printf("user-resource %s: %v", label, err)
			oc.Status = CheckinFail
			oc.Detail = joinDetail(oc.Detail, "resource: "+err.Error())
			oc.ResourceFailed = true
			record(oc)
			continue
		case !s.cfg.Pool.ApplyBalanceFor(a, remain, buckets.Expiring, current,
			balance.WithExpiry(buckets.FirstExpiryAt, buckets.FirstDayAmount)):
			skipChanged(oc)
			continue
		default:
			oc.Credits = &remain
		}
		record(oc)
	}
	logCheckinSummary(out)
	return out, nil
}

// 每个账号在自己的版本内只计一次签到结果。余额核验失败单独统计。
func logCheckinSummary(out []CheckinOutcome) {
	for _, realm := range []string{"cn", "global"} {
		var total, ok, already, failed, skipped, resourceFailed int
		for _, oc := range out {
			if oc.Realm != realm {
				continue
			}
			total++
			switch oc.CheckinStatus {
			case CheckinOK:
				ok++
			case CheckinAlready:
				already++
			case CheckinFail:
				failed++
			case CheckinSkipped:
				skipped++
			}
			if oc.ResourceFailed {
				resourceFailed++
			}
		}
		if total > 0 {
			log.Printf("checkin done: realm=%s total=%d ok=%d already=%d fail=%d skipped=%d fail_checkin=%d fail_resource=%d",
				realm, total, ok, already, failed, skipped, failed, resourceFailed)
		}
	}
}

// joinDetail 拼接多段原因，避免后一段覆盖前一段的失败信息。
func joinDetail(existing, add string) string {
	if existing == "" {
		return add
	}
	return existing + "; " + add
}

// taskAccessReady 用于不执行续期的步骤。未知时间沿用旧账号语义，
// 已明确过期或自动停用的凭据不能再发往活动接口。
func (s *Scheduler) taskAccessReady(a *auth.Auth) bool {
	if a == nil || a.SkipTasks || !s.cfg.Pool.TaskCurrent(a) {
		return false
	}
	before := a.RefreshSnapshot()
	return before.AccessToken != "" && (before.ExpiresAt <= 0 || before.ExpiresAt > time.Now().Unix()) &&
		!s.cfg.Pool.PendingAccessRefresh(a, before)
}

// 一次活动跨多个 HTTP 调用。任一步被拒绝、取消、重登、停用或到期后，
// 原流程不能再往下走。这里的错误只暂停活动，不累计通用登录失败。
func (s *Scheduler) activityGuard(ctx context.Context, a *auth.Auth) func(error) bool {
	unchanged, scope, day := a.AccessUnchanged(), pool.ScopeOf(a), travelDay(time.Now())
	stopped := time.Now().Before(s.activityWait[scope])
	return func(err error) bool {
		if err != nil {
			var ue *upstream.Error
			if !errors.As(err, &ue) || ue.Status >= 500 || taskRefused(err) {
				stopped = true
			}
			if ue.AccessExpired() {
				s.cfg.Pool.NoteAccessExpiry(a, unchanged, ue.RetryAfter)
			}
			if ue != nil && (ue.Status == 429 || ue.Kind == upstream.ErrSoftRate || ue.RetryAfter > 0) {
				s.activityWait[scope] = time.Now().Add(max(5*time.Minute, ue.RetryAfter))
			}
		}
		return !stopped && ctx.Err() == nil && unchanged() && scope.Matches(a) &&
			day == travelDay(time.Now()) && s.taskAccessReady(a)
	}
}

// RunActivityNow 立即对池内所有可用账号执行对话活跃上报。
// 禁用账号跳过；无 AccessToken 的跳过；账号间限速 activityAccountDelay。
// CN 与 global 账号**都上报**（PR #45 实测国际版 /v2/report 可用）；单账号失败
// 只记 WARN 不影响遍历。
// 协议和领养须由用户在官方服务完成。活跃上报不会发起旅行请求。
// RunActivityNow 立即对池内所有可用账号执行对话活跃上报（无 ctx 的外部入口：
// cmd/activity 一次性触发、测试）。内部走 runActivity，取背景 ctx（不可取消，
// 语义与引入前 time.Sleep 版一致）。
func (s *Scheduler) RunActivityNow() {
	s.runActivity(context.Background())
}

// runActivity 活跃上报遍历，随 ctx 取消立即退出。
func (s *Scheduler) runActivity(ctx context.Context) {
	if !s.activityMu.TryLock() {
		return
	}
	defer s.activityMu.Unlock()
	for scope, until := range s.activityWait {
		if !time.Now().Before(until) {
			delete(s.activityWait, scope)
		}
	}
	count := s.cfg.ActivityReportCount
	first := true
	for _, st := range s.batchAccounts(ctx) {
		if st.RealmUnavailable || st.Disabled || s.cfg.Pool.RiskPaused(st.UID) {
			continue
		}
		a := s.cfg.Pool.AuthByUID(st.UID)
		if !s.taskAccessReady(a) {
			continue
		}
		active := s.activityGuard(ctx, a)
		if !active(nil) {
			continue
		}
		// global 账号同样上报（PR #45 实测国际版 /v2/report 在 workbuddy.ai 上 code=0 OK，
		// 点亮连登）；realmBase 路由/头由 upstream.billingJSON/BillingHeaders 按 realm 切。
		// 单账号失败只记 WARN 不影响遍历（下方 report err → break 该号 → continue 下号）。
		if !s.waitAccount(ctx, &first, activityAccountDelay) {
			return
		}
		if !active(nil) || !s.startAccount(ctx, a) {
			continue
		}
		// N 条共用同一 conversationId（同会话），requestId 各自独立（每条一个）。
		cid := fmt.Sprintf("wb2api-%d", time.Now().UnixMilli())
		ok := 0
		for i := 1; i <= count; i++ {
			if !active(nil) {
				break
			}
			rid := fmt.Sprintf("%s-r%d", cid, i)
			if err := s.cfg.Upstream.ReportChatActivity(a, cid, rid); err != nil {
				active(err)
				log.Printf("activity %s: report %d/%d: %v", logfmt.Label(a.UID, a.Nickname), i, count, err)
				break // 本号上报失败：不再续发，streak 自检无意义
			}
			log.Printf("activity %s: report %d/%d ok", logfmt.Label(a.UID, a.Nickname), i, count)
			ok++
			if i < count {
				// 账号内 5 条之间间隔，避免秒发风控；取消时立即放弃本号剩余条数。
				if !sleepCtx(ctx, activityReportGap) {
					return
				}
			}
		}
		if ok < count || !active(nil) || s.readActivityStreak(a, active) {
			continue // 上报未完成，跳过本账号后续任务
		}
		s.runGrowthRewards(a, active)
	}
}

// readActivityStreak 上报成功后回读连登天数。无法确认结果时停止后续操作。
// 背景：REPORT-active-map.md §2 实测「上报 200 但静默丢弃」（缺 userId 时 progress 不动），
// 上报 200 ≠ streak 计分——需要回读验证闭环。
// 异常检测口径：days==0 → warn（report OK but streak.days=0 (silent drop?)）；
// GET 失败 → warn，不做重试。
// 日志每号一行、一眼可 grep：`activity %s: streak days=%d`（成功也打，方便对账）。
// 返回 true 表示「上报 OK 但 streak 可疑」（days==0 或回读失败），供测试断言。
func (s *Scheduler) readActivityStreak(a *auth.Auth, active func(error) bool) bool {
	days, err := s.cfg.Upstream.GrowthStreak(a)
	if err != nil {
		active(err)
		log.Printf("WARN: activity %s: streak check failed (report OK): %v", logfmt.Label(a.UID, a.Nickname), err)
		return true
	}
	if days == 0 {
		log.Printf("WARN: activity %s: report OK but streak.days=0 (silent drop?)", logfmt.Label(a.UID, a.Nickname))
		return true
	}
	log.Printf("activity %s: streak days=%d", logfmt.Label(a.UID, a.Nickname), days)
	return false
}

// runGrowthRewards 领取连登奖励（里程碑兑换）+ 执行连登抽奖。
// 在 runActivity 上报成功 + streak 自检之后调用：连登达标（days>=某档）才能领奖，
// 领奖送的 chances 才是抽奖次数来源，故先领奖后抽奖。
//
// 全链（panel 连登管家吸收版）：礼包/补偿领取 → 读 reward-state → 补签保连登
// （补签成功重读 state 吃恢复后的天数）→ 挑档 redeem → chances → draw。
//
// 幂等/风控语义（与现有 travel/travel 同口径：单号失败只该号 WARN，不影响其他账号）：
//   - 按天幂等：每日每号最多领一轮（rewardClaimedToday 闸；自然日 CST 重置，进程重启清零——
//     重启后当日重复 redeem 由上游 409 duplicate 正常态兜底，不刷 WARN）。
//   - 服务端正常态识别为静默跳过：redeem 409 duplicate/403 天数不足；lottery 400 无次数/未开启——
//     这些不是失败，不刷 WARN（见 upstream.IsRedeemAlreadyClaimed 等）。
//   - 领奖只领「本次新达标」的档位：状态非 claimed 且 days>=档位天数。跨档连领（14d 未领而
//     days 已到 28）是官方正常态（spa 按 byTier 逐档可兑），但每日一轮限一档，避免同日多写。
//   - 礼包/补偿是「有则领」的幂等写，业务错误静默；补签只在「昨日漏签且有卡」时触发，
//     无卡/无漏签不写。
//
// 日志每号一行可 grep：`activity %s: redeem tier=%s ...` / `activity %s: lottery ...`。
func (s *Scheduler) runGrowthRewards(a *auth.Auth, active func(error) bool) {
	if !active(nil) {
		return
	}
	// global 门控：连登奖励/抽奖链只服务 CN。国际版 /activity/growth/* 端点虽同构存在
	// （/tmp/analysis-global-credit.md §1.1：lottery/streak/redeem 在国际版上线），但真实
	// global 新账号 GET /activity/growth/streak 返回 500（实测 sliverkiss）——链上第一步就
	// 拿不到 days，无法挑档；且 streak 500 会每趟刷 WARN 污染日志。结论：证据不足，跳过
	// global（不发起任何领取类调用）。CN 账号无此问题（CN streak 200 days=N）。
	if !a.RealmAllowed() || a.NativeRealm() != "cn" {
		return
	}
	if s.rewardClaimedToday(a.UID) {
		return // 当日已领过一轮，跳过（按天幂等）
	}
	// 0. 礼包/补偿领取（panel 连登管家口径）：每号一次 / 有则领的幂等写，
	// 业务错误静默跳过（不刷 WARN），先于 redeem——到账积分不依赖连登状态。
	if !s.claimGrowthBonus(a, active) {
		return
	}
	state, err := s.cfg.Upstream.GrowthRewardState(a)
	if err != nil {
		active(err)
		log.Printf("WARN: activity %s: reward-state: %v", logfmt.Label(a.UID, a.Nickname), err)
		return
	}
	// 0.5 补签保连登（panel makeupYesterday 口径）：昨日漏签（heatmap score==0）且
	// 有补签卡 → 补昨日。放在 reward-state 之后：若补签把 streak 恢复到新档位，
	// 重读 state 让本日 redeem 直接吃到恢复后的天数（补签是保 7d/14d/28d 里程碑的关键）。
	if !active(nil) {
		return
	}
	if s.makeupYesterday(a, active) {
		state, err = s.cfg.Upstream.GrowthRewardState(a)
		if !active(err) || err != nil {
			return
		}
	}
	if !active(nil) {
		return
	}
	days := state.Days()
	tier := growthEligibleTier(days, &state.Redemption)
	if tier == "" {
		// 无新达标档位：不动写接口（不刷 WARN，这是正常态——很多天没到 7d）。
		return
	}
	res, err := s.cfg.Upstream.GrowthRedeem(a, tier, "")
	switch {
	case err == nil:
		log.Printf("activity %s: redeem tier=%s ok (+%d credit, +%d energy, +%d chances)",
			logfmt.Label(a.UID, a.Nickname), tier, res.CreditGranted, res.EnergyGranted, res.ChancesGranted)
	case upstream.IsRedeemAlreadyClaimed(err) || upstream.IsRedeemNotEnoughDays(err):
		log.Printf("activity %s: redeem tier=%s skip (already claimed or days not enough)", logfmt.Label(a.UID, a.Nickname), tier)
	default:
		log.Printf("activity %s: redeem tier=%s: %v", logfmt.Label(a.UID, a.Nickname), tier, err)
	}
	// 标记当日已处理（无论 redeem 是否成功都记一次：领取类各状态当日不再重试，
	// 避免对上游重复写；成功→无需再领，失败→当日不轰炸，次日自然日重置/上游幂等兜底）。
	s.markRewardClaimed(a.UID)
	if active(err) && err == nil {
		s.claimGrowthLottery(a, active)
	}
}

// growthEligibleTier 按当前连登天数挑选「尚未领取且达标」的最高档位。
// 返回 "" 表示无可领档（未达标或全部已领），调用方据此跳过 redeem（正常态）。
func growthEligibleTier(days int, rs *upstream.GrowthRedemptionStatus) string {
	if rs == nil {
		return ""
	}
	// 档位按 days 升序，从高到低挑最高的已达标未领档（一次领一份，每日一轮）。
	for i := len(rs.Tiers) - 1; i >= 0; i-- {
		sp := rs.Tiers[i]
		if days >= sp.Days && !rs.Claimed(sp.Tier) {
			return sp.Tier
		}
	}
	return ""
}

// claimGrowthBonus 新手礼包 + 活动补偿领取（panel 连登管家口径）。
// 两者都是幂等写：礼包每号一次（已领业务错误静默）、补偿有则领（无则业务错误静默）。
// 只在成功到账时打日志（每号一生一次的事件，不值得每日刷行）；失败静默——
// 业务错误是常态（绝大多数号早已领过），无法与真错误可靠区分，不刷 WARN。
func (s *Scheduler) claimGrowthBonus(a *auth.Auth, active func(error) bool) bool {
	credit, err := s.cfg.Upstream.ClaimGift(a)
	if !active(err) {
		return false
	}
	if err == nil && credit > 0 {
		log.Printf("activity %s: gift ok (+%d credit)", logfmt.Label(a.UID, a.Nickname), credit)
	}
	credit, err = s.cfg.Upstream.ClaimCompensation(a)
	if err == nil && credit > 0 {
		log.Printf("activity %s: compensation ok (+%d credit)", logfmt.Label(a.UID, a.Nickname), credit)
	}
	return active(err)
}

// makeupYesterday 昨日漏签且有补签卡时自动补签（保住连登连续天数，panel 口径）。
// 连续天数一断就要重攒 7 天，一张卡代价远小——有漏签 + 有卡即补。
// 判据链：heatmap 昨日格 score==0（漏签）→ streak.makeup_cards.balance>0（有卡）
// → POST makeup-cards/use {"target_date":昨日}。
// 无卡 / 无漏签 / 无该日格 / 查询失败均静默返回 false（不影响主流程）；
// 补签成功打一行日志并返回 true（调用方重读 streak 天数挑档）。
func (s *Scheduler) makeupYesterday(a *auth.Auth, active func(error) bool) bool {
	cells, err := s.cfg.Upstream.GrowthHeatmap(a)
	if !active(err) || err != nil {
		return false // 只读判据失败：静默（每日重试，无写风险）
	}
	yesterday := upstream.GrowthYesterdayDate(time.Now())
	score, ok := upstream.HeatmapDayScore(cells, yesterday)
	if !ok || score != 0 {
		return false // 昨日有分或无判据：无需补签
	}
	// 有漏签 → 查补签卡余额（streak 端点同一响应体）。
	st, err := s.cfg.Upstream.GrowthStreakWithCards(a)
	if !active(err) || err != nil || st.MakeupCards.Balance <= 0 {
		return false // 无卡或查询失败：静默（次日再判）
	}
	err = s.cfg.Upstream.UseMakeupCard(a, yesterday)
	if err != nil {
		active(err)
		log.Printf("activity %s: makeup %s: %v", logfmt.Label(a.UID, a.Nickname), yesterday, err)
		return false
	}
	log.Printf("activity %s: makeup ok %s (+streak kept)", logfmt.Label(a.UID, a.Nickname), yesterday)
	return active(nil)
}

// claimGrowthLottery 消耗连登奖励赠与的抽奖次数。仅抽 balance>0 的次数；无次数跳过
// （400 insufficient 正常态静默）；抽奖未开启（400 lottery disabled）静默。
// client_token 每次 draw 必须新键（security-relevant，见 upstream.GrowthLotteryDraw）。
func (s *Scheduler) claimGrowthLottery(a *auth.Auth, active func(error) bool) {
	chances, err := s.cfg.Upstream.GrowthLotteryChances(a)
	if err != nil {
		active(err)
		log.Printf("WARN: activity %s: lottery-chances: %v", logfmt.Label(a.UID, a.Nickname), err)
		return
	}
	if !active(nil) {
		return
	}
	if chances <= 0 {
		log.Printf("activity %s: lottery skip (no chances)", logfmt.Label(a.UID, a.Nickname))
		return
	}
	res, err := s.cfg.Upstream.GrowthLotteryDraw(a, "") // 每次自动新 client_token
	active(err)
	switch {
	case err == nil:
		log.Printf("activity %s: lottery drawn prize=%s (%s)", logfmt.Label(a.UID, a.Nickname), res.PrizeName, res.PrizeType)
	case upstream.IsLotteryNoChance(err) || upstream.IsLotteryDisabled(err):
		log.Printf("activity %s: lottery skip (no chances or disabled)", logfmt.Label(a.UID, a.Nickname))
	default:
		log.Printf("activity %s: lottery draw: %v", logfmt.Label(a.UID, a.Nickname), err)
	}
}

// rewardClaimedToday 该账号当日是否已处理过连登奖励领取（自然日 CST）。
func (s *Scheduler) rewardClaimedToday(uid string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.rewardClaimed[uid] == travelDay(time.Now())
}

// markRewardClaimed 记录该账号当日已处理连登奖励领取。
func (s *Scheduler) markRewardClaimed(uid string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.rewardClaimed[uid] = travelDay(time.Now())
}

// keepaliveRefreshWindow 保活只刷「AT 剩余有效期小于该窗口」的号。
//
// 为什么需要这道闸：refresh 响应实测 expiresIn=5184000 秒 = **60 天**
// （internal/upstream/client.go 的 preserveExpiry 分支，client.go:1215-1222），
// 而旧行为每天都把全池号刷一遍 —— 每个令牌一生要打 60 倍于必要的刷新请求，且 30+ 个号
// 集中在同一分钟刷新，正是上游判「过频」的直接诱因（v2.11.12 #413 的 429 提示）。
//
// 旧注释把后果写成「429 → AT 过期 → 网关 401 → 大批账号同时 401」，这条因果链在代码里
// 没有依据：刷新失败不会让已签发的 AT 提前失效（ExpiresAt 只在 RefreshToken **成功**
// 时写回，见 client.go 的写回段），而纯 401 另有 ErrAuthRejected 分类
// （client.go:51-59），与 429 无因果关系。闸门的真实收益是：把刷新量从 30+/天 降到
// 临近到期的 0~3/天，减少无谓的 token 轮换与上游限流/风控暴露，并让 keepalive 日志
// 不再被 429 噪声淹没。
const keepaliveRefreshWindow = 72 * time.Hour

// keepaliveMaxRefreshAge 即使 AT 还很久，也至少每 14 天刷新一次。
//
// 为什么需要它：一次 refresh 会**同时轮换 refresh-token**（client.go 的写回段把
// accessToken 与 refreshToken 一起更新，上游实测两者一起 rotate）。旧行为每天全刷
// 顺带完成轮换；只按 72h 窗口刷，一个 60 天有效期的号会连续 ~57 天不动 RT。上游对 RT
// 的服务端有效期 / 撤销策略不公开，长期不轮换的风险不可控，故用 14 天上限兜底：每号
// 每个令牌生命周期的刷新次数从 ~60 次降到 ~4 次，又不让 RT 长期停滞。
//
// 计时优先使用刷新成功时保存的时间。权重等配置写盘不应推迟轮换。
const keepaliveMaxRefreshAge = 14 * 24 * time.Hour

// 到期未知时保留原有的每日检查间隔，和请求前的刷新判断共用。
const keepaliveUnknownExpiryGap = auth.UnknownExpiryRefreshGap

// authLastWrite 仅在没有可靠刷新时间时估算最近更新时间。
// FilePath 为空或 stat 失败返回 ok=false，调用方按「无法判断上次刷新」处理。
func authLastWrite(a *auth.Auth) (time.Time, bool) {
	if a == nil || a.FilePath == "" {
		return time.Time{}, false
	}
	fi, err := os.Stat(a.FilePath)
	if err != nil {
		return time.Time{}, false
	}
	return fi.ModTime(), true
}

// keepaliveRefreshDue 先判断真实到期和提前窗口，再检查最长轮换间隔。
// 文件时间只能为旧账号提供补充依据，不能推迟到期或替代明确的刷新成功时间。
func keepaliveRefreshDue(a *auth.Auth, now time.Time) bool {
	if a == nil {
		return false
	}
	timing := a.RefreshTiming()
	// 仅旧账号可能同时缺少到期时间和刷新记录。已记录的异常时间（如时钟回拨）
	// 交给 Due 处理，不能因文件刚写过而忽略。
	if timing.ExpiresAt <= 0 && timing.SucceededAt == 0 {
		last, known := authLastWrite(a)
		return !known || last.After(now) || now.Sub(last) >= keepaliveUnknownExpiryGap
	}
	if timing.Due(now, keepaliveRefreshWindow) {
		return true
	}
	last, known := timing.LastSuccess(now)
	if !known {
		last, known = authLastWrite(a)
	}
	return known && now.Sub(last) >= keepaliveMaxRefreshAge
}

// RunKeepaliveNow 立即跑一轮按需 token 保活；刷新成功的号清 session 死亡计数。
// 12153 禁用走 Pool.NoteSessionDead 的**连续计数**语义：一次刷新失败不再立即杀号，
// 连续 sessionDeadThreshold 次（3 次）才禁用（P0-1：13 个 disabled 号全是历史误判）。
// 刷新成功 → ClearSessionDead 清计数（错误判定的账号有复活路径）。
//
// 保活仍只处理到期或久未续期的账号。明确撤销、刷新凭证过期或账号受限时
// 停止该账号的调度。普通 401 和刷新 12153 按连续失败计数。
func (s *Scheduler) RunKeepaliveNow() { s.runKeepalive(context.Background()) }

func (s *Scheduler) runKeepalive(ctx context.Context) {
	checked, okN, failed, skipped := 0, 0, 0, 0
	defer func() {
		log.Printf("keepalive done: checked=%d ok=%d failed=%d skipped=%d", checked, okN, failed, skipped)
	}()
	first := true
	for _, st := range s.batchAccounts(ctx) {
		if st.RealmUnavailable || st.Disabled || s.cfg.Pool.RiskPaused(st.UID) {
			skipped++
			continue
		}
		a := s.cfg.Pool.AuthByUID(st.UID)
		if a == nil || a.RefreshTokenValue() == "" {
			skipped++
			continue
		}
		// 判断到期和提交使用同一份凭据。排队期间别的任务可能已续期。
		current := a.AccessUnchanged()
		before := a.RefreshSnapshot()
		before.FilePath = a.FilePath // 旧账号可能只有文件时间可供判断
		if !keepaliveRefreshDue(before, time.Now()) {
			skipped++
			continue
		}
		if !s.waitAccount(ctx, &first, 2*time.Second) {
			return
		}
		if ctx.Err() != nil {
			return
		}
		if !current() || !s.cfg.Pool.TaskCurrent(a) || !s.startAccount(ctx, a) {
			skipped++
			continue
		}
		checked++
		scope := pool.ScopeOf(a)
		if err := s.refreshTaskAccount(ctx, a, before); err != nil {
			if _, waiting := upstream.RefreshBackoff(err); waiting {
				skipped++
				continue
			}
			if errors.Is(err, upstream.ErrRefreshSuperseded) {
				skipped++
				log.Printf("keepalive %s: %v, skip", logfmt.Label(st.UID, st.Nickname), err)
				continue
			}
			var ue *upstream.Error
			// 429 是上游限流，不是账号故障：记跳过，别算失败、也别触发 session_dead 计数。
			if errors.As(err, &ue) && ue.Kind == upstream.ErrSoftRate {
				skipped++
				log.Printf("keepalive %s: rate limited upstream, skip", logfmt.Label(st.UID, st.Nickname))
				continue
			}
			failed++
			log.Printf("keepalive %s: %v", logfmt.Label(st.UID, st.Nickname), err)
			s.noteAuthFailure(a, err, true, current, scope)
			continue
		}
		okN++
		log.Printf("keepalive %s: ok", logfmt.Label(st.UID, st.Nickname))
	}
}
