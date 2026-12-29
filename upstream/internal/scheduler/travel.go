// travel.go 猫猫旅行巡检状态机：随旅行时点（travel_hours，默认 09 点）对池内每个可用账号单趟推进一次。
// 仅服务已在官方服务完成领养的账号。
package scheduler

import (
	"context"
	"errors"
	"log"
	"time"

	"workbuddy2api/internal/auth"
	"workbuddy2api/internal/logfmt"
	"workbuddy2api/internal/pool"
	"workbuddy2api/internal/upstream"
)

const (
	// 保留原计划的地点。若官方不再开放该地点，不尝试其他地点。
	travelLocationID = 4

	// travelStateIdle 空闲可派出；travelStateTraveling 在途；travelStateArrived 到站可领奖。
	travelStateIdle      = "idle"
	travelStateTraveling = "traveling"
	travelStateArrived   = "arrived"
)

// travelAccountDelay 账号间限速：全量账号约 40s，避免上游风控。测试可置 0。
var travelAccountDelay = 800 * time.Millisecond

// activityAccountDelay 活跃上报账号间限速：与旅行同口径，避免上游风控。测试可置 0。
var activityAccountDelay = 800 * time.Millisecond

// activityReportGap 同一账号内连续上报之间的间隔：5 连发模拟同一会话多轮对话，
// 秒发易触发风控，故 1.5s 一条。测试可置 0。
var activityReportGap = 1500 * time.Millisecond

// sleepCtx 可取消的等待：ctx 取消立即返回 false（优雅停机不必等 sleep 醒来），
// 等满返回 true。d<=0 立即放行（测试把延迟置 0 时不白等）。
// 替换 time.Sleep：账号间/账号内限速值不变，只换等待方式。
func sleepCtx(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return ctx.Err() == nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// cstZone 上游每日重置按自然日 00:00 CST（Asia/Shanghai）。中国无夏令时，固定 +8 即可，
// 不依赖容器 tzdata。
var cstZone = time.FixedZone("CST", 8*60*60)

// travelDay 返回 t 所属的上游自然日（CST），格式 2006-01-02。
func travelDay(t time.Time) string {
	return t.In(cstZone).Format("2006-01-02")
}

// RunTravelNow 立即对池内所有可用账号执行一趟旅行巡检（无 ctx 的外部入口：
// 测试与潜在的手动触发——cmd 侧从未接线，不存在 cmd/travel 入口，部署验证
// 场景由 RunActivityNow 覆盖）。内部走 runTravel，取背景 ctx（不可取消，
// 语义与引入前 time.Sleep 版一致）。
func (s *Scheduler) RunTravelNow() {
	s.runTravel(context.Background())
}

// runTravel 旅行任务每批只执行一次，按账号遵守服务端等待时间。
func (s *Scheduler) runTravel(ctx context.Context) {
	if !s.travelMu.TryLock() {
		return
	}
	defer s.travelMu.Unlock()
	for uid, until := range s.travelWait {
		if !time.Now().Before(until) {
			delete(s.travelWait, uid)
		}
	}
	first := true
	for _, st := range s.cfg.Pool.List() {
		if ctx.Err() != nil {
			return
		}
		if st.Disabled || s.cfg.Pool.RiskPaused(st.UID) || time.Now().Before(s.travelWait[st.UID]) {
			continue
		}
		a := s.cfg.Pool.AuthByUID(st.UID)
		if a == nil || a.SkipTasks || a.RefreshTokenValue() == "" || a.NativeRealm() != "cn" || a.EnterpriseID != "" {
			continue
		}
		if !first && !sleepCtx(ctx, s.accountGap(ctx, travelAccountDelay)) {
			return
		}
		first = false
		s.travelOne(ctx, a)
	}
}

// 不从时间戳推断已到站。每次计划只信本轮状态和配置，最多执行一次原有操作。
func (s *Scheduler) travelOne(ctx context.Context, a *auth.Auth) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	unchanged, scope, day := a.AccessUnchanged(), pool.ScopeOf(a), travelDay(time.Now())
	current := func() bool {
		exp := a.RefreshTiming().ExpiresAt
		return ctx.Err() == nil && unchanged() && scope.Matches(a) && s.cfg.Pool.TaskCurrent(a) &&
			(exp <= 0 || exp > time.Now().Unix()) && day == travelDay(time.Now())
	}
	if !current() {
		return
	}
	label := logfmt.Label(a.UID, a.Nickname)
	fail := func(err error, write bool) {
		var ue *upstream.Error
		if errors.As(err, &ue) && (ue.Status == 429 || ue.Kind == upstream.ErrSoftRate || ue.RetryAfter > 0) {
			s.travelWait[a.UID] = time.Now().Add(max(5*time.Minute, ue.RetryAfter))
			log.Printf("travel %s: skip (travel request paused)", label)
			return
		}
		s.noteAuthFailure(a, err, false, unchanged, scope)
		switch {
		case write:
			log.Printf("travel %s: skip (travel result unconfirmed)", label)
		case errors.Is(err, upstream.ErrTravelUnavailable):
			log.Printf("travel %s: skip (travel unavailable)", label)
		case errors.Is(err, upstream.ErrBuddySetup):
			log.Printf("travel %s: skip (buddy setup required)", label)
		default:
			log.Printf("travel %s: skip (travel status unconfirmed)", label)
		}
	}
	session := s.cfg.Upstream.NewTravelSession(a, current)
	buddy, err := session.BuddyInfo(ctx)
	if err != nil {
		fail(err, false)
		return
	}
	if buddy == nil {
		fail(upstream.ErrBuddySetup, false)
		return
	}
	ts, err := session.Status(ctx)
	if err != nil {
		fail(err, false)
		return
	}
	if ts.BuddyID != 0 && ts.BuddyID != buddy.ID {
		log.Printf("travel %s: skip (travel status unconfirmed)", label)
		return
	}
	switch ts.State {
	case travelStateTraveling:
		log.Printf("travel %s: skip (traveling record=%d)", label, ts.RecordID)
		return
	case travelStateIdle:
		if *ts.DailyLimitReached {
			log.Printf("travel %s: skip (daily limit reached)", label)
			return
		}
		if err := session.CheckConfig(ctx, travelLocationID); err != nil {
			fail(err, false)
			return
		}
		if err := session.Depart(ctx, travelLocationID); err != nil {
			fail(err, true)
			return
		}
		log.Printf("travel %s: depart ok location=%d", label, travelLocationID)
	case travelStateArrived:
		if ts.RecordID <= 0 {
			log.Printf("travel %s: claim skipped (arrived but no record_id)", label)
			return
		}
		if err := session.CheckConfig(ctx, 0); err != nil {
			fail(err, false)
			return
		}
		reward, err := session.Claim(ctx, ts.RecordID)
		if err != nil {
			fail(err, true)
			return
		}
		log.Printf("travel %s: claim ok record=%d reward=%d", label, ts.RecordID, reward)
	}
}
