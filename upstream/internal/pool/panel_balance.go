package pool

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"time"

	"workbuddy2api/internal/auth"
)

// 面板在共享账号目录原子发布已完成的查账结果。只读现有目录，不额外查账、
// 签到或依赖管理接口。文件丢失、无法读取或校验不通过均沿用原有池状态。
const (
	panelBalanceScale = 100_000_000
	panelBalanceTTL   = 2 * time.Minute
	panelBalanceMax   = 32 << 10
)

type panelBalance struct {
	StartedAtNS int64     `json:"started_at_ns"`
	Credits     *int64    `json:"credits_e8"`
	Expiries    [][]int64 `json:"expiries"`
	Proof       string    `json:"proof"`
}

func panelBalanceName(uid string) string {
	id := sha256.Sum256([]byte(uid))
	return ".wb-balance-" + hex.EncodeToString(id[:]) + ".snapshot"
}

// 只查找池内账号的固定路径。凭证与查账结果分开监听，不能因查账而替换账号对象。
// 文件必须为普通文件，核对打开前后身份及实际长度。保留文件信息以跳过已处理的结果。
func (s *authWatch) pollBalances(p *Pool, dir string) {
	files, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	found := make(map[string]os.DirEntry)
	for _, f := range files {
		if strings.HasPrefix(f.Name(), ".wb-balance-") && strings.HasSuffix(f.Name(), ".snapshot") && f.Type().IsRegular() {
			found[f.Name()] = f
		}
	}
	if len(found) == 0 {
		s.balances = nil
		return
	}
	p.mu.RLock()
	accounts := make([]*auth.Auth, 0, len(p.byUID))
	for _, e := range p.byUID {
		accounts = append(accounts, e.a)
	}
	p.mu.RUnlock()
	seen := make(map[string]os.FileInfo)
	for _, a := range accounts {
		name := panelBalanceName(a.UID)
		f := found[name]
		if f == nil || a.FilePath == "" {
			continue
		}
		info, err := f.Info()
		if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > panelBalanceMax {
			continue
		}
		seen[name] = info
		if prev := s.balances[name]; prev != nil && prev.Size() == info.Size() &&
			prev.ModTime().Equal(info.ModTime()) && os.SameFile(prev, info) {
			continue
		}
		raw, err := auth.ReadAuthFile(filepath.Join(dir, name))
		if err != nil {
			delete(seen, name)
			continue
		}
		var b panelBalance
		if len(raw) > panelBalanceMax || json.Unmarshal(raw, &b) != nil ||
			b.StartedAtNS <= time.Now().Add(-panelBalanceTTL).UnixNano() {
			continue
		}
		// 目录指纹核对与读取回执之间也可能发生轮换、改名停用或删除。
		// 只在回执变化时复核这一个文件，绝不在持有池锁时做磁盘 I/O。
		disk, err := a.ReadStoredSession()
		if err != nil || !a.SameLoadedFile(disk) {
			delete(seen, name)
			continue
		}
		p.applyPanelBalance(a, b)
	}
	s.balances = seen
}

func (b panelBalance) verified(a *auth.Auth, now time.Time) bool {
	if b.StartedAtNS <= 0 || b.StartedAtNS > now.UnixNano() || now.UnixNano()-b.StartedAtNS >= int64(panelBalanceTTL) ||
		b.Credits == nil || *b.Credits < 0 || b.Expiries == nil || len(b.Expiries) > 512 || len(b.Proof) != sha256.Size*2 {
		return false
	}
	fields := []int64{b.StartedAtNS, *b.Credits}
	last, remaining := now.Unix(), *b.Credits
	for _, row := range b.Expiries {
		// 逐笔从总量扣除，避免整数溢出。任一批次已过期时，余额本身也不再可信。
		if len(row) != 2 || row[0] <= last || row[1] <= 0 || row[1] > remaining {
			return false
		}
		last, remaining = row[0], remaining-row[1]
		fields = append(fields, row...)
	}
	expected := sessionProof(a, "wb-balance-v1", fields...)
	return hmac.Equal([]byte(b.Proof), []byte(expected))
}

func (e *entry) balanceChangedLocked() {
	e.balanceVersion++
	e.balanceChanged = max(e.balanceChanged, time.Now().UnixNano())
}

func (p *Pool) applyPanelBalance(a *auth.Auth, b panelBalance) bool {
	q, ok := p.BeginBalanceFor(a)
	if !ok || !b.verified(a, q.started) {
		return false
	}
	q.started = time.Unix(0, b.StartedAtNS)
	p.mu.Lock()
	defer p.mu.Unlock()
	e := p.balanceTargetLocked(a, q.session, q)
	now := time.Now()
	if e == nil || e.manualDisabled || b.StartedAtNS <= e.balanceChanged || now.Before(q.started) ||
		now.Sub(q.started) >= panelBalanceTTL || (len(b.Expiries) > 0 && b.Expiries[0][0] <= now.Unix()) {
		return false
	}
	before := a.RefreshSnapshot()
	if (before.ExpiresAt != 0 && before.ExpiresAt <= now.Unix()) || before.RefreshSucceededAt > q.started.Unix() ||
		e.billingID != q.scope.billingID() || p.pendingAccessLocked(a, before) != nil || !q.session() {
		return false
	}
	// 采用网关当前窗口，与 UserResourceDetailed 一样先按 UTC+8 汇总，再取整。
	var soon, firstAt, firstDay int64
	end := now.Add(p.expiryWindow).Unix()
	for _, row := range b.Expiries {
		at, amount := row[0], row[1]
		if at > end {
			break
		}
		soon += amount
		if firstAt == 0 {
			firstAt = at
		}
		if expiryDay(at) == expiryDay(firstAt) {
			firstDay += amount
		}
	}
	// 不走签到的解冻路径。任何账号、模型、余额等待以及熔断/禁用状态均保留。
	e.credits = *b.Credits / panelBalanceScale
	e.balanceChangedLocked()
	e.confirmZero()
	p.updateExpiryLocked(e, soon/panelBalanceScale, q.WithExpiry(firstAt, firstDay/panelBalanceScale))
	p.dirty.Store(true)
	return true
}
