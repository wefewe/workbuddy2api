package pool

import (
	"crypto/hmac"
	"math"
	"time"

	"workbuddy2api/internal/auth"
)

// 初始状态和旧快照的 0 代表未知。只有明确查到零余额或已知正额被扣完时，
// 才和其他低余额一起参与保底过滤。换号、换证或状态不完整时不继承此标记。
type knownZero struct {
	At    int64  `json:"at_ns"`
	Proof string `json:"proof"`
}

func (e *entry) confirmZero() {
	e.zeroBalance = nil
	if e.credits == 0 {
		at := e.balanceChanged
		if proof := sessionProof(e.a, "wb-zero-v1", at); proof != "" {
			e.zeroBalance = &knownZero{At: at, Proof: proof}
		}
	}
}

func (e *entry) currentZero() *knownZero {
	z := e.zeroBalance
	if e.credits != 0 || z == nil || z.At <= 0 || z.At > time.Now().UnixNano() || z.Proof == "" ||
		!hmac.Equal([]byte(z.Proof), []byte(sessionProof(e.a, "wb-zero-v1", z.At))) {
		return nil
	}
	return z
}

// 仅保存网关已应用且计入后续扣费的到期估计，不把面板文件当作重启时的余额。
// 证明与面板回执分离，并核对同一快照的总余额，防止跨账号或混合快照。
type stateExpiry struct {
	StartedAtNS int64         `json:"started_at_ns"`
	Window      time.Duration `json:"window_ns"`
	Expiring    int64         `json:"expiring"`
	FirstAt     int64         `json:"first_at"`
	FirstDay    int64         `json:"first_day"`
	Spent       float64       `json:"spent"`
	Proof       string        `json:"proof"`
}

func (s *stateExpiry) proof(a *auth.Auth, credits int64) string {
	return sessionProof(a, "wb-expiry-v1", credits, s.StartedAtNS, int64(s.Window),
		s.Expiring, s.FirstAt, s.FirstDay, int64(math.Float64bits(s.Spent)))
}

func (e *entry) saveExpiry(now time.Time) *stateExpiry {
	x := e.creditExpiry
	if x == nil || e.fileID == "" || e.creditsExpiring <= 0 || !x.current(e, now) ||
		math.IsNaN(x.spent) || math.IsInf(x.spent, 0) {
		return nil
	}
	s := &stateExpiry{StartedAtNS: x.started.UnixNano(), Window: x.window, Expiring: e.creditsExpiring,
		FirstAt: x.firstAt, FirstDay: x.firstDayAmount, Spent: x.spent}
	s.Proof = s.proof(e.a, e.credits)
	if s.Proof == "" || !x.session() {
		return nil
	}
	return s
}

func (e *entry) restoreExpiry(s *stateExpiry, now time.Time) {
	if s.Window <= 0 || s.Expiring <= 0 || s.Expiring > e.credits || s.FirstDay < 0 ||
		s.Spent < 0 || s.Proof == "" || !e.a.RealmAllowed() {
		return
	}
	x := &expiryEstimate{started: time.Unix(0, s.StartedAtNS), window: s.Window, firstAt: s.FirstAt,
		firstDayAmount: s.FirstDay, spent: s.Spent, account: e.a, session: e.a.AccessUnchanged(),
		scope: ScopeOf(e.a), version: e.balanceVersion}
	if hmac.Equal([]byte(s.Proof), []byte(s.proof(e.a, e.credits))) && x.current(e, now) {
		e.creditExpiry, e.creditsExpiring = x, s.Expiring
	}
}
