package pool

import (
	"crypto/sha256"
	"sync"
	"time"

	"workbuddy2api/internal/auth"
)

// 本地到期日不能覆盖资源接口明确给出的访问令牌过期。只在内存中
// 标记当前凭据，不篡改账号文件上的到期时间，也不把令牌摘要写入状态。
type accessGeneration struct {
	owner              ReplyScope
	access, refresh    [32]byte
	expires, succeeded int64
}

type accessExpiry struct {
	dispatch sync.Mutex // 仅覆盖该代提前续期和回执入账，不持有池锁等待。
	session  accessGeneration
	renewed  bool // 已因提前过期换发过一次，须先收到业务成功才能再次提前换发。
	refused  bool // 续期被拒或新令牌随即失效，本代停止提前换发，保留正常保活和重登恢复。
}

// snapshot 必须来自 RefreshSnapshot，不能读取调用中的共享凭据字段。
func generationOf(snapshot *auth.Auth) accessGeneration {
	return accessGeneration{ScopeOf(snapshot), sha256.Sum256([]byte(snapshot.AccessToken)),
		sha256.Sum256([]byte(snapshot.RefreshToken)), snapshot.ExpiresAt, snapshot.RefreshSucceededAt}
}

// NoteAccessExpiry records the refusal without counting concurrent replies as
// independent session failures. An old response can neither request a refresh
// nor extend a cooldown on a newer login.
func (p *Pool) NoteAccessExpiry(a *auth.Auth, current func() bool, wait time.Duration) bool {
	if a == nil || current == nil || supersededOnDisk(a, "401 token expired") {
		return false
	}
	before := a.RefreshSnapshot()
	p.mu.Lock()
	defer p.mu.Unlock()
	e := p.selectedLocked(a.UID, a, current)
	if e == nil || e.disabled || !a.RealmAllowed() {
		return false
	}
	if wait > 0 {
		p.cooldownSoftRateLocked(e, 0, time.Now().Add(wait), "access expired (retry-after)")
	}
	if !auth.ValidRefreshCredential(before.RefreshToken) || !auth.ValidRefreshCredential(before.AccessToken) {
		return false
	}
	session := generationOf(before)
	if prev := e.expiredAccess; prev != nil && prev.session == session {
		if prev.renewed {
			prev.renewed, prev.refused = false, true
		}
		return true
	}
	e.expiredAccess = &accessExpiry{session: session}
	return true
}

// Only compare private snapshots. A concurrent refresh can rotate just the
// refresh token or extend the lifetime without changing the access token.
func (p *Pool) pendingAccessLocked(a, before *auth.Auth) *accessExpiry {
	if a == nil || before == nil {
		return nil
	}
	e := p.selectedLocked(a.UID, a)
	if e == nil || e.expiredAccess == nil || e.expiredAccess.renewed ||
		e.expiredAccess.session != generationOf(before) {
		return nil
	}
	return e.expiredAccess
}

// Scheduled work cannot use a known-expired access token, including one whose
// refresh failed. Keep its regular renewal schedule unchanged.
func (p *Pool) PendingAccessRefresh(a, before *auth.Auth) bool {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.pendingAccessLocked(a, before) != nil
}

// AcquireAccessRefresh closes the gap between the end of the refresh flight
// and accounting for its result. A late caller must see a refusal before it
// can begin another exchange. Never hold the pool lock during that wait.
func (p *Pool) AcquireAccessRefresh(a, before *auth.Auth) (release func(), refused bool) {
	if a == nil || before == nil {
		return nil, false
	}
	p.mu.RLock()
	e := p.selectedLocked(a.UID, a)
	// An exchange can commit a new RT and timestamp while retaining the
	// rejected AT. Wait for the outcome before accepting that same AT.
	if e == nil || e.expiredAccess == nil || e.expiredAccess.renewed ||
		e.expiredAccess.session.access != sha256.Sum256([]byte(before.AccessToken)) {
		p.mu.RUnlock()
		return nil, false
	}
	pending := e.expiredAccess
	p.mu.RUnlock()
	pending.dispatch.Lock()
	p.mu.RLock()
	defer p.mu.RUnlock()
	if current := p.pendingAccessLocked(a, a.RefreshSnapshot()); current != pending {
		pending.dispatch.Unlock()
		return nil, current != nil && current.refused
	}
	return pending.dispatch.Unlock, pending.refused
}

// A successful exchange alone does not prove a newly issued token works.
// Suppress a forced exchange loop if the service immediately rejects it too.
func (p *Pool) NoteAccessRenewed(a, before *auth.Auth) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	e := p.selectedLocked(a.UID, a)
	if e == nil || e.expiredAccess == nil || e.expiredAccess.renewed ||
		e.expiredAccess.session != generationOf(before) {
		return false
	}
	next := generationOf(a.RefreshSnapshot())
	changed := next.access != e.expiredAccess.session.access
	e.expiredAccess = &accessExpiry{session: next, renewed: changed, refused: !changed}
	return changed
}
