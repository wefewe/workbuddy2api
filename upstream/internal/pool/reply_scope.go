package pool

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"

	"workbuddy2api/internal/auth"
)

// ReplyScope 是请求发出时的计费和限流归属。允许同一账号更新凭据，
// 不允许把旧版本、旧企业的费用和等待写到同 UID 的另一个账号。
// 登录失败仍需更严格的对象和凭据版本检查，见 selectedLocked。
type ReplyScope struct {
	uid, realm, enterprise string
}

func ScopeOf(a *auth.Auth) ReplyScope {
	if a == nil {
		return ReplyScope{}
	}
	return ReplyScope{uid: a.UID, realm: a.NativeRealm(), enterprise: a.EnterpriseID}
}

func (s ReplyScope) Matches(a *auth.Auth) bool {
	return s.uid != "" && a != nil && s == ScopeOf(a)
}

// 跨重启只需要相等性，不把企业名或凭据写入池状态。
func (s ReplyScope) billingID() string {
	raw, _ := json.Marshal([3]string{s.uid, s.realm, s.enterprise})
	id := sha256.Sum256(raw)
	return hex.EncodeToString(id[:])
}

// 调用方持有 p.mu。未传范围供原有后台管理接口使用。
func scopeMatches(e *entry, scope []ReplyScope) bool {
	if e == nil {
		return false
	}
	for _, s := range scope {
		if !s.Matches(e.a) {
			return false
		}
	}
	return true
}

// 账号在途时可能被改名停用。其后的服务端等待仍然有效，不能因文件暂时
// 不在活动目录就丢弃。隔离记录只接受与原计费归属完全匹配的回执，
// 不接受仅提供 UID 的写入，也不会因回执重新加载凭据。
func (p *Pool) cooldownTargetLocked(uid string, scope []ReplyScope) *entry {
	if e := p.byUID[uid]; e != nil {
		if scopeMatches(e, scope) {
			return e
		}
		return nil
	}
	e := p.quarantined[uid]
	if e == nil || len(scope) == 0 || e.billingID == "" {
		return nil
	}
	for _, s := range scope {
		if s.uid != uid || s.billingID() != e.billingID {
			return nil
		}
	}
	return e
}
