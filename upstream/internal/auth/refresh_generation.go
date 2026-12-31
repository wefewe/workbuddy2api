package auth

import (
	"crypto/sha256"
	"time"
)

// ValidRefreshCredential 要求凭证可以放入请求头。网关发送、接收和
// 识别同秒换发三处使用同样的规则，不能靠空值或无效字符证明轮换。
func ValidRefreshCredential(token string) bool {
	if token == "" || len(token) > 16<<10 {
		return false
	}
	for i := 0; i < len(token); i++ {
		if token[i] < '!' || token[i] > '~' {
			return false
		}
	}
	return true
}

// SessionObservation 用于核对同一账号尚未达到禁用阈值的会话失败。
// 只保留用于比较的摘要，不持有旧令牌，也不写入状态文件。
type SessionObservation struct {
	RefreshTiming
	access, refresh [sha256.Size]byte
	stored          bool
}

// ObserveSession 在同一把锁内取得成功时间、到期时间和两枚凭证的代次。
func (a *Auth) ObserveSession() SessionObservation {
	a.mu.Lock()
	defer a.mu.Unlock()
	o := SessionObservation{RefreshTiming: RefreshTiming{ExpiresAt: a.ExpiresAt, SucceededAt: a.RefreshSucceededAt}}
	if a.RefreshSucceededAt > 0 && a.ExpiresAt > a.RefreshSucceededAt &&
		ValidRefreshCredential(a.AccessToken) && ValidRefreshCredential(a.RefreshToken) {
		o.access = sha256.Sum256([]byte(a.AccessToken))
		o.refresh = sha256.Sum256([]byte(a.RefreshToken))
		o.stored = a.onDisk && !a.refreshWriteFailed && a.storedTokens == a.tokenVersion()
	}
	return o
}

// RotatedWithinSecond 仅在调用方已核对账号归属后使用。秒级标记相同
// 不能单独判定先后。新凭证还需已落盘、双令牌均轮换且有效期严格延长。
func (o SessionObservation) RotatedWithinSecond(previous SessionObservation, now time.Time) bool {
	return o.stored && o.SucceededAt == previous.SucceededAt && o.SucceededAt <= now.Unix() &&
		o.ExpiresAt > now.Unix() && o.ExpiresAt > previous.ExpiresAt &&
		previous.access != [sha256.Size]byte{} && o.access != previous.access && o.refresh != previous.refresh
}
