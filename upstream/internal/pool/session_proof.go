package pool

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"strconv"
	"strings"

	"workbuddy2api/internal/auth"
)

// 只用当前会话生成特定用途、绑定内容的 HMAC。凭据本身和可复用的会话指纹
// 都不写入快照。面板和网关使用 UTF-8、十进制整数、NUL 分隔，无尾分隔符。
func sessionProof(a *auth.Auth, purpose string, values ...int64) string {
	s := a.RefreshSnapshot()
	if s.UID == "" || strings.ContainsRune(s.UID, 0) || strings.ContainsRune(s.EnterpriseID, 0) ||
		!auth.ValidRefreshCredential(s.AccessToken) || (s.RefreshToken != "" && !auth.ValidRefreshCredential(s.RefreshToken)) {
		return ""
	}
	mac := hmac.New(sha256.New, []byte(s.AccessToken+"\x00"+s.RefreshToken))
	mac.Write([]byte(strings.Join([]string{purpose, s.UID, s.NativeRealm(), s.EnterpriseID,
		strconv.FormatInt(s.ExpiresAt, 10), strconv.FormatInt(s.RefreshSucceededAt, 10)}, "\x00")))
	var buf [21]byte
	for _, n := range values {
		mac.Write(strconv.AppendInt(buf[:1], n, 10))
	}
	return hex.EncodeToString(mac.Sum(nil))
}
