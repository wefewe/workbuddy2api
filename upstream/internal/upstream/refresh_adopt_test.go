package upstream

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"workbuddy2api/internal/auth"
)

// 磁盘上的 RT 已被另一进程轮换时，只采纳有效凭据。
func TestAdoptNewerTokensFromDisk(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "workbuddy-u1.json")
	expiry := time.Now().Add(time.Hour).Unix()
	raw := []byte(fmt.Sprintf(`{"account":{"uid":"u1"},"auth":{"accessToken":"new-at","refreshToken":"new-rt","expiresAt":%d}}`, expiry))
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	a := &auth.Auth{UID: "u1", AccessToken: "old-at", RefreshToken: "old-rt", FilePath: path}
	if reused, err := syncRefreshSession(a); !reused || err != nil {
		t.Fatal("磁盘 RT 已变化，应返回 true")
	}
	if a.AccessToken != "new-at" || a.RefreshToken != "new-rt" || a.ExpiresAt != expiry {
		t.Fatal("未采纳有效的磁盘凭据")
	}
	// 第二次调用磁盘与内存一致，不应再标记 changed。
	if reused, err := syncRefreshSession(a); reused || err != nil {
		t.Fatal("磁盘与内存一致时应返回 false")
	}
}
