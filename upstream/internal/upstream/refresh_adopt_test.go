package upstream

import (
	"os"
	"path/filepath"
	"testing"

	"workbuddy2api/internal/auth"
)

// 12153 跨进程兜底：磁盘上的 RT 已被另一进程轮换时，采纳磁盘值并重试。
func TestAdoptNewerTokensFromDisk(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "workbuddy-u1.json")
	raw := []byte(`{"account":{"uid":"u1"},"auth":{"accessToken":"new-at","refreshToken":"new-rt","expiresAt":123}}`)
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	a := &auth.Auth{UID: "u1", AccessToken: "old-at", RefreshToken: "old-rt", FilePath: path}
	if !adoptNewerTokensFromDisk(a) {
		t.Fatal("磁盘 RT 已变化，应返回 true")
	}
	if a.AccessToken != "new-at" || a.RefreshToken != "new-rt" || a.ExpiresAt != 123 {
		t.Fatalf("未采纳磁盘 token: at=%q rt=%q exp=%d", a.AccessToken, a.RefreshToken, a.ExpiresAt)
	}
	// 第二次调用磁盘与内存一致，不应再标记 changed。
	if adoptNewerTokensFromDisk(a) {
		t.Fatal("磁盘与内存一致时应返回 false")
	}
}
