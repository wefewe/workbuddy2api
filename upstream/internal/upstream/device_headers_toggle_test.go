package upstream

import (
	"net/http"
	"testing"

	"workbuddy2api/internal/auth"
)

// issue #516：device_headers: off 时完全不注入 X-Machine-ID / X-Session-ID，
// 供 A/B 排查设备头是否触发上游风控；默认（零值 Client）仍照旧注入。
func TestDeviceHeadersToggle(t *testing.T) {
	a := &auth.Auth{UID: "uid-toggle-1", AccessToken: "at"}
	on := &Client{}
	reqOn, _ := http.NewRequest("GET", "https://example.test/", nil)
	on.CommonHeaders(reqOn, a)
	if reqOn.Header.Get("X-Machine-ID") == "" || reqOn.Header.Get("X-Session-ID") == "" {
		t.Fatal("默认应注入 X-Machine-ID / X-Session-ID")
	}

	off := &Client{DisableDeviceHeaders: true}
	reqOff, _ := http.NewRequest("GET", "https://example.test/", nil)
	off.CommonHeaders(reqOff, a)
	if got := reqOff.Header.Get("X-Machine-ID"); got != "" {
		t.Errorf("device_headers=off 时 X-Machine-ID 应为空，got %q", got)
	}
	if got := reqOff.Header.Get("X-Session-ID"); got != "" {
		t.Errorf("device_headers=off 时 X-Session-ID 应为空，got %q", got)
	}
}
