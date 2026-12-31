package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"workbuddy2api/internal/pool"
)

// 面板按自己的到期任务解除手动冷却。网关不解析原因或提前放行，
// /status 必须保留原始手动位、独立的账号冷却以及当前积分。
func TestStatusPanelCooldown630(t *testing.T) {
	a := reserveAuth("paused", 50)
	p := testPoolWith(a)
	h := NewHandler(Config{Pool: p, AdminEnabled: true})
	const route = "/admin/accounts/paused/"
	reason := "手动冷却（到期 " + time.Now().UTC().Add(time.Hour).Format(time.RFC3339) + "）：维护"
	rec, out := doAdmin(t, h, http.MethodPost, route+"disable", `{"reason":"`+reason+`"}`)
	if rec.Code != http.StatusOK || !out.Changed || !out.ManualDisabled || out.Disabled || out.ManualReason != reason {
		t.Fatalf("pause: HTTP %d, %+v", rec.Code, out)
	}

	status := func(credits int64, healthy, cooling, disabled int) pool.Status {
		t.Helper()
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/status", nil))
		var got struct {
			Accounts []pool.Status `json:"accounts"`
			Healthy  int           `json:"healthy"`
			Cooling  int           `json:"cooling"`
			Disabled int           `json:"disabled"`
		}
		if w.Code != http.StatusOK || strings.Contains(w.Body.String(), a.AccessToken) {
			t.Fatalf("unexpected status response (HTTP %d)", w.Code)
		}
		if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		if len(got.Accounts) != 1 || got.Healthy != healthy || got.Cooling != cooling || got.Disabled != disabled ||
			len(p.AvailableUIDs()) != healthy {
			t.Fatalf("unexpected account availability: %+v", got)
		}
		row := got.Accounts[0]
		if row.UID != a.UID || row.Credits != credits || row.CreditReserve != 50 {
			t.Fatalf("lost balance during cooldown: %+v", row)
		}
		return row
	}

	p.SetCredits(a.UID, 2143)
	if row := status(2143, 0, 0, 1); !row.ManualDisabled || row.ManualReason != reason || row.Disabled || row.Cooling {
		t.Fatalf("manual cooldown: %+v", row)
	}
	p.Cooldown(a.UID, pool.CoolSoft, time.Minute, "429 rate limit")
	p.SetCredits(a.UID, 2070)
	if row := status(2070, 0, 0, 1); !row.ManualDisabled || row.ManualReason != reason || !row.Cooling || row.Disabled {
		t.Fatalf("independent timers: %+v", row)
	}
	rec, out = doAdmin(t, h, http.MethodPost, route+"enable", "")
	if rec.Code != http.StatusOK || !out.Changed || out.ManualDisabled {
		t.Fatalf("resume: HTTP %d, %+v", rec.Code, out)
	}
	row := status(2070, 0, 1, 0)
	if row.ManualDisabled || row.ManualReason != "" || row.Disabled || !row.Cooling ||
		row.CoolKind != "soft_rate" || row.CoolRemaining <= 0 || row.CoolRemaining > 60 || row.Until.IsZero() {
		t.Fatalf("cooling without a manual pause: %+v", row)
	}
	p.Cooldown(a.UID, pool.CoolSoft, 0, "expired")
	if row := status(2070, 1, 0, 0); row.Cooling || row.CoolRemaining != 0 || row.CoolKind != "" || row.Reason != "" {
		t.Fatalf("expired cooldown: %+v", row)
	}
}
