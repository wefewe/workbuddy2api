package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"workbuddy2api/internal/auth"
	"workbuddy2api/internal/pool"
)

func sessionAdminFixture(t *testing.T) (*Handler, *pool.Pool, string) {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "workbuddy-account.json")
	if err := os.WriteFile(path, []byte(`{"uid":"u1","accessToken":"old-token","realm":"cn"}`), 0600); err != nil {
		t.Fatal(err)
	}
	accounts, err := auth.LoadDir(dir)
	if err != nil || len(accounts) != 1 {
		t.Fatal("missing initial fixture")
	}
	p := testPoolWith(accounts...)
	t.Cleanup(p.Close)
	return NewHandler(Config{Pool: p, AdminEnabled: true}), p, path
}

func TestAdminSessionSyncAdvertisedAndHealthyLoginRechecked(t *testing.T) {
	h, p, path := sessionAdminFixture(t)
	assertStatus := func(handler *Handler, enabled bool, count float64) {
		t.Helper()
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest("GET", "/status", nil))
		var payload struct {
			Accounts []map[string]any `json:"accounts"`
		}
		if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &payload) != nil || len(payload.Accounts) != 1 {
			t.Fatal("invalid status endpoint")
		}
		account := payload.Accounts[0]
		if v, present := account["session_sync"]; present != enabled || (enabled && v != true) {
			t.Fatal("wrong management capability")
		}
		if n, present := account["auth_failures"]; present != (count > 0) || (present && n != count) {
			t.Fatal("wrong auth streak")
		}
	}
	assertStatus(NewHandler(Config{Pool: p}), false, 0)
	assertStatus(h, true, 0)
	if err := os.WriteFile(path, []byte(`{"uid":"u1","accessToken":"active-renewed","realm":"cn"}`), 0600); err != nil {
		t.Fatal(err)
	}
	rec, out := doAdmin(t, h, http.MethodPost, "/admin/accounts/u1/revive", `{"scope":"session"}`)
	if rec.Code != 200 || out.Disabled || p.AuthByUID("u1").AccessTokenValue() != "active-renewed" {
		t.Fatal("healthy login was not re-read")
	}
	p.NoteSessionDead("u1")
	assertStatus(h, true, 1)
}

func TestAdminReviveSessionPreservesOtherStops(t *testing.T) {
	const action = "/admin/accounts/u1/revive"
	const scope = `{"scope":"session"}`
	h, p, path := sessionAdminFixture(t)
	prev := p.AuthByUID("u1")
	p.SetSingleAccount(true)
	done := p.Lease(p.Pick("m"))
	if done == nil {
		t.Fatal("fixture not leased")
	}
	p.SetManualDisabled("u1", true, "maintenance")
	p.CooldownSoftForModel("u1", time.Hour, time.Now().Add(time.Hour), "m", "6004 model rate limit")
	p.PauseRefreshRateLimited("u1", time.Hour)
	p.Disable("u1", "401 token revoked")
	if err := os.WriteFile(path, []byte(`{"uid":"u1","accessToken":"new-token","realm":"cn","credit_reserve":42}`), 0600); err != nil {
		t.Fatal(err)
	}
	rec, out := doAdmin(t, h, http.MethodPost, action, scope)
	if rec.Code != 200 || !out.Changed || out.Disabled || !out.ManualDisabled || out.ManualReason != "maintenance" || !p.RiskPaused("u1") {
		t.Fatalf("unexpected state: %d %+v", rec.Code, out)
	}
	a := p.AuthByUID("u1")
	if a == nil || a == prev || a.AccessTokenValue() != "new-token" || a.CreditReserve != 42 {
		t.Fatal("re-enabled the wrong file version")
	}
	p.DisableFor(prev, "12153 session dead")
	if st, _ := p.Status("u1"); st.Disabled {
		t.Fatal("old pending response re-disabled account")
	}
	p.SetManualDisabled("u1", false, "")
	p.ClearRefreshRisk("u1")
	if p.Pick("other") != nil {
		t.Fatal("new session overlapped old lease")
	}
	done()
	if p.Pick("m") != nil || p.Pick("other") != a {
		t.Fatal("lost model cooldown or failed to resume")
	}
	p.NoteAuthFailureFor(a, "401 auth rejected")
	rec, out = doAdmin(t, h, http.MethodPost, action, scope)
	if rec.Code != 200 || !out.Changed || out.Disabled {
		t.Fatal("did not clear partial failure streak")
	}
	for i := 1; i < pool.SessionDeadThreshold(); i++ {
		if p.NoteAuthFailureFor(p.AuthByUID("u1"), "401 auth rejected") {
			t.Fatal("previous streak carried over")
		}
	}
	if _, out = doAdmin(t, h, http.MethodPost, action, scope); !out.Changed {
		t.Fatal("streak reset missing")
	}
	if _, out = doAdmin(t, h, http.MethodPost, action, scope); out.Changed {
		t.Fatal("reset was not idempotent")
	}
}

func TestAdminReviveSessionCannotClearPolicyOrMalformedScope(t *testing.T) {
	h, p, _ := sessionAdminFixture(t)
	p.Disable("u1", "account restricted by upstream (policy restriction)")
	const action = "/admin/accounts/u1/revive"
	for _, body := range []string{`{"scope":"all"}`, `{"scope":`, `{"scope":null}`, `{"Scope":"session"}`, `{"scope":"session"}{}`, "null", strings.Repeat(" ", 4100)} {
		rec, _ := doAdmin(t, h, http.MethodPost, action, body)
		if rec.Code != 400 {
			t.Fatalf("invalid scope accepted: %d", rec.Code)
		}
	}
	rec, out := doAdmin(t, h, http.MethodPost, action, `{"scope":"session"}`)
	if rec.Code != 200 || out.Changed || !out.Disabled {
		t.Fatal("policy restriction was removed by re-login")
	}
	rec, out = doAdmin(t, h, http.MethodPost, action, "")
	if rec.Code != 200 || !out.Changed || out.Disabled {
		t.Fatal("explicit manual revive changed semantics")
	}
}

func TestAdminReviveSessionRequiresMatchingDiskAccount(t *testing.T) {
	h, p, path := sessionAdminFixture(t)
	p.Disable("u1", "12153 session dead")
	for _, raw := range []string{
		`{"accessToken":"private"`,
		`{"uid":"other","accessToken":"private","realm":"cn"}`,
		`{"uid":"u1","accessToken":"private","realm":"global"}`,
		`{"uid":"u1","accessToken":"private","realm":"cn","enterpriseId":"different"}`,
		"",
	} {
		var err error
		if raw != "" {
			err = os.WriteFile(path, []byte(raw), 0600)
		} else {
			err = os.Remove(path)
		}
		if err != nil {
			t.Fatal(err)
		}
		rec, _ := doAdmin(t, h, http.MethodPost, "/admin/accounts/u1/revive", `{"scope":"session"}`)
		if rec.Code != http.StatusConflict || strings.Contains(rec.Body.String(), "private") || strings.Contains(rec.Body.String(), path) {
			t.Fatalf("unchecked credentials or sensitive response: %d", rec.Code)
		}
		if st, ok := p.Status("u1"); !ok || !st.Disabled {
			t.Fatal("cleared account on failed verification")
		}
	}
}
