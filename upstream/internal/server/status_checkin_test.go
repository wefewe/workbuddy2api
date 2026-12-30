package server

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"workbuddy2api/internal/auth"
	"workbuddy2api/internal/pool"
	"workbuddy2api/internal/upstream"
)

func TestStatusCheckinScope633(t *testing.T) {
	a := &auth.Auth{UID: "cn", EnterpriseID: "private-team", AccessToken: "private-at", RefreshToken: "private-rt", ExpiresAt: 9999999999}
	p := testPoolWith(a, &auth.Auth{UID: "global", Domain: "www.workbuddy.ai"})
	defer p.Close()
	before := time.Now().Unix()
	if !p.NoteCheckinFor(a, a.AccessUnchanged(), pool.ScopeOf(a)) {
		t.Fatal("fixture was not recorded")
	}
	h := NewHandler(Config{Pool: p, Upstream: upstream.New()})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/status", nil))
	var status struct {
		Accounts []struct {
			Realm string `json:"realm"`
			At    *int64 `json:"checkin_at"`
			Scope string `json:"checkin_scope"`
		} `json:"accounts"`
	}
	if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &status) != nil || len(status.Accounts) != 2 {
		t.Fatal("invalid status response")
	}
	c, g := status.Accounts[0], status.Accounts[1]
	want := fmt.Sprintf("%x", sha256.Sum256([]byte(`["cn","cn","private-team"]`)))
	if c.Realm != "cn" || c.At == nil || *c.At < before || *c.At > time.Now().Unix() || c.Scope != want ||
		g.Realm != "global" || g.At == nil || *g.At != 0 || g.Scope != "" ||
		strings.Contains(rec.Body.String(), "private-") || strings.Contains(rec.Body.String(), "checkin_proof") {
		t.Fatal("wrong check-in scope or private session material in /status")
	}
}
