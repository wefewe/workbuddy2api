package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"workbuddy2api/internal/session"
	"workbuddy2api/internal/upstream"
)

func TestActiveAccountNoReplayWithMultipleMembers(t *testing.T) {
	const chat = "/v1/chat/completions"
	for _, tc := range []struct {
		path, body string
		code       int
		reply      string
	}{
		{chat, reserveChatBody, 429, "rate limited"},
		{chat, reserveChatBody, 401, "login refused"},
		{chat, reserveChatBody, 403, `{"code":12153,"msg":"session dead"}`},
		{chat, reserveChatBody, 502, "upstream unavailable"},
		{"/v1/tools/search", reserveSearchBody, 429, "limit"},
		{"/v1/tools/search", reserveSearchBody, 401, "refused"},
		{"/v1/images/generations", `{"model":"cn:hunyuan-image-alpha","prompt":"x"}`, 401, "refused"},
		{"/v1/videos/generations", `{"model":"cn:minimax-video-h3","prompt":"x","seconds":4,"wait":false}`, 429, "limit"},
	} {
		t.Run(fmt.Sprintf("%s_%d", tc.path, tc.code), func(t *testing.T) {
			c := upstream.New()
			var calls atomic.Int32
			tr := roundTripFunc(func(r *http.Request) (*http.Response, error) {
				calls.Add(1)
				return singleResponse(tc.code, tc.reply), nil
			})
			c.ChatHTTP.Transport, c.HTTP.Transport = tr, tr
			h := newSearchHandler(c, reserveAuth("alpha001-private", 0), reserveAuth("bravo002-private", 0), reserveAuth("charlie3-private", 0))
			p := h.cfg.Pool
			p.SetAccountPolicy(false, 2)
			if p.Pick("glm-5.2") == nil {
				t.Fatal("no first member")
			}
			before := p.AvailableUIDsForRealm("cn")
			w := postWithReserve(h, tc.path, tc.body)
			if w.Code < 400 || calls.Load() != 1 || len(before) != 2 || p.ActiveStatus().CN != 2 {
				t.Fatalf("status=%d calls=%d members=%+v", w.Code, calls.Load(), p.ActiveStatus())
			}
			for _, uid := range p.AvailableUIDsForRealm("cn") {
				if !slices.Contains(before, uid) {
					t.Fatal("standby added after failure")
				}
			}
		})
	}
}

func TestActiveAccountSessionStatusAndBusyMedia(t *testing.T) {
	a, b, c := reserveAuth("alpha001-private", 0), reserveAuth("bravo002-private", 0), reserveAuth("charlie3-private", 0)
	p := testPoolWith(a, b, c)
	fake := &reserveTransport{}
	sess := session.New(session.Config{TTL: time.Minute, Store: newBindStore(), Available: func() []string { return []string{a.UID, b.UID, c.UID} }})
	h := NewHandler(Config{Pool: p, Session: sess, Upstream: fake.client(), MaxRotate: 3})
	p.SetMaxInFlight(1)
	p.SetAccountPolicy(false, 2)
	readStatus := func(limit, cn int) {
		t.Helper()
		r := httptest.NewRequest("GET", "/status", nil)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		var payload struct {
			Active map[string]any `json:"active_accounts"`
		}
		if json.Unmarshal(w.Body.Bytes(), &payload) != nil || w.Code != 200 || len(payload.Active) != 3 || payload.Active["limit"] != float64(limit) || payload.Active["cn"] != float64(cn) || payload.Active["global"] != float64(0) {
			t.Fatalf("unexpected projection %+v", payload.Active)
		}
	}
	readStatus(2, 0)
	p.Pick("glm-5.2")
	roster := p.AvailableUIDsForRealm("cn")
	if len(roster) != 2 {
		t.Fatal("missing members")
	}
	readStatus(2, 2)
	var outsider string
	for _, uid := range []string{a.UID, b.UID, c.UID} {
		if !slices.Contains(roster, uid) {
			outsider = uid
		}
	}
	for i, uid := range append(roster, outsider) {
		sess.Bind("conv-1", uid)
		w := postWithReserve(h, "/v1/chat/completions", reserveChatBody)
		if w.Code != 200 || fake.sent.Load() != int32(i+1) {
			t.Fatalf("chat %d %s", w.Code, w.Body)
		}
		st, _ := p.Status(uid)
		if (i < 2 && st.SuccessCount != 1) || (i == 2 && st.SuccessCount != 0) {
			t.Fatalf("sticky assignment mismatch, request %d count %d", i, st.SuccessCount)
		}
	}
	for _, uid := range roster {
		done := p.Lease(p.AuthByUID(uid))
		if done == nil {
			t.Fatal("missing lease")
		}
		defer done()
	}
	w := postWithReserve(h, "/v1/images/generations", `{"model":"cn:hunyuan-image-alpha","prompt":"x"}`)
	if w.Code != 503 || fake.sent.Load() != 3 {
		t.Fatalf("no standby allowed for busy roster: code=%d sent=%d", w.Code, fake.sent.Load())
	}
	readStatus(2, 2)
	p.SetAccountPolicy(true, 2)
	readStatus(2, 1)
	p.SetAccountPolicy(false, 0)
	readStatus(0, 0)
}

func TestActiveAccountMergedModelsStayInRealm(t *testing.T) {
	for _, mode := range []string{"merge", "cn_first"} {
		h, p := newCrossRealmTestHandler(t, mode)
		p.SetAccountPolicy(false, 2)
		a := h.pickForEffectiveRealm(nil, "m", "", mode)
		if a == nil || a.NativeRealm() != "cn" {
			t.Fatal("ambiguous model did not stay domestic")
		}
		for _, uid := range p.AvailableUIDsForRealm("cn") {
			p.CooldownSoftRate(uid, time.Minute, time.Now().Add(time.Hour), "429")
		}
		if h.pickForEffectiveRealm(nil, "m", "", mode) != nil {
			t.Fatal("used another realm on domestic cooldown")
		}
		if b := h.pickForEffectiveRealm(nil, "m", "global", ""); b == nil || b.NativeRealm() != "global" {
			t.Fatal("blocked explicit independent global request")
		}
	}
}
