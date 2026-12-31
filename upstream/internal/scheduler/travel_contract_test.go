package scheduler

import (
	"bytes"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"workbuddy2api/internal/upstream"
)

// #618: one field at a time, then a complete idle round trip.
// Selected profile: jichie/magpie-workbuddy-tasks@6d9ad6c, docs/CONTRACT.md §10.9.
// Idle + locations: IHUI-INF-AI/IHUI-AI@eaac582, test_workbuddy_tasks.py:927,1024.
// IDs below belong to local test fixtures, never to an account.
func TestTravelPublishedShapes(t *testing.T) {
	const profile = `{"instance_id":7,"name":"test","template_id":3}`
	const idle = `{"state":"idle","buddy_id":0,"record_id":0,"location":null,"arrive_at":0,"server_now":1793201004,"daily_limit_reached":false,"duration_hours":0,"reward_credit":0}`
	const sites = `{"locations":[{"id":3,"code":"gym"},{"id":4,"code":"ancient_town"}]}`
	for _, tt := range []struct {
		name, buddy, state, config         string
		status, configCalls, depart, claim int32
	}{
		{"profile", profile, `{"state":"idle","daily_limit_reached":false}`, "", 1, 1, 1, 0},
		{"idle", `{"id":7}`, idle, "", 1, 1, 1, 0},
		{"locations", `{"id":7}`, `{"state":"idle","daily_limit_reached":false}`, sites, 1, 1, 1, 0},
		{"round_trip", profile, idle, sites, 1, 1, 1, 0},
		{"arrived", profile, `{"state":"arrived","record_id":77,"buddy_id":7,"daily_limit_reached":true}`, sites, 1, 1, 0, 1},
		{"traveling", profile, `{"state":"traveling","record_id":77,"buddy_id":7,"daily_limit_reached":true}`, sites, 1, 0, 0, 0},
		{"limit", profile, `{"state":"idle","buddy_id":0,"record_id":0,"daily_limit_reached":true}`, sites, 1, 0, 0, 0},
		{"no_buddy", "null", idle, sites, 0, 0, 0, 0},
		{"not_agreed", `{"instance_id":7,"agreed":false}`, idle, sites, 0, 0, 0, 0},
		{"inactive", `{"instance_id":7,"active":false}`, idle, sites, 0, 0, 0, 0},
		{"ambiguous", `{"instance_id":7,"id":3}`, idle, sites, 0, 0, 0, 0},
		{"duplicate", `{"instance_id":0,"instance_id":7}`, idle, sites, 0, 0, 0, 0},
		{"other_buddy", profile, `{"state":"arrived","record_id":77,"buddy_id":8}`, sites, 1, 0, 0, 0},
		{"inconsistent", profile, `{"state":"idle","buddy_id":0,"record_id":77,"daily_limit_reached":false}`, sites, 1, 0, 0, 0},
		{"conflicting_flags", profile, idle, `{"locations":[{"id":4,"enabled":false,"enabled":true}]}`, 1, 1, 0, 0},
		{"closed_destination", profile, idle, `{"locations":[{"id":4,"active":false}]}`, 1, 1, 0, 0},
		{"no_destination", profile, idle, `{"locations":[{"id":3}]}`, 1, 1, 0, 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			stub := &travelStub{buddy: tt.buddy, state: tt.state, config: tt.config}
			srv := stub.server()
			defer srv.Close()
			s, _ := newTravelScheduler(t, srv, "acct0001")
			s.RunTravelNow()
			got := [7]int32{stub.infoCalls.Load(), stub.statusCalls.Load(), stub.configCalls.Load(), stub.departCalls.Load(), stub.claimCalls.Load(), stub.firstCalls.Load(), stub.agreeCalls.Load()}
			want := [7]int32{1, tt.status, tt.configCalls, tt.depart, tt.claim, 0, 0}
			if got != want {
				t.Errorf("info/status/config/depart/claim/adopt/agree = %v want %v", got, want)
			}
			if tt.depart == 1 && stub.location.Load() != 4 {
				t.Error("wrong location")
			}
			if tt.claim == 1 && stub.record.Load() != 77 {
				t.Error("wrong record")
			}
		})
	}
}

func TestTravelFailureDiagnostics(t *testing.T) {
	// Only numeric service codes and bounded HTTP statuses may reach the panel.
	for _, tc := range []struct {
		err            error
		reason, detail string
		wait           time.Duration
	}{
		{&upstream.Error{Status: 401, Kind: upstream.ErrAuthRejected, Code: "12153", Msg: "private-fixture"}, "denied", " http=401 code=12153", 0},
		{&upstream.Error{Status: 403, Code: "11140", RetryAfter: time.Hour}, "denied", " http=403 code=11140", time.Hour},
		{&upstream.Error{Status: 429, Code: "11-128"}, "paused", " http=429 code=11-128", 5 * time.Minute},
		{&upstream.Error{Status: 503, Code: "private-fixture\nreward=9"}, "upstream", " http=503", 0},
		{&upstream.Error{Status: 999, Code: "999999999"}, "upstream", "", 0},
		{upstream.ErrTravelSession, "session_changed", "", 0},
		{upstream.ErrTravelStale, "stale", "", 0},
		{upstream.ErrTravelNetwork, "network", "", 0},
	} {
		reason, wait, detail := travelFailure(tc.err)
		if reason != tc.reason || detail != tc.detail || wait != tc.wait {
			t.Errorf("got %q %v %q", reason, wait, detail)
		}
	}
}

func TestTravelDiagnosticStopsAtFailedStage(t *testing.T) {
	for _, tc := range []struct {
		stage, path string
		attempts    int
	}{
		{"info", "/buddy/info", 1}, {"status", "/travel/status", 2}, {"config", "/travel/config", 3},
		{"depart", "/travel/depart", 4}, {"claim", "/travel/claim", 4},
	} {
		t.Run(tc.stage, func(t *testing.T) {
			var lines bytes.Buffer
			out := log.Writer()
			log.SetOutput(&lines)
			defer log.SetOutput(out)
			stub := &travelStub{buddy: `{"instance_id":7}`, state: `{"state":"idle","buddy_id":0,"record_id":0,"daily_limit_reached":false}`}
			if tc.stage == "claim" {
				stub.state = `{"state":"arrived","buddy_id":7,"record_id":77}`
			}
			var calls atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if strings.HasSuffix(r.URL.Path, tc.path) {
					w.WriteHeader(503)
					_, _ = w.Write([]byte(`{"code":503,"msg":"private-fixture"}`))
					return
				}
				stub.handler().ServeHTTP(w, r)
			}))
			defer srv.Close()
			s, _ := newTravelScheduler(t, srv, "acct0001")
			s.RunTravelNow()
			if calls.Load() != int32(tc.attempts) || strings.Contains(lines.String(), "private-fixture") ||
				!strings.Contains(lines.String(), "skip (travel stage="+tc.stage+" reason=upstream http=503") {
				t.Fatalf("calls=%d result=%s", calls.Load(), lines.String())
			}
			t.Log(strings.TrimSpace(lines.String()))
		})
	}
}

func TestTravelReceiptMatchesRequest(t *testing.T) {
	for _, tc := range []struct {
		name, path, receipt string
		ok                  bool
	}{
		{"claim_matches", "claim", `{"record_id":77,"reward_credit":9}`, true},
		{"claim_mismatch", "claim", `{"record_id":78,"reward_credit":9}`, false},
		{"claim_null", "claim", `{"record_id":null,"reward_credit":9}`, false},
		{"claim_conflicting_alias", "claim", `{"record_id":77,"recordId":78,"reward_credit":9}`, false},
		{"depart_matches", "depart", `{"location_id":4,"state":"traveling"}`, true},
		{"depart_mismatch", "depart", `{"location_id":3,"state":"traveling"}`, false},
		{"depart_null_state", "depart", `{"state":null}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var lines bytes.Buffer
			out := log.Writer()
			log.SetOutput(&lines)
			defer log.SetOutput(out)
			stub := &travelStub{buddy: `{"instance_id":7}`, state: `{"state":"idle","buddy_id":0,"record_id":0,"daily_limit_reached":false}`}
			if tc.path == "claim" {
				stub.state = `{"state":"arrived","buddy_id":7,"record_id":77}`
			}
			var writes atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if strings.HasSuffix(r.URL.Path, "/travel/"+tc.path) {
					writes.Add(1)
					_, _ = w.Write([]byte(`{"code":0,"data":` + tc.receipt + `}`))
					return
				}
				stub.handler().ServeHTTP(w, r)
			}))
			defer srv.Close()
			s, p := newTravelScheduler(t, srv, "acct0001-extra")
			p.AuthByUID("acct0001-extra").Nickname = "Cat: 12:30"
			s.RunTravelNow()
			line := lines.String()
			ok := strings.Contains(line, tc.path+" ok ")
			if writes.Load() != 1 || ok != tc.ok || !strings.Contains(line, "travel acct0001: ") || strings.Contains(line, "Cat:") || !tc.ok && (!strings.Contains(line, "stage="+tc.path+" reason=invalid_reply") || strings.Contains(line, "reward=")) {
				t.Fatalf("writes=%d result=%s", writes.Load(), line)
			}
		})
	}
}
func TestTravelExplicitRefusalWithWait(t *testing.T) {
	for _, tc := range []struct {
		status   int
		response string
		disabled bool
	}{
		{403, `{"code":11140,"msg":"账号存在异常行为，已被限制使用"}`, true},
		{401, `{"error":"invalid_token","error_description":"The access token has been revoked"}`, true},
		{429, `{"code":429,"msg":"too many requests"}`, false},
		{503, `{"code":503,"msg":"service unavailable"}`, false},
	} {
		var calls atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls.Add(1)
			w.Header().Set("Retry-After", "3600")
			w.WriteHeader(tc.status)
			_, _ = w.Write([]byte(tc.response))
		}))
		s, p := newTravelScheduler(t, srv, "acct0001")
		s.RunTravelNow()
		s.RunTravelNow()
		srv.Close()
		st, ok := p.Status("acct0001")
		if !ok || st.Disabled != tc.disabled || calls.Load() != 1 || time.Until(s.travelWait["acct0001"]) < 59*time.Minute {
			t.Errorf("http=%d disabled=%t calls=%d wait=%t", tc.status, st.Disabled, calls.Load(), !s.travelWait["acct0001"].IsZero())
		}
	}
}
