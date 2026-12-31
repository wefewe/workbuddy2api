package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"workbuddy2api/internal/auth"
)

func assertReserveReason(t *testing.T, res *httptest.ResponseRecorder, want string) {
	t.Helper()
	var payload struct{ Error map[string]string }
	if res.Code != 503 || json.Unmarshal(res.Body.Bytes(), &payload) != nil ||
		payload.Error["code"] != "credit_reserve" || payload.Error["type"] != "api_error" ||
		payload.Error["reserve_source"] != "gateway" || payload.Error["reserve_reason"] != want {
		t.Fatalf("expected 503 credit_reserve %q, got %d %s", want, res.Code, res.Body)
	}
	if len(payload.Error) != 5 || res.Header().Get("X-WB-Group-Account") != "" || res.Header().Get("Retry-After") != "" {
		t.Fatalf("unexpected attribution or fields %v, %s", res.Header(), res.Body)
	}
	for _, private := range []string{"private-", "19283", "74832", "CycleRemainCapacity", "Packages", "tried"} {
		if strings.Contains(res.Body.String(), private) {
			t.Fatalf("private data in %s", res.Body)
		}
	}
}

func TestCreditReserveReportsOnlyVerifiedReason(t *testing.T) {
	const valid = `"Packages":[{"PackageCode":"private-plan","CapacityUnit":"credits","CycleTotalCapacity":19283,"CycleUsedCapacity":0,"CycleRemainCapacity":19283}]`
	for _, tc := range []struct{ reason, fields string }{
		{"insufficient", valid},
		{"identity", `"UserID":"private-other",` + valid},
		{"schema", `"unknown":true,` + valid},
		{"amount", `"TotalCredits":1,` + valid},
		{"group_mismatch", `"CreditGroups":[{"Kind":"private-extra"}],` + valid},
		{"incomplete", `"Packages":[]`},
	} {
		t.Run(tc.reason, func(t *testing.T) {
			fake := &reserveTransport{price: "x1", summary: `{"code":0,"data":{` + tc.fields + `}}`}
			h := newSearchHandler(fake.client(), reserveAuth("private-id", 74832))
			res := postWithReserve(h, policyChat, reserveChatBody)
			assertReserveReason(t, res, tc.reason)
			if fake.sent.Load() != 0 || fake.probes.Load() != 1 || len(h.cfg.Pool.AvailableUIDs()) != 1 {
				t.Fatal("local reserve refusal dispatched a request or changed account health")
			}
		})
	}
}

func TestCreditReserveReasonsAcrossEndpoints(t *testing.T) {
	for _, tc := range []struct{ path, body string }{
		{policyChat, reserveChatBody}, {policyImage, policyImageBody}, {policyVideo, policyVideoBody}, {policySearch, reserveSearchBody},
	} {
		t.Run(tc.path, func(t *testing.T) {
			fake := &reserveTransport{price: "x1", balance: "19283"}
			h := newSearchHandler(fake.client(), reserveAuth("private-id", 74832))
			req := httptest.NewRequest("POST", tc.path, strings.NewReader(tc.body))
			req.Header.Set("X-WB-Want-Account", "1")
			res := httptest.NewRecorder()
			h.ServeHTTP(res, req)
			assertReserveReason(t, res, "insufficient")
			if fake.sent.Load() != 0 {
				t.Fatal("chargeable work dispatched")
			}
		})
	}
}

func TestCreditReserveStaleTimeoutAndMixedReasons(t *testing.T) {
	a := reserveAuth("private-id", 10)
	fake := &reserveTransport{balance: "19283"}
	h := newSearchHandler(fake.client(), a)
	fake.onCheck = func() { h.cfg.Pool.SyncToDir([]*auth.Auth{reserveAuth(a.UID, 74832)}) }
	assertReserveReason(t, postWithReserve(h, policyChat, reserveChatBody), "stale")
	if fake.sent.Load() != 0 {
		t.Fatal("stale snapshot used")
	}

	up := fake.client()
	up.HTTP.Transport = roundTripFunc(func(*http.Request) (*http.Response, error) { return nil, context.DeadlineExceeded })
	h = newSearchHandler(up, reserveAuth("private-id", 74832))
	assertReserveReason(t, postWithReserve(h, policyChat, reserveChatBody), "timeout")

	for _, reasons := range [][]string{{"insufficient", "identity"}, {"schema", "insufficient", "insufficient"}, {"private-unknown"}, {""}} {
		var guard creditChecks
		for _, reason := range reasons {
			guard.reject(reason)
		}
		rec := httptest.NewRecorder()
		guard.reserveUnavailable(rec)
		assertReserveReason(t, rec, "unverified")
	}
}
