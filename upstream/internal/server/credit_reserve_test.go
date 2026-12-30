package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"workbuddy2api/internal/auth"
	"workbuddy2api/internal/session"
	"workbuddy2api/internal/upstream"
)

const reserveChatBody = `{"model":"glm-5.2","messages":[{"role":"user","content":"hello"}],"metadata":{"conversation_id":"conv-1"}}`
const reserveSearchBody = `{"query":"example","realm":"cn"}`

func postWithReserve(h *Handler, path, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest("POST", path, strings.NewReader(body))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func reserveAuth(uid string, n int64) *auth.Auth {
	return &auth.Auth{UID: uid, AccessToken: "test-" + uid, ExpiresAt: 9999999999, CreditReserve: n}
}

type reserveTransport struct {
	balance, price, summary string
	onCheck                 func()
	onSend                  func()
	probes, models, sent    atomic.Int32
}

func (x *reserveTransport) client() *upstream.Client {
	c := upstream.New()
	c.SanitizeFingerprints = false
	c.GzipBody = false
	rt := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		body, kind := sseOK, "text/event-stream"
		switch {
		case r.URL.Path == "/billing/meter/get-user-resource-summary":
			if x.onCheck != nil {
				x.onCheck()
			}
			x.probes.Add(1)
			body = fmt.Sprintf(`{"code":0,"data":{"Packages":[{"PackageCode":"test","CapacityUnit":"credits","CycleTotalCapacity":%[1]s,"CycleUsedCapacity":0,"CycleRemainCapacity":%[1]s}]}}`, x.balance)
			if x.summary != "" {
				body = x.summary
			}
			kind = "application/json"
		case r.URL.Path == "/v3/config":
			x.models.Add(1)
			body = fmt.Sprintf(`{"code":0,"data":{"models":[{"id":"glm-5.2","credits":"%s"}]}}`, x.price)
			kind = "application/json"
		default:
			x.sent.Add(1)
			if x.onSend != nil {
				x.onSend()
			}
			if strings.Contains(r.URL.Path, "search") {
				body, kind = searchOK, "application/json"
			}
			if strings.Contains(r.URL.Path, "images") {
				body, kind = imageOK, "application/json"
			}
		}
		return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": []string{kind}}, Body: io.NopCloser(strings.NewReader(body))}, nil
	})
	c.HTTP.Transport = rt
	c.ChatHTTP.Transport = rt
	return c
}

func TestCreditReserveAdmission(t *testing.T) {
	for _, tc := range []struct {
		label                 string
		floor                 int64
		balance, price        string
		status                int
		checks, catalog, work int32
	}{
		{"off", 0, "bad", "", 200, 0, 0, 1},
		{"above", 10, "10.000001", "", 200, 1, 0, 1},
		{"equal paid", 10, "10", "x1", 503, 1, 1, 0},
		{"below unknown", 10, "1", "", 503, 1, 1, 0},
		{"missing balance", 10, "null", "x0", 503, 1, 0, 0},
		{"malformed balance", 10, "not-json", "x0", 503, 1, 0, 0},
		{"exact verified free", 10, "0", "x0.00", 200, 1, 1, 1},
	} {
		t.Run(tc.label, func(t *testing.T) {
			a := reserveAuth("local", tc.floor)
			fake := &reserveTransport{balance: tc.balance, price: tc.price}
			h := newSearchHandler(fake.client(), a)
			res := postWithReserve(h, "/v1/chat/completions", reserveChatBody)
			if res.Code != tc.status || fake.probes.Load() != tc.checks || fake.models.Load() != tc.catalog || fake.sent.Load() != tc.work {
				t.Fatalf("code=%d probes=%d models=%d sent=%d body=%s", res.Code, fake.probes.Load(), fake.models.Load(), fake.sent.Load(), res.Body)
			}
			if tc.status == 503 {
				assertJSONErrorCode(t, res.Body.String(), "credit_reserve")
			}
			if s, _ := h.cfg.Pool.Status(a.UID); s.Cooling || s.Disabled || s.ManualDisabled || len(h.cfg.Pool.AvailableUIDs()) != 1 {
				t.Fatal("refusal changed health or leaked lease")
			}
		})
	}
}

func TestCreditReserveSummaryWithBillingMetadata(t *testing.T) {
	const summary = `{"code":0,"data":{"UserID":"local","TotalCredits":"2974.26","CreditGroups":[],"TotalCount":1,
		"Packages":[{"PackageCode":"fixture","CapacityUnit":"credits","TotalCount":3,
			"CycleTotalCapacity":"3000","CycleUsedCapacity":"25.74","CycleFrozenCapacity":"0","CycleRemainCapacity":"2974.26"}]}}`
	body := strings.Replace(reserveChatBody, "glm-5.2", "deepseek-v4.1-flash", 1)
	for _, tc := range []struct {
		name, bill string
		status     int
		sent       int32
	}{
		{"verified", summary, 200, 7},
		{"partial", strings.Replace(summary, `"TotalCount":1`, `"TotalCount":2`, 1), 503, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fake := &reserveTransport{summary: tc.bill, price: "x0"}
			h := newSearchHandler(fake.client(), reserveAuth("local", 50))
			for range 7 {
				res := postWithReserve(h, "/v1/chat/completions", body)
				if res.Code != tc.status {
					t.Fatalf("code=%d body=%s", res.Code, res.Body)
				}
				if tc.status == 503 {
					assertJSONErrorCode(t, res.Body.String(), "credit_reserve")
				}
			}
			if fake.probes.Load() != 7 || fake.models.Load() != 0 || fake.sent.Load() != tc.sent {
				t.Fatalf("probes=%d models=%d sent=%d", fake.probes.Load(), fake.models.Load(), fake.sent.Load())
			}
		})
	}
}

func TestCreditReserveBlocksToolsAndGeneration(t *testing.T) {
	for _, tc := range []struct{ path, body string }{
		{"/v1/tools/search", reserveSearchBody}, {"/v1/tools/search/cn", reserveSearchBody},
		{"/v1/images/generations", `{"model":"cn:hunyuan-image-alpha","prompt":"x"}`},
		{"/v1/images/edits", `{"model":"cn:hunyuan-image-alpha-edit","prompt":"edit","image":"data:image/png;base64,AAAA"}`},
		{"/v1/videos/generations", `{"model":"cn:minimax-video-h3","prompt":"x","seconds":4,"wait":false}`},
		{"/v1/videos", `{"model":"cn:minimax-video-h3","prompt":"x","seconds":4,"wait":false}`},
	} {
		t.Run(tc.path, func(t *testing.T) {
			a, b := reserveAuth("cn-acct", 5), reserveAuth("global", 0)
			b.Domain = "www.workbuddy.ai"
			fake := &reserveTransport{balance: "5", price: "x0"}
			h := newSearchHandler(fake.client(), a, b)
			res := postWithReserve(h, tc.path, tc.body)
			if res.Code != 503 || fake.probes.Load() != 1 || fake.models.Load() != 0 || fake.sent.Load() != 0 {
				t.Fatalf("status=%d probes=%d catalog=%d sent=%d body=%s", res.Code, fake.probes.Load(), fake.models.Load(), fake.sent.Load(), res.Body)
			}
			assertJSONErrorCode(t, res.Body.String(), "credit_reserve")
			if res.Header().Get("X-WB-Group-Account") != "" || len(h.cfg.Pool.AvailableUIDs()) != 2 {
				t.Fatal("attribution or lease leaked")
			}
		})
	}
}

func TestCreditReserveRechecksStickyAndReplenishment(t *testing.T) {
	a := reserveAuth("local", 10)
	fake := &reserveTransport{balance: "9", price: "x1"}
	store := newBindStore()
	sess := session.New(session.Config{TTL: time.Minute, Store: store, Available: func() []string { return []string{"local"} }})
	h := NewHandler(Config{Pool: testPoolWith(a), Session: sess, Upstream: fake.client()})
	sess.Bind("conv-1", a.UID)
	res := postWithReserve(h, "/v1/chat/completions", reserveChatBody)
	if _, ok := store.lastUID("conv-1"); ok || res.Code != 503 || fake.sent.Load() != 0 {
		t.Fatalf("sticky after refusal=%v %d", ok, res.Code)
	}
	fake.balance = "11"
	if res = postWithReserve(h, "/v1/chat/completions", reserveChatBody); res.Code != 200 || fake.sent.Load() != 1 || fake.probes.Load() != 2 {
		t.Fatalf("replenished: %d %s", res.Code, res.Body)
	}
	fake.balance = "9"
	if res = postWithReserve(h, "/v1/chat/completions", reserveChatBody); res.Code != 503 || fake.sent.Load() != 1 || fake.probes.Load() != 3 {
		t.Fatalf("depleted: %d", res.Code)
	}
	h.cfg.Pool.SyncToDir([]*auth.Auth{reserveAuth("local", 0)})
	if res = postWithReserve(h, "/v1/chat/completions", reserveChatBody); res.Code != 200 || fake.sent.Load() != 2 || fake.probes.Load() != 3 {
		t.Fatalf("reset: %d", res.Code)
	}
}

func TestCreditReserveLocalSkipsDoNotExhaustAttempts(t *testing.T) {
	a, b := reserveAuth("a", 10), reserveAuth("b", 0)
	fake := &reserveTransport{balance: "9", price: "x1"}
	store := newBindStore()
	sess := session.New(session.Config{TTL: time.Minute, Store: store, Available: func() []string { return []string{"a", "b"} }})
	h := NewHandler(Config{Pool: testPoolWith(a, b), Session: sess, Upstream: fake.client(), MaxRotate: 1})
	sess.Bind("conv-1", "a")
	res := postWithReserve(h, "/v1/chat/completions", reserveChatBody)
	if uid, _ := store.lastUID("conv-1"); res.Code != 200 || uid != "b" || fake.probes.Load() != 1 || fake.sent.Load() != 1 {
		t.Fatalf("code=%d uid=%q probes=%d sent=%d", res.Code, uid, fake.probes.Load(), fake.sent.Load())
	}
}

func TestCreditReserveWhileInFlight(t *testing.T) {
	for _, phase := range []string{"preflight", "stream"} {
		t.Run(phase, func(t *testing.T) {
			started := make(chan struct{})
			unblock := make(chan struct{})
			block := func() { close(started); <-unblock }
			fake := &reserveTransport{balance: "100"}
			if phase == "preflight" {
				fake.onCheck = block
			} else {
				fake.onSend = block
			}
			a := reserveAuth("user", 5)
			h := newSearchHandler(fake.client(), a)
			done := make(chan int, 1)
			go func() {
				done <- postWithReserve(h, "/v1/chat/completions", `{"model":"glm-5.2","stream":true,"messages":[]}`).Code
			}()
			select {
			case <-started:
			case <-time.After(5 * time.Second):
				close(unblock)
				t.Fatal("first request never arrived")
			}
			next := postWithReserve(h, "/v1/tools/search/cn", reserveSearchBody)
			close(unblock)
			if code := <-done; code != 200 || next.Code != 503 || fake.probes.Load() != 1 || fake.sent.Load() != 1 || len(h.cfg.Pool.AvailableUIDs()) != 1 {
				t.Fatalf("first=%d second=%d probes=%d sent=%d", code, next.Code, fake.probes.Load(), fake.sent.Load())
			}
		})
	}
}
func TestCreditReservePolicyChangeWhileChecking(t *testing.T) {
	a := reserveAuth("local", 5)
	fake := &reserveTransport{balance: "10"}
	h := newSearchHandler(fake.client(), a)
	fake.onCheck = func() { h.cfg.Pool.SyncToDir([]*auth.Auth{reserveAuth("local", 20)}) }
	res := postWithReserve(h, "/v1/chat/completions", reserveChatBody)
	if res.Code != 503 || fake.sent.Load() != 0 || len(h.cfg.Pool.AvailableUIDs()) != 1 {
		t.Fatal("stale policy used")
	}
}
func TestCreditReserveCancelAndBound(t *testing.T) {
	fake := &reserveTransport{balance: "0"}
	var auths []*auth.Auth
	for i := 0; i < reserveCheckLimit*2; i++ {
		auths = append(auths, reserveAuth(fmt.Sprintf("acct-%d", i), 20))
	}
	h := newSearchHandler(fake.client(), auths...)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var checks creditChecks
	if checks.allow(ctx, h, auths[0], "", nil) || fake.probes.Load() != 0 {
		t.Fatal("probe ran on canceled request")
	}
	res := postWithReserve(h, "/v1/tools/search/cn", reserveSearchBody)
	if res.Code != 503 || fake.sent.Load() != 0 || fake.probes.Load() != reserveCheckLimit {
		t.Fatalf("preflight limit: %d", fake.probes.Load())
	}
}
func TestCreditReserveStrictChatModel(t *testing.T) {
	for _, tc := range []string{`{"model":"m","model":"m"}`, `{"Model":"m"}`, `{"model":"m","MODEL":"other"}`, `{"model":"m"} {}`, `{"model":"m "}`, `{"model":null}`, `{"model":"m",`} {
		if singleChatModel([]byte(tc), "m") != "" {
			t.Fatal(tc)
		}
	}
	if singleChatModel([]byte(`{"messages":[{"model":"other"}],"model":"m"}`), "m") != "m" {
		t.Fatal("ordinary model lost")
	}
}
func TestCreditReserveLeaseLifecycle(t *testing.T) {
	a := reserveAuth("same", 5)
	p := testPoolWith(a)
	lease := p.Lease(a)
	if lease == nil || p.Acquire(a.UID) {
		t.Fatal("reserve must serialize")
	}
	p.SyncToDir(nil)
	b := reserveAuth("same", 5)
	p.Add(b)
	if p.Lease(a) != nil {
		t.Fatal("stale account leased")
	}
	next := p.Lease(b)
	if next == nil {
		t.Fatal("replacement not leasable")
	}
	lease()
	lease()
	if p.Acquire(b.UID) {
		t.Fatal("stale release affected replacement")
	}
	next()
	if !p.Acquire(b.UID) {
		t.Fatal("lease not returned")
	}
	p.Release(b.UID)
}

func TestCreditReserveRejectsConflictingCopies(t *testing.T) {
	for _, protect := range []int{-1, 0, 1, 2} {
		dir := t.TempDir()
		for i := 0; i < 4; i++ {
			uid, n := "same", 0
			if i == 3 {
				uid = "unrelated"
			}
			if i == protect {
				n = 25
			}
			raw := fmt.Sprintf(`{"uid":"%s","realm":"cn","accessToken":"x","credit_reserve":%d}`, uid, n)
			err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("workbuddy-%d.json", i)), []byte(raw), 0600)
			if err != nil {
				t.Fatal(err)
			}
		}
		all, err := auth.LoadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		if protect < 0 && len(all) != 4 {
			t.Fatal("unprotected legacy pool changed")
		}
		if protect >= 0 && (len(all) != 1 || all[0].UID != "unrelated") {
			t.Fatalf("duplicate for %d remains eligible", protect)
		}
	}
}
func TestCreditReserveStatusTracksLoadedPolicy(t *testing.T) {
	h := newSearchHandler((&reserveTransport{}).client(), reserveAuth("local", 0))
	for _, points := range []int64{0, 200, 100, 0} {
		h.cfg.Pool.SyncToDir([]*auth.Auth{reserveAuth("local", points)})
		res := httptest.NewRecorder()
		h.ServeHTTP(res, httptest.NewRequest("GET", "/status", nil))
		var data struct {
			Accounts []struct {
				Reserve *int64 `json:"credit_reserve"`
			} `json:"accounts"`
		}
		if res.Code != 200 || json.Unmarshal(res.Body.Bytes(), &data) != nil || len(data.Accounts) != 1 || data.Accounts[0].Reserve == nil || *data.Accounts[0].Reserve != points {
			t.Fatalf("missing runtime reserve %d", points)
		}
	}
}
func TestCreditReserveAllowsNonChatAboveFloor(t *testing.T) {
	fake := &reserveTransport{balance: "6"}
	h := newSearchHandler(fake.client(), reserveAuth("local", 5))
	if res := postWithReserve(h, "/v1/tools/search/cn", reserveSearchBody); res.Code != 200 {
		t.Fatal(res.Code)
	}
	if res := postImage(t, h, `{"model":"cn:hunyuan-image-alpha","prompt":"x"}`); res.Code != 200 {
		t.Fatal(res.Code)
	}
	if fake.probes.Load() != 2 || fake.models.Load() != 0 || fake.sent.Load() != 2 || len(h.cfg.Pool.AvailableUIDs()) != 1 {
		t.Fatal("incorrect dispatch or lease accounting")
	}
}

func TestCreditReserveNoAttributionRowWhenDenied(t *testing.T) {
	prev := chatLogEnabled
	chatLogEnabled = true
	defer func() { chatLogEnabled = prev }()
	fake := &reserveTransport{balance: "0", price: "x1"}
	h := newSearchHandler(fake.client(), reserveAuth("local", 10))
	start := chatSeq.Load()
	if res := postWithReserve(h, "/v1/chat/completions", reserveChatBody); res.Code != 503 {
		t.Fatal(res.Code)
	}
	if res := postImage(t, h, `{"model":"cn:hunyuan-image-alpha","prompt":"x"}`); res.Code != 503 {
		t.Fatal(res.Code)
	}
	if res := postVideo(t, h, `{"prompt":"x","seconds":4,"wait":false}`); res.Code != 503 {
		t.Fatal(res.Code)
	}
	if chatSeq.Load() != start {
		t.Fatal("denied preflight generated an account row")
	}
	fake.balance = "20"
	if res := postWithReserve(h, "/v1/chat/completions", reserveChatBody); res.Code != 200 || chatSeq.Load() != start+1 {
		t.Fatal("ordinary request lost its account row")
	}
}
