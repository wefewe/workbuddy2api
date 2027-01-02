package upstream

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"workbuddy2api/internal/auth"
)

// Both configured hosts and the search override point to local fixtures.
// A denied account must not reach either side, even for a second model probe.
func TestRealmGuardsCredentialDispatch(t *testing.T) {
	var domestic, international atomic.Int32
	server := func(count *atomic.Int32) *httptest.Server {
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			count.Add(1)
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"invalid_token"}`))
		}))
		t.Cleanup(s.Close)
		return s
	}
	cn, global := server(&domestic), server(&international)
	c := &Client{
		HTTP: cn.Client(), ChatHTTP: global.Client(),
		ChatBaseCN: cn.URL, BillingBaseCN: cn.URL, AgentToolBaseOverride: cn.URL,
		ChatBaseGlobal: global.URL, BillingBaseGlobal: global.URL,
	}
	ctx := context.Background()
	for _, tc := range []struct {
		name, declaration string
		process, client   bool
	}{
		{"client disabled", `"realm":"global"`, true, false},
		{"process disabled", `"realm":"global"`, false, true},
		{"legacy domain", `"domain":"www.workbuddy.ai"`, false, false},
		{"conflict", `"realm":"cn","domain":"workbuddy.ai"`, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			auth.SetGlobalEnabled(tc.process)
			defer auth.SetGlobalEnabled(true)
			c.GlobalEnabled = tc.client
			a, err := auth.Parse([]byte(fmt.Sprintf(`{"uid":"fixture-user","accessToken":"fixture-at","refreshToken":"fixture-rt",%s}`, tc.declaration)))
			if err != nil {
				t.Fatal(err)
			}
			for name, run := range map[string]func() error{
				"chat": func() error {
					body, _, _, err := c.ChatStream(a, []byte(`{"model":"chat","messages":[]}`), "", ChatMeta{})
					if body != nil {
						body.Close()
					}
					return err
				},
				"image":      func() error { _, err := c.ImageGenerations(a, nil); return err },
				"edit":       func() error { _, err := c.ImageEdits(a, nil); return err },
				"video":      func() error { _, err := c.VideoGenerations(a, nil); return err },
				"task":       func() error { _, err := c.VideoTask(a, "task"); return err },
				"search":     func() error { _, err := c.AgentToolSearch(ctx, a, AgentToolSearchRequest{Query: "query"}); return err },
				"activity":   func() error { return c.ReportChatActivity(a, "conversation", "request") },
				"growth":     func() error { _, err := c.GrowthRewardState(a); return err },
				"claim":      func() error { _, err := c.ClaimGift(a); return err },
				"trial":      func() error { _, err := c.ClaimTrial(a); return err },
				"models":     func() error { _, err := c.FetchModels(a); return err },
				"v3":         func() error { _, err := c.fetchV3Models(a); return err },
				"enterprise": func() error { _, err := c.fetchEnterpriseModels(a); return err },
				"global":     func() error { _, _, _, _, err := c.globalModelsOnce(a, v3ConfigPath); return err },
			} {
				t.Run(name, func(t *testing.T) {
					err := run()
					var ue *Error
					if !errors.As(err, &ue) || ue.Kind != ErrAuthRealm || ue.Status != 503 || strings.Contains(err.Error(), "fixture-") {
						t.Fatalf("expected a local region error, got %v", err)
					}
				})
			}
			if len(c.FetchGlobalModels(a)) != 0 || domestic.Load() != 0 || international.Load() != 0 {
				t.Fatalf("disabled credentials dispatched: domestic=%d international=%d", domestic.Load(), international.Load())
			}
		})
	}
	// Re-enable only the isolated test client. Both versions still use their
	// own configured hosts, including both concurrent model catalog requests.
	c.GlobalEnabled = true
	for _, a := range []*auth.Auth{{AccessToken: "fixture-at", UID: "local"}, globalAcct()} {
		_, _ = c.FetchModels(a)
		_, _ = c.ImageGenerations(a, nil)
	}
	if domestic.Load() != 3 || international.Load() != 3 {
		t.Fatalf("unexpected compatible dispatch: domestic=%d international=%d", domestic.Load(), international.Load())
	}
}

func TestModelDiscoveryCannotIgnoreAnUnavailableAccountRoute(t *testing.T) {
	var calls atomic.Int32
	c := testClient(func(*http.Request) (*http.Response, error) {
		calls.Add(1)
		return jsonResp(200, `{"code":0,"data":{}}`), nil
	})
	a := &auth.Auth{UID: "fixture-user", AccessToken: "fixture-at", ProxyName: "unconfigured-fixture-route"}
	_, err := c.FetchModels(a)
	if err == nil || strings.Contains(err.Error(), "fixture") || calls.Load() != 0 {
		t.Fatal("model request ignored the account route or disclosed its configuration")
	}
}
