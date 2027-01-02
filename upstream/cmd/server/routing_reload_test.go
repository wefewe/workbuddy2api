package main

import (
	"path/filepath"
	"testing"
	"time"

	"workbuddy2api/internal/pool"
	"workbuddy2api/internal/session"
	"workbuddy2api/internal/upstream"
)

func TestRoutingReloadSingleSnapshot(t *testing.T) {
	t.Setenv("WB2A_PROXIES", "")
	t.Setenv("WB2A_INFERENCE_DIRECT", "")
	t.Cleanup(func() { upstream.ConfigureProxies(nil); upstream.ConfigureInferenceDirect(false) })
	p := pool.New("")
	defer p.Close()
	router := session.New(session.Config{})
	watch := singleAccountWatch{sess: router}
	path := filepath.Join(t.TempDir(), "config.json")
	// writeSingleAccountConfig atomically replaces the file and restores
	// the same modification time. The two valid files have equal size.
	const first = `{"pool":{"active_account_limit":2},"proxies":{"a":"http://127.0.0.1:1101"},"upstream":{"inference_direct":true },"account_routing":{"strategy":"round_robin","failover":"fail_closed","affinity":false,"affinity_ttl_seconds":45}}`
	const next = `{"pool":{"active_account_limit":3},"proxies":{"b":"http://127.0.0.1:1102"},"upstream":{"inference_direct":false},"account_routing":{"strategy":"round_robin","failover":"fail_closed","affinity":true ,"affinity_ttl_seconds":72}}`
	if len(first) != len(next) {
		t.Fatal("invalid fixture")
	}
	check := func(doc, name string, limit int, direct bool, seconds int) {
		t.Helper()
		writeSingleAccountConfig(t, path, doc)
		watch.poll(path, p)
		names := upstream.RouteNames()
		strategy, failover := p.AccountRouting()
		enabled, ttl := router.Policy()
		if p.ActiveStatus().Limit != limit || upstream.InferenceDirectEnabled() != direct ||
			len(names) != 1 || names[0] != name || strategy != "round_robin" || failover != "fail_closed" ||
			enabled == direct || ttl != time.Duration(seconds)*time.Second {
			t.Fatalf("inconsistent state: %+v direct=%t names=%v routing=%s/%s affinity=%t ttl=%v", p.ActiveStatus(), upstream.InferenceDirectEnabled(), names, strategy, failover, enabled, ttl)
		}
	}
	check(first, "a", 2, true, 45)
	check(next, "b", 3, false, 72)
	for _, bad := range []string{
		`{"pool":{"active_account_limit":1},"upstream":{"inference_direct":true},"account_routing":{"strategy":"bad"}}`,
		`{"upstream":{"inference_direct":false,"inference_direct":true}}`,
		`{"upstream":{"inference_direct":null}}`,
		`{"account_routing":{"affinity_ttl_seconds":86401}}`,
	} {
		check(bad, "b", 3, false, 72)
	}
	check(first, "a", 2, true, 45)
}

func TestMalformedInferenceOverrideCannotEnableDirect(t *testing.T) {
	t.Setenv("WB2A_INFERENCE_DIRECT", "fasle")
	if _, err := decodeConfig([]byte(`{"upstream":{"inference_direct":true}}`)); err == nil {
		t.Fatal("a malformed override silently kept direct dispatch enabled")
	}
}

func TestRoutingLegacyStickyDefaults(t *testing.T) {
	for _, tc := range []struct {
		doc     string
		enabled bool
		ttl     time.Duration
	}{
		{`{}`, true, 30 * time.Minute},
		{`{"session_sticky":{"ttl":"1h"},"account_routing":{"strategy":"round_robin"}}`, true, time.Hour},
		{`{"session_sticky":{"enabled":false},"account_routing":{"affinity":true,"affinity_ttl_seconds":30}}`, false, 30 * time.Second},
		{`{"session_sticky":{"ttl":"1h"},"account_routing":{"affinity_ttl_seconds":0}}`, true, 0},
	} {
		cfg, err := decodeConfig([]byte(tc.doc))
		if err != nil || cfg.AccountRoutingAffinity != tc.enabled || cfg.AccountRoutingTTL != tc.ttl {
			t.Errorf("sticky policy for %s expected %v/%v, err=%v", tc.doc, tc.enabled, tc.ttl, err)
		}
	}
}
