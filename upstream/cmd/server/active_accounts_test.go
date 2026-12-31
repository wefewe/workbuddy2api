package main

import (
	"encoding/json"
	"path/filepath"
	"testing"

	"workbuddy2api/internal/pool"
)

func TestActiveAccountConfigReloadAndValidation(t *testing.T) {
	t.Setenv("WB2A_CROSS_REALM", "")
	path := filepath.Join(t.TempDir(), "config.json")
	p := pool.New("")
	defer p.Close()
	var watch singleAccountWatch
	for _, tc := range []struct {
		doc    string
		single bool
		limit  int
	}{
		{`{}`, false, 0},
		{`{"pool":{"active_account_limit":1}}`, false, 1},
		{`{"pool":{"active_account_limit":2}}`, false, 2},
		{`{"pool":{"active_account_limit":100,"single_account":true}}`, true, 100},
	} {
		writeSingleAccountConfig(t, path, tc.doc)
		cfg, err := Load(path)
		if err != nil || cfg.Pool.ActiveAccountLimit != tc.limit || cfg.Pool.SingleAccount != tc.single {
			t.Fatalf("config %s: %v", tc.doc, err)
		}
		raw, err := json.Marshal(cfg.Pool)
		var values map[string]any
		if err != nil || json.Unmarshal(raw, &values) != nil || values["active_account_limit"] != float64(tc.limit) {
			t.Fatal("limit did not round trip")
		}
		watch.poll(path, p)
		if p.ActiveStatus().Limit != tc.limit || p.SingleAccountEnabled() != tc.single || p.FixedAccountsEnabled() != (tc.single || tc.limit > 0) {
			t.Fatalf("policy did not reload %s", tc.doc)
		}
	}
	for _, invalid := range []string{"null", "false", "true", "[]", "{}", "-1", "101", "1.5", "2.0", "1e1", `"3"`, `5,"ACTIVE_ACCOUNT_LIMIT":2`, `4,"active_account_limit":0`} {
		doc := `{"pool":{"single_account":false,"active_account_limit":` + invalid + `}}`
		writeSingleAccountConfig(t, path, doc)
		if _, err := Load(path); err == nil {
			t.Errorf("accepted invalid limit %s", invalid)
		}
		watch.poll(path, p)
		if p.ActiveStatus().Limit != 100 || !p.SingleAccountEnabled() {
			t.Fatal("bad input changed live policy")
		}
	}
	for _, doc := range []string{`{"pool":{"active_account_limit":0}}`, `{"pool":{"active_account_limit":4}}`, `{"pool":{}}`} {
		writeSingleAccountConfig(t, path, doc)
		watch.poll(path, p)
		if p.FixedAccountsEnabled() != (doc == `{"pool":{"active_account_limit":4}}`) || p.SingleAccountEnabled() {
			t.Fatalf("policy reset failed %s", doc)
		}
	}
}
