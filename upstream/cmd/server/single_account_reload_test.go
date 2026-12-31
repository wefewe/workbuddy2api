package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"workbuddy2api/internal/pool"
)

func writeSingleAccountConfig(t *testing.T, path, data string) {
	t.Helper()
	next := path + ".next"
	if err := os.WriteFile(next, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	// 同大小更新也保持相同修改时间，防止监听器退回不可靠的时间戳判断。
	stamp := time.Unix(1700000000, 0)
	if err := os.Chtimes(next, stamp, stamp); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(next, path); err != nil {
		t.Fatal(err)
	}
}

func TestSingleAccountConfigRoundTrip(t *testing.T) {
	if Default().Pool.SingleAccount {
		t.Fatal("default should be off")
	}
	path := filepath.Join(t.TempDir(), "config.json")
	for _, tc := range []struct {
		doc  string
		want bool
	}{
		{`{}`, false},
		{`{"pool":{"max_in_flight":7}}`, false},
		{`{"pool":{"single_account":true}}`, true},
		{`{"pool":{"single_account":false}}`, false},
	} {
		writeSingleAccountConfig(t, path, tc.doc)
		cfg, err := Load(path)
		if err != nil || cfg.Pool.SingleAccount != tc.want {
			t.Fatalf("load %s, err=%v", tc.doc, err)
		}
		wire, err := json.Marshal(cfg.Pool)
		if err != nil {
			t.Fatal(err)
		}
		var values map[string]any
		if err = json.Unmarshal(wire, &values); err != nil || values["single_account"] != tc.want {
			t.Fatalf("pool.single_account must round-trip as a boolean, err=%v", err)
		}
	}
}

func TestSingleAccountReloadPreservesLastValidSetting(t *testing.T) {
	t.Setenv("WB2A_CROSS_REALM", "")
	path := filepath.Join(t.TempDir(), "config.json")
	p := pool.New("")
	defer p.Close()
	var watch singleAccountWatch
	writeSingleAccountConfig(t, path, `{"pool":{"single_account":true}}`)
	watch.poll(path, p)
	if !p.SingleAccountEnabled() {
		t.Fatal("initial config not applied")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	watch.poll(path, p)
	if !p.SingleAccountEnabled() {
		t.Fatal("missing file changed the live setting")
	}
	for _, doc := range []string{
		"", "{", "null", `{"pool":null}`, `{"pool":{"single_account":null}}`,
		`{"pool":{"single_account":0}}`, `{"pool":{"single_account":"false"}}`,
		`{"pool":{"single_account":[]}}`, `{"pool":{"single_account":{}}}`,
		`{"pool":{"single_account":true,"single_account":false}}`,
		`{"pool":{"single_account":false,"cross_realm":"invalid"}}`,
	} {
		writeSingleAccountConfig(t, path, doc)
		if _, err := Load(path); err == nil {
			t.Errorf("unexpectedly accepted %q", doc)
		}
		watch.poll(path, p)
		if !p.SingleAccountEnabled() {
			t.Fatalf("invalid input %q changed the live setting", doc)
		}
	}
	writeSingleAccountConfig(t, path, `{"pool":{}}`)
	watch.poll(path, p)
	if p.SingleAccountEnabled() {
		t.Fatal("removing the option should restore the default")
	}
}

func TestSingleAccountStartupAndWatcher(t *testing.T) {
	const on = `{"pool":{"single_account":true }}`
	const off = `{"pool":{"single_account":false}}`
	path := filepath.Join(t.TempDir(), "config.json")
	writeSingleAccountConfig(t, path, on)
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	p := pool.New("")
	defer p.Close()
	stop := startSingleAccountConfig(path, cfg, p, 10*time.Millisecond)
	defer stop()
	if !p.SingleAccountEnabled() {
		t.Fatal("startup must apply the loaded config synchronously")
	}
	for _, doc := range []string{off, on, off} {
		writeSingleAccountConfig(t, path, doc)
		want := doc == on
		until := time.Now().Add(3 * time.Second)
		for p.SingleAccountEnabled() != want && time.Now().Before(until) {
			time.Sleep(5 * time.Millisecond)
		}
		if p.SingleAccountEnabled() != want {
			t.Fatalf("hot reload did not set pool.single_account=%t", want)
		}
	}
	if !cfg.Pool.SingleAccount {
		t.Fatal("watcher mutated the startup config")
	}
}
