package pool

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"workbuddy2api/internal/auth"
)

func readInitialState(t *testing.T, path string) stateFile {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read initial state: %v", err)
	}
	var sf stateFile
	if err := json.Unmarshal(raw, &sf); err != nil {
		t.Fatal(err)
	}
	return sf
}

// #598：Windows 停脚本会强制结束进程，不能靠 5s 定时器或退出前的 Flush。
func TestInitialStateReadyBeforeTraffic(t *testing.T) {
	path := filepath.Join(t.TempDir(), "data", "state.json")
	p := New(path)
	defer p.Close()
	store := &memStore{}
	p.SetStore(store)
	p.RestoreFromSnapshot()
	p.SyncToDir([]*auth.Auth{{UID: "a"}, {UID: "b"}})
	sf := readInitialState(t, path)
	if _, ok := sf.Accounts["b"]; !ok || len(sf.Accounts) != 2 {
		t.Fatalf("missing initial accounts: %+v", sf.Accounts)
	}
	if p.dirty.Load() {
		t.Fatal("initial snapshot should not schedule another flush")
	}
	store.mu.Lock()
	defer store.mu.Unlock()
	if len(store.saved) != 0 {
		t.Fatal("first local write must not replace a Redis backup")
	}
}

// 首次发布的空绑定快照必须能立即替换。重启不能丢失刚选定的主号和有效限流。
func TestInitialStateFirstFlushKeepsBindingAndWait(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	main := filepath.Join(dir, "workbuddy-main.json")
	putDirectoryFixture(t, main, "u1", "org", "cn", "original", now.Unix()+7200)
	p := startDirectoryFixture(t, dir)
	if a := p.Pick("m"); a == nil || a.UID != "u1" {
		t.Fatal("missing first account")
	}
	p.CooldownSoftRate("u1", time.Minute, now.Add(time.Hour), "429 rate limit")
	p.Flush()
	saved := readInitialState(t, filepath.Join(dir, "state.json"))
	if saved.Primary["cn"] != "u1" || saved.Accounts["u1"].FileID != authFileID(main) ||
		saved.Accounts["u1"].activeRateLimit(now) == nil {
		t.Fatal("first replacement did not persist the original owner and rate limit")
	}
	p.Close()
	putDirectoryFixture(t, filepath.Join(dir, "workbuddy-other.json"), "u2", "org", "cn", "second", now.Unix()+7200)
	restarted := startDirectoryFixture(t, dir)
	if restarted.AuthByUID("u2") == nil || restarted.Pick("m") != nil || restarted.RetryAfter("cn", "m") < 59*time.Minute {
		t.Fatal("restart lost the original owner's wait")
	}
}

func TestInitialStateOnFirstHotLoad(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "data", "state.json")
	p := New(path)
	defer p.Close()
	p.SyncToDir(nil)
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("empty pool should not create state: %v", err)
	}
	writeAuthFile(t, root, "fresh", "first")
	p.reloadAuthDir(root)
	if _, ok := readInitialState(t, path).Accounts["fresh"]; !ok {
		t.Fatal("hot-loaded account absent from state")
	}
	raw, _ := os.ReadFile(path)
	if bytes.Contains(raw, []byte("tok-fresh")) || bytes.Contains(raw, []byte("ref-fresh")) {
		t.Fatal("credentials persisted")
	}
}

func TestInitialStatePreservesLocal(t *testing.T) {
	for _, test := range []struct {
		name string
		raw  string
	}{
		{"damaged", "{bad JSON"},
		{"existing", `{"accounts":{"saved":{"credits":50,"manual_disabled":true,"disabled":true}},"extra":"keep"}`},
	} {
		t.Run(test.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "state.json")
			if err := os.WriteFile(path, []byte(test.raw), 0600); err != nil {
				t.Fatal(err)
			}
			p := New(path)
			defer p.Close()
			for i := 0; i < 2; i++ {
				p.SyncToDir([]*auth.Auth{{UID: "saved"}, {UID: "fresh"}})
				p.Flush()
			}
			if got, err := os.ReadFile(path); err != nil || string(got) != test.raw {
				t.Fatalf("overwrote previous state: %v", err)
			}
			if test.name == "existing" {
				s, ok := p.Status("saved")
				if !ok || !s.ManualDisabled || !s.Disabled || s.Credits != 50 {
					t.Fatalf("lost loaded account state: %+v", s)
				}
			}
		})
	}
}

func TestInitialStateAfterRedisRestore(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	until := time.Now().UTC().Add(time.Hour).Truncate(time.Second)
	snap := snapshot{
		stateFile: stateFile{Accounts: map[string]stateAccount{
			"restored": {Credits: 97, Disabled: true, ManualDisabled: true, ManualReason: "hold", Until: until},
		}},
		SavedAt: time.Now(),
	}
	store := &memStore{loadOK: true}
	store.loadData, _ = json.Marshal(snap)
	p := New(path)
	defer p.Close()
	p.SetStore(store)
	p.RestoreFromSnapshot()
	p.SyncToDir([]*auth.Auth{{UID: "restored"}, {UID: "fresh"}})
	state := readInitialState(t, path).Accounts["restored"]
	if state.Credits != 97 || !state.Disabled || !state.ManualDisabled || state.ManualReason != "hold" || !state.Until.Equal(until) {
		t.Fatalf("initial state missed Redis restore: %+v", state)
	}
}

func TestInitialStateFailureDoesNotDropAccounts(t *testing.T) {
	root := t.TempDir()
	file := filepath.Join(root, "blocked")
	if err := os.WriteFile(file, []byte("keep"), 0600); err != nil {
		t.Fatal(err)
	}
	p := New(filepath.Join(file, "state.json"))
	defer p.Close()
	p.SyncToDir([]*auth.Auth{{UID: "a"}})
	if _, ok := p.Status("a"); !ok {
		t.Fatal("a persistence error must not drop the account")
	}
	if raw, err := os.ReadFile(file); err != nil || string(raw) != "keep" {
		t.Fatal("unrelated file changed")
	}
}

// 即使调用方检查时文件缺失，其他写入者也可能已先完成发布。
func TestInitialStateNeverClobbersConcurrentWriter(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")
	if err := os.WriteFile(path, []byte("previous"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := publishInitialState(path, stateFile{}); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(path); err != nil || string(got) != "previous" {
		t.Fatalf("unexpected replacement: %v", err)
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 1 {
		t.Fatal("failed to remove temporary snapshot")
	}
}
