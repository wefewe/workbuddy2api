package pool

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func coldStateFixture(t *testing.T, path string) []byte {
	t.Helper()
	sf := stateFile{Accounts: map[string]stateAccount{
		"cool":    {Credits: 87, CoolKind: CoolHard, Until: time.Now().Add(time.Hour), Reason: "fixture", ErrTotal: 4},
		"held":    {ManualDisabled: true, ManualReason: "hold"},
		"removed": {Credits: 97},
	}}
	raw, err := json.Marshal(sf)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	return raw
}

func checkWaitingPool(t *testing.T, p *Pool) {
	t.Helper()
	if p.AuthByUID("removed") != nil || len(p.List()) != 0 || len(p.AvailableUIDs()) != 0 || p.PickExcludingForRealm(nil, "", "") != nil {
		t.Fatal("restored state was exposed without credentials")
	}
}

func TestColdStartKeepsStateWithoutCredentials(t *testing.T) {
	for _, name := range []string{"missing", "unset", "new-missing", "new-unset"} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			dir := filepath.Join(root, "auths")
			if name == "unset" || name == "new-unset" {
				dir = ""
			}
			path := filepath.Join(root, "state.json")
			var before []byte
			if name == "missing" || name == "unset" {
				before = coldStateFixture(t, path)
			}
			store := &memStore{}
			p, stop, err := NewWatched(path, dir, store)
			if err != nil {
				t.Fatal(err)
			}
			checkWaitingPool(t, p)
			p.Flush()
			stop()
			p.Close()
			raw, err := os.ReadFile(path)
			if before == nil {
				if !os.IsNotExist(err) {
					t.Fatal("missing directory created an empty state file")
				}
			} else if err != nil || !bytes.Equal(raw, before) {
				t.Fatal("missing directory erased or rewrote persisted state")
			}
			store.mu.Lock()
			defer store.mu.Unlock()
			if len(store.saved) != 0 {
				t.Fatal("empty pool mirrored to Redis")
			}
		})
	}
}

func TestColdStartRestoresAfterLateMount(t *testing.T) {
	for _, name := range []string{"local", "late-state", "redis"} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			path := filepath.Join(root, "state.json")
			dir := filepath.Join(root, "auths")
			store := &memStore{}
			if name != "late-state" {
				coldStateFixture(t, path)
			}
			if name == "redis" {
				sf := readInitialState(t, path)
				account := sf.Accounts["cool"]
				account.Credits = 181
				sf.Accounts["cool"] = account
				store.loadOK = true
				store.loadData, _ = json.Marshal(snapshot{stateFile: sf, SavedAt: time.Now().Add(time.Hour)})
			}
			p, stop, err := newWatched(path, dir, store, 10*time.Millisecond)
			if err != nil {
				t.Fatal(err)
			}
			defer p.Close()
			defer stop()
			checkWaitingPool(t, p)
			p.Flush()
			if name == "late-state" {
				coldStateFixture(t, path)
			}
			pending := filepath.Join(root, "preparing")
			if err := os.Mkdir(pending, 0700); err != nil {
				t.Fatal(err)
			}
			writeAuthFile(t, pending, "cool", "one")
			writeAuthFile(t, pending, "held", "two")
			if err := os.Rename(pending, dir); err != nil {
				t.Fatal(err)
			}
			deadline := time.Now().Add(3 * time.Second)
			for p.AuthByUID("cool") == nil {
				if time.Now().After(deadline) {
					t.Fatal("watch failed to load late directory")
				}
				time.Sleep(5 * time.Millisecond)
			}
			if p.AuthByUID("removed") != nil || len(p.List()) != 2 || p.PickExcludingForRealm(nil, "", "") != nil {
				t.Fatal("stale or frozen account became selectable")
			}
			status := statusByUID(t, p, "cool")
			if !status.Cooling || status.ErrTotal != 4 || !statusByUID(t, p, "held").ManualDisabled {
				t.Fatal("restored account lost protection or counters")
			}
			expected := int64(87)
			if name == "redis" {
				expected = 181
			}
			if status.Credits != expected {
				t.Fatalf("got %v credits, want %d", status.Credits, expected)
			}
			stop()
			p.Flush()
			sf := readInitialState(t, path)
			if _, ok := sf.Accounts["removed"]; ok || len(sf.Accounts) != 2 {
				t.Fatal("removed credentials not reconciled")
			}
		})
	}
}

func TestColdStartHonorsReadableDirectory(t *testing.T) {
	for _, name := range []string{"empty", "new-empty", "first", "restored", "memory"} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			path := filepath.Join(root, "state.json")
			if name == "empty" || name == "restored" {
				coldStateFixture(t, path)
			}
			if name != "empty" && name != "new-empty" {
				writeAuthFile(t, root, "cool", "one")
			}
			if name == "memory" {
				path = ""
			}
			p, stop, err := NewWatched(path, root, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer p.Close()
			defer stop()
			if name == "new-empty" {
				checkWaitingPool(t, p)
				if _, err := os.Stat(path); !os.IsNotExist(err) {
					t.Fatal("unused pool created state")
				}
				return
			}
			if name == "empty" {
				checkWaitingPool(t, p)
				if len(readInitialState(t, path).Accounts) != 0 {
					t.Fatal("real empty directory must clear stale state")
				}
				return
			}
			if a := p.AuthByUID("cool"); a == nil || a.AccessToken != "tok-cool" {
				t.Fatal("valid credentials not loaded synchronously")
			}
			if statusByUID(t, p, "cool").Cooling != (name == "restored") {
				t.Fatal("unexpected initial protection")
			}
			if name != "memory" && len(readInitialState(t, path).Accounts) != 1 {
				t.Fatal("first local snapshot missing")
			}
		})
	}
}

func TestColdStartRejectsNonDirectory(t *testing.T) {
	path := filepath.Join(t.TempDir(), "not-a-directory")
	if err := os.WriteFile(path, []byte("not a dir"), 0600); err != nil {
		t.Fatal(err)
	}
	if p, stop, err := NewWatched("", path, nil); err == nil {
		stop()
		p.Close()
		t.Fatal("invalid configuration was treated as a missing directory")
	}
}

type interruptedColdStore struct {
	memStore
	onLoad func()
}

func (s *interruptedColdStore) LoadState() ([]byte, bool) {
	s.onLoad()
	return nil, false
}

func TestColdStartRechecksMountAfterSnapshot(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "auths")
	path := filepath.Join(root, "state.json")
	before := coldStateFixture(t, path)
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	writeAuthFile(t, dir, "removed", "fixture")
	store := &interruptedColdStore{onLoad: func() {
		if err := os.Rename(dir, filepath.Join(root, "disconnected")); err != nil {
			t.Error(err)
		}
	}}
	p, stop, err := NewWatched(path, dir, store)
	if err != nil {
		t.Fatal(err)
	}
	stop()
	defer p.Close()
	checkWaitingPool(t, p)
	p.Flush()
	if raw, err := os.ReadFile(path); err != nil || !bytes.Equal(raw, before) {
		t.Fatal("lost mount damaged existing state")
	}
}
