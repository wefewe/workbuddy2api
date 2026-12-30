package auth

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestSessionDisabledMarkerPreservesRemovalAndRejectsConflicts(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "workbuddy-u.json")
	const raw = `{"uid":"u","accessToken":"a","realm":"cn"}`
	putReserveFile(t, path, raw)
	a := loadReserveAccount(t, dir)
	if err := os.Rename(path, path+".disabled"); err != nil {
		t.Fatal(err)
	}
	if err := a.SaveAtomic(); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("lost source removal: %v", err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("recreated disabled account")
	}
	putReserveFile(t, path, raw)
	if err := a.SaveAtomic(); !errors.Is(err, errStorageChanged) {
		t.Fatalf("expected conflict rejection: %v", err)
	}
	marked := false
	got, err := LoadDirWithReader(dir, func(f string) ([]byte, error) {
		if f != path {
			t.Fatal("reader received disabled credentials")
		}
		return ReadAuthFile(f)
	}, func(name string) { marked = name == filepath.Base(path) })
	if err != nil || len(got) != 0 || !marked {
		t.Fatal("conflicting credentials loaded or marker missed")
	}
	if got, err = LoadDir(dir); err != nil || len(got) != 0 {
		t.Fatal("plain loader activated conflicting files")
	}
	if err := os.Remove(path + ".disabled"); err != nil {
		t.Fatal(err)
	}
	if got, err = LoadDir(dir); err != nil || len(got) != 1 {
		t.Fatal("resolved conflict did not recover")
	}
}

func TestSessionOwnerAcrossRenewAndReLogin(t *testing.T) {
	withGlobalDisabled(t)
	for _, tc := range []struct{ name, raw string }{
		{"uid", `{"uid":"other","enterpriseId":"one","accessToken":"a","refreshToken":"r","realm":"cn"}`},
		{"enterprise", `{"uid":"u","enterpriseId":"two","accessToken":"a","refreshToken":"r","realm":"cn"}`},
		{"realm", `{"uid":"u","enterpriseId":"one","accessToken":"a","refreshToken":"r","realm":"global"}`},
		{"domain", `{"uid":"u","enterpriseId":"one","accessToken":"a","refreshToken":"r","realm":"cn","domain":"www.workbuddy.ai"}`},
		{"ambiguous", `{"uid":"u","enterpriseId":"one","accessToken":"a","refreshToken":"r","realm":"unknown"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "workbuddy-u.json")
			putReserveFile(t, path, `{"uid":"u","enterpriseId":"one","accessToken":"a","refreshToken":"r","realm":"cn"}`)
			old := loadReserveAccount(t, dir)
			disk, err := Parse([]byte(tc.raw))
			if err != nil {
				t.Fatal(err)
			}
			disk.AccessToken, disk.RefreshToken = "updated-a", "updated-r"
			if old.AdoptNewerTokens(disk) || old.AccessTokenValue() != "a" || old.RefreshTokenValue() != "r" {
				t.Fatal("adopted different identity")
			}
			putReserveFile(t, path, tc.raw)
			if _, err := old.ReadStoredSession(); err == nil {
				t.Fatal("re-login confirmed a different identity")
			}
			old.AccessToken, old.RefreshToken = "refreshed-a", "refreshed-r"
			if err := old.SaveAtomic(); err == nil {
				t.Fatal("wrote old refresh to a different identity")
			}
			if b, err := os.ReadFile(path); err != nil || string(b) != tc.raw {
				t.Fatal("changed disk credentials")
			}
		})
	}
}

func TestSessionOwnerAllowsEquivalentLegacyRealm(t *testing.T) {
	a := &Auth{UID: "u", EnterpriseID: "one", Domain: "workbuddy.ai", RefreshToken: "old"}
	b := &Auth{UID: "u", EnterpriseID: "one", realm: "global", AccessToken: "new-access", RefreshToken: "new-refresh"}
	if !a.AdoptNewerTokens(b) || a.AccessTokenValue() != "new-access" || a.RefreshTokenValue() != "new-refresh" {
		t.Fatal("failed to adopt verified equivalent identity")
	}
}
