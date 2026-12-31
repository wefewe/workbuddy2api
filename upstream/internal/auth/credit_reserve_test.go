package auth

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestCreditReserveParse(t *testing.T) {
	for _, base := range []string{`{"accessToken":"a"`, `{"auth":{"accessToken":"a"}`} {
		for _, want := range []int64{-1, 0, 1, 75, MaxCreditReserve} {
			raw := base
			if want == -1 { // 缺省
				want = 0
			} else {
				raw += `,"credit_reserve":` + strconv.FormatInt(want, 10)
			}
			a, err := Parse([]byte(raw + "}"))
			if err != nil || a.CreditReserve != want {
				t.Fatalf("parse %s: want %d, err=%v", raw, want, err)
			}
		}
		for _, bad := range []string{`null`, `false`, `true`, `"secret"`, `"20"`, `1.0`, `1e2`, `-1`,
			`1000001`, `9223372036854775808`, `{}`, `[]`, `77,"credit_reserve":0`} {
			_, err := Parse([]byte(base + `,"credit_reserve":` + bad + "}"))
			if !errors.Is(err, errInvalidCreditReserve) || strings.Contains(err.Error(), "secret") {
				t.Errorf("invalid reserve %s: %v", bad, err)
			}
		}
		if _, err := Parse([]byte(base + `,"Credit_Reserve":0}`)); !errors.Is(err, errInvalidCreditReserve) {
			t.Errorf("ambiguous key: %v", err)
		}
	}
}

func TestCreditReserveNewFile(t *testing.T) {
	for _, reserve := range []int64{0, 125, MaxCreditReserve, -1, MaxCreditReserve + 1} {
		path := filepath.Join(t.TempDir(), "workbuddy-u.json")
		a := &Auth{UID: "u", FilePath: path, AccessToken: "a", CreditReserve: reserve}
		err := a.SaveAtomic()
		if reserve < 0 || reserve > MaxCreditReserve {
			if !errors.Is(err, errInvalidCreditReserve) {
				t.Fatalf("saved invalid value %d: %v", reserve, err)
			}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		raw := mustRead(t, path)
		b, err := Parse(raw)
		if err != nil || b.CreditReserve != reserve || (reserve == 0 && bytes.Contains(raw, []byte("credit_reserve"))) {
			t.Fatalf("roundtrip %d: %s %v", reserve, raw, err)
		}
	}
}

func putReserveFile(t *testing.T, path, raw string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
}

func loadReserveAccount(t *testing.T, dir string) *Auth {
	t.Helper()
	list, err := LoadDir(dir)
	if err != nil || len(list) != 1 {
		t.Fatalf("LoadDir got %d accounts: %v", len(list), err)
	}
	return list[0]
}

func TestCreditReserveRefreshHonorsDisk(t *testing.T) {
	for _, tc := range []struct {
		name, field string
		want        int64
	}{
		{"changed", `,"credit_reserve":92`, 92},
		{"zero", `,"credit_reserve":0`, 0},
		{"removed", "", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "workbuddy-u.json")
			putReserveFile(t, path, `{"uid":"u","accessToken":"a","refreshToken":"r","credit_reserve":50,"weight":2,"skip_tasks":true,"extra":9007199254740993}`)
			old := loadReserveAccount(t, dir) // 触发旧扁平文件的 realm 迁移
			migrated := mustRead(t, path)
			if old.CreditReserve != 50 || !bytes.Contains(migrated, []byte("9007199254740993")) ||
				bytes.Count(migrated, []byte("accessToken")) != 1 || loadReserveAccount(t, dir).CreditReserve != 50 {
				t.Fatalf("backfill lost account metadata: %s", migrated)
			}

			// 面板在刷新期间更新保底、线路、权重、昵称，并移除 skip_tasks。
			putReserveFile(t, path, `{"auth":{"accessToken":"a","refreshToken":"r","realm":"cn","extra":9007199254740993},
				"account":{"uid":"u","nickname":"edited","label":"team"},"proxy":"updated","weight":7,
				"device_token":"new-device","disabled":true,"plugin":{"key":"value"}`+tc.field+`}`)
			old.AccessToken, old.RefreshToken, old.ExpiresAt = "new-a", "new-r", 123
			if err := old.SaveAtomic(); err != nil {
				t.Fatal(err)
			}
			got := loadReserveAccount(t, dir)
			if got.CreditReserve != tc.want || old.CreditReserve != 50 || got.AccessToken != "new-a" || got.RefreshToken != "new-r" ||
				got.ExpiresAt != 123 || got.Weight != 7 || got.SkipTasks || got.ProxyName != "updated" ||
				got.DeviceToken != "new-device" || got.Nickname != "edited" {
				t.Fatalf("wrong merged account: %s", mustRead(t, path))
			}
			var doc map[string]json.RawMessage
			if err := json.Unmarshal(mustRead(t, path), &doc); err != nil {
				t.Fatal(err)
			}
			if (doc["credit_reserve"] == nil) != (tc.field == "") || string(doc["disabled"]) != "true" ||
				!bytes.Contains(doc["plugin"], []byte("value")) || !bytes.Contains(doc["account"], []byte("team")) ||
				!bytes.Contains(doc["auth"], []byte("9007199254740993")) {
				t.Fatalf("lost fields: %s", mustRead(t, path))
			}
		})
	}
}

func TestCreditReserveStaleSaveRefused(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "workbuddy-u.json")
	putReserveFile(t, path, `{"uid":"u","accessToken":"a","credit_reserve":100}`)
	a := loadReserveAccount(t, dir)
	a.AccessToken = "new"
	for _, changed := range []string{
		`{"uid":"u","accessToken":"a","credit_reserve":null}`,
		`{"uid":"other","accessToken":"a","credit_reserve":10}`,
		`{"uid":"u","accessToken":"newer","credit_reserve":20}`,
		`{`,
	} {
		putReserveFile(t, path, changed)
		if err := a.SaveAtomic(); err == nil || string(mustRead(t, path)) != changed {
			t.Fatalf("clobbered %s", changed)
		}
	}
	if err := os.Rename(path, path+".disabled"); err != nil {
		t.Fatal(err)
	}
	if err := a.SaveAtomic(); err == nil {
		t.Fatal("recreated disabled account")
	}
	if err := os.Remove(path + ".disabled"); err != nil {
		t.Fatal(err)
	}
	if err := a.SaveAtomic(); err == nil {
		t.Fatal("recreated deleted account")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("unexpected account: %v", err)
	}
}

func TestCreditReserveRefreshAfterTokenAdoption(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "workbuddy-u.json")
	putReserveFile(t, path, `{"uid":"u","accessToken":"a","refreshToken":"r","credit_reserve":100}`)
	a := loadReserveAccount(t, dir)
	if a.AdoptNewerTokens(&Auth{UID: "other", AccessToken: "b", RefreshToken: "s"}) {
		t.Fatal("adopted credentials from different UID")
	}
	putReserveFile(t, path, `{"uid":"u","accessToken":"b","refreshToken":"s","credit_reserve":200}`)
	if !a.AdoptNewerTokens(loadReserveAccount(t, dir)) {
		t.Fatal("did not adopt newer credentials")
	}
	a.AccessToken, a.RefreshToken = "c", "t"
	if err := a.SaveAtomic(); err != nil {
		t.Fatal(err)
	}
	if got := loadReserveAccount(t, dir); got.AccessToken != "c" || got.RefreshToken != "t" || got.CreditReserve != 200 {
		t.Fatalf("unexpected account: %s", mustRead(t, path))
	}
}

func TestCreditReserveConcurrentRefresh(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "workbuddy-u.json")
	putReserveFile(t, path, `{"uid":"u","accessToken":"a","credit_reserve":70}`)
	old := loadReserveAccount(t, dir)
	putReserveFile(t, path, `{"uid":"u","accessToken":"a","realm":"cn","credit_reserve":90}`)
	current := loadReserveAccount(t, dir)
	old.AccessToken, current.AccessToken = "old-refresh", "new-refresh"

	start := make(chan struct{})
	done := make(chan error, 2)
	for _, a := range []*Auth{old, current} {
		go func(a *Auth) {
			<-start
			done <- a.SaveAtomic()
		}(a)
	}
	close(start)
	// 真实读侧没有获取 a.mu。-race 会检出写回时原地更新只读配置的错误。
	if old.CreditReserve != 70 || current.CreditReserve != 90 {
		t.Fatal("mutated policy without reload")
	}
	e1, e2 := <-done, <-done
	if (e1 == nil) == (e2 == nil) || !errors.Is(errors.Join(e1, e2), errStorageChanged) {
		t.Fatalf("only one credential rotation should win: %v / %v", e1, e2)
	}
	if got := loadReserveAccount(t, dir); got.CreditReserve != 90 || got.AccessToken == "a" {
		t.Fatalf("unexpected account: %s", mustRead(t, path))
	}
}

func TestCreditReserveStrictLoad(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "[accounts]")
	if _, err := LoadAuthFilesStrict(dir); !os.IsNotExist(err) {
		t.Fatalf("missing directory: %v", err)
	}
	if list, err := LoadDir(dir); len(list) != 0 || err != nil {
		t.Fatalf("legacy startup: %v", err)
	}
	fake := filepath.Join(dir, "workbuddy-directory.json")
	if err := os.MkdirAll(fake, 0o700); err != nil {
		t.Fatal(err)
	}
	large := filepath.Join(dir, "workbuddy-large.json")
	putReserveFile(t, large, "")
	if err := os.Truncate(large, MaxAuthFileBytes+1); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{fake, large} {
		if _, err := ReadAuthFile(bad); !errors.Is(err, ErrUnsafeAuthFile) {
			t.Fatalf("unsafe file %s: %v", bad, err)
		}
	}
	putReserveFile(t, filepath.Join(dir, "workbuddy-invalid.json"), `{"accessToken":"x","credit_reserve":null}`)
	path := filepath.Join(dir, "workbuddy-u.json")
	putReserveFile(t, path, `{"uid":"u","accessToken":"a","realm":"cn","credit_reserve":82}`)
	list, err := LoadDirWithReader(dir, ReadAuthFile)
	if err != nil || len(list) != 1 || list[0].CreditReserve != 82 {
		t.Fatalf("strict load got %d: %v", len(list), err)
	}
	_, err = LoadDirWithReader(dir, func(string) ([]byte, error) { return nil, os.ErrPermission })
	if !errors.Is(err, os.ErrPermission) {
		t.Fatalf("transient I/O error was swallowed: %v", err)
	}
}

func TestCreditReserveRefusesSymlink(t *testing.T) {
	dir := t.TempDir()
	path, link := filepath.Join(dir, "target.json"), filepath.Join(dir, "workbuddy-link.json")
	raw := `{"uid":"u","accessToken":"a","credit_reserve":80}`
	putReserveFile(t, path, raw)
	if err := os.Symlink(path, link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if _, err := ReadAuthFile(link); !errors.Is(err, ErrUnsafeAuthFile) {
		t.Fatalf("symlink read: %v", err)
	}
	a := &Auth{FilePath: link, UID: "u", AccessToken: "b"}
	if err := a.SaveAtomic(); !errors.Is(err, ErrUnsafeAuthFile) || string(mustRead(t, path)) != raw {
		t.Fatalf("symlink write: %v", err)
	}
}
