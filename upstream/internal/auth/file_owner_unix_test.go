//go:build unix

package auth

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// 使用临时文件上的数值 UID，不查找或假定宿主机存在特定用户。
func testFileOwnerID(t *testing.T) int {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("requires root in an isolated Unix test environment")
	}
	return 1 + os.Getpid()%30000
}

func setTestFileOwner(t *testing.T, path string, uid int) {
	t.Helper()
	if uid != 0 {
		if err := os.Chown(path, uid, uid+10); err != nil {
			t.Fatal(err)
		}
	}
}

func checkPrivateOwner(t *testing.T, path string, uid int) {
	t.Helper()
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	st := info.Sys().(*syscall.Stat_t)
	if !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 || int(st.Uid) != uid ||
		(uid != 0 && int(st.Gid) != uid+10) {
		t.Fatalf("got mode=%v uid=%d gid=%d, want private file for uid=%d", info.Mode(), st.Uid, st.Gid, uid)
	}
}

func TestRefreshLockOwnerAsRoot(t *testing.T) {
	user := testFileOwnerID(t)
	const missing = -1
	for _, tc := range []struct {
		name                             string
		active, disabled, existing, want int
	}{
		{"prefer-account", user, user + 1, missing, user},
		{"only-disabled", missing, user + 1, missing, user + 1},
		{"only-active", user, missing, missing, user},
		{"directory", missing, missing, missing, user + 2},
		{"private-root-account", 0, missing, missing, user + 2},
		{"existing-root-lock", user, missing, 0, 0},
		{"existing-nonroot-lock", user, missing, user + 3, user + 3},
		{"ignore-symlink", missing, missing, missing, user + 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			setTestFileOwner(t, dir, user+2)
			path := filepath.Join(dir, "workbuddy-fixture.json")
			lock := refreshLockPath(path)
			for file, uid := range map[string]int{path: tc.active, path + ".disabled": tc.disabled, lock: tc.existing} {
				if uid != missing {
					if err := os.WriteFile(file, nil, 0o600); err != nil {
						t.Fatal(err)
					}
					setTestFileOwner(t, file, uid)
				}
			}
			if tc.name == "only-active" {
				path += ".disabled"
			}
			if tc.name == "ignore-symlink" {
				target := filepath.Join(dir, "other")
				if err := os.WriteFile(target, nil, 0o600); err != nil {
					t.Fatal(err)
				}
				setTestFileOwner(t, target, user)
				if err := os.Symlink(target, path); err != nil {
					t.Fatal(err)
				}
			}
			release, err := TryRefreshLock(path)
			if err != nil {
				t.Fatal(err)
			}
			defer release()
			checkPrivateOwner(t, lock, tc.want)
			if info, err := os.Lstat(lock); err != nil || info.Size() != 0 {
				t.Fatal("lock must remain empty")
			}
		})
	}
}

func TestAuthReplacementOwnerAsRoot(t *testing.T) {
	user := testFileOwnerID(t)
	for _, tc := range []struct {
		name string
		uid  int
	}{
		{"existing-nonroot", user},
		{"existing-root", 0},
		{"new", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			setTestFileOwner(t, dir, user+2)
			path := filepath.Join(dir, "workbuddy-fixture.json")
			a := &Auth{UID: "fixture", AccessToken: "old", RefreshToken: "rt", FilePath: path}
			if tc.name != "new" {
				if err := a.SaveAtomic(); err != nil {
					t.Fatal(err)
				}
				setTestFileOwner(t, path, tc.uid)
			}
			release, err := TryRefreshLock(path)
			if err != nil {
				t.Fatal(err)
			}
			defer release()
			a.Lock()
			err = a.CommitRefreshLocked("next", "rotated", "", time.Now().Add(time.Hour).Unix())
			a.Unlock()
			if err != nil {
				t.Fatal(err)
			}
			checkPrivateOwner(t, path, tc.uid)
			raw, err := ReadAuthFile(path)
			if err != nil {
				t.Fatal(err)
			}
			got, err := Parse(raw)
			if err != nil || got.AccessToken != "next" || got.RefreshToken != "rotated" {
				t.Fatal("replacement was not committed")
			}
		})
	}
	t.Run("source-owner-changed", func(t *testing.T) {
		dir := t.TempDir()
		a := &Auth{FilePath: filepath.Join(dir, "workbuddy-fixture.json")}
		if err := os.WriteFile(a.FilePath, []byte("fixture"), 0o600); err != nil {
			t.Fatal(err)
		}
		before, original, err := a.readForSave()
		if err != nil {
			t.Fatal(err)
		}
		setTestFileOwner(t, a.FilePath, user)
		tmp, err := os.CreateTemp(dir, "temp-*")
		if err != nil {
			t.Fatal(err)
		}
		defer tmp.Close()
		if err := a.writeReplacement(tmp, []byte("replacement"), before, original); !errors.Is(err, ErrUnsafeAuthFile) {
			t.Fatalf("owner changed during replacement: %v", err)
		}
		checkPrivateOwner(t, tmp.Name(), 0)
	})
}
