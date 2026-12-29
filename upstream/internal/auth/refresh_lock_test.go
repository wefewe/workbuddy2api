//go:build windows || darwin || dragonfly || freebsd || illumos || linux || netbsd || openbsd

package auth

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func TestRefreshLockAcrossProcesses(t *testing.T) {
	const childPath = "WB_TEST_REFRESH_LOCK_PATH"
	if path := os.Getenv(childPath); path != "" {
		release, err := TryRefreshLock(path)
		if release != nil {
			release()
		}
		if !errors.Is(err, ErrRefreshLockBusy) {
			t.Fatalf("other process should hold the lock, got %v", err)
		}
		return
	}
	dir := t.TempDir()
	account := filepath.Join(dir, "WORKBuddy-账ÄZ.json")
	path := filepath.Join(dir, ".wb-refresh-ccdbe003214c47cc481c1b08.lock")
	if refreshLockPath(account) != path {
		t.Fatal("lock name must use the first 12 bytes of the ASCII-folded basename digest")
	}
	release, err := TryRefreshLock(account)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	first, err := os.Lstat(path)
	if err != nil || !first.Mode().IsRegular() || first.Size() != 0 {
		t.Fatalf("missing or invalid empty lock file: %v", err)
	}
	if runtime.GOOS != "windows" && first.Mode().Perm() != 0o600 {
		t.Errorf("unexpected permissions: %v", first.Mode())
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestRefreshLockAcrossProcesses$")
	cmd.Env = append(os.Environ(), childPath+"="+filepath.Join(dir, "workbuddy-账Äz.json.disabled"))
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("child process: %v, %s", err, out)
	}
	release()
	again, err := TryRefreshLock(account)
	if err != nil {
		t.Fatal(err)
	}
	again()
	last, err := os.Lstat(path)
	if err != nil || !os.SameFile(first, last) || last.Size() != 0 {
		t.Fatalf("releasing must not remove or rewrite the lock file: %v", err)
	}
}

func TestRefreshLockRejectsUnsafeFiles(t *testing.T) {
	for _, kind := range []string{"nonempty", "directory", "hardlink", "symlink", "dangling"} {
		t.Run(kind, func(t *testing.T) {
			dir := t.TempDir()
			account := filepath.Join(dir, "workbuddy-1.json")
			path, target := refreshLockPath(account), filepath.Join(dir, "link-target")
			switch kind {
			case "nonempty":
				if err := os.WriteFile(path, []byte("existing data"), 0o600); err != nil {
					t.Fatal(err)
				}
			case "directory":
				if err := os.Mkdir(path, 0o700); err != nil {
					t.Fatal(err)
				}
			case "hardlink":
				if err := os.WriteFile(target, nil, 0o600); err != nil {
					t.Fatal(err)
				}
				if err := os.Link(target, path); err != nil {
					t.Skipf("hard links unavailable: %v", err)
				}
			default:
				if kind == "symlink" {
					if err := os.WriteFile(target, nil, 0o600); err != nil {
						t.Fatal(err)
					}
				}
				if err := os.Symlink(target, path); err != nil {
					t.Skipf("symlinks unavailable: %v", err)
				}
			}
			if release, err := TryRefreshLock(account); err == nil {
				release()
				t.Fatal("unsafe lock accepted")
			}
			if kind == "nonempty" {
				if data, err := os.ReadFile(path); err != nil || string(data) != "existing data" {
					t.Fatal("existing file changed")
				}
			}
			if kind == "dangling" {
				if _, err := os.Lstat(target); !os.IsNotExist(err) {
					t.Fatal("followed dangling symlink")
				}
			}
		})
	}
}

func TestRefreshLockPreventsRealmMigrationOverwritingActiveRefresh(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "workbuddy-1.json")
	const raw = `{"uid":"u1","accessToken":"old","refreshToken":"rt"}`
	if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	release, err := TryRefreshLock(path)
	if err != nil {
		t.Fatal(err)
	}
	_, err = LoadDir(dir)
	release()
	if err != nil {
		t.Fatal(err)
	}
	if b, err := ReadAuthFile(path); err != nil || string(b) != raw {
		t.Fatal("realm migration wrote while credential rotation was in flight")
	}
	if _, err := LoadDir(dir); err != nil {
		t.Fatal(err)
	}
	migrated, err := ReadAuthFile(path)
	if err != nil {
		t.Fatal(err)
	}
	a, err := Parse(migrated)
	if err != nil || a.RealmStored() != "cn" || a.RefreshSucceededAt != 0 {
		t.Fatal("realm migration must not invent a refresh timestamp")
	}
}
