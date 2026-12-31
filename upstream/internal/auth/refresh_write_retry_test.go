//go:build windows || darwin || dragonfly || freebsd || illumos || linux || netbsd || openbsd

package auth

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"testing"
)

func TestRefreshAtomicRenameRetry(t *testing.T) {
	busy := syscall.EBUSY
	if runtime.GOOS == "windows" {
		busy = syscall.Errno(32)
	}
	for _, tc := range []struct {
		name  string
		calls int
	}{
		{"transient", 2}, {"twice", 2}, {"denied", 1}, {"non-refresh", 1},
		{"edited", 1}, {"replaced", 1}, {"disabled", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "workbuddy-test.json")
			a := &Auth{UID: "owner", FilePath: path, AccessToken: "old", RefreshToken: "rt"}
			if err := a.SaveAtomic(); err != nil {
				t.Fatal(err)
			}
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			expected := a.RefreshSnapshot()
			if tc.name == "non-refresh" {
				expected = nil
			}
			release, err := TryRefreshLock(path)
			if err != nil {
				t.Fatal(err)
			}
			defer release()
			a.Lock()
			defer a.Unlock()
			a.AccessToken, a.RefreshToken = "issued", "rotated"
			doc := map[string]any{"auth": map[string]any{"accessToken": a.AccessToken, "refreshToken": a.RefreshToken}}
			calls := 0
			var first string
			rename := func(tmp, target string) error {
				calls++
				if calls == 2 {
					if first == tmp {
						t.Fatal("temporary file reused")
					}
					if tc.name != "twice" {
						return os.Rename(tmp, target)
					}
				}
				first = tmp
				failure := &os.LinkError{Op: "rename", Old: tmp, New: target, Err: busy}
				switch tc.name {
				case "denied":
					failure.Err = os.ErrPermission
				case "edited":
					raw = append(raw, '\n')
					if err := os.WriteFile(path, raw, 0600); err != nil {
						t.Fatal(err)
					}
				case "replaced":
					if err := os.Rename(path, path+".previous"); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(path, raw, 0600); err != nil {
						t.Fatal(err)
					}
				case "disabled":
					if err := os.WriteFile(path+".disabled", raw, 0600); err != nil {
						t.Fatal(err)
					}
				}
				return failure
			}
			err = a.saveMerged(doc, expected, rename)
			if calls != tc.calls || (err == nil) != (tc.name == "transient") {
				t.Fatalf("rename calls=%d err=%v", calls, err)
			}
			if tc.name == "denied" && !errors.Is(err, os.ErrPermission) {
				t.Fatal("lost permanent error")
			}
			after, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if tc.name == "transient" {
				disk, err := Parse(after)
				if err != nil || disk.RefreshToken != "rotated" || disk.AccessToken != "issued" {
					t.Fatal("successful retry did not persist newly issued credentials")
				}
			} else if !bytes.Equal(raw, after) {
				t.Fatal("failed retry overwrote account file")
			}
			if files, err := filepath.Glob(filepath.Join(filepath.Dir(path), ".auth-*.tmp")); err != nil || len(files) != 0 {
				t.Fatal("credential temporary file leaked")
			}
		})
	}
}
