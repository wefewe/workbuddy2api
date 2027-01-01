package scheduler

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// 真实子进程只回显合成目录，不运行 Python 或访问服务。
func TestBundledScriptRootAndChildAuthDirectory(t *testing.T) {
	if os.Args[len(os.Args)-1] == "test-script-env-634" {
		env := []string{os.Getenv("WB2A_AUTHS"), os.Getenv("WB2A_AUTH_DIR"), os.Getenv("WB_ACTIVITY_PROXY_REQUIRED")}
		if err := os.WriteFile("child-env.txt", []byte(strings.Join(env, "\n")), 0600); err != nil {
			t.Fatal(err)
		}
		return
	}
	base := t.TempDir()
	app := filepath.Join(base, "应用 app")
	conf := filepath.Join(base, "数据 conf")
	for _, dir := range []string{app, conf} {
		if err := os.MkdirAll(filepath.Join(dir, "scripts"), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "scripts", "school_open_day_2026.py"), nil, 0600); err != nil {
			t.Fatal(err)
		}
	}
	if got := scriptRoot(filepath.Join(app, "wb2api"), conf); got != app {
		t.Fatalf("wrong bundled root %q", got)
	}
	if got := scriptRoot(filepath.Join(base, "go-build", "temporary"), filepath.Join(conf, "cmd", "server")); got != conf {
		t.Fatalf("wrong development root %q", got)
	}
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	old, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(conf); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.Chdir(old); err != nil {
			t.Error(err)
		}
	})
	t.Setenv("WB2A_AUTHS", "old-auths")
	t.Setenv("WB2A_AUTH_DIR", "old-dir")
	t.Setenv("WB_ACTIVITY_PROXY_REQUIRED", "1")
	const authDir = "账号 auths"
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	runScriptContext(ctx, "test", app, authDir, [][]string{{executable, "-test.run=^TestBundledScriptRootAndChildAuthDirectory$", "--", "test-script-env-634"}})
	raw, err := os.ReadFile(filepath.Join(app, "child-env.txt"))
	if err != nil {
		t.Fatal(err)
	}
	expected := filepath.Join(conf, authDir)
	if string(raw) != expected+"\n"+expected+"\n1" {
		t.Fatalf("wrong child environment %q", raw)
	}
	if os.Getenv("WB2A_AUTHS") != "old-auths" || os.Getenv("WB2A_AUTH_DIR") != "old-dir" {
		t.Fatal("scheduler changed the parent environment")
	}
}
