package main

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"workbuddy2api/internal/pool"
	"workbuddy2api/internal/prompt"
)

func TestModelPromptsReload(t *testing.T) {
	t.Setenv("WB2A_PROMPT_MODE", "")
	t.Setenv("WB2A_PROMPT_FILE", "")
	path := filepath.Join(t.TempDir(), "config.json")
	var rules prompt.ModelRules
	w := promptWatcher{target: &rules}
	reload := func(data string, want bool) {
		t.Helper()
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		if (w.refresh(path) == nil) != want || rules.ReloadFailed() == want {
			t.Fatal("unexpected reload result")
		}
	}
	check := func(model, bare, wantMode, wantText string) {
		t.Helper()
		mode, text := rules.Resolve(model, bare, "append", "fallback")
		if mode != wantMode || text != wantText {
			t.Fatalf("unexpected prompt for %q: %q %q", model, mode, text)
		}
	}
	reload(`{"prompt":{"models":{"alpha":{"mode":"custom","text":"A"},"global:alpha":{"mode":"passthrough"}}}}`, true)
	check("global:alpha", "alpha", "passthrough", "")
	check("cn:alpha", "alpha", "custom", "A")
	check("beta", "beta", "passthrough", "")
	reload(`{"prompt":{"models":{"alpha":{"mode":"append","text":" "}}}}`, false)
	check("alpha", "alpha", "custom", "A")
	reload(`{"prompt":{"models":{}}}`, true)
	check("alpha", "alpha", "passthrough", "")
}

func TestGlobalPromptReload(t *testing.T) {
	t.Setenv("WB2A_PROMPT_MODE", "")
	t.Setenv("WB2A_PROMPT_FILE", "")
	dir := t.TempDir()
	path, first, second := filepath.Join(dir, "config.json"), filepath.Join(dir, "one.txt"), filepath.Join(dir, "two.txt")
	var rules prompt.ModelRules
	w := promptWatcher{target: &rules}
	write := func(name, text string) {
		t.Helper()
		if err := os.WriteFile(name, []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
	}
	check := func(wantErr bool, mode, text, override string) {
		t.Helper()
		if err := w.refresh(path); (err != nil) != wantErr || rules.ReloadFailed() != wantErr {
			t.Fatalf("refresh: %v", err)
		}
		for _, id := range []string{"other", "model"} {
			m, s := rules.Resolve(id, id, "append", "start")
			if id == "model" && override != "" {
				if m != "custom" || s != override {
					t.Fatalf("lost override %q %q", m, s)
				}
			} else if m != mode || s != text {
				t.Fatalf("%s got %q %q", id, m, s)
			}
		}
	}
	write(first, "AAA")
	write(path, fmt.Sprintf(`{"prompt":{"mode":"append","file":%q,"models":{"model":{"mode":"custom","text":"M"}}}}`, first))
	check(false, "append", "AAA", "M")
	check(false, "append", "AAA", "M")
	write(second, "BBB")
	if err := os.Rename(second, first); err != nil {
		t.Fatal(err)
	}
	check(false, "append", "BBB", "M")
	write(path, fmt.Sprintf(`{"prompt":{"mode":"custom","file":%q}}`, second))
	check(true, "append", "BBB", "M")
	write(second, "NEW")
	check(false, "custom", "NEW", "")
	write(second, "EDITED")
	check(false, "custom", "EDITED", "")
	write(second, "  \n")
	check(true, "custom", "EDITED", "")
	write(second, "EDITED")
	check(false, "custom", "EDITED", "")
	write(path, `{"prompt":`)
	check(true, "custom", "EDITED", "")
	if err := os.Remove(second); err != nil {
		t.Fatal(err)
	}
	write(path, `{"prompt":{"mode":"passthrough"}}`)
	check(false, "passthrough", "", "")
}

func TestPromptReloadDetectsSameSizeAndTime(t *testing.T) {
	t.Setenv("WB2A_PROMPT_MODE", "")
	t.Setenv("WB2A_PROMPT_FILE", "")
	dir := t.TempDir()
	path, file := filepath.Join(dir, "config.json"), filepath.Join(dir, "prompt.txt")
	var rules prompt.ModelRules
	w := promptWatcher{target: &rules}
	stamp := time.Unix(1700000000, 0)
	write := func(name, data string) {
		t.Helper()
		if err := os.WriteFile(name, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(name, stamp, stamp); err != nil {
			t.Fatal(err)
		}
	}
	config := func(text string) string {
		return fmt.Sprintf(`{"pool":{"single_account":true},"prompt":{"mode":"append","file":%q,"models":{"x":{"mode":"custom","text":%q}}}}`, file, text)
	}
	check := func(failed bool, global, model string) {
		t.Helper()
		if err := w.refresh(path); (err != nil) != failed || rules.ReloadFailed() != failed {
			t.Fatalf("refresh=%v status=%v", err, rules.ReloadFailed())
		}
		if mode, got := rules.Resolve("global:y", "y", "", ""); mode != "append" || got != global {
			t.Fatalf("global got %q %q", mode, got)
		}
		if mode, got := rules.Resolve("cn:x", "x", "", ""); mode != "custom" || got != model {
			t.Fatalf("override got %q %q", mode, got)
		}
	}
	write(file, "AA")
	write(path, config("XX"))
	check(false, "AA", "XX")
	check(false, "AA", "XX")
	write(file, "BB")
	check(false, "BB", "XX")
	write(path, config("YY"))
	check(false, "BB", "YY")
	write(file, "  ")
	write(path, config("ZZ"))
	check(true, "BB", "YY")
	write(file, "CC")
	check(false, "CC", "ZZ")
	write(path, `{"pool":{"single_account":null},"prompt":{"models":{}}}`)
	check(true, "CC", "ZZ")
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	check(true, "CC", "ZZ")
	write(path, config("ZZ"))
	check(false, "CC", "ZZ")
}

func TestPromptConfigRejectsAmbiguousFields(t *testing.T) {
	t.Setenv("WB2A_PROMPT_MODE", "")
	t.Setenv("WB2A_PROMPT_FILE", "")
	for i, raw := range []string{
		`{"Prompt":{}}`, `{"prompt":null}`, `{"prompt":{},"prompt":{}}`,
		`{"prompt":{"Mode":"append"}}`, `{"prompt":{"mode":null}}`,
		`{"prompt":{"mode":"append","mode":"custom"}}`,
		`{"prompt":{"file":null}}`, `{"prompt":{"FILE":""}}`,
		`{"prompt":{"models":null}}`, `{"prompt":{"MODELS":{}}}`,
		`{"prompt":{"models":{},"models":{}}}`,
		`{"prompt":{"models":{"a":null}}}`,
		`{"prompt":{"models":{"a":{"mode":"passthrough"},"\u0061":{"mode":"passthrough"}}}}`,
		`{"prompt":{"models":{"a":{"mode":"passthrough","text":null}}}}`,
		`{"prompt":{"models":{"a":{"mode":"passthrough","Text":""}}}}`,
		`{"prompt":{"models":{"a":{"mode":"append","text":"A","text":"B"}}}}`,
		`{"prompt":{"models":{"a":{"mode":"custom","text":"A","file":"b"}}}}`,
		"{\"prompt\":{\"models\":{\"a\":{\"mode\":\"append\",\"text\":\"\xff\"}}}}",
	} {
		if _, err := decodeConfig([]byte(raw)); err == nil {
			t.Errorf("unexpectedly accepted invalid config %d", i)
		}
	}
	raw := `{"prompt":{"mode":" PASSTHROUGH ","old":true,"models":{"a":{"mode":"append","text":"A"},"A":{"mode":"passthrough"}}},"legacy":null}`
	cfg, err := decodeConfig([]byte(raw))
	if err != nil || cfg.Prompt.Mode != "passthrough" || len(cfg.Prompt.Models) != 2 {
		t.Fatalf("legacy keys or case-sensitive model IDs rejected: %v", err)
	}
}

func TestPromptAndSingleAccountReloadValidateSameConfig(t *testing.T) {
	dir := t.TempDir()
	path, file := filepath.Join(dir, "config.json"), filepath.Join(dir, "env.txt")
	if err := os.WriteFile(file, []byte("environment"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("WB2A_PROMPT_MODE", "append")
	t.Setenv("WB2A_PROMPT_FILE", file)
	p := pool.New("")
	defer p.Close()
	var single singleAccountWatch
	var rules prompt.ModelRules
	w := promptWatcher{target: &rules}
	check := func(raw string, enabled, failed bool, override string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
		single.poll(path, p)
		if err := w.refresh(path); (err != nil) != failed || p.SingleAccountEnabled() != enabled {
			t.Fatalf("refresh=%v single=%t", err, p.SingleAccountEnabled())
		}
		if m, v := rules.Resolve("y", "y", "", ""); m != "append" || v != "environment" {
			t.Fatal("environment precedence lost")
		}
		if m, v := rules.Resolve("x", "x", "", ""); m != "custom" || v != override {
			t.Fatal("override changed unexpectedly")
		}
	}
	check(`{"pool":{"single_account":true},"prompt":{"mode":"passthrough","models":{"x":{"mode":"custom","text":"A"}}}}`, true, false, "A")
	check(`{"pool":{"single_account":false},"prompt":{"models":null}}`, true, true, "A")
	check(`{"pool":{"single_account":null},"prompt":{"models":{}}}`, true, true, "A")
	check(`{"pool":{"single_account":false},"prompt":{"models":{"x":{"mode":"custom","text":"B"}}}}`, false, false, "B")
}
