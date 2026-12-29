package prompt

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestPromptFileLimits(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "system.txt")
	write := func(text string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
	}
	for _, text := range []string{"", " \n\t", "\ufeff ", "a\x00b", "\xff", strings.Repeat("x", maxPromptBytes+1)} {
		write(text)
		if _, err := Load("custom", path); err == nil {
			t.Errorf("accepted invalid prompt file of length %d", len(text))
		}
	}
	for _, name := range []string{dir, os.DevNull} {
		if _, err := Load("append", name); err == nil {
			t.Errorf("accepted a special file: %s", name)
		}
	}
	want := strings.Repeat("文", maxPromptBytes/3) + "\n"
	write(want)
	if got, err := Load("custom", path); err != nil || got != want {
		t.Fatalf("1 MiB UTF-8 prompt did not round-trip: %v, size=%d", err, len(got))
	}
	t.Run("mounted file", func(t *testing.T) {
		link := filepath.Join(dir, "current")
		if err := os.Symlink(path, link); err != nil {
			t.Skipf("symlinks not available: %v", err)
		}
		if got, err := Load("append", link); err != nil || got != want {
			t.Fatalf("link to regular file: %v", err)
		}
	})
}

func TestModelRuleLimits(t *testing.T) {
	invalid := []Rules{
		{"": {Mode: "passthrough"}},
		{"m\x1b": {Mode: "passthrough"}},
		{"m\u3000": {Mode: "passthrough"}},
		{strings.Repeat("字", 86): {Mode: "passthrough"}},
		{"m": {Mode: "unknown"}},
		{"m": {Mode: "passthrough", Text: "extra"}},
		{"m": {Mode: "custom", Text: "\x00"}},
		{"m": {Mode: "append", Text: "\xff"}},
		{"m": {Mode: "append", Text: strings.Repeat("字", 21846)}},
	}
	for i, rules := range invalid {
		if rules.Validate() == nil {
			t.Errorf("accepted invalid rule %d", i)
		}
	}
	rules := Rules{}
	for i := 0; i < 256; i++ {
		rule := Rule{Mode: "passthrough"}
		if i < 16 {
			rule = Rule{Mode: "custom", Text: strings.Repeat("x", 65536)}
		}
		rules[fmt.Sprint(i)] = rule
	}
	if err := rules.Validate(); err != nil {
		t.Fatal(err)
	}
	rules["256"] = Rule{Mode: "passthrough"}
	if rules.Validate() == nil {
		t.Fatal("accepted 257 rules")
	}
	delete(rules, "256")
	rules["16"] = Rule{Mode: "append", Text: "!"}
	if rules.Validate() == nil {
		t.Fatal("accepted more than 1 MiB")
	}
}

func TestModelRulesPublishImmutableSnapshots(t *testing.T) {
	var rules ModelRules
	source := Rules{"m": {Mode: "custom", Text: "model"}}
	rules.Store("append", "global", source)
	delete(source, "m")
	if mode, text := rules.Resolve("cn:m", "m", "", ""); mode != "custom" || text != "model" {
		t.Fatal("caller mutation changed the published snapshot")
	}
	// 两个快照解析同一模型只能分别得到 custom/model 和 append/global。
	// 头一个快照的全局值与第二个快照的规则不能混用。
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			for j := 0; j < 1000; j++ {
				mode, text := rules.Resolve("cn:m", "m", "", "")
				if !(mode == "custom" && text == "model" || mode == "append" && text == "global") {
					t.Errorf("inconsistent snapshot %q %q", mode, text)
					return
				}
				_ = rules.ReloadFailed()
			}
		}()
	}
	close(start)
	for i := 0; i < 1000; i++ {
		source["m"] = Rule{Mode: "custom", Text: "model"}
		rules.Store("passthrough", "", source)
		rules.SetReloadFailed(true)
		delete(source, "m")
		rules.Store("append", "global", source)
		rules.SetReloadFailed(false)
	}
	wg.Wait()
}
