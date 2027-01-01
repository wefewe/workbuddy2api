package main

import (
	"crypto/sha256"
	"log"
	"os"
	"time"

	"workbuddy2api/internal/prompt"
)

const promptWatchInterval = 5 * time.Second

// 只监听当前使用的文件。独立于代理表，修改提示词正文不会重建线路连接池。
type promptWatcher struct {
	last   [sha256.Size]byte
	cfg    promptConfig
	text   string
	target *prompt.ModelRules
}

func (w *promptWatcher) refresh(path string) (err error) {
	// 即使恢复到上一版完全相同的内容，也要清除失败提示。
	defer func() { w.target.SetReloadFailed(err != nil) }()
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	// 原地编辑可能保留文件长度和时间。配置变化时直接解析这次读取的
	// 内容，全部校验成功才一起更新，旧文件已被删除也能切换到新路径。
	sum := sha256.Sum256(raw)
	if w.cfg.Mode == "" || sum != w.last {
		cfg, err := decodeConfig(raw)
		if err != nil {
			return err
		}
		w.cfg, w.text, w.last = cfg.Prompt, cfg.PromptText, sum
	} else {
		if w.cfg.Mode == "passthrough" || w.cfg.File == "" {
			return nil
		}
		text, err := prompt.Load(w.cfg.Mode, w.cfg.File)
		if err != nil || text == w.text {
			return err
		}
		w.text = text
	}
	w.target.Store(w.cfg.Mode, w.text, w.cfg.Models)
	log.Printf("系统提示词已热重载：模式=%s，模型规则=%d", w.cfg.Mode, len(w.cfg.Models))
	return nil
}

func watchPromptConfig(path string, stop <-chan struct{}, rules *prompt.ModelRules) {
	w := promptWatcher{target: rules}
	ticker := time.NewTicker(promptWatchInterval)
	defer ticker.Stop()
	failed := false
	for {
		select {
		case <-stop:
			return
		case <-ticker.C:
			err := w.refresh(path)
			if err != nil && !failed {
				log.Print("WARN: 系统提示词热重载失败，保留原规则并重试。请检查配置和提示词文件是否可读")
			}
			failed = err != nil
		}
	}
}
