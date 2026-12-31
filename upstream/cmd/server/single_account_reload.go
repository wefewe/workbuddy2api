package main

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"log"
	"os"
	"strconv"
	"time"

	"workbuddy2api/internal/pool"
)

// encoding/json 会忽略写给 bool 的 null，重复键会覆盖前值。
type poolFlag struct{ seen bool }

func (k *poolFlag) UnmarshalJSON(b []byte) error {
	if k.seen || (string(b) != "true" && string(b) != "false") {
		return errors.New("pool.single_account 和 pool.expiring_first 各只能出现一次，且必须为布尔值")
	}
	k.seen = true
	return nil
}

type poolLimit struct{ seen bool }

func (k *poolLimit) UnmarshalJSON(b []byte) error {
	n, err := strconv.Atoi(string(b))
	if k.seen || err != nil || n < 0 || n > pool.MaxActiveAccountLimit {
		return errors.New("pool.active_account_limit 只能出现一次，且必须为 0 到 100 的整数")
	}
	k.seen = true
	return nil
}

func validatePoolFlags(raw []byte) error {
	type fields struct {
		SingleAccount      poolFlag  `json:"single_account"`
		ActiveAccountLimit poolLimit `json:"active_account_limit"`
		ExpiringFirst      poolFlag  `json:"expiring_first"`
	}
	// 旧配置可以缺键。显式 null 表示写入异常，不能当作有效的关闭指令。
	doc := &struct {
		Pool *fields `json:"pool"`
	}{Pool: &fields{}}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return err
	}
	if doc == nil || doc.Pool == nil {
		return errors.New("配置文件和 pool 必须是 JSON 对象")
	}
	return nil
}

// 启动时先应用开关，再创建会话路由。退出时保证监听已结束，才允许关闭账号池。
func startSingleAccountConfig(path string, cfg *Config, p *pool.Pool, interval time.Duration) func() {
	p.SetAccountPolicy(cfg.Pool.SingleAccount, cfg.Pool.ActiveAccountLimit)
	if path == "" {
		return func() {}
	}
	stop, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		var watch singleAccountWatch
		for {
			select {
			case <-stop:
				return
			case <-ticker.C:
				watch.poll(path, p)
			}
		}
	}()
	return func() {
		close(stop)
		<-done
	}
}

type singleAccountWatch struct {
	last   [sha256.Size]byte
	warned bool
}

// 只更新接单规则。面板可能原子替换同大小、同修改时间的配置。
// 首次轮询也核对内容，涵盖启动读取到监听就绪之间的写入。
func (w *singleAccountWatch) poll(path string, p *pool.Pool) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return // 原子替换或挂载暂时不可用，保留当前开关。
	}
	sum := sha256.Sum256(raw)
	if sum == w.last {
		w.warned = false
		return
	}
	cfg, err := decodeConfig(raw)
	if err != nil {
		if !w.warned {
			log.Print("WARN: 配置无效，保留当前接单设置")
			w.warned = true
		}
		return
	}
	w.last, w.warned = sum, false
	if p.SetAccountPolicy(cfg.Pool.SingleAccount, cfg.Pool.ActiveAccountLimit) {
		log.Printf("接单设置已热加载 pool.single_account=%t pool.active_account_limit=%d", cfg.Pool.SingleAccount, cfg.Pool.ActiveAccountLimit)
	}
}
