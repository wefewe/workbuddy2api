// probe.go 台账缺失任务的有界探测：负缓存、游标、全局限速、故障暂停，绝不罚号。
package server

import (
	"context"
	"errors"
	"log"
	"net/http"
	"sync"
	"time"

	"workbuddy2api/internal/auth"
	"workbuddy2api/internal/logfmt"
	"workbuddy2api/internal/upstream"
)

var (
	errProbeSkipped  = errors.New("probe skipped")
	errProbeNotFound = errors.New("task not found")
	errProbeNotMine  = errors.New("not this account's task")
)

type probeConfig struct {
	max    int
	budget int
	retry  time.Duration
	keep   time.Duration
	pause  time.Duration
	missed int
	label  string
}

type probeMiss struct {
	retryAt, expire time.Time
	cursor          int
}

type taskProber struct {
	cfg probeConfig

	mu          sync.Mutex
	miss        map[string]*probeMiss
	winStart    time.Time
	winCount    int
	pausedUntil time.Time
}

func newTaskProber(cfg probeConfig) taskProber {
	return taskProber{cfg: cfg, miss: map[string]*probeMiss{}}
}

func (p *taskProber) begin(id string, now time.Time) (cursor int, ok bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if now.Before(p.pausedUntil) {
		return 0, false
	}
	if m := p.miss[id]; m != nil {
		if now.Before(m.retryAt) {
			return 0, false
		}
		return m.cursor, true
	}
	return 0, true
}

func (p *taskProber) reserve(n int, now time.Time) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	if now.Sub(p.winStart) >= time.Minute {
		p.winStart, p.winCount = now, 0
	}
	if left := p.cfg.budget - p.winCount; n > left {
		n = left
	}
	if n < 0 {
		n = 0
	}
	p.winCount += n
	return n
}

func (p *taskProber) missed(id string, advanced int, now time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.miss == nil {
		p.miss = map[string]*probeMiss{}
	}
	m := p.miss[id]
	if m == nil {
		if len(p.miss) >= p.cfg.missed {
			for k, v := range p.miss {
				if now.After(v.expire) {
					delete(p.miss, k)
				}
			}
			for k := range p.miss {
				if len(p.miss) < p.cfg.missed {
					break
				}
				delete(p.miss, k)
			}
		}
		m = &probeMiss{}
		p.miss[id] = m
	}
	m.cursor += advanced
	m.retryAt, m.expire = now.Add(p.cfg.retry), now.Add(p.cfg.keep)
}

func (p *taskProber) found(id string) {
	p.mu.Lock()
	delete(p.miss, id)
	p.mu.Unlock()
}

func (p *taskProber) pause(now time.Time) {
	p.mu.Lock()
	p.pausedUntil = now.Add(p.cfg.pause)
	p.mu.Unlock()
}

func (h *Handler) probeCandidates() []string {
	var uids []string
	for _, st := range h.cfg.Pool.List() {
		if !st.Disabled {
			uids = append(uids, st.UID)
		}
	}
	return uids
}

func (h *Handler) probeAccounts(ctx context.Context, p *taskProber, id string, try func(a *auth.Auth) error) (*auth.Auth, error) {
	now := time.Now()
	cursor, ok := p.begin(id, now)
	if !ok {
		return nil, errProbeSkipped
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	uids := h.probeCandidates()
	if len(uids) == 0 {
		return nil, errProbeNotFound
	}
	n := p.reserve(min(p.cfg.max, len(uids)), now)
	if n == 0 {
		return nil, errProbeSkipped
	}
	tried := 0
	for i := 0; i < n; i++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		tried++
		a := h.cfg.Pool.AuthByUID(uids[(cursor+i)%len(uids)])
		if a == nil {
			continue
		}
		err := try(a)
		if err == nil {
			p.found(id)
			return a, nil
		}
		if errors.Is(err, errProbeNotMine) {
			continue
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		p.pause(time.Now())
		p.missed(id, tried, time.Now())
		log.Printf("%s task=%q: 探测被上游拒绝，暂停探测 %s：%v", p.cfg.label, id, p.cfg.pause, err)
		return nil, err
	}
	p.missed(id, tried, time.Now())
	return nil, errProbeNotFound
}

func probeNotMine(err error) bool {
	var ue *upstream.Error
	return errors.As(err, &ue) && (ue.Status == http.StatusNotFound ||
		ue.Status == http.StatusForbidden || ue.Status == http.StatusBadRequest)
}

func probeAdoptLog(label, id string, a *auth.Auth) {
	log.Printf("%s task=%q: 台账里没有，探测命中账号 %s（已收养）", label, id, logfmt.Label(a.UID, a.Nickname))
}
