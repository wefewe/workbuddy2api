// media_fetch.go 回读上游成品直链的共用出站口：图片转 b64_json 与视频 /content
// 都走这里。只认上游产物域、不跟随重定向、绑定调用方 ctx，并限制字节与并发。
package server

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

var (
	videoContentMax int64 = 256 << 20
	mediaFetchMax   int64 = 32 << 20
)

var mediaFetchHTTP = &http.Client{
	Timeout:       5 * time.Minute,
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

var (
	mediaFetchSlots = make(chan struct{}, 4)
	mediaBusyWait   = 10 * time.Second
)

// 只允许腾讯云 COS 产物域；测试可临时改为回环地址。
var mediaHostSuffixes = []string{".myqcloud.com"}

var errMediaBusy = errors.New("成品回读并发已满，请稍后重试")

type slotBody struct {
	io.ReadCloser
	once sync.Once
}

func (b *slotBody) Close() error {
	err := b.ReadCloser.Close()
	b.once.Do(func() { <-mediaFetchSlots })
	return err
}

type mediaStatusError struct{ code int }

func (e *mediaStatusError) Error() string { return fmt.Sprintf("直链回 %d", e.code) }

type mediaTooLargeError struct{ limit int64 }

func (e *mediaTooLargeError) Error() string {
	return fmt.Sprintf("成品超过 %d MiB 上限", e.limit>>20)
}

func mediaHostAllowed(host string) bool {
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" {
		return false
	}
	for _, suffix := range mediaHostSuffixes {
		suffix = strings.ToLower(suffix)
		if host == strings.TrimPrefix(suffix, ".") || strings.HasSuffix(host, suffix) {
			return true
		}
	}
	return false
}

// openMedia 只返回 200 的响应；调用方负责 Close。错误文本不带签名 URL。
func openMedia(ctx context.Context, rawURL string) (*http.Response, error) {
	u, err := url.Parse(rawURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return nil, errors.New("直链不是 http(s) URL")
	}
	if !mediaHostAllowed(u.Hostname()) {
		return nil, fmt.Errorf("直链主机 %s 不在上游产物域内，不回读", u.Hostname())
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, errors.New("构造回读请求失败")
	}
	wait := time.NewTimer(mediaBusyWait)
	defer wait.Stop()
	select {
	case mediaFetchSlots <- struct{}{}:
	case <-wait.C:
		return nil, errMediaBusy
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	resp, err := mediaFetchHTTP.Do(req)
	if err != nil {
		<-mediaFetchSlots
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return nil, fmt.Errorf("连接 %s 失败：%w", u.Hostname(), err)
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		<-mediaFetchSlots
		return nil, &mediaStatusError{code: resp.StatusCode}
	}
	resp.Body = &slotBody{ReadCloser: resp.Body}
	return resp, nil
}

func fetchMedia(ctx context.Context, rawURL string, limit int64) ([]byte, error) {
	resp, err := openMedia(ctx, rawURL)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.ContentLength > limit {
		return nil, &mediaTooLargeError{limit: limit}
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, fmt.Errorf("读取成品失败：%w", err)
	}
	if int64(len(raw)) > limit {
		return nil, &mediaTooLargeError{limit: limit}
	}
	return raw, nil
}
