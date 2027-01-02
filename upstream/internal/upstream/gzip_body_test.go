package upstream

import (
	"bytes"
	"compress/gzip"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"workbuddy2api/internal/auth"
)

// TestOutboundBodyGzipThreshold 小于阈值不压、超过阈值压且可解回原文。
func TestOutboundBodyGzipThreshold(t *testing.T) {
	c := &Client{GzipBody: true}
	small := bytes.Repeat([]byte("a"), gzipBodyThreshold-1)
	if out, enc := c.outboundBody(small); enc != "" || !bytes.Equal(out, small) {
		t.Fatalf("小于阈值不应压缩（enc=%q len=%d）", enc, len(out))
	}
	big := bytes.Repeat([]byte("上下文"), 30000) // 可压缩文本，>64KB
	out, enc := c.outboundBody(big)
	if enc != "gzip" {
		t.Fatalf("超过阈值应压缩，got enc=%q", enc)
	}
	if len(out) >= len(big) {
		t.Fatalf("压缩后应更小：%d >= %d", len(out), len(big))
	}
	zr, err := gzip.NewReader(bytes.NewReader(out))
	if err != nil {
		t.Fatalf("gzip reader: %v", err)
	}
	back, err := io.ReadAll(zr)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if !bytes.Equal(back, big) {
		t.Fatal("解压后与原文不一致")
	}
}

// TestOutboundBodyDisabled 关闭开关时永不压缩（排障路径）。
func TestOutboundBodyDisabled(t *testing.T) {
	c := &Client{GzipBody: false}
	big := bytes.Repeat([]byte("上下文"), 30000)
	if _, enc := c.outboundBody(big); enc != "" {
		t.Fatalf("关闭后不应压缩，got %q", enc)
	}
}

// TestGzipUnsupported 只认 415 与「解析失败类」400。
func TestGzipUnsupported(t *testing.T) {
	cases := []struct {
		status int
		body   string
		want   bool
	}{
		{http.StatusUnsupportedMediaType, "", true},
		{http.StatusBadRequest, `{"msg":"Unmarshal chat params failed"}`, true},
		{http.StatusBadRequest, `{"msg":"invalid character '\x1f' looking for beginning of value"}`, true},
		{http.StatusBadRequest, `{"msg":"content-encoding not supported"}`, true},
		{http.StatusBadRequest, `{"msg":"model is required"}`, false},
		{http.StatusTooManyRequests, `{"code":6004}`, false},
		{http.StatusInternalServerError, `oops`, false},
	}
	for _, c := range cases {
		if got := gzipUnsupported(c.status, c.body); got != c.want {
			t.Errorf("gzipUnsupported(%d, %q)=%v want %v", c.status, c.body, got, c.want)
		}
	}
}

// TestIsChannelCheckMatchesPlain11128 issue #296 的现场报文（code 11128）。
func TestIsChannelCheckMatchesPlain11128(t *testing.T) {
	body := `{"code":11128,"msg":"request illegal","requestId":"x",` +
		`"displayTips":{"en":"This call failed channel verification, possibly because it was not sent from an official client."}}`
	if !IsChannelCheck(body) {
		t.Fatal("11128 + channel verification 必须识别为渠道校验")
	}
	if got := Classify(400, body); got != ErrAccountFault {
		t.Fatalf("11128 渠道校验应归 ErrAccountFault，got %v", got)
	}
}

func TestChannelCheckStopsAfterFirstAttempt(t *testing.T) {
	channel := `{"code":11128,"msg":"request illegal","displayTips":{"en":"This channel verification failed"}}`
	var calls int
	c := testClient(func(r *http.Request) (*http.Response, error) {
		calls++
		return jsonResp(400, channel), nil
	})
	a := &auth.Auth{AccessToken: "at", RefreshToken: "rt", ExpiresAt: 9999999999}
	_, _, _, err := c.ChatStream(a, []byte(`{"model":"m","messages":[{"role":"user","content":"hi"}],"stream":true}`), "", ChatMeta{})
	if err == nil || calls != 1 {
		t.Fatalf("calls=%d want 1 with a rejection, err=%v", calls, err)
	}
}

func TestGzipCompatibilityOnlyForUnsupportedEncoding(t *testing.T) {
	var gotEncoding []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		enc := r.Header.Get("Content-Encoding")
		gotEncoding = append(gotEncoding, enc)
		if enc == "gzip" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnsupportedMediaType)
			_, _ = w.Write([]byte("unsupported content encoding"))
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("data: {\"choices\":[{\"delta\":{\"content\":\"ok\"}}]}\n\ndata: [DONE]\n\n"))
	}))
	defer srv.Close()

	c := New()
	c.GzipBody = true
	c.ChatBaseCN = srv.URL
	acct := &auth.Auth{UID: "u1", AccessToken: "at", ExpiresAt: 9999999999}
	big := `{"model":"m","messages":[{"role":"user","content":"` +
		strings.Repeat("上下文", 30000) + `"}]}`
	body, status, raw, err := c.ChatStream(acct, []byte(big), "", ChatMeta{})
	if err != nil {
		t.Fatalf("status=%d err=%v body=%s", status, err, raw)
	}
	if status != http.StatusOK {
		t.Fatalf("status=%d body=%s", status, raw)
	}
	if body != nil {
		body.Close()
	}
	if len(gotEncoding) != 2 || gotEncoding[0] != "gzip" || gotEncoding[1] != "" {
		t.Fatalf("应当先发压缩、再去压缩重试，实际 Content-Encoding 序列=%v", gotEncoding)
	}
}

func TestGzipNotRetriedOnPolicyOrRateLimit(t *testing.T) {
	for _, tc := range []struct {
		status int
		body   string
	}{
		{400, channelBody},
		{400, `{"code":11128,"msg":"channel verification refused gzip"}`},
		{400, `{"code":11140,"msg":"invalid json","retry_policy":{"retry":false}}`},
		{403, ""}, {429, ""},
	} {
		calls := 0
		c := testClient(func(r *http.Request) (*http.Response, error) {
			calls++
			if r.Header.Get("Content-Encoding") != "gzip" {
				t.Fatal("unexpected uncompressed retry")
			}
			return jsonResp(tc.status, tc.body), nil
		})
		c.GzipBody = true
		big := `{"model":"m","messages":[{"role":"user","content":"` + strings.Repeat("a", gzipBodyThreshold) + `"}]}`
		_, _, _, err := c.ChatStream(&auth.Auth{UID: "u1", AccessToken: "at"}, []byte(big), "", ChatMeta{})
		if err == nil || calls != 1 {
			t.Fatalf("HTTP %d calls=%d err=%v", tc.status, calls, err)
		}
	}
}
