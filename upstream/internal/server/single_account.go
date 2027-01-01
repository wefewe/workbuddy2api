package server

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptrace"
	"runtime"
	"strconv"
	"sync/atomic"
	"syscall"
	"time"
)

// 只认可建连前的明确系统错误。一旦获得连接、写出请求或收到响应，
// 即使之后客户端报告连接异常，也不能排除服务端已经计费或受理。
type dispatchTrace struct{ started atomic.Bool }

func (d *dispatchTrace) watch(ctx context.Context) context.Context {
	mark := func() { d.started.Store(true) }
	return httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		GotConn:              func(httptrace.GotConnInfo) { mark() },
		WroteHeaders:         mark,
		WroteRequest:         func(httptrace.WroteRequestInfo) { mark() },
		GotFirstResponseByte: mark,
	})
}
func (d *dispatchTrace) notConnected(err error) bool {
	var op *net.OpError
	if d.started.Load() || !errors.As(err, &op) || (op.Op != "dial" && op.Op != "proxyconnect") {
		return false
	}
	// net/http 为代理连接再包一层 proxyconnect，目标地址在内层的 dial 错误中。
	if op.Op == "proxyconnect" {
		if !errors.As(op.Err, &op) || op.Op != "dial" {
			return false
		}
	}
	dst, ok := op.Addr.(*net.TCPAddr)
	if !ok || dst == nil || !dst.IP.IsLoopback() && !dst.IP.IsPrivate() {
		return false
	}
	if runtime.GOOS == "windows" {
		// Go 的 syscall.ECONNREFUSED 等在 Windows 上是兼容占位值，ConnectEx 返回 Winsock 错误。
		const (
			wsaNetUnreachable    syscall.Errno = 10051
			wsaConnectionRefused syscall.Errno = 10061
			wsaHostUnreachable   syscall.Errno = 10065
		)
		if errors.Is(op.Err, wsaNetUnreachable) || errors.Is(op.Err, wsaConnectionRefused) || errors.Is(op.Err, wsaHostUnreachable) {
			return true
		}
	}
	return errors.Is(op.Err, syscall.ECONNREFUSED) || errors.Is(op.Err, syscall.ENETUNREACH) || errors.Is(op.Err, syscall.EHOSTUNREACH)
}

func setRetryAfter(w http.ResponseWriter, wait time.Duration) {
	if wait > 0 {
		sec := int64((wait-1)/time.Second) + 1
		w.Header().Set("Retry-After", strconv.FormatInt(sec, 10))
	}
}
