package upstream

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// newLocalSocks5Dialer 构造 `socks5://` 的拨号器：**本机解析**目标域名，再把
// IP 交给 SOCKS5 代理（curl 的 socks5:// 语义，issue #503）。
//
// 为什么不能直接用 http.Transport.Proxy：Go 标准库的 socks5 拨号一律把域名发
// 给代理解析（等于 socks5h://）。有些代理（或代理的远端 DNS）解析不了目标域名，
// curl --socks5 能通而网关报错/超时。这里把 Transport.Proxy 设为 nil，由
// DialContext 完成 SOCKS5 握手；http.Transport 仍按原始 URL 的域名做 TLS SNI
// 与证书校验，不因拨号使用 IP 而受影响。
func newLocalSocks5Dialer(proxyURL *url.URL) func(ctx context.Context, network, addr string) (net.Conn, error) {
	proxyAddr := proxyURL.Host
	var user, pass string
	if proxyURL.User != nil {
		user = proxyURL.User.Username()
		pass, _ = proxyURL.User.Password()
	}
	base := newDialer()
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		if network != "tcp" && network != "tcp4" && network != "tcp6" {
			return nil, fmt.Errorf("socks5: unsupported network %q", network)
		}
		host, portStr, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, fmt.Errorf("socks5: invalid target %q: %w", addr, err)
		}
		portNum, err := strconv.ParseUint(portStr, 10, 16)
		if err != nil {
			return nil, fmt.Errorf("socks5: invalid target port %q", portStr)
		}
		ips, err := resolveLocalTarget(ctx, network, host)
		if err != nil {
			return nil, err
		}
		var lastErr error
		for _, ip := range ips {
			conn, derr := dialSocks5(ctx, base, proxyAddr, user, pass, ip, uint16(portNum))
			if derr == nil {
				return conn, nil
			}
			lastErr = derr
			if ctx.Err() != nil {
				break
			}
		}
		if lastErr == nil {
			lastErr = fmt.Errorf("socks5: no usable address for %s", host)
		}
		return nil, lastErr
	}
}

// resolveLocalTarget 本机解析目标主机；IP 字面量直接使用，不做 DNS 查询。
func resolveLocalTarget(ctx context.Context, network, host string) ([]net.IP, error) {
	if ip := net.ParseIP(host); ip != nil {
		return []net.IP{ip}, nil
	}
	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, fmt.Errorf("socks5: local resolve %q failed: %w", host, err)
	}
	out := make([]net.IP, 0, len(addrs))
	for _, a := range addrs {
		if network == "tcp4" && a.IP.To4() == nil {
			continue
		}
		if network == "tcp6" && a.IP.To4() != nil {
			continue
		}
		out = append(out, a.IP)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("socks5: local resolve %q returned no matching address", host)
	}
	return out, nil
}

// dialSocks5 与代理建立 TCP 连接并完成 SOCKS5 握手（支持无认证与用户名/密码）。
// 目标用已解析的 IP 发送（ATYP IPv4/IPv6），域名不会发给代理。
func dialSocks5(ctx context.Context, base *net.Dialer, proxyAddr, user, pass string,
	target net.IP, port uint16) (net.Conn, error) {
	conn, err := base.DialContext(ctx, "tcp", proxyAddr)
	if err != nil {
		return nil, fmt.Errorf("socks5 proxy %s: %w", proxyAddr, err)
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	fail := func(err error) (net.Conn, error) {
		_ = conn.Close()
		return nil, err
	}
	// 1. 问候：有凭据时同时提供无认证与用户名/密码两种方法，由代理选择。
	methods := []byte{0x00}
	if user != "" || pass != "" {
		methods = append(methods, 0x02)
	}
	greet := []byte{0x05, byte(len(methods))}
	greet = append(greet, methods...)
	if err := writeFull(conn, greet); err != nil {
		return fail(fmt.Errorf("socks5 proxy %s: greeting write: %w", proxyAddr, err))
	}
	var resp [2]byte
	if _, err := io.ReadFull(conn, resp[:]); err != nil {
		return fail(fmt.Errorf("socks5 proxy %s: greeting read: %w", proxyAddr, err))
	}
	if resp[0] != 0x05 {
		return fail(fmt.Errorf("socks5 proxy %s: malformed greeting version %d", proxyAddr, resp[0]))
	}
	switch resp[1] {
	case 0x00:
		// 无需认证
	case 0x02:
		if len(user) > 255 || len(pass) > 255 || (user == "" && pass == "") {
			return fail(fmt.Errorf("socks5 proxy %s: requested username/password auth but credentials are invalid", proxyAddr))
		}
		auth := []byte{0x01, byte(len(user))}
		auth = append(auth, user...)
		auth = append(auth, byte(len(pass)))
		auth = append(auth, pass...)
		if err := writeFull(conn, auth); err != nil {
			return fail(fmt.Errorf("socks5 proxy %s: auth write: %w", proxyAddr, err))
		}
		var ar [2]byte
		if _, err := io.ReadFull(conn, ar[:]); err != nil {
			return fail(fmt.Errorf("socks5 proxy %s: auth read: %w", proxyAddr, err))
		}
		if ar[0] != 0x01 || ar[1] != 0x00 {
			return fail(fmt.Errorf("socks5 proxy %s: username/password auth failed (status %d)", proxyAddr, ar[1]))
		}
	default:
		return fail(fmt.Errorf("socks5 proxy %s: no acceptable auth method (server chose %d)", proxyAddr, resp[1]))
	}
	// 2. CONNECT：目标只发送 IP（本地已解析），ATYP 分别为 IPv4 / IPv6。
	req := make([]byte, 0, 4+16+2)
	req = append(req, 0x05, 0x01, 0x00)
	if ip4 := target.To4(); ip4 != nil {
		req = append(req, 0x01)
		req = append(req, ip4...)
	} else if ip16 := target.To16(); ip16 != nil {
		req = append(req, 0x04)
		req = append(req, ip16...)
	} else {
		return fail(fmt.Errorf("socks5 proxy %s: invalid target IP", proxyAddr))
	}
	req = binary.BigEndian.AppendUint16(req, port)
	if err := writeFull(conn, req); err != nil {
		return fail(fmt.Errorf("socks5 proxy %s: connect write: %w", proxyAddr, err))
	}
	var hdr [4]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return fail(fmt.Errorf("socks5 proxy %s: connect read: %w", proxyAddr, err))
	}
	if hdr[0] != 0x05 {
		return fail(fmt.Errorf("socks5 proxy %s: malformed connect reply version %d", proxyAddr, hdr[0]))
	}
	if hdr[1] != 0x00 {
		return fail(fmt.Errorf("socks5 proxy %s: connect failed: reply code %d", proxyAddr, hdr[1]))
	}
	var addrLen int
	switch hdr[3] {
	case 0x01:
		addrLen = 4
	case 0x04:
		addrLen = 16
	case 0x03:
		var l [1]byte
		if _, err := io.ReadFull(conn, l[:]); err != nil {
			return fail(fmt.Errorf("socks5 proxy %s: connect read: %w", proxyAddr, err))
		}
		addrLen = int(l[0])
	default:
		return fail(fmt.Errorf("socks5 proxy %s: unsupported bound address type %d", proxyAddr, hdr[3]))
	}
	if _, err := io.CopyN(io.Discard, conn, int64(addrLen+2)); err != nil {
		return fail(fmt.Errorf("socks5 proxy %s: connect read: %w", proxyAddr, err))
	}
	if err := ctx.Err(); err != nil {
		return fail(err)
	}
	// 握手完成后清掉临时 deadline，连接交给 http.Transport 管理。
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}

func writeFull(w io.Writer, b []byte) error {
	for len(b) > 0 {
		n, err := w.Write(b)
		if err != nil {
			return err
		}
		if n <= 0 {
			return io.ErrShortWrite
		}
		b = b[n:]
	}
	return nil
}

// socks5HostPort 从 URL 取 host:port；缺少端口时返回错误，避免拨号到空地址。
func socks5HostPort(u *url.URL) (string, error) {
	if strings.TrimSpace(u.Host) == "" {
		return "", fmt.Errorf("proxy address has no host")
	}
	if _, _, err := net.SplitHostPort(u.Host); err != nil {
		return "", fmt.Errorf("proxy address has no valid host:port: %w", err)
	}
	return u.Host, nil
}
