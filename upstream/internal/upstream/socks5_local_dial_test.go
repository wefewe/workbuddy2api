package upstream

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/url"
	"testing"
)

type fakeSocksReq struct {
	atyp byte
	host string
	port uint16
}

func startFakeSocks5(t *testing.T, wantUser, wantPass string) (string, <-chan fakeSocksReq) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	ch := make(chan fakeSocksReq, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		var head [2]byte
		if _, err := io.ReadFull(conn, head[:]); err != nil || head[0] != 0x05 {
			return
		}
		methods := make([]byte, int(head[1]))
		if _, err := io.ReadFull(conn, methods); err != nil {
			return
		}
		wantAuth := wantUser != "" || wantPass != ""
		if wantAuth {
			hasUserPass := false
			for _, m := range methods {
				if m == 0x02 {
					hasUserPass = true
				}
			}
			if !hasUserPass {
				return
			}
			_, _ = conn.Write([]byte{0x05, 0x02})
			var ah [2]byte
			if _, err := io.ReadFull(conn, ah[:]); err != nil || ah[0] != 0x01 {
				return
			}
			user := make([]byte, int(ah[1]))
			if _, err := io.ReadFull(conn, user); err != nil {
				return
			}
			var pl [1]byte
			if _, err := io.ReadFull(conn, pl[:]); err != nil {
				return
			}
			pass := make([]byte, int(pl[0]))
			if _, err := io.ReadFull(conn, pass); err != nil {
				return
			}
			if string(user) != wantUser || string(pass) != wantPass {
				_, _ = conn.Write([]byte{0x01, 0x01})
				return
			}
			_, _ = conn.Write([]byte{0x01, 0x00})
		} else {
			_, _ = conn.Write([]byte{0x05, 0x00})
		}
		var rq [4]byte
		if _, err := io.ReadFull(conn, rq[:]); err != nil || rq[0] != 0x05 || rq[1] != 0x01 {
			return
		}
		rec := fakeSocksReq{atyp: rq[3]}
		switch rq[3] {
		case 0x01:
			ip := make([]byte, 4)
			if _, err := io.ReadFull(conn, ip); err != nil {
				return
			}
			rec.host = net.IP(ip).String()
		case 0x04:
			ip := make([]byte, 16)
			if _, err := io.ReadFull(conn, ip); err != nil {
				return
			}
			rec.host = net.IP(ip).String()
		case 0x03:
			var l [1]byte
			if _, err := io.ReadFull(conn, l[:]); err != nil {
				return
			}
			name := make([]byte, int(l[0]))
			if _, err := io.ReadFull(conn, name); err != nil {
				return
			}
			rec.host = string(name)
		default:
			return
		}
		var pb [2]byte
		if _, err := io.ReadFull(conn, pb[:]); err != nil {
			return
		}
		rec.port = binary.BigEndian.Uint16(pb[:])
		ch <- rec
		_, _ = conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		// 保持片刻，让客户端读到握手成功后关闭。
		_, _ = io.Copy(io.Discard, conn)
	}()
	return ln.Addr().String(), ch
}

func TestSocks5LocalSchemeResolvesLocally(t *testing.T) {
	addr, got := startFakeSocks5(t, "u1", "p1")
	u := &url.URL{Scheme: "socks5", User: url.UserPassword("u1", "p1"), Host: addr}
	dial := newLocalSocks5Dialer(u)
	conn, err := dial(context.Background(), "tcp", "localhost:443")
	if err != nil {
		t.Fatalf("dial through fake socks5: %v", err)
	}
	defer conn.Close()
	rec := <-got
	if rec.atyp == 0x03 {
		t.Fatalf("socks5:// 不应把域名交给代理，收到 ATYP=domain(%q)", rec.host)
	}
	if rec.host != "127.0.0.1" && rec.host != "::1" {
		t.Fatalf("本机解析结果不对：%q", rec.host)
	}
	if rec.port != 443 {
		t.Fatalf("端口 = %d, want 443", rec.port)
	}
}

func TestTransportForSocks5UsesLocalDialer(t *testing.T) {
	ConfigureProxies(map[string]string{
		"local":  "socks5://u:p@127.0.0.1:1080",
		"remote": "socks5h://u:p@127.0.0.1:1080",
		"http":   "http://127.0.0.1:8080",
	})
	t.Cleanup(func() { ConfigureProxies(nil) })

	// socks5://：Proxy 必须为 nil（否则标准库会远端解析），DialContext 必须是自定义的。
	local, err := TransportFor("local")
	if err != nil {
		t.Fatalf("local: %v", err)
	}
	if local.Proxy != nil {
		t.Fatal("socks5:// 不能设置 Proxy（Go 的 socks5 拨号会远端解析）")
	}
	if local.DialContext == nil {
		t.Fatal("socks5:// 缺自定义 DialContext")
	}
	// socks5h://：继续交给标准库（远端解析）。
	remote, err := TransportFor("remote")
	if err != nil {
		t.Fatalf("remote: %v", err)
	}
	req := &http.Request{URL: &url.URL{Scheme: "https", Host: "api.example"}}
	pu, perr := remote.Proxy(req)
	if perr != nil || pu == nil || pu.Host != "127.0.0.1:1080" {
		t.Fatalf("socks5h Proxy 不对：%v %v", pu, perr)
	}
	if pu.Scheme != "socks5" {
		t.Fatalf("socks5h 交给标准库前应改写成 socks5，got %q", pu.Scheme)
	}
}
