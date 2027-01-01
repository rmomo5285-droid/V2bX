//go:build xray && hysteria2

package limiter_test

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/InazumaV/V2bX/api/panel"
	"github.com/InazumaV/V2bX/conf"
	"github.com/InazumaV/V2bX/core"
	_ "github.com/InazumaV/V2bX/core/imports"
	"github.com/InazumaV/V2bX/internal/testaccesslog"
	"github.com/InazumaV/V2bX/limiter"
	"github.com/InazumaV/V2bX/node"
	hyclient "github.com/apernet/hysteria/core/v2/client"
)

// Exercise the actual listeners, authentication, forwarding and byte counters
// through a local Xboard HTTP fixture. This makes no external network requests.
func TestThreeCoreProxyForwarding(t *testing.T) {
	limiter.Init()
	restore := limiter.AllowLoopbackForTest()
	defer restore()
	echo, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	go func() {
		for {
			c, err := echo.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); io.Copy(c, c) }()
		}
	}()
	for _, kind := range []string{"xray", "hysteria2"} {
		t.Run(kind, func(t *testing.T) {
			f := startProxyFixture(t, kind, echo.Addr().String())
			connection, err := f.dial()
			if err != nil {
				t.Fatal(err)
			}
			defer connection.Close()
			connection.SetDeadline(time.Now().Add(5 * time.Second))
			payload := bytes.Repeat([]byte("V2bX-loopback-test"), 100)
			if _, err := connection.Write(payload); err != nil {
				t.Fatal(err)
			}
			reply := make([]byte, len(payload))
			if _, err := io.ReadFull(connection, reply); err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(payload, reply) {
				t.Fatal("forwarded data corrupted")
			}
			deadline := time.Now().Add(2 * time.Second)
			for {
				rows, err := f.backend.GetUserTrafficSlice(f.tag, false)
				if err != nil {
					t.Fatal(err)
				}
				if len(rows) == 1 && rows[0].UID == 7 && rows[0].Upload >= int64(len(payload)) && rows[0].Download >= int64(len(payload)) {
					break
				}
				if time.Now().After(deadline) {
					t.Fatalf("missing traffic accounting: %+v", rows)
				}
				time.Sleep(10 * time.Millisecond)
			}
		})
	}
}

type proxyFixture struct {
	shutdown                func()
	backend                 core.Core
	controller              *node.Controller
	tag, kind, uuid, target string
	port                    int
}

type proxyBillingFixture struct {
	revoked    atomic.Bool
	reports    chan map[int][2]int64
	routesJSON string
}

func startProxyFixture(t *testing.T, kind, target string, billing ...*proxyBillingFixture) *proxyFixture {
	t.Helper()
	proto := "vless"
	if kind == "hysteria2" {
		proto = kind
	}
	reserve, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := reserve.Addr().(*net.TCPAddr).Port
	reserve.Close()
	const uuid = "00112233-4455-6677-8899-aabbccddeeff"
	interval := 3600
	reportMin := int64(0)
	routesFragment := ""
	if len(billing) > 0 && billing[0] != nil {
		if billing[0].reports != nil {
			interval = 1
			reportMin = 100
		}
		if billing[0].routesJSON != "" {
			routesFragment = `,"routes":` + billing[0].routesJSON
		}
	}
	apiServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/config"):
			fmt.Fprintf(w, `{"server_port":%d,"network":"tcp","tls":0,"base_config":{"pull_interval":%d,"push_interval":%d}%s}`, port, interval, interval, routesFragment)
		case strings.HasSuffix(r.URL.Path, "/user"):
			if len(billing) > 0 && billing[0] != nil && billing[0].revoked.Load() {
				fmt.Fprint(w, `{"users":[]}`)
			} else {
				fmt.Fprintf(w, `{"users":[{"id":7,"uuid":%q}]}`, uuid)
			}
		case strings.HasSuffix(r.URL.Path, "/push") && len(billing) > 0 && billing[0] != nil && billing[0].reports != nil:
			var report map[int][2]int64
			if err := json.NewDecoder(r.Body).Decode(&report); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			billing[0].reports <- report
			fmt.Fprint(w, `{"data":true}`)
		case strings.HasSuffix(r.URL.Path, "/alivelist"):
			fmt.Fprint(w, `{"alive":{}}`)
		default:
			fmt.Fprint(w, `{"data":true}`)
		}
	}))
	t.Cleanup(apiServer.Close)
	cfg := conf.CoreConfig{Type: kind, XrayConfig: conf.NewXrayConfig(), Hysteria2Config: conf.NewHysteria2Config()}
	cfg.XrayConfig.LogConfig.AccessPath = "none"
	cfg.XrayConfig.LogConfig.Level = "error"
	// The updated Xray fork also blocks loopback in freedom by default.
	// Scope its explicit exception to this test's local outbound file.
	if kind == "xray" {
		cfg.XrayConfig.OutboundConfigPath = filepath.Join(t.TempDir(), "outbound.json")
		if err := os.WriteFile(cfg.XrayConfig.OutboundConfigPath, []byte(`[{"protocol":"freedom","tag":"test-loopback","settings":{"finalRules":[{"action":"allow","ip":["127.0.0.1/32"]}]}}]`), 0600); err != nil {
			t.Fatal(err)
		}
	}
	backend, err := core.NewCore([]conf.CoreConfig{cfg})
	if err != nil {
		t.Fatal(err)
	}
	var closeCoreOnce sync.Once
	closeCore := func() { closeCoreOnce.Do(func() { _ = backend.Close() }) }
	t.Cleanup(closeCore)
	if err := backend.Start(); err != nil {
		t.Fatal(err)
	}
	api, err := panel.New(&conf.ApiConfig{APIHost: apiServer.URL, NodeID: 1, NodeType: proto})
	if err != nil {
		t.Fatal(err)
	}
	cert := conf.NewCertConfig()
	if kind == "hysteria2" {
		cert.CertMode = "self"
		cert.CertDomain = "localhost"
		cert.CertFile = filepath.Join(t.TempDir(), "cert.pem")
		cert.KeyFile = filepath.Join(t.TempDir(), "key.pem")
	}
	tag := "test-" + kind
	controller := node.NewController(backend, api, &conf.Options{Name: tag, ListenIP: "127.0.0.1", SendIP: "0.0.0.0", Core: kind, ReportMinTraffic: reportMin, XrayOptions: &conf.XrayOptions{DisableSniffing: true}, CertConfig: cert})
	if err := controller.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = controller.Close() })
	return &proxyFixture{backend: backend, controller: controller, tag: tag, kind: kind, uuid: uuid, target: target, port: port, shutdown: func() { _ = controller.Close(); closeCore(); apiServer.Close() }}
}

func TestThreeCoreProxyAsymmetricTailBilling(t *testing.T) {
	limiter.Init()
	defer limiter.AllowLoopbackForTest()()
	const uploadBytes, downloadBytes = 331, 1777
	want := [2]int64{uploadBytes, downloadBytes}
	for _, kind := range []string{"xray", "hysteria2"} {
		for _, edge := range []string{"shutdown", "user-revocation"} {
			t.Run(kind+"/"+edge, func(t *testing.T) {
				events := testaccesslog.Start(t)
				target, err := net.Listen("tcp4", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { target.Close() })
				targetIO := make(chan error, 1)
				go func() {
					conn, err := target.Accept()
					if err != nil {
						targetIO <- err
						return
					}
					defer conn.Close()
					_ = conn.SetDeadline(time.Now().Add(6 * time.Second))
					_, err = io.ReadFull(conn, make([]byte, uploadBytes))
					if err == nil {
						_, err = conn.Write(bytes.Repeat([]byte("d"), downloadBytes))
					}
					targetIO <- err
					_, _ = io.Copy(io.Discard, conn)
				}()
				billing := &proxyBillingFixture{reports: make(chan map[int][2]int64, 8)}
				f := startProxyFixture(t, kind, target.Addr().String(), billing)
				conn, err := f.dial()
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { conn.Close() })
				_ = conn.SetDeadline(time.Now().Add(6 * time.Second))
				if _, err := conn.Write(bytes.Repeat([]byte("u"), uploadBytes)); err != nil {
					t.Fatal(err)
				}
				if _, err := io.ReadFull(conn, make([]byte, downloadBytes)); err != nil {
					t.Fatal(err)
				}
				if err := <-targetIO; err != nil {
					t.Fatal(err)
				}
				if edge == "shutdown" {
					if err := f.controller.Close(); err != nil {
						t.Fatal(err)
					}
				} else {
					billing.revoked.Store(true)
				}
				_ = conn.Close()
				select {
				case report := <-billing.reports:
					if len(report) != 1 || report[7] != want {
						t.Fatalf("expected UID 7 bytes %v, got %v", want, report)
					}
				case <-time.After(6 * time.Second):
					t.Fatal("no tail traffic posted to Xboard fixture")
				}
				event := testaccesslog.Next(t, events)
				if event.UserID != 7 || event.Action != "allow" || event.TrafficTracked != 1 ||
					event.UploadBytes != uploadBytes || event.DownloadBytes != downloadBytes {
					t.Fatalf("unexpected flow audit record: %+v", event)
				}
				t.Logf("received exact shutdown or revocation billing and flow audit: %d up, %d down", uploadBytes, downloadBytes)
			})
		}
	}
}

func (f *proxyFixture) dial() (net.Conn, error) {
	if f.kind == "hysteria2" {
		client, err := f.newHysteriaClient()
		if err != nil {
			return nil, err
		}
		conn, err := client.TCP(f.target)
		if err != nil {
			client.Close()
			return nil, err
		}
		return &hyTestConn{Conn: conn, client: client}, nil
	}
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", f.port), 3*time.Second)
	if err != nil {
		return nil, err
	}
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	id := []byte{0, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff}
	header := append([]byte{0}, id...)
	header = append(header, 0, 1)
	_, port, err := net.SplitHostPort(f.target)
	if err != nil {
		conn.Close()
		return nil, err
	}
	destinationPort, err := strconv.Atoi(port)
	if err != nil {
		conn.Close()
		return nil, err
	}
	header = binary.BigEndian.AppendUint16(header, uint16(destinationPort))
	header = append(header, 1, 127, 0, 0, 1)
	if _, err := conn.Write(header); err != nil {
		conn.Close()
		return nil, err
	}
	return &vlessTestConn{Conn: conn}, nil
}

func (f *proxyFixture) newHysteriaClient() (hyclient.Client, error) {
	client, _, err := hyclient.NewClient(&hyclient.Config{ServerAddr: &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: f.port}, Auth: f.uuid, TLSConfig: hyclient.TLSConfig{ServerName: "localhost", InsecureSkipVerify: true}})
	return client, err
}

type hyTestConn struct {
	net.Conn
	client hyclient.Client
}

func (c *hyTestConn) Close() error { err := c.Conn.Close(); c.client.Close(); return err }

type vlessTestConn struct {
	net.Conn
	responseRead bool
}

func (c *vlessTestConn) Read(p []byte) (int, error) {
	if !c.responseRead {
		response := make([]byte, 2)
		if _, err := io.ReadFull(c.Conn, response); err != nil {
			return 0, err
		}
		if response[0] != 0 || response[1] != 0 {
			return 0, fmt.Errorf("invalid VLESS response %v", response)
		}
		c.responseRead = true
	}
	return c.Conn.Read(p)
}

func startAsymmetricUDPEcho(t *testing.T) string {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			resp := append(append([]byte(nil), buf[:n]...), "RESP"...)
			_, _ = pc.WriteTo(resp, addr)
		}
	}()
	return pc.LocalAddr().String()
}

func TestHysteria2RealUDPMultiTargetAccountingAndClose(t *testing.T) {
	limiter.Init()
	defer limiter.AllowLoopbackForTest()()
	udp1Addr := startAsymmetricUDPEcho(t)
	udp2Addr := startAsymmetricUDPEcho(t)

	events := testaccesslog.Start(t)
	f := startProxyFixture(t, "hysteria2", udp1Addr)

	client, err := f.newHysteriaClient()
	if err != nil {
		t.Fatal(err)
	}
	udpConn, err := client.UDP()
	if err != nil {
		_ = client.Close()
		t.Fatal(err)
	}

	messages := []struct {
		target string
		data   []byte
	}{
		{target: udp1Addr, data: []byte("hy2-udp-t1-pkt1")},
		{target: udp1Addr, data: []byte("hy2-udp-t1-pkt2-extra")},
		{target: udp2Addr, data: []byte("hy2-udp-t2-pkt1")},
		{target: udp2Addr, data: []byte("hy2-udp-t2-pkt2-longer")},
	}
	var wantUp, wantDown uint64
	for _, msg := range messages {
		if err := udpConn.Send(msg.data, msg.target); err != nil {
			_ = udpConn.Close()
			_ = client.Close()
			t.Fatalf("UDP Send to %s failed: %v", msg.target, err)
		}
		reply, _, err := udpConn.Receive()
		if err != nil {
			_ = udpConn.Close()
			_ = client.Close()
			t.Fatalf("UDP Receive for %s failed: %v", msg.target, err)
		}
		expected := append(append([]byte(nil), msg.data...), "RESP"...)
		if !bytes.Equal(reply, expected) {
			_ = udpConn.Close()
			_ = client.Close()
			t.Fatalf("unexpected UDP reply for %s: got %q want %q", msg.target, reply, expected)
		}
		wantUp += uint64(len(msg.data))
		wantDown += uint64(len(expected))
	}

	_ = udpConn.Close()
	_ = client.Close()

	deadline := time.Now().Add(3 * time.Second)
	for {
		rows, err := f.backend.GetUserTrafficSlice(f.tag, false)
		if err != nil {
			t.Fatal(err)
		}
		if len(rows) == 1 && rows[0].UID == 7 && uint64(rows[0].Upload) >= wantUp && uint64(rows[0].Download) >= wantDown {
			if uint64(rows[0].Upload) != wantUp || uint64(rows[0].Download) != wantDown {
				t.Fatalf("unexpected UDP byte counters: got up=%d down=%d want up=%d down=%d",
					rows[0].Upload, rows[0].Download, wantUp, wantDown)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("missing UDP traffic accounting (want up=%d down=%d): %+v", wantUp, wantDown, rows)
		}
		time.Sleep(15 * time.Millisecond)
	}

	eventDeadline := time.After(3 * time.Second)
	for {
		select {
		case e := <-events:
			if e.Network != "udp" {
				continue
			}
			if e.UserID != 7 || e.Action != "allow" || e.TrafficTracked != 1 ||
				e.UploadBytes != wantUp || e.DownloadBytes != wantDown || e.UDPTargets < 2 {
				t.Fatalf("unexpected UDP accesslog event: %+v (want up=%d down=%d targets>=2)", e, wantUp, wantDown)
			}
			return
		case <-eventDeadline:
			t.Fatal("timed out waiting for UDP accesslog event")
		}
	}
}

func TestProxyAbruptRSTAndRecovery(t *testing.T) {
	limiter.Init()
	defer limiter.AllowLoopbackForTest()()
	echo, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	go func() {
		for {
			c, err := echo.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); _, _ = io.Copy(c, c) }()
		}
	}()

	for _, kind := range []string{"xray", "hysteria2"} {
		t.Run(kind, func(t *testing.T) {
			f := startProxyFixture(t, kind, echo.Addr().String())
			const clients = 24
			var wg sync.WaitGroup
			wg.Add(clients)
			payload := bytes.Repeat([]byte("R"), 256)
			for i := 0; i < clients; i++ {
				go func() {
					defer wg.Done()
					conn, err := f.dial()
					if err != nil {
						return
					}
					_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
					_, _ = conn.Write(payload)
					buf := make([]byte, 1)
					_, _ = conn.Read(buf)
					if vc, ok := conn.(*vlessTestConn); ok {
						if tc, ok := vc.Conn.(*net.TCPConn); ok {
							_ = tc.SetLinger(0)
						}
					}
					_ = conn.Close()
				}()
			}
			wg.Wait()

			l, err := limiter.GetLimiter(f.tag)
			if err != nil {
				t.Fatal(err)
			}
			deadline := time.Now().Add(5 * time.Second)
			for {
				tcp, _ := l.ActiveConnCounts()
				if tcp == 0 {
					break
				}
				if time.Now().After(deadline) {
					t.Fatalf("active TCP conn leak after abrupt RST: tcp=%d", tcp)
				}
				time.Sleep(20 * time.Millisecond)
			}

			// Verify the listener still serves healthy traffic after abrupt resets.
			conn, err := f.dial()
			if err != nil {
				t.Fatalf("post-RST dial failed: %v", err)
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
			check := []byte("post-rst-health-check")
			if _, err := conn.Write(check); err != nil {
				t.Fatalf("post-RST write failed: %v", err)
			}
			reply := make([]byte, len(check))
			if _, err := io.ReadFull(conn, reply); err != nil {
				t.Fatalf("post-RST read failed: %v", err)
			}
			if !bytes.Equal(reply, check) {
				t.Fatalf("post-RST echo mismatch: got %q want %q", reply, check)
			}
		})
	}
}

func TestProxyPanelPortRuleBlocking(t *testing.T) {
	limiter.Init()
	defer limiter.AllowLoopbackForTest()()
	startEcho := func() (net.Listener, int) {
		ln, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = ln.Close() })
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				go func() { defer c.Close(); _, _ = io.Copy(c, c) }()
			}
		}()
		return ln, ln.Addr().(*net.TCPAddr).Port
	}
	allowedLn, _ := startEcho()
	blockedLn, blockedPort := startEcho()

	for _, kind := range []string{"xray", "hysteria2"} {
		t.Run(kind, func(t *testing.T) {
			events := testaccesslog.Start(t)
			routes := fmt.Sprintf(`[{"id":1,"action":"block_port","match":[%d]}]`, blockedPort)
			f := startProxyFixture(t, kind, blockedLn.Addr().String(), &proxyBillingFixture{routesJSON: routes})

			// Blocked port must not echo data back.
			conn, err := f.dial()
			if err == nil {
				_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
				_, wErr := conn.Write([]byte("blocked-port-probe"))
				if wErr == nil {
					buf := make([]byte, len("blocked-port-probe"))
					n, rErr := io.ReadFull(conn, buf)
					if rErr == nil && n > 0 {
						_ = conn.Close()
						t.Fatalf("blocked port %d unexpectedly echoed %q", blockedPort, buf[:n])
					}
				}
				_ = conn.Close()
			}

			eventDeadline := time.After(3 * time.Second)
			foundReject := false
			for !foundReject {
				select {
				case e := <-events:
					if e.UserID == 7 && e.Action == "reject" && e.RejectReason == "panel_port" {
						foundReject = true
					}
				case <-eventDeadline:
					t.Fatalf("timed out waiting for panel_port reject event for %s", kind)
				}
			}

			// Allowed port must continue to succeed.
			f.target = allowedLn.Addr().String()
			allowedConn, err := f.dial()
			if err != nil {
				t.Fatalf("allowed port dial failed: %v", err)
			}
			defer allowedConn.Close()
			_ = allowedConn.SetDeadline(time.Now().Add(3 * time.Second))
			msg := []byte("allowed-port-ok")
			if _, err := allowedConn.Write(msg); err != nil {
				t.Fatalf("allowed port write failed: %v", err)
			}
			reply := make([]byte, len(msg))
			if _, err := io.ReadFull(allowedConn, reply); err != nil {
				t.Fatalf("allowed port read failed: %v", err)
			}
			if !bytes.Equal(reply, msg) {
				t.Fatalf("allowed port echo mismatch: got %q want %q", reply, msg)
			}
		})
	}
}
