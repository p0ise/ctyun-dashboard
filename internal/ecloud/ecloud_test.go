package ecloud

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"io"
	"math/big"
	"net"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	ctyundashboard "ctyun-dashboard"
)

func init() {
	SetEmbeddedAssets(ctyundashboard.EcloudAssetsFS)
}

func TestRSARoundTripAndV385URL(t *testing.T) {
	msg := strings.Repeat("hello-ecloud-v3.8.5-", 15) // > 117 bytes to test chunking
	enc, err := RSAEncrypt(msg)
	if err != nil {
		t.Fatalf("RSAEncrypt: %v", err)
	}
	dec, err := RSADecrypt(enc)
	if err != nil {
		t.Fatalf("RSADecrypt: %v", err)
	}
	if dec != msg {
		t.Fatalf("RSA mismatch: got %q want %q", dec, msg)
	}

	uStr, err := BuildURL(EpDesktopUptime, "")
	if err != nil {
		t.Fatalf("BuildURL: %v", err)
	}
	u, err := url.Parse(uStr)
	if err != nil {
		t.Fatalf("parse url: %v", err)
	}
	if !strings.Contains(u.Path, "/api/query/cem/gateway/outer/cem-webapi/resource/desktopUptime") {
		t.Fatalf("unexpected v3.8.5 path: %s", u.Path)
	}
	q := u.Query()
	if q.Get("Timestamp") == "" || q.Get("SignatureNonce") == "" {
		t.Fatalf("missing Timestamp/SignatureNonce: %s", uStr)
	}
	if q.Get("Signature") != "" {
		t.Fatalf("v3.8.5 default URL must not include legacy Signature: %s", uStr)
	}
}

func TestCsapSuoperBitExactT15(t *testing.T) {
	wantB64 := "KQMuqugbQ4UYcQLpZ0ipCSxET2ncedirxTbyNn555O2qiz/wkxS9Ol3tqCsINxRkp27Ok0h2rg1/TRC6IUMZzsK5Dnw5mSfeAlf1P0AXB0+Sx0nYRl6JhuwLmNK0ktSUiEWxdR9UITPUgtWB4YlEeg=="
	body, err := BuildSuoperParam("c0d88cfc-9135-4e24-8fe9-8a3e2af49172", 3, "1784210423300", true)
	if err != nil {
		t.Fatalf("BuildSuoperParam: %v", err)
	}
	gotB64, _ := body["param"].(string)
	if gotB64 != wantB64 {
		t.Fatalf("T15 bit-eq failed:\ngot:  %s\nwant: %s", gotB64, wantB64)
	}
	raw, _ := base64.StdEncoding.DecodeString(gotB64)
	sum := sha256.Sum256(raw)
	if hex.EncodeToString(sum[:])[:16] != "e6516e92e176a278" {
		t.Fatalf("unexpected sha16: %s", hex.EncodeToString(sum[:])[:16])
	}
}

func TestConnStrDecodeAndGatewayResolve(t *testing.T) {
	sample := "-hv6 fe80::1 -p 5100 --proxy-sport 60063 -k 12345678 --vmid c0d88cfc-9135-4e24-8fe9-8a3e2af49172"
	encHex, err := AESEncodeConnStr(sample, nil)
	if err != nil {
		t.Fatalf("AESEncodeConnStr: %v", err)
	}
	dec, err := AESDecodeConnStr(encHex, nil)
	if err != nil {
		t.Fatalf("AESDecodeConnStr: %v", err)
	}
	if dec != sample {
		t.Fatalf("connStr mismatch: %q vs %q", dec, sample)
	}

	gw := ResolveGateway(map[string]any{
		"cagList": []any{map[string]any{"addr": "11.22.33.44", "port": 8899}},
		"csapip":  "10.0.0.1:30087",
	}, "", 0, "")
	if gw.CAGHost != "11.22.33.44" || gw.CSAPIP != "10.0.0.1:30087" || gw.Source != "device_customLoginParams" {
		t.Fatalf("unexpected gw: %+v", gw)
	}

	// Banned jtydn marker must fall back to default
	gwBanned := ResolveGateway(map[string]any{"csapip": "jtydn.example.com:9223"}, "", 0, "")
	if gwBanned.Source != "default" || gwBanned.CAGHost != DefaultCAGHost {
		t.Fatalf("banned gateway should fall back to default: %+v", gwBanned)
	}
}

func TestSpiceFramesBitExact(t *testing.T) {
	h := BuildHeartAck(0x51)
	if hex.EncodeToString(h) != "5100000000000000790001000000000000000000" {
		t.Fatalf("unexpected heart ack hex: %x", h)
	}
	a := BuildAgentHeartbeat(1)
	want := "01000000000000006b00140000000000000000010000007d000000000000000000000000"
	if hex.EncodeToString(a) != want {
		t.Fatalf("unexpected agent hb hex: %x", a)
	}
	fr := ParseSpiceFrame(a, 0)
	if fr == nil || fr.Type != MsgcMainAgentData || fr.Size != 20 {
		t.Fatalf("unexpected parsed frame: %+v", fr)
	}
}

func TestTCP8090PulseOnceLoopback(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	var cmds []uint32
	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		var rx []byte
		buf := make([]byte, 8192)
		for {
			_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
			n, err := conn.Read(buf)
			if n > 0 {
				rx = append(rx, buf[:n]...)
				frames, rem := DecodeTCPFrames(rx)
				rx = rem
				for _, fr := range frames {
					cmds = append(cmds, fr.Command)
					switch fr.Command {
					case TCPCmdAuth:
						ack, _ := EncodeTCPFrame(TCPCmdAuthAck, map[string]any{"success": true})
						_, _ = conn.Write(ack)
					case TCPCmdHeartbeat:
						ack, _ := EncodeTCPFrame(TCPCmdHeartbeatAck, map[string]any{"success": true})
						_, _ = conn.Write(ack)
					case TCPCmdDisconnect:
						return
					}
				}
			}
			if err != nil {
				return
			}
		}
	}()

	addr := ln.Addr().(*net.TCPAddr)
	cli := NewTCPHeartbeat("ticket:test:123", "dev-uid-1", "127.0.0.1", addr.Port)
	res := cli.PulseOnce()
	<-done

	if !res.OK || !res.Authenticated {
		t.Fatalf("PulseOnce failed: %+v", res)
	}
	if len(cmds) != 3 || cmds[0] != TCPCmdAuth || cmds[1] != TCPCmdHeartbeat || cmds[2] != TCPCmdDisconnect {
		t.Fatalf("unexpected TCP 8090 command sequence: %v", cmds)
	}
}

func makeSelfSignedCert(t *testing.T) tls.Certificate {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
}

func TestPathBConnectOnceLoopback(t *testing.T) {
	cert := makeSelfSignedCert(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	ackReceived := make(chan bool, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		buf50 := make([]byte, 50)
		_, _ = io.ReadFull(conn, buf50)
		resp50 := make([]byte, 50)
		copy(resp50[:4], "ZTEC")
		_, _ = conn.Write(resp50)

		buf220 := make([]byte, 220)
		_, _ = io.ReadFull(conn, buf220)
		_, _ = conn.Write(make([]byte, 36))

		buf116 := make([]byte, 116)
		_, _ = io.ReadFull(conn, buf116)

		tlsSrv := tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{cert}})
		if err := tlsSrv.Handshake(); err != nil {
			return
		}
		defer tlsSrv.Close()

		tmp := make([]byte, 4096)
		// Read c108, hdr163, redq163
		var acc []byte
		for len(acc) < 108+4+163 {
			n, err := tlsSrv.Read(tmp)
			if n > 0 {
				acc = append(acc, tmp[:n]...)
			}
			if err != nil {
				return
			}
		}
		s2c := make([]byte, 342)
		copy(s2c[:4], "REDQ")
		_, _ = tlsSrv.Write(s2c)

		// Read hdr128 (4B) + 128 zeros + session_nudge (4B 0a01 + 36B agent hb)
		acc = acc[:0]
		for len(acc) < 4+128+4+36 {
			n, err := tlsSrv.Read(tmp)
			if n > 0 {
				acc = append(acc, tmp[:n]...)
			}
			if err != nil {
				return
			}
		}
		// Send S2C 0x74 HEART
		heart := BuildHeartReq(42)
		_, _ = tlsSrv.Write(append(Pack0a01(heart), heart...))

		// Expect C2S 0x79 ACK
		_ = tlsSrv.SetReadDeadline(time.Now().Add(3 * time.Second))
		n, _ := tlsSrv.Read(tmp)
		ackReceived <- bytes.Contains(tmp[:n], []byte{0x79, 0x00})
	}()

	addr := ln.Addr().(*net.TCPAddr)
	plain := "--hv6 2409:8c00::1 -p 5100 --proxy-sport 60063 -k 87654321 --vmid c0d88cfc-9135-4e24-8fe9-8a3e2af49172"
	res := PathBConnectOnce("127.0.0.1", addr.Port, plain, 5*time.Second, 1)
	if !res.OK || !res.OKTLS || !res.OKRedqS2C || res.HeartCount != 1 {
		t.Fatalf("PathBConnectOnce failed: %+v", res)
	}
	if !<-ackReceived {
		t.Fatal("server did not receive C2S 0x79 heart ack")
	}
}

func TestNormalizePowerStateAndRateLimiter(t *testing.T) {
	if NormalizePowerState("available") != "on" {
		t.Fatal("available should be on")
	}
	if NormalizePowerState("未开机") != "off" {
		t.Fatal("未开机 should be off")
	}
	if NormalizePowerState("") != "unknown" || NormalizePowerState("weird_state") != "unknown" {
		t.Fatal("unrecognized status must stay unknown")
	}

	rl := NewLoginRateLimiter(filepath.Join(t.TempDir(), "rl.json"))
	for i := 0; i < 3; i++ {
		if locked := rl.GuardLogin("alice"); locked != nil {
			t.Fatalf("attempt %d should be allowed: %v", i+1, locked)
		}
	}
	if locked := rl.GuardLogin("alice"); locked == nil {
		t.Fatal("4th attempt within 10min must be locked")
	}
}
