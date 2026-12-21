package ecloud

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"

	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ctyun-dashboard/internal/config"
)

func testCredentials(t *testing.T) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, RSADecryptChunk*8)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("ECLOUD_RSA_PUBLIC_PEM", string(pem.EncodeToMemory(&pem.Block{Type: "RSA PUBLIC KEY", Bytes: x509.MarshalPKCS1PublicKey(&key.PublicKey)})))
	t.Setenv("ECLOUD_RSA_PRIVATE_PEM", string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})))

}

func TestExternalInputsRequired(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("CTYUN_DATA_DIR", dir)
	for _, name := range []string{"ECLOUD_RSA_PUBLIC_PEM", "ECLOUD_RSA_PRIVATE_PEM", "ECLOUD_RSA_PUBLIC_PEM_FILE", "ECLOUD_RSA_PRIVATE_PEM_FILE", "ECLOUD_CRED_FILE", "ECLOUD_INSTALLINFO", "INSTALLINFO_PATH"} {
		t.Setenv(name, "")
	}
	if cred, err := LoadCredentials(); cred != nil || err == nil || !strings.Contains(err.Error(), "ECLOUD_CRED_FILE") {
		t.Fatal("missing credentials must give operator configuration guidance")
	}
	t.Setenv("ECLOUD_RSA_PUBLIC_PEM_FILE", filepath.Join(dir, "absent"))
	if _, err := LoadCredentials(); err == nil || !strings.Contains(err.Error(), "ECLOUD_RSA_PUBLIC_PEM_FILE") {
		t.Fatal("an unreadable PEM override must stop resolution")
	}
	t.Setenv("ECLOUD_CRED_FILE", filepath.Join(dir, "absent"))
	t.Setenv("ECLOUD_RSA_PUBLIC_PEM_FILE", "")
	t.Setenv("INSTALLINFO_PATH", filepath.Join(dir, "absent.ini"))
	checks := CheckInputs()
	for _, err := range []error{checks["credentials"], checks["publicINI"]} {
		if err == nil || errors.Is(err, config.ErrMissing) {
			t.Fatal("invalid explicit path should be actionable")
		}
	}
	if _, err := GetCSAPKey(""); err == nil {
		t.Fatal("missing operator INI was accepted")
	}
}

func TestGeneratedPreamble(t *testing.T) {
	build := func() *pathBPackets {
		p, err := buildPathBPackets("192.0.2.1", strings.Repeat("v", 36), "12345678", 3389, 443)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	a, b := build(), build()
	if !bytes.Equal(a.auth220[4:8], []byte{192, 0, 2, 1}) || binary.LittleEndian.Uint32(a.auth220) != 3389 ||
		string(a.auth220[20:56]) != strings.Repeat("v", 36) || binary.LittleEndian.Uint32(a.c116[8:]) != 443 {
		t.Fatal("invalid fields")
	}
	if bytes.Equal(a.ztec50[10:14], b.ztec50[10:14]) || bytes.Equal(a.auth220[60:188], b.auth220[60:188]) {
		t.Fatal("reused nonce")
	}
}

func TestRSARoundTripAndV385URL(t *testing.T) {
	testCredentials(t)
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

func writePlatformTest(t *testing.T, dir, name string, data any) {
	t.Helper()
	raw, err := json.Marshal(data)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, name), raw, 0600); err != nil {
		t.Fatal(err)
	}
}

func TestCSAPRequestEncoding(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("CTYUN_PLATFORM_DIR", dir)
	t.Setenv("INSTALLINFO_PATH", filepath.Join(dir, "missing.ini"))
	if ok, _, msg := MintConnectStrInMemory("test", "127.0.0.1", 1, "", time.Second); ok || !strings.Contains(msg, "ecloud-csap.json") {
		t.Fatalf("missing key: %s", msg)
	}
	writePlatformTest(t, dir, "ecloud-csap.json", map[string][]byte{"key": bytes.Repeat([]byte{7}, 16)})
	if ok, _, msg := MintConnectStrInMemory("test", "127.0.0.1", 1, "", time.Second); ok || !strings.Contains(msg, "INSTALLINFO_PATH") {
		t.Fatalf("missing install file: %s", msg)
	}
	body, err := BuildSuoperParam("test", 3, "123", true)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := AESDecodeForCSAP(body["param"].(string))
	if err != nil || string(plain) != `{
	"opType" : 3,
	"timestamp" : "123",
	"vmid" : "test"
}
` {
		t.Fatalf("CSAP serialization: %q %v", plain, err)
	}
}

func TestConnStrDecodeAndGatewayResolve(t *testing.T) {
	ini := filepath.Join(t.TempDir(), "test.ini")
	if err := os.WriteFile(ini, []byte("[PublicKey]\ncsap_id=example-only-key\n"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("INSTALLINFO_PATH", ini)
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
	testCredentials(t)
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
	ca := filepath.Join(t.TempDir(), "gateway.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]}), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CTYUN_GATEWAY_CA_FILE", ca)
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
		if string(buf50[:4]) != "ZTEC" || !bytes.Equal(buf50[34:38], []byte{3, 0, 0x8b, 0}) ||
			binary.LittleEndian.Uint32(buf220[188:]) != 1 || buf116[0] != 1 || buf116[12] != 2 {
			t.Error("unexpected public gateway preamble")
			return
		}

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

func TestCredentialRotation(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("CTYUN_PLATFORM_DIR", dir)
	for _, key := range []string{"ECLOUD_CRED_FILE", "ECLOUD_RSA_PUBLIC_PEM_FILE", "ECLOUD_RSA_PRIVATE_PEM_FILE", "ECLOUD_LEGACY_SIGN"} {
		t.Setenv(key, "")
	}
	testCredentials(t)
	cred := Credentials{RSAPublicPEM: os.Getenv("ECLOUD_RSA_PUBLIC_PEM"), RSAPrivatePEM: os.Getenv("ECLOUD_RSA_PRIVATE_PEM")}
	t.Setenv("ECLOUD_RSA_PUBLIC_PEM", "")
	t.Setenv("ECLOUD_RSA_PRIVATE_PEM", "")
	path := filepath.Join(dir, "ecloud.json")
	raw, err := json.Marshal(map[string]any{"credentials": cred})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadCredentials(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadCredentials(); err == nil || CheckInputs()["credentials"] == nil {
		t.Fatal("stale credentials after replacement")
	}
}
