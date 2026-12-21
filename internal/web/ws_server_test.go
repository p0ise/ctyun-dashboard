package web

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"ctyun-dashboard/internal/ecloud"
)

func TestUpgradeWebSocketRoundTrip(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, err := upgradeWebSocket(w, r, false)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		defer ws.Close()
		op, msg, err := ws.ReadMessage(5 * time.Second)
		if err != nil {
			return
		}
		if op == srvWSOpText && string(msg) == "hello" {
			_ = ws.WriteBinary([]byte{0x02, 0x01, 0xAA, 0xBB})
		}
	}))
	defer srv.Close()

	addr := strings.TrimPrefix(srv.URL, "http://")
	conn, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()

	wsKey := "dGhlIHNhbXBsZSBub25jZQ=="
	req := "GET / HTTP/1.1\r\nHost: " + addr + "\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: " + wsKey + "\r\nSec-WebSocket-Version: 13\r\n\r\n"
	if _, err := io.WriteString(conn, req); err != nil {
		t.Fatalf("write upgrade: %v", err)
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("expected 101, got %d", resp.StatusCode)
	}
	h := sha1.Sum([]byte(wsKey + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
	wantAccept := base64.StdEncoding.EncodeToString(h[:])
	if got := resp.Header.Get("Sec-WebSocket-Accept"); got != wantAccept {
		t.Fatalf("accept mismatch: got %q, want %q", got, wantAccept)
	}

	// Send masked client text frame "hello"
	mask := [4]byte{0x11, 0x22, 0x33, 0x44}
	plain := []byte("hello")
	frame := make([]byte, 2+4+len(plain))
	frame[0] = srvWSOpText
	frame[1] = 0x80 | byte(len(plain))
	copy(frame[2:6], mask[:])
	for i := range plain {
		frame[6+i] = plain[i] ^ mask[i%4]
	}
	// A zero-length continuation finishes this fragmented text message.
	frame = append(frame, 0x80, 0x80, 1, 2, 3, 4)
	if _, err := conn.Write(frame); err != nil {
		t.Fatalf("write masked text: %v", err)
	}

	// Read unmasked server binary frame
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	var b2 [2]byte
	if _, err := io.ReadFull(br, b2[:]); err != nil {
		t.Fatalf("read server frame hdr: %v", err)
	}
	if (b2[0]&0x0F) != srvWSOpBinary || (b2[1]&0x80) != 0 {
		t.Fatalf("unexpected server frame header: %x", b2)
	}
	plen := int(b2[1] & 0x7F)
	pay := make([]byte, plen)
	if _, err := io.ReadFull(br, pay); err != nil {
		t.Fatalf("read server payload: %v", err)
	}
	if len(pay) != 4 || binary.BigEndian.Uint32(pay) != 0x0201AABB {
		t.Fatalf("unexpected binary payload: %x", pay)
	}
}

func TestRemoteQueuePreservesControlAndKeyFrames(t *testing.T) {
	q := newRemoteQueue()
	frame := func(key bool, stream uint16, stamp uint32) []byte {
		return ecloud.PackRemoteVideoFrame(ecloud.RemoteFrameH264, key, stream, stamp, 0, 0, 1280, 720, []byte{0})
	}
	if !q.add(srvWSOpText, []byte("surface")) {
		t.Fatal("cannot enqueue control")
	}
	q.add(srvWSOpBinary, frame(true, 1, 0))
	oversized := make([]byte, maxRemoteBytes+1)
	oversized[1] = 1
	if q.add(srvWSOpBinary, oversized) || len(q.pending) != 2 {
		t.Fatal("oversized frame evicted pending data")
	}
	for i := 2; i < maxRemotePackets; i++ {
		q.add(srvWSOpBinary, frame(false, 1, uint32(i)))
	}
	q.add(srvWSOpBinary, frame(true, 2, 100))
	q.add(srvWSOpBinary, frame(false, 1, 101))
	q.add(srvWSOpBinary, frame(true, 1, 102))
	q.add(srvWSOpBinary, frame(false, 1, 103))
	for i, stamp := range []uint32{0, 0, 100, 102, 103} {
		select {
		case <-q.ready:
		default:
			t.Fatalf("missing frame %d", i)
		}
		p := q.pop()
		if i == 0 {
			if p.op != srvWSOpText {
				t.Fatal("lost surface event")
			}
			continue
		}
		if p.op != srvWSOpBinary || binary.LittleEndian.Uint32(p.data[4:8]) != stamp {
			t.Fatalf("bad frame order at %d", i)
		}
	}
	if len(q.ready) > 0 || len(q.pending) > 0 || q.bytes != 0 {
		t.Fatal("queue not empty")
	}
}

func TestWSInputFrameValidation(t *testing.T) {
	for name, wire := range map[string][]byte{
		"unmasked":                {0x81, 0},
		"reserved":                {0xc1, 0x80},
		"control fragment":        {0x09, 0x80},
		"unexpected continuation": {0x80, 0x80},
		"invalid length":          {0x81, 0xff, 0x80, 0, 0, 0, 0, 0, 0, 0},
		"aggregate limit":         {0x01, 0x81, 0, 0, 0, 0, 'a', 0x80, 0xff, 0, 0, 0, 0, 0, 1, 0, 0},
	} {
		t.Run(name, func(t *testing.T) {
			server, client := net.Pipe()
			defer server.Close()
			defer client.Close()
			ws := ServerWSConn{conn: server, br: bufio.NewReader(bytes.NewReader(wire))}
			_, _, err := ws.ReadMessage(time.Second)
			if err == nil || err == io.EOF || err == io.ErrUnexpectedEOF {
				t.Fatalf("invalid frame was not rejected before reading its body: %v", err)
			}
		})
	}
}

func TestRemoteRouteAndLogout(t *testing.T) {
	srv, _ := newTestServer(t)
	adminToken := srv.Auth.CreateSession(srv.Cfg.Users()[0], false)
	srv.Cfg.Lock()
	users := srv.Cfg.Data["users"].([]any)
	other := map[string]any{"id": "u_other", "username": "guest", "role": "user"}
	srv.Cfg.Data["users"] = append(users, other)
	srv.Cfg.Unlock()
	otherToken := srv.Auth.CreateSession(other, false)
	for _, platform := range []string{"ctyun", "ecloud"} {
		srv.Cfg.AddAccount(map[string]any{"id": platform, "platform": platform, "ownerId": "u_admin", "enabled": false})
	}
	for _, tc := range []struct {
		platform, token, instance string
		status                    int
	}{
		{"ecloud", "", "desktop", 401}, {"ecloud", otherToken, "desktop", 404}, {"ctyun", adminToken, "desktop", 400}, {"ecloud", adminToken, "", 400}, {"ecloud", adminToken, "desktop", 400},
	} {
		req := httptest.NewRequest("GET", "/api/ecloud/"+tc.platform+"/remote/ws?instanceId="+tc.instance+"&token="+tc.token, nil)
		req.Header.Set("Sec-WebSocket-Version", "13")
		req.Header.Set("Origin", "https://other.invalid")
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		if rec.Code != tc.status {
			t.Fatalf("%s expected %d got %d", tc.platform, tc.status, rec.Code)
		}
		if tc.platform == "ecloud" && tc.instance != "" && tc.token == adminToken && !strings.Contains(rec.Body.String(), "origin") {
			t.Fatal("expected foreign origin rejection")
		}
	}
	if len(srv.remotes) != 0 {
		t.Fatal("rejected upgrade leaked a connection")
	}
	session1, cancel1 := context.WithCancel(context.Background())
	defer cancel1()
	session2, cancel2 := context.WithCancel(context.Background())
	defer cancel2()
	srv.remotes[&remoteConnection{token: adminToken, cancel: cancel1}] = struct{}{}
	srv.remotes[&remoteConnection{token: otherToken, cancel: cancel2}] = struct{}{}
	req := httptest.NewRequest("POST", "/api/auth/logout", nil)
	req.Header.Set("Authorization", "Bearer "+adminToken)
	srv.ServeHTTP(httptest.NewRecorder(), req)
	if session1.Err() == nil || session2.Err() != nil {
		t.Fatal("logout must end only the revoked dashboard session's connections")
	}
	srv.Shutdown()
	if session2.Err() == nil {
		t.Fatal("shutdown did not cancel the remaining session")
	}
}

func TestRemoteProtocolSession(t *testing.T) {
	srv, _ := newTestServer(t)
	tok := srv.Auth.CreateSession(srv.Cfg.Users()[0], false)
	req := httptest.NewRequest("GET", "/api/ecloud/test/remote/ws?instanceId=test", nil)
	req.Header.Set("Sec-WebSocket-Protocol", remoteProtocol+", session."+tok)
	if sess, got := srv.remoteSession(req); sess == nil || got != tok {
		t.Fatal("valid offer rejected")
	}
	req.URL.RawQuery += "&token=" + tok
	if sess, _ := srv.remoteSession(req); sess != nil {
		t.Fatal("ambiguous credential accepted")
	}
	req.URL.RawQuery = ""
	req.AddCookie(&http.Cookie{Name: "token", Value: tok})
	for _, offer := range []string{remoteProtocol, remoteProtocol + ", session.invalid", "unknown, session." + tok, remoteProtocol + ", session." + tok + ", other"} {
		req.Header.Set("Sec-WebSocket-Protocol", offer)
		if sess, _ := srv.remoteSession(req); sess != nil {
			t.Fatal("malformed offer fell back to cookie")
		}
	}
}

func TestBrowserDesktopUpgrade(t *testing.T) {
	srv, dir := newTestServer(t)
	// Force a local credential error immediately after the handshake.
	t.Setenv("ECLOUD_RSA_PUBLIC_PEM", "")
	t.Setenv("ECLOUD_RSA_PUBLIC_PEM_FILE", dir+"/missing.pem")
	tok := srv.Auth.CreateSession(srv.Cfg.Users()[0], false)
	srv.Cfg.AddAccount(map[string]any{"id": "desk", "platform": "ecloud", "ownerId": "u_admin", "enabled": false})
	httpSrv := httptest.NewServer(srv)
	defer httpSrv.Close()
	addr := strings.TrimPrefix(httpSrv.URL, "http://")
	conn, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err = conn.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest("GET", httpSrv.URL+"/api/ecloud/desk/remote/ws?instanceId=sample", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Origin", httpSrv.URL)
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "websocket")
	req.Header.Set("Sec-WebSocket-Version", "13")
	req.Header.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
	req.Header.Set("Sec-WebSocket-Protocol", remoteProtocol+", session."+tok)
	if err = req.Write(conn); err != nil {
		t.Fatal(err)
	}
	res, err := http.ReadResponse(bufio.NewReader(conn), req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != 101 || strings.Join(res.Header.Values("Sec-WebSocket-Protocol"), ",") != remoteProtocol {
		t.Fatal("browser handshake did not select only the public protocol")
	}
	for _, values := range res.Header {
		if strings.Contains(strings.Join(values, ","), tok) {
			t.Fatal("session echoed in handshake")
		}
	}
}
