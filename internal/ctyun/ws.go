package ctyun

import (
	"bufio"
	"crypto/rand"
	"crypto/sha1"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	wsOpContinuation = 0x0
	wsOpText         = 0x1
	wsOpBinary       = 0x2
	wsOpClose        = 0x8
	wsOpPing         = 0x9
	wsOpPong         = 0xA
)

// wsConn is a minimal pure-stdlib RFC6455 WebSocket client supporting text/binary frames,
// ping/pong, and clean close codes over ws:// and wss:// without external dependencies.
type wsConn struct {
	conn    net.Conn
	br      *bufio.Reader
	writeMu sync.Mutex
	closed  bool
}

func dialWebSocket(rawURL string, headers http.Header, insecureTLS bool, timeout time.Duration) (*wsConn, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, err
	}
	host := u.Host
	if !strings.Contains(host, ":") {
		if u.Scheme == "wss" {
			host += ":443"
		} else {
			host += ":80"
		}
	}
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	rawConn, err := net.DialTimeout("tcp", host, timeout)
	if err != nil {
		return nil, err
	}
	var conn net.Conn = rawConn
	if u.Scheme == "wss" {
		sni := u.Hostname()
		tlsConn := tls.Client(rawConn, &tls.Config{
			ServerName:         sni,
			InsecureSkipVerify: insecureTLS,
		})
		_ = tlsConn.SetDeadline(time.Now().Add(timeout))
		if err := tlsConn.Handshake(); err != nil {
			_ = rawConn.Close()
			return nil, err
		}
		_ = tlsConn.SetDeadline(time.Time{})
		conn = tlsConn
	}

	var keyBytes [16]byte
	_, _ = rand.Read(keyBytes[:])
	wsKey := base64.StdEncoding.EncodeToString(keyBytes[:])

	path := u.RequestURI()
	if path == "" {
		path = "/"
	}
	var req strings.Builder
	fmt.Fprintf(&req, "GET %s HTTP/1.1\r\n", path)
	fmt.Fprintf(&req, "Host: %s\r\n", u.Host)
	req.WriteString("Upgrade: websocket\r\n")
	req.WriteString("Connection: Upgrade\r\n")
	fmt.Fprintf(&req, "Sec-WebSocket-Key: %s\r\n", wsKey)
	req.WriteString("Sec-WebSocket-Version: 13\r\n")
	for k, vals := range headers {
		for _, v := range vals {
			fmt.Fprintf(&req, "%s: %s\r\n", k, v)
		}
	}
	req.WriteString("\r\n")

	_ = conn.SetDeadline(time.Now().Add(timeout))
	if _, err := io.WriteString(conn, req.String()); err != nil {
		_ = conn.Close()
		return nil, err
	}
	br := bufio.NewReaderSize(conn, 64*1024)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	_ = conn.SetDeadline(time.Time{})
	if resp.StatusCode != http.StatusSwitchingProtocols {
		_ = conn.Close()
		return nil, fmt.Errorf("websocket upgrade failed: HTTP %d", resp.StatusCode)
	}
	h := sha1.Sum([]byte(wsKey + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
	wantAccept := base64.StdEncoding.EncodeToString(h[:])
	if got := strings.TrimSpace(resp.Header.Get("Sec-WebSocket-Accept")); got != "" && got != wantAccept {
		_ = conn.Close()
		return nil, errors.New("websocket accept mismatch")
	}

	return &wsConn{conn: conn, br: br}, nil
}

func (w *wsConn) WriteFrame(opcode byte, payload []byte) error {
	w.writeMu.Lock()
	defer w.writeMu.Unlock()
	if w.closed {
		return errors.New("websocket closed")
	}
	var hdr [14]byte
	hdr[0] = 0x80 | (opcode & 0x0F)
	n := len(payload)
	idx := 2
	switch {
	case n < 126:
		hdr[1] = 0x80 | byte(n)
	case n <= 0xFFFF:
		hdr[1] = 0x80 | 126
		binary.BigEndian.PutUint16(hdr[2:4], uint16(n))
		idx = 4
	default:
		hdr[1] = 0x80 | 127
		binary.BigEndian.PutUint64(hdr[2:10], uint64(n))
		idx = 10
	}
	var mask [4]byte
	_, _ = rand.Read(mask[:])
	copy(hdr[idx:idx+4], mask[:])
	idx += 4

	frame := make([]byte, idx+n)
	copy(frame[:idx], hdr[:idx])
	for i := 0; i < n; i++ {
		frame[idx+i] = payload[i] ^ mask[i%4]
	}
	_ = w.conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	_, err := w.conn.Write(frame)
	return err
}

func (w *wsConn) WriteText(s string) error {
	return w.WriteFrame(wsOpText, []byte(s))
}

func (w *wsConn) WriteBinary(b []byte) error {
	return w.WriteFrame(wsOpBinary, b)
}

func (w *wsConn) CloseWithCode(code uint16, reason string) error {
	payload := make([]byte, 2+len(reason))
	binary.BigEndian.PutUint16(payload[0:2], code)
	copy(payload[2:], reason)
	_ = w.WriteFrame(wsOpClose, payload)
	return w.Close()
}

func (w *wsConn) Close() error {
	w.writeMu.Lock()
	if w.closed {
		w.writeMu.Unlock()
		return nil
	}
	w.closed = true
	w.writeMu.Unlock()
	return w.conn.Close()
}

type wsCloseError struct {
	Code   uint16
	Reason string
}

func (e *wsCloseError) Error() string {
	return fmt.Sprintf("ws close %d: %s", e.Code, e.Reason)
}

func (w *wsConn) ReadMessage(timeout time.Duration) (byte, []byte, error) {
	var msgOp byte
	var acc []byte
	for {
		if timeout > 0 {
			_ = w.conn.SetReadDeadline(time.Now().Add(timeout))
		} else {
			_ = w.conn.SetReadDeadline(time.Time{})
		}
		var b2 [2]byte
		if _, err := io.ReadFull(w.br, b2[:]); err != nil {
			return 0, nil, err
		}
		fin := (b2[0] & 0x80) != 0
		op := b2[0] & 0x0F
		masked := (b2[1] & 0x80) != 0
		plen := int64(b2[1] & 0x7F)
		switch plen {
		case 126:
			var ext [2]byte
			if _, err := io.ReadFull(w.br, ext[:]); err != nil {
				return 0, nil, err
			}
			plen = int64(binary.BigEndian.Uint16(ext[:]))
		case 127:
			var ext [8]byte
			if _, err := io.ReadFull(w.br, ext[:]); err != nil {
				return 0, nil, err
			}
			plen = int64(binary.BigEndian.Uint64(ext[:]))
		}
		if plen > 16<<20 {
			return 0, nil, errors.New("websocket frame too large")
		}
		var mask [4]byte
		if masked {
			if _, err := io.ReadFull(w.br, mask[:]); err != nil {
				return 0, nil, err
			}
		}
		pay := make([]byte, plen)
		if plen > 0 {
			if _, err := io.ReadFull(w.br, pay); err != nil {
				return 0, nil, err
			}
		}
		if masked {
			for i := range pay {
				pay[i] ^= mask[i%4]
			}
		}

		switch op {
		case wsOpPing:
			_ = w.WriteFrame(wsOpPong, pay)
			continue
		case wsOpPong:
			continue
		case wsOpClose:
			code := uint16(1000)
			reason := ""
			if len(pay) >= 2 {
				code = binary.BigEndian.Uint16(pay[0:2])
				reason = string(pay[2:])
			}
			_ = w.Close()
			return wsOpClose, nil, &wsCloseError{Code: code, Reason: reason}
		case wsOpText, wsOpBinary:
			msgOp = op
			acc = append(acc, pay...)
			if fin {
				return msgOp, acc, nil
			}
		case wsOpContinuation:
			acc = append(acc, pay...)
			if fin {
				return msgOp, acc, nil
			}
		}
	}
}
