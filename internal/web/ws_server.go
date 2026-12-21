package web

import (
	"bufio"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"
)

const (
	srvWSOpCont   = 0x0
	srvWSOpText   = 0x1
	srvWSOpBinary = 0x2
	srvWSOpClose  = 0x8
	srvWSOpPing   = 0x9
	srvWSOpPong   = 0xA
)

// ServerWSConn is a minimal pure-stdlib RFC6455 server-side WebSocket connection.
type ServerWSConn struct {
	conn    net.Conn
	br      *bufio.Reader
	writeMu sync.Mutex
	closed  atomic.Bool
}

// upgradeWebSocket performs an RFC6455 HTTP/1.1 Upgrade handshake using http.Hijacker.
func upgradeWebSocket(w http.ResponseWriter, r *http.Request, selectDesktop bool) (*ServerWSConn, error) {
	if r.Method != http.MethodGet || r.ProtoMajor != 1 || r.ProtoMinor != 1 || r.Header.Get("Sec-WebSocket-Version") != "13" {
		return nil, errors.New("expected WebSocket version 13 over HTTP/1.1")
	}
	if origins := r.Header.Values("Origin"); len(origins) > 0 {
		origin, err := url.Parse(origins[0])
		if len(origins) != 1 || err != nil || origin.User != nil || (origin.Scheme != "https" && origin.Scheme != "http") || (r.TLS != nil && origin.Scheme != "https") || !strings.EqualFold(origin.Host, r.Host) || origin.Path != "" || origin.RawQuery != "" || origin.Fragment != "" {
			return nil, errors.New("unexpected WebSocket origin")
		}
	}
	upgrade := false
	for _, part := range strings.Split(strings.Join(r.Header.Values("Connection"), ","), ",") {
		if strings.EqualFold(strings.TrimSpace(part), "upgrade") {
			upgrade = true
			break
		}
	}
	if !upgrade || !strings.EqualFold(strings.TrimSpace(r.Header.Get("Upgrade")), "websocket") {
		return nil, errors.New("missing Upgrade: websocket header")
	}
	wsKey := strings.TrimSpace(r.Header.Get("Sec-WebSocket-Key"))
	if key, err := base64.StdEncoding.DecodeString(wsKey); err != nil || len(key) != 16 {
		return nil, errors.New("invalid Sec-WebSocket-Key header")
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		return nil, errors.New("server does not support HTTP hijacking")
	}
	conn, rw, err := hj.Hijack()
	if err != nil {
		return nil, err
	}
	_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}

	h := sha1.Sum([]byte(wsKey + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
	accept := base64.StdEncoding.EncodeToString(h[:])

	resp := "HTTP/1.1 101 Switching Protocols\r\n" +
		"Upgrade: websocket\r\n" +
		"Connection: Upgrade\r\n" +
		"Sec-WebSocket-Accept: " + accept + "\r\n"
	if selectDesktop {
		resp += "Sec-WebSocket-Protocol: " + remoteProtocol + "\r\n"
	}
	resp += "\r\n"
	if _, err := rw.WriteString(resp); err != nil {
		_ = conn.Close()
		return nil, err
	}
	if err := rw.Flush(); err != nil {
		_ = conn.Close()
		return nil, err
	}
	_ = conn.SetDeadline(time.Time{})
	return &ServerWSConn{conn: conn, br: rw.Reader}, nil
}

func (c *ServerWSConn) WriteFrame(opcode byte, payload []byte) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.closed.Load() {
		return errors.New("websocket closed")
	}
	var hdr [10]byte
	hdr[0] = 0x80 | (opcode & 0x0F)
	n := len(payload)
	idx := 2
	switch {
	case n < 126:
		hdr[1] = byte(n)
	case n <= 0xFFFF:
		hdr[1] = 126
		binary.BigEndian.PutUint16(hdr[2:4], uint16(n))
		idx = 4
	default:
		hdr[1] = 127
		binary.BigEndian.PutUint64(hdr[2:10], uint64(n))
		idx = 10
	}
	_ = c.conn.SetWriteDeadline(time.Now().Add(15 * time.Second))
	if _, err := c.conn.Write(hdr[:idx]); err != nil {
		return err
	}
	if n > 0 {
		if _, err := c.conn.Write(payload); err != nil {
			return err
		}
	}
	_ = c.conn.SetWriteDeadline(time.Time{})
	return nil
}

func (c *ServerWSConn) WriteJSON(v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return c.WriteFrame(srvWSOpText, b)
}

func (c *ServerWSConn) WriteBinary(b []byte) error {
	return c.WriteFrame(srvWSOpBinary, b)
}

func (c *ServerWSConn) CloseWithReason(code uint16, reason string) error {
	if len(reason) > 100 {
		reason = reason[:100]
		for !utf8.ValidString(reason) {
			reason = reason[:len(reason)-1]
		}
	}
	pay := make([]byte, 2+len(reason))
	binary.BigEndian.PutUint16(pay[0:2], code)
	copy(pay[2:], reason)
	_ = c.WriteFrame(srvWSOpClose, pay)
	return c.Close()
}

func (c *ServerWSConn) Close() error {
	// Closing the socket must also unblock an in-progress write to a slow browser.
	if c.closed.Swap(true) {
		return nil
	}
	return c.conn.Close()
}

// Browser messages contain small input events. Apply the limit across all fragments.
const maxInputMessage = 64 << 10

func (c *ServerWSConn) ReadMessage(timeout time.Duration) (byte, []byte, error) {
	var msgOp byte
	var acc []byte
	for {
		deadline := time.Time{}
		if timeout > 0 {
			deadline = time.Now().Add(timeout)
		}
		_ = c.conn.SetReadDeadline(deadline)
		var hdr [2]byte
		if _, err := io.ReadFull(c.br, hdr[:]); err != nil {
			return 0, nil, err
		}
		fin, op := hdr[0]&0x80 != 0, hdr[0]&0x0f
		if hdr[0]&0x70 != 0 || hdr[1]&0x80 == 0 {
			return 0, nil, errors.New("invalid client frame flags or mask")
		}
		n := uint64(hdr[1] & 127)
		switch op {
		case srvWSOpPing, srvWSOpPong, srvWSOpClose:
			if !fin || n > 125 {
				return 0, nil, errors.New("invalid control frame")
			}
		case srvWSOpCont:
			if msgOp == 0 {
				return 0, nil, errors.New("unexpected continuation")
			}
		case srvWSOpBinary, srvWSOpText:
			if msgOp != 0 {
				return 0, nil, errors.New("interleaved data messages")
			}
			msgOp = op
		default:
			return 0, nil, errors.New("unknown websocket opcode")
		}
		switch n {
		case 126:
			var ext [2]byte
			if _, err := io.ReadFull(c.br, ext[:]); err != nil {
				return 0, nil, err
			}
			n = uint64(binary.BigEndian.Uint16(ext[:]))
			if n < 126 {
				return 0, nil, errors.New("non-minimal frame length")
			}
		case 127:
			var ext [8]byte
			if _, err := io.ReadFull(c.br, ext[:]); err != nil {
				return 0, nil, err
			}
			n = binary.BigEndian.Uint64(ext[:])
			if n <= 65535 {
				return 0, nil, errors.New("non-minimal frame length")
			}
		}
		if op < 8 && n > uint64(maxInputMessage-len(acc)) {
			return 0, nil, errors.New("client websocket message too large")
		}
		var mask [4]byte
		if _, err := io.ReadFull(c.br, mask[:]); err != nil {
			return 0, nil, err
		}
		pay := make([]byte, n)
		if _, err := io.ReadFull(c.br, pay); err != nil {
			return 0, nil, err
		}
		for i := range pay {
			pay[i] ^= mask[i%4]
		}
		switch op {
		case srvWSOpPing:
			if err := c.WriteFrame(srvWSOpPong, pay); err != nil {
				return 0, nil, err
			}
			continue
		case srvWSOpPong:
			continue
		case srvWSOpClose:
			if len(pay) == 1 || (len(pay) > 2 && !utf8.Valid(pay[2:])) {
				return 0, nil, errors.New("invalid websocket close payload")
			}
			_ = c.WriteFrame(srvWSOpClose, pay)
			return op, pay, io.EOF
		}
		acc = append(acc, pay...)
		if fin {
			if msgOp == srvWSOpText && !utf8.Valid(acc) {
				return 0, nil, errors.New("invalid text encoding")
			}
			return msgOp, acc, nil
		}
	}
}
