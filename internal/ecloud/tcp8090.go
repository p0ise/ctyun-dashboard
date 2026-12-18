package ecloud

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	TCPHeaderSize       = 14
	TCPProtoVersionByte = 1
	TCPProtoFlagByte    = 1

	TCPCmdHeartbeat    = 1
	TCPCmdHeartbeatAck = 2
	TCPCmdAuth         = 3
	TCPCmdAuthAck      = 4
	TCPCmdDisconnect   = 13
)

func TCPHeartbeatEnabled() bool {
	return envTruthy("ECLOUD_TCP_HEARTBEAT", true)
}

func SocketAddress() string {
	if v := strings.TrimSpace(os.Getenv("ECLOUD_SOCKET_ADDRESS")); v != "" {
		return v
	}
	return DefaultSocketAddress
}

func SocketPort() int {
	if v := strings.TrimSpace(os.Getenv("ECLOUD_SOCKET_PORT")); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			return n
		}
	}
	return DefaultSocketPort
}

// EncodeTCPFrame packs 14B BE header + RSA-1024 Base64 JSON payload.
func EncodeTCPFrame(cmd uint32, payload map[string]any) ([]byte, error) {
	plain, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	encB64, err := RSAEncrypt(string(plain))
	if err != nil {
		return nil, err
	}
	out := make([]byte, TCPHeaderSize+len(encB64))
	binary.BigEndian.PutUint32(out[0:4], TCPMagic)
	out[4] = TCPProtoVersionByte
	out[5] = TCPProtoFlagByte
	binary.BigEndian.PutUint32(out[6:10], cmd)
	binary.BigEndian.PutUint32(out[10:14], uint32(len(encB64)))
	copy(out[14:], []byte(encB64))
	return out, nil
}

type TCPFrame struct {
	Command uint32
	Payload any
}

// DecodeTCPFrames parses all complete frames from buf, returning frames and remaining bytes.
func DecodeTCPFrames(buf []byte) ([]TCPFrame, []byte) {
	var frames []TCPFrame
	var magicBytes [4]byte
	binary.BigEndian.PutUint32(magicBytes[:], TCPMagic)

	for len(buf) >= TCPHeaderSize {
		magic := binary.BigEndian.Uint32(buf[0:4])
		if magic != TCPMagic {
			idx := bytes.Index(buf[1:], magicBytes[:])
			if idx < 0 {
				if len(buf) > 3 {
					return frames, buf[len(buf)-3:]
				}
				return frames, buf
			}
			buf = buf[1+idx:]
			continue
		}
		cmd := binary.BigEndian.Uint32(buf[6:10])
		length := binary.BigEndian.Uint32(buf[10:14])
		if length > 1<<20 {
			idx := bytes.Index(buf[4:], magicBytes[:])
			if idx < 0 {
				return frames, nil
			}
			buf = buf[4+idx:]
			continue
		}
		total := TCPHeaderSize + int(length)
		if len(buf) < total {
			break
		}
		rawBody := string(buf[TCPHeaderSize:total])
		buf = buf[total:]

		plain, err := RSADecrypt(rawBody)
		if err != nil {
			continue
		}
		var parsed any
		if err := json.Unmarshal([]byte(plain), &parsed); err != nil {
			parsed = plain
		}
		frames = append(frames, TCPFrame{Command: cmd, Payload: parsed})
	}
	return frames, buf
}

type TCPHeartbeatResult struct {
	OK            bool     `json:"ok"`
	Connected     bool     `json:"connected"`
	Authenticated bool     `json:"authenticated"`
	CommandAck    uint32   `json:"commandAck,omitempty"`
	Error         string   `json:"error,omitempty"`
	PushedCmds    []uint32 `json:"pushedCommands,omitempty"`
}

// TCPHeartbeat implements the v3.8.5 TCP 8090 control-plane heartbeat client.
type TCPHeartbeat struct {
	mu              sync.Mutex
	ticket          string
	deviceUID       string
	host            string
	port            int
	connectTimeout  time.Duration
	readTimeout     time.Duration
	conn            net.Conn
	rxBuf           []byte
	serverConnected bool
	lastAckAt       time.Time
	lastError       string
}

func NewTCPHeartbeat(ticket, deviceUID, host string, port int) *TCPHeartbeat {
	if host == "" {
		host = SocketAddress()
	}
	if port <= 0 {
		port = SocketPort()
	}
	return &TCPHeartbeat{
		ticket:         strings.TrimSpace(ticket),
		deviceUID:      strings.TrimSpace(deviceUID),
		host:           host,
		port:           port,
		connectTimeout: 8 * time.Second,
		readTimeout:    3 * time.Second,
	}
}

func (t *TCPHeartbeat) UpdateCredentials(ticket, deviceUID string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	changed := false
	if s := strings.TrimSpace(ticket); s != "" && s != t.ticket {
		t.ticket = s
		changed = true
	}
	if s := strings.TrimSpace(deviceUID); s != "" && s != t.deviceUID {
		t.deviceUID = s
		changed = true
	}
	if changed {
		t.serverConnected = false
	}
}

func (t *TCPHeartbeat) closeLocked() {
	if t.conn != nil {
		_ = t.conn.Close()
		t.conn = nil
	}
	t.rxBuf = nil
	t.serverConnected = false
}

func (t *TCPHeartbeat) sendLocked(cmd uint32, payload map[string]any) error {
	if t.conn == nil {
		return errors.New("TCP 8090 socket not connected")
	}
	frame, err := EncodeTCPFrame(cmd, payload)
	if err != nil {
		return err
	}
	_ = t.conn.SetWriteDeadline(time.Now().Add(t.readTimeout))
	_, err = t.conn.Write(frame)
	return err
}

func (t *TCPHeartbeat) readFramesLocked() ([]TCPFrame, error) {
	if t.conn == nil {
		return nil, nil
	}
	_ = t.conn.SetReadDeadline(time.Now().Add(t.readTimeout))
	tmp := make([]byte, 65536)
	n, err := t.conn.Read(tmp)
	if n > 0 {
		t.rxBuf = append(t.rxBuf, tmp[:n]...)
		frames, rem := DecodeTCPFrames(t.rxBuf)
		t.rxBuf = rem
		return frames, nil
	}
	if err != nil {
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			return nil, nil
		}
		return nil, err
	}
	return nil, errors.New("TCP 8090 EOF")
}

func (t *TCPHeartbeat) handleFramesLocked(frames []TCPFrame) (uint32, []uint32) {
	var ack uint32
	var pushed []uint32
	for _, fr := range frames {
		switch fr.Command {
		case TCPCmdAuthAck:
			ok := true
			if m, isMap := fr.Payload.(map[string]any); isMap {
				if v, exists := m["success"]; exists {
					ok, _ = v.(bool)
				}
			}
			t.serverConnected = ok
			t.lastAckAt = time.Now()
			ack = fr.Command
		case TCPCmdHeartbeatAck:
			t.lastAckAt = time.Now()
			ack = fr.Command
			if !t.serverConnected && t.ticket != "" {
				_ = t.sendLocked(TCPCmdAuth, map[string]any{
					"command":  "3",
					"ticket":   t.ticket,
					"deviceId": t.deviceUID,
				})
			}
		default:
			pushed = append(pushed, fr.Command)
		}
	}
	return ack, pushed
}

// PulseOnce connects, sends cmd=3 auth, cmd=1 heartbeat, then cmd=13 disconnect and closes immediately.
func (t *TCPHeartbeat) PulseOnce() TCPHeartbeatResult {
	return t.ProbeOnce(true)
}

func (t *TCPHeartbeat) ProbeOnce(disconnectAfter bool) TCPHeartbeatResult {
	t.mu.Lock()
	defer t.mu.Unlock()

	if t.ticket == "" {
		t.lastError = "missing_access_ticket"
		return TCPHeartbeatResult{Error: t.lastError}
	}

	var pushed []uint32
	var ack uint32

	runStep := func() error {
		if t.conn == nil {
			conn, err := net.DialTimeout("tcp", net.JoinHostPort(t.host, strconv.Itoa(t.port)), t.connectTimeout)
			if err != nil {
				return err
			}
			t.conn = conn
			t.rxBuf = nil
			t.serverConnected = false
		}
		if !t.serverConnected {
			if err := t.sendLocked(TCPCmdAuth, map[string]any{
				"command":  "3",
				"ticket":   t.ticket,
				"deviceId": t.deviceUID,
			}); err != nil {
				return err
			}
			if frames, err := t.readFramesLocked(); err == nil {
				a, p := t.handleFramesLocked(frames)
				if a != 0 {
					ack = a
				}
				pushed = append(pushed, p...)
			}
		}
		if err := t.sendLocked(TCPCmdHeartbeat, map[string]any{
			"command":   "1",
			"timeStamp": time.Now().UnixMilli(),
		}); err != nil {
			return err
		}
		frames, err := t.readFramesLocked()
		if err != nil {
			return err
		}
		a, p := t.handleFramesLocked(frames)
		if a != 0 {
			ack = a
		}
		pushed = append(pushed, p...)
		return nil
	}

	err := runStep()
	if err != nil {
		// One reconnect retry if connection was stale
		t.closeLocked()
		err = runStep()
	}
	if err != nil {
		t.lastError = err.Error()
		t.closeLocked()
		return TCPHeartbeatResult{Error: t.lastError}
	}

	connected := t.conn != nil
	auth := t.serverConnected
	ok := connected && (auth || ack == TCPCmdHeartbeatAck || ack == TCPCmdAuthAck)

	if disconnectAfter {
		if t.conn != nil && t.ticket != "" {
			_ = t.sendLocked(TCPCmdDisconnect, map[string]any{
				"command":  "13",
				"ticket":   t.ticket,
				"deviceId": t.deviceUID,
			})
		}
		t.closeLocked()
	}

	t.lastError = ""
	return TCPHeartbeatResult{
		OK:            ok,
		Connected:     connected,
		Authenticated: auth,
		CommandAck:    ack,
		PushedCmds:    pushed,
	}
}

func (t *TCPHeartbeat) Disconnect() {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.conn != nil && t.ticket != "" {
		_ = t.sendLocked(TCPCmdDisconnect, map[string]any{
			"command":  "13",
			"ticket":   t.ticket,
			"deviceId": t.deviceUID,
		})
	}
	t.closeLocked()
}

func MaskMobile(m string) string {
	s := strings.TrimSpace(m)
	if len(s) < 7 {
		return "***"
	}
	return fmt.Sprintf("%s****%s", s[:3], s[len(s)-4:])
}
