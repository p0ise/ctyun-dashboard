package ydpc

import (
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync"
	"time"
)

// MqttClient is a zero-dependency MQTT 3.1.1 over TLS keepalive client.
type MqttClient struct {
	mu           sync.Mutex
	host         string
	port         int
	clientID     string
	username     string
	password     string
	keepAliveSec int

	conn         net.Conn
	connected    bool
	lastPongTime time.Time
	stopCh       chan struct{}
}

func NewMqttClient(host string, port int, clientID, username, password string, keepAliveSec int) *MqttClient {
	if host == "" {
		host = "alive.soho.komect.com"
	}
	if port <= 0 || port == 443 {
		port = 8883
	}
	if clientID == "" {
		clientID = "client_" + randomHexBytes(8)
	}
	if keepAliveSec <= 0 {
		keepAliveSec = 60
	}
	return &MqttClient{
		host:         host,
		port:         port,
		clientID:     clientID,
		username:     username,
		password:     password,
		keepAliveSec: keepAliveSec,
	}
}

func (m *MqttClient) IsConnected() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.connected
}

func encodeMqttString(s string) []byte {
	b := make([]byte, 2+len(s))
	binary.BigEndian.PutUint16(b[0:2], uint16(len(s)))
	copy(b[2:], s)
	return b
}

func encodeMqttVarint(n int) []byte {
	var out []byte
	for {
		b := byte(n % 128)
		n /= 128
		if n > 0 {
			b |= 0x80
		}
		out = append(out, b)
		if n == 0 {
			break
		}
	}
	return out
}

func (m *MqttClient) Connect(timeout time.Duration) error {
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	// Prefer IPv4 DNS resolution to avoid broken IPv6 in containers
	dialHost := m.host
	if ips, err := net.LookupIP(m.host); err == nil {
		for _, ip := range ips {
			if ip4 := ip.To4(); ip4 != nil {
				dialHost = ip4.String()
				break
			}
		}
	}
	raw, err := net.DialTimeout("tcp", net.JoinHostPort(dialHost, strconv.Itoa(m.port)), timeout)
	if err != nil {
		return err
	}
	tc := tls.Client(raw, &tls.Config{
		ServerName:         m.host,
		InsecureSkipVerify: true,
	})
	_ = tc.SetDeadline(time.Now().Add(timeout))
	if err := tc.Handshake(); err != nil {
		_ = raw.Close()
		return err
	}

	// Build MQTT 3.1.1 CONNECT packet
	var varHdr []byte
	varHdr = append(varHdr, 0x00, 0x04, 'M', 'Q', 'T', 'T', 0x04, 0xC2)
	var ka [2]byte
	binary.BigEndian.PutUint16(ka[:], uint16(m.keepAliveSec))
	varHdr = append(varHdr, ka[:]...)

	var pay []byte
	pay = append(pay, encodeMqttString(m.clientID)...)
	pay = append(pay, encodeMqttString(m.username)...)
	pay = append(pay, encodeMqttString(m.password)...)

	body := append(varHdr, pay...)
	pkt := append([]byte{0x10}, encodeMqttVarint(len(body))...)
	pkt = append(pkt, body...)

	if _, err := tc.Write(pkt); err != nil {
		_ = tc.Close()
		return err
	}
	var connack [4]byte
	if _, err := io.ReadFull(tc, connack[:]); err != nil {
		_ = tc.Close()
		return err
	}
	if connack[0] != 0x20 || connack[3] != 0 {
		_ = tc.Close()
		return fmt.Errorf("MQTT CONNACK rejected: code=%d", connack[3])
	}
	_ = tc.SetDeadline(time.Time{})

	stopCh := make(chan struct{})
	m.mu.Lock()
	m.conn = tc
	m.connected = true
	m.lastPongTime = time.Now()
	m.stopCh = stopCh
	m.mu.Unlock()

	pingInterval := time.Duration(m.keepAliveSec*3/4) * time.Second
	if pingInterval < 10*time.Second {
		pingInterval = 10 * time.Second
	}

	// Ping loop
	go func() {
		t := time.NewTicker(pingInterval)
		defer t.Stop()
		for {
			select {
			case <-stopCh:
				return
			case <-t.C:
				m.mu.Lock()
				c := m.conn
				m.mu.Unlock()
				if c == nil {
					return
				}
				if _, err := c.Write([]byte{0xC0, 0x00}); err != nil {
					m.markDisconnected()
					return
				}
			}
		}
	}()

	// Read loop
	go func() {
		buf := make([]byte, 512)
		for {
			n, err := tc.Read(buf)
			if n >= 2 && buf[0] == 0xD0 {
				m.mu.Lock()
				m.lastPongTime = time.Now()
				m.mu.Unlock()
			}
			if err != nil {
				m.markDisconnected()
				return
			}
		}
	}()
	return nil
}

func (m *MqttClient) markDisconnected() {
	m.mu.Lock()
	if !m.connected {
		m.mu.Unlock()
		return
	}
	m.connected = false
	if m.stopCh != nil {
		close(m.stopCh)
		m.stopCh = nil
	}
	if m.conn != nil {
		_ = m.conn.Close()
		m.conn = nil
	}
	m.mu.Unlock()
}

func (m *MqttClient) Disconnect() {
	m.mu.Lock()
	c := m.conn
	m.mu.Unlock()
	if c != nil {
		_, _ = c.Write([]byte{0xE0, 0x00})
	}
	m.markDisconnected()
}

var ErrMqttDisabled = errors.New("mqtt keepalive disabled")
