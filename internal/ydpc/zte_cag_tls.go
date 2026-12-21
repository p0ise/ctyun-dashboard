package ydpc

import (
	"ctyun-dashboard/internal/config"

	"bytes"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

type zteDesktop struct {
	GUID                              string
	Display, Input, Client, guidBytes []byte
}

// ZTE inserts five reserved bytes between the mini header and its body.
// The wire size field counts only the body.
func zteControl(kind uint16, body []byte) []byte {
	b := make([]byte, 11+len(body))
	binary.LittleEndian.PutUint16(b, kind)
	binary.LittleEndian.PutUint32(b[2:], uint32(len(body)))
	copy(b[11:], body)
	return b
}

func readZTEDesktop() (*zteDesktop, error) {
	g, err := terminalID(true)
	if err != nil {
		return nil, err
	}
	b, err := hex.DecodeString(strings.ReplaceAll(g, "-", ""))
	if err != nil {
		return nil, err
	}
	display := make([]byte, 19)
	display[0] = 1
	binary.LittleEndian.PutUint64(display[1:], 0x1400000)
	display[9] = 1
	binary.LittleEndian.PutUint64(display[10:], 0x5ffc00)
	display[18] = 3
	client := make([]byte, 8)
	binary.LittleEndian.PutUint32(client, 1)
	binary.LittleEndian.PutUint32(client[4:], 1)
	cfg := zteDesktop{GUID: g, Display: zteControl(101, display), Input: zteControl(103, []byte{2, 0}), Client: zteControl(114, client)}
	// Windows GUID writes the first three components in little-endian order.
	binary.LittleEndian.PutUint32(b, binary.BigEndian.Uint32(b))
	binary.LittleEndian.PutUint16(b[4:], binary.BigEndian.Uint16(b[4:]))
	binary.LittleEndian.PutUint16(b[6:], binary.BigEndian.Uint16(b[6:]))
	cfg.guidBytes = b
	return &cfg, nil
}

var (
	rawZeroTicket128 = make([]byte, 128)
	attachMsg68      = []byte{0x68, 0x00, 0x00, 0x00, 0x00, 0x00}
)

// BuildCagAuthHeadLong builds the 178B long ZTEC pre-auth head for IPv4 TLS data plane.
func BuildCagAuthHeadLong() []byte {
	b := make([]byte, 178)
	copy(b[0:4], "ZTEC")
	binary.LittleEndian.PutUint16(b[4:6], 0x00ac)
	binary.LittleEndian.PutUint32(b[6:10], 101)
	_, _ = rand.Read(b[10:14])
	copy(b[14:18], []byte{0xdc, 0x00, 0x00, 0x00})
	_, _ = rand.Read(b[18:38])
	copy(b[38:42], []byte{0x07, 0x00, 0x0b, 0x0b})
	copy(b[54:86], []byte(randomHexBytes(16)))
	copy(b[118:134], []byte(randomHexBytes(8)))
	return b
}

func dialCagTCPTLS(outerHost string, outerPort int, innerHost string, proxySport int, vmID string, timeout time.Duration) (*tls.Conn, uint32, error) {
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	cfg, err := config.GatewayTLS(outerHost)
	if err != nil {
		return nil, 0, err
	}
	rawConn, err := net.DialTimeout("tcp", net.JoinHostPort(outerHost, strconv.Itoa(outerPort)), timeout)
	if err != nil {
		return nil, 0, err
	}
	_ = rawConn.SetDeadline(time.Now().Add(timeout))
	if _, err := rawConn.Write(BuildCagAuthHeadLong()); err != nil {
		_ = rawConn.Close()
		return nil, 0, err
	}
	ack50 := make([]byte, 50)
	if _, err := io.ReadFull(rawConn, ack50); err != nil {
		_ = rawConn.Close()
		return nil, 0, fmt.Errorf("ztec50 ack failed: %w", err)
	}
	if !bytes.Equal(ack50[0:4], []byte("ZTEC")) {
		_ = rawConn.Close()
		return nil, 0, errors.New("ztec50 bad magic")
	}
	conv := binary.LittleEndian.Uint32(ack50[14:18])

	blob, err := BuildCagAuthBlob(innerHost, uint32(proxySport), vmID, false)
	if err != nil {
		_ = rawConn.Close()
		return nil, 0, err
	}
	if _, err := rawConn.Write(blob); err != nil {
		_ = rawConn.Close()
		return nil, 0, err
	}
	ack36 := make([]byte, 36)
	if _, err := io.ReadFull(rawConn, ack36); err != nil {
		_ = rawConn.Close()
		return nil, 0, fmt.Errorf("ztec36 ack failed: %w", err)
	}
	if ack36[4] != 0x01 {
		_ = rawConn.Close()
		return nil, 0, fmt.Errorf("ztec36 auth rejected (0x%02x)", ack36[4])
	}
	_ = rawConn.SetDeadline(time.Time{})

	tc := tls.Client(rawConn, cfg)
	_ = tc.SetDeadline(time.Now().Add(timeout))
	if err := tc.Handshake(); err != nil {
		_ = rawConn.Close()
		return nil, 0, err
	}
	_ = tc.SetDeadline(time.Time{})
	return tc, conv, nil
}

// ---------- CagMux Framing Layer ----------

type cagMuxLink struct {
	id         byte
	mux        *cagMux
	linkUUID   [16]byte
	traceID    string
	redqSpanID string
	mu         sync.Mutex
	buf        []byte
	notify     chan struct{}
	closed     bool
}

func (l *cagMuxLink) push(data []byte) {
	l.mu.Lock()
	l.buf = append(l.buf, data...)
	l.mu.Unlock()
	select {
	case l.notify <- struct{}{}:
	default:
	}
}

func (l *cagMuxLink) readExact(n int, timeout time.Duration) ([]byte, error) {
	return l.readBuffered(n, time.Now().Add(timeout), true)
}

// A link has a single consumer. Peek headers without committing a partial
// message when a keepalive tick expires before the body arrives.
func (l *cagMuxLink) readBuffered(n int, deadline time.Time, consume bool) ([]byte, error) {
	for {
		l.mu.Lock()
		if len(l.buf) >= n {
			out := make([]byte, n)
			copy(out, l.buf[:n])
			if consume {
				l.buf = l.buf[n:]
			}
			l.mu.Unlock()
			return out, nil
		}
		closed := l.closed
		l.mu.Unlock()
		if closed {
			return nil, io.EOF
		}
		rem := time.Until(deadline)
		if rem <= 0 {
			return nil, os.ErrDeadlineExceeded
		}
		select {
		case <-l.notify:
		case <-time.After(rem):
		}
	}
}

func (l *cagMuxLink) takeBufferedN(max int) []byte {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.buf) == 0 {
		return nil
	}
	n := len(l.buf)
	if n > max {
		n = max
	}
	out := make([]byte, n)
	copy(out, l.buf[:n])
	l.buf = l.buf[n:]
	return out
}

func (l *cagMuxLink) discardBuffer() {
	l.mu.Lock()
	l.buf = nil
	l.mu.Unlock()
}

func (l *cagMuxLink) writeData(payload []byte) error {
	return l.mux.writeFrame(0x0A, l.id, payload)
}

type cagMux struct {
	conn    net.Conn
	writeMu sync.Mutex
	mu      sync.Mutex
	nextID  byte
	links   map[byte]*cagMuxLink
	closed  bool
}

func newCagMux(conn net.Conn) *cagMux {
	m := &cagMux{
		conn:  conn,
		links: make(map[byte]*cagMuxLink),
	}
	go m.readLoop()
	return m
}

func (m *cagMux) readLoop() {
	var hdr [4]byte
	for {
		if _, err := io.ReadFull(m.conn, hdr[:]); err != nil {
			m.closeAll()
			return
		}
		cmd := hdr[0]
		lid := hdr[1]
		plen := int(binary.LittleEndian.Uint16(hdr[2:4]))
		pay := make([]byte, plen)
		if plen > 0 {
			if _, err := io.ReadFull(m.conn, pay); err != nil {
				m.closeAll()
				return
			}
		}
		if cmd == 0x0A || (cmd&0x0F) == 0x0A {
			m.mu.Lock()
			lnk := m.links[lid]
			m.mu.Unlock()
			if lnk != nil {
				lnk.push(pay)
			}
		}
	}
}

func (m *cagMux) closeAll() {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return
	}
	m.closed = true
	for _, l := range m.links {
		l.mu.Lock()
		l.closed = true
		l.mu.Unlock()
		select {
		case l.notify <- struct{}{}:
		default:
		}
	}
	m.mu.Unlock()
	_ = m.conn.Close()
}

func (m *cagMux) writeFrame(cmd, linkID byte, payload []byte) error {
	m.writeMu.Lock()
	defer m.writeMu.Unlock()
	if len(payload) == 0 {
		hdr := []byte{cmd, linkID, 0, 0}
		_, err := m.conn.Write(hdr)
		return err
	}
	for off := 0; off < len(payload); off += 0xFFFF {
		end := off + 0xFFFF
		if end > len(payload) {
			end = len(payload)
		}
		chunk := payload[off:end]
		frame := make([]byte, 4+len(chunk))
		frame[0] = cmd
		frame[1] = linkID
		binary.LittleEndian.PutUint16(frame[2:4], uint16(len(chunk)))
		copy(frame[4:], chunk)
		if _, err := m.conn.Write(frame); err != nil {
			return err
		}
	}
	return nil
}

func (m *cagMux) openLink(innerHost string, innerPort int, traceID, spanID string) (*cagMuxLink, error) {
	ip4 := net.ParseIP(strings.TrimSpace(innerHost)).To4()
	if ip4 == nil {
		return nil, errors.New("cagmux requires IPv4 innerHost")
	}
	if traceID == "" {
		traceID = randomHexBytes(16)
	}
	if spanID == "" {
		spanID = randomHexBytes(8)
	}
	m.mu.Lock()
	m.nextID++
	lid := m.nextID
	var luuid [16]byte
	_, _ = rand.Read(luuid[:])
	luuid[6] = (luuid[6] & 0x0f) | 0x40
	luuid[8] = (luuid[8] & 0x3f) | 0x80
	lnk := &cagMuxLink{
		id:         lid,
		mux:        m,
		linkUUID:   luuid,
		traceID:    traceID,
		redqSpanID: randomHexBytes(8),
		notify:     make(chan struct{}, 16),
	}
	m.links[lid] = lnk
	m.mu.Unlock()

	pay := make([]byte, 154)
	binary.LittleEndian.PutUint16(pay[0:2], uint16(innerPort))
	if lid == 1 {
		pay[2] = 0x01
		pay[0x54] = 0x01
	} else {
		pay[2] = 0x02
		pay[0x54] = 0x00
	}
	pay[4], pay[5], pay[6], pay[7] = ip4[3], ip4[2], ip4[1], ip4[0]
	pay[0x53] = 0x05
	copy(pay[0x68:0x89], []byte(traceID))
	copy(pay[0x89:0x9A], []byte(spanID))
	if err := m.writeFrame(0x1A, lid, pay); err != nil {
		return nil, err
	}
	return lnk, nil
}

// ---------- Raw SPICE Protocol ----------

type rawSpiceState struct {
	lastSerial uint32
	lastSuffix []byte
	serialSeq  uint32
}

func newRawSpiceState() *rawSpiceState {
	return &rawSpiceState{serialSeq: 4}
}

func (s *rawSpiceState) nextSerial() uint32 {
	v := s.serialSeq
	s.serialSeq++
	return v
}

func rawMessageWithPrefix(serial uint32, msg []byte) []byte {
	out := make([]byte, 8+len(msg))
	binary.LittleEndian.PutUint32(out[0:4], serial)
	copy(out[8:], msg)
	return out
}

func (s *rawSpiceState) writeMessage(lnk *cagMuxLink, serial uint32, msg []byte) error {
	pkt := rawMessageWithPrefix(serial, msg)
	if len(s.lastSuffix) > 0 {
		pkt = append(pkt, s.lastSuffix...)
	}
	return lnk.writeData(pkt)
}

func (s *rawSpiceState) readMessage(lnk *cagMuxLink, timeout time.Duration) (uint16, []byte, error) {
	deadline := time.Now().Add(timeout)
	hdr, err := lnk.readBuffered(6, deadline, false)
	if err != nil {
		return 0, nil, err
	}
	offset := 0
	if binary.LittleEndian.Uint32(hdr[2:]) == 0 {
		offset = 8
		hdr, err = lnk.readBuffered(offset+6, deadline, false)
		if err != nil {
			return 0, nil, err
		}
	}
	typ := binary.LittleEndian.Uint16(hdr[offset:])
	size := binary.LittleEndian.Uint32(hdr[offset+2:])
	if size > 1<<20 {
		return 0, nil, fmt.Errorf("raw spice msg too large: %d", size)
	}
	wire, err := lnk.readBuffered(offset+6+int(size), deadline, true)
	if err != nil {
		return 0, nil, err
	}
	if offset != 0 {
		s.lastSerial = binary.LittleEndian.Uint32(wire)
		s.lastSuffix = lnk.takeBufferedN(5)
	}
	return typ, wire[offset+6:], nil
}

func (s *rawSpiceState) autoReply(lnk *cagMuxLink, msgType uint16, pay []byte) error {
	switch msgType {
	case 0x04: // PING -> PONG 0x03
		msg := make([]byte, 6+len(pay))
		binary.LittleEndian.PutUint16(msg[0:2], 0x03)
		binary.LittleEndian.PutUint32(msg[2:6], uint32(len(pay)))
		copy(msg[6:], pay)
		return s.writeMessage(lnk, s.lastSerial, msg)
	case 0x03: // SET_ACK -> ACK_SYNC 0x01
		var gen uint32
		if len(pay) >= 4 {
			gen = binary.LittleEndian.Uint32(pay[0:4])
		}
		msg := make([]byte, 10)
		binary.LittleEndian.PutUint16(msg[0:2], 0x01)
		binary.LittleEndian.PutUint32(msg[2:6], 4)
		binary.LittleEndian.PutUint32(msg[6:10], gen)
		return s.writeMessage(lnk, s.lastSerial, msg)
	case 0x74: // HEART -> 0x79
		msg := []byte{0x79, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00}
		return s.writeMessage(lnk, s.nextSerial(), msg)
	}
	return nil
}

func (desktop *zteDesktop) buildRawMainREDQ(key, vmID string, linkUUID [16]byte, traceID, spanID string) []byte {
	b := make([]byte, 729)
	copy(b[0:4], "REDQ")
	binary.LittleEndian.PutUint32(b[4:8], 2)
	binary.LittleEndian.PutUint32(b[8:12], 2)
	binary.LittleEndian.PutUint32(b[12:16], 713)
	b[20] = 1
	binary.LittleEndian.PutUint32(b[22:26], 1)
	binary.LittleEndian.PutUint32(b[26:30], 1)
	binary.LittleEndian.PutUint32(b[30:34], 705)
	binary.LittleEndian.PutUint32(b[42:46], 0x1400)
	binary.LittleEndian.PutUint32(b[46:50], 0x10000)
	copy(b[50:95], []byte(key+vmID))
	copy(b[95:111], linkUUID[:])
	copy(b[127:143], desktop.guidBytes)
	copy(b[159:192], []byte(traceID))
	copy(b[192:209], []byte(spanID))
	binary.LittleEndian.PutUint32(b[717:721], 0x800)
	binary.LittleEndian.PutUint32(b[721:725], 0x232900)
	return b
}

func buildRawChannelREDQ(sessionID uint32, chType, chID byte, key, vmID string, linkUUID [16]byte, traceID, spanID string) []byte {
	length := 725
	sizeVal := uint32(709)
	capCount := uint32(0)
	caps := []uint32{0x800}
	switch chType {
	case 2:
		length, sizeVal, capCount, caps = 733, 717, 2, []uint32{0xa00, 0xffc30dec, 0x48}
	case 5:
		length, sizeVal, capCount, caps = 729, 713, 1, []uint32{0x800, 0x0e}
	case 6:
		length, sizeVal, capCount, caps = 729, 713, 1, []uint32{0x800, 0x07}
	}
	b := make([]byte, length)
	copy(b[0:4], "REDQ")
	binary.LittleEndian.PutUint32(b[4:8], 2)
	binary.LittleEndian.PutUint32(b[8:12], 2)
	binary.LittleEndian.PutUint32(b[12:16], sizeVal)
	binary.LittleEndian.PutUint32(b[16:20], sessionID)
	b[20] = chType
	b[21] = chID
	binary.LittleEndian.PutUint32(b[22:26], 1)
	binary.LittleEndian.PutUint32(b[26:30], capCount)
	binary.LittleEndian.PutUint32(b[30:34], 705)
	binary.LittleEndian.PutUint32(b[42:46], 0x1400)
	binary.LittleEndian.PutUint32(b[46:50], 0x10000)
	copy(b[50:95], []byte(key+vmID))
	copy(b[95:111], linkUUID[:])
	copy(b[159:192], []byte(traceID))
	copy(b[192:209], []byte(spanID))
	off := length - len(caps)*4
	for i, c := range caps {
		binary.LittleEndian.PutUint32(b[off+i*4:off+(i+1)*4], c)
	}
	return b
}

func (desktop *zteDesktop) buildTerminalInfoMessage() []byte {
	b := make([]byte, 68)
	binary.LittleEndian.PutUint16(b[0:2], 0x7c)
	binary.LittleEndian.PutUint32(b[2:6], 57)
	copy(b[11:47], []byte(desktop.GUID))
	return b
}

func readREDQLinkReply(lnk *cagMuxLink, timeout time.Duration) error {
	head, err := lnk.readExact(16, timeout)
	if err != nil {
		return err
	}
	if !bytes.Equal(head[0:4], []byte("REDQ")) {
		return errors.New("expected REDQ LinkReply")
	}
	size := binary.LittleEndian.Uint32(head[12:16])
	if size > 4096 {
		return fmt.Errorf("REDQ LinkReply too large: %d", size)
	}
	body, err := lnk.readExact(int(size), timeout)
	if err != nil {
		return err
	}
	if !bytes.Contains(body, []byte{0x30, 0x81}) {
		return errors.New("REDQ LinkReply missing RSA key marker")
	}
	return nil
}

type TlsSpiceEstablishedInfo struct {
	Conv            uint32
	SpiceSessionID  uint32
	SubLinks        int
	AuthedSubLinks  int
	DisplaySubLinks int
}

type TlsSpiceResult struct {
	Messages   int
	Heartbeats int
	Errors     int
}

type TlsSpiceOptions struct {
	OuterHost     string
	OuterPort     int
	InnerHost     string
	InnerPort     int
	ProxySport    int
	VmID          string
	Key           string
	TraceID       string
	Timeout       time.Duration
	HoldSeconds   int
	OnEstablished func(TlsSpiceEstablishedInfo)
	ShouldStop    func() bool
}

func RunTlsSpiceSession(opts TlsSpiceOptions) (TlsSpiceResult, error) {
	desktop, err := readZTEDesktop()
	if err != nil {
		return TlsSpiceResult{}, err
	}
	tc, conv, err := dialCagTCPTLS(opts.OuterHost, opts.OuterPort, opts.InnerHost, opts.ProxySport, opts.VmID, opts.Timeout)
	if err != nil {
		return TlsSpiceResult{}, err
	}
	mux := newCagMux(tc)
	defer mux.closeAll()

	mainLink, err := mux.openLink(opts.InnerHost, opts.InnerPort, opts.TraceID, "")
	if err != nil {
		return TlsSpiceResult{}, err
	}
	// Main REDQ handshake
	if err := mainLink.writeData(desktop.buildRawMainREDQ(opts.Key, opts.VmID, mainLink.linkUUID, mainLink.traceID, mainLink.redqSpanID)); err != nil {
		return TlsSpiceResult{}, err
	}
	if err := readREDQLinkReply(mainLink, 5*time.Second); err != nil {
		return TlsSpiceResult{}, err
	}
	if err := mainLink.writeData(rawZeroTicket128); err != nil {
		return TlsSpiceResult{}, err
	}
	authRes, err := mainLink.readExact(4, 5*time.Second)
	if err != nil || binary.LittleEndian.Uint32(authRes) != 0 {
		return TlsSpiceResult{}, errors.New("raw spice main auth failed")
	}

	spiceSessionID, err := desktop.initializeMain(mainLink)
	if err != nil {
		return TlsSpiceResult{}, err
	}

	opened, authedSub, displayLinks := desktop.setupSubChannels(mainLink, opts, spiceSessionID)

	if opts.OnEstablished != nil {
		opts.OnEstablished(TlsSpiceEstablishedInfo{
			Conv:            conv,
			SpiceSessionID:  spiceSessionID,
			SubLinks:        opened,
			AuthedSubLinks:  authedSub,
			DisplaySubLinks: len(displayLinks),
		})
	}

	if len(displayLinks) == 0 {
		displayLinks = []*cagMuxLink{mainLink}
	}

	return desktop.hold(mainLink, displayLinks, opts)
}

func (desktop *zteDesktop) setupSubChannels(mainLink *cagMuxLink, opts TlsSpiceOptions, spiceSessionID uint32) (int, int, []*cagMuxLink) {
	mux := mainLink.mux
	// Open all 7 sublinks first so IDs 2..8 are assigned in order
	subLinks := make(map[byte]*cagMuxLink)
	for i := 0; i < 7; i++ {
		lnk, err := mux.openLink(opts.InnerHost, opts.InnerPort, mainLink.traceID, mainLink.redqSpanID)
		if err != nil {
			break
		}
		subLinks[lnk.id] = lnk
	}

	authOrder := [][3]byte{
		{3, 4, 1}, {2, 6, 0}, {4, 5, 0}, {6, 3, 0}, {7, 2, 0}, {8, 4, 0}, {5, 2, 1},
	}
	authedSub := 0
	var displayLinks []*cagMuxLink
	for _, spec := range authOrder {
		lnk := subLinks[spec[0]]
		if lnk == nil {
			continue
		}
		// Transport IDs are per link, REDQ identity belongs to MAIN.
		pkt := buildRawChannelREDQ(spiceSessionID, spec[1], spec[2], opts.Key, opts.VmID, mainLink.linkUUID, mainLink.traceID, mainLink.redqSpanID)
		if err := lnk.writeData(pkt); err != nil {
			continue
		}
		if err := readREDQLinkReply(lnk, 4*time.Second); err != nil {
			continue
		}
		if err := lnk.writeData(rawZeroTicket128); err != nil {
			continue
		}
		res4, err := lnk.readExact(4, 4*time.Second)
		if err != nil || binary.LittleEndian.Uint32(res4) != 0 {
			continue
		}
		authedSub++
		if spec[0] == 5 || spec[0] == 7 {
			_ = lnk.writeData(rawMessageWithPrefix(1, desktop.Display))
			displayLinks = append(displayLinks, lnk)
		} else if spec[0] == 6 {
			_ = lnk.writeData(rawMessageWithPrefix(1, desktop.Input))
		}
	}

	return len(subLinks), authedSub, displayLinks
}

func (desktop *zteDesktop) initializeMain(mainLink *cagMuxLink) (uint32, error) {
	state := newRawSpiceState()
	var spiceSessionID uint32
	for i := 0; i < 15; i++ {
		mt, pay, err := state.readMessage(mainLink, 2*time.Second)
		if err != nil {
			return 0, fmt.Errorf("raw spice MAIN_INIT: %w", err)
		}
		if err := state.autoReply(mainLink, mt, pay); err != nil {
			return 0, err
		}
		if mt == 0x67 && len(pay) >= 10 {
			if idx := bytes.Index(pay, []byte{0x02, 0x00, 0x00, 0x00, 0x01}); idx >= 4 {
				spiceSessionID = binary.LittleEndian.Uint32(pay[idx-4 : idx])
			} else {
				spiceSessionID = binary.LittleEndian.Uint32(pay[3:7])
			}
			mainLink.discardBuffer()
			break
		}
	}
	if spiceSessionID == 0 {
		return 0, errors.New("raw spice MAIN_INIT missing nonzero session ID")
	}

	attached := false
	for i := 0; i < 4; i++ {
		mt, pay, err := state.readMessage(mainLink, 2*time.Second)
		if err != nil {
			if errors.Is(err, os.ErrDeadlineExceeded) {
				break
			}
			return 0, err
		}
		if mt == 0x04 {
			if state.lastSerial != 3 && i != 3 {
				continue
			}
			if err := state.writeMessage(mainLink, state.lastSerial, attachMsg68); err != nil {
				return 0, err
			}
			attached = true
			break
		}
		if err := state.autoReply(mainLink, mt, pay); err != nil {
			return 0, err
		}
	}
	if !attached {
		pkt := append(rawMessageWithPrefix(3, attachMsg68), 0, 0, 0, 0, 0)
		if err := mainLink.writeData(pkt); err != nil {
			return 0, err
		}
	}
	if err := mainLink.writeData(rawMessageWithPrefix(1, desktop.Client)); err != nil {
		return 0, err
	}
	if err := mainLink.writeData(rawMessageWithPrefix(2, desktop.buildTerminalInfoMessage())); err != nil {
		return 0, err
	}

	confirmed := false
	for i := 0; i < 5; i++ {
		mt, pay, err := state.readMessage(mainLink, time.Second)
		if err != nil {
			if errors.Is(err, os.ErrDeadlineExceeded) {
				break
			}
			return 0, err
		}
		if mt != 0x04 {
			if err := state.autoReply(mainLink, mt, pay); err != nil {
				return 0, err
			}
		}
		if mt == 0x68 || mt == 0x73 {
			confirmed = true
		}
		if mt == 0x73 {
			break
		}
	}

	if !confirmed {
		return 0, errors.New("raw spice missing CHANNELS_LIST/info")
	}
	return spiceSessionID, nil
}

func (desktop *zteDesktop) hold(mainLink *cagMuxLink, displayLinks []*cagMuxLink, opts TlsSpiceOptions) (TlsSpiceResult, error) {
	// The legacy keepalive starts its own serial sequence and sends the first
	// Display/Input pair and heartbeat on the first tick.
	state := newRawSpiceState()
	// Keepalive loop: 25s init + 21Hz display type=3 HB
	hold := opts.HoldSeconds
	if hold <= 0 {
		hold = 900
	}
	deadline := time.Now().Add(time.Duration(hold) * time.Second)
	var result TlsSpiceResult
	var lastInit time.Time
	hbInterval := time.Second / 21
	var lastHB time.Time
	var hbCounter uint32
	hbSeq := 0

	for time.Now().Before(deadline) {
		if opts.ShouldStop != nil && opts.ShouldStop() {
			break
		}
		if mt, pay, err := state.readMessage(mainLink, hbInterval); err == nil {
			result.Messages++
			if err := state.autoReply(mainLink, mt, pay); err != nil {
				return result, err
			}
		} else if !errors.Is(err, os.ErrDeadlineExceeded) {
			return result, err
		}
		if time.Since(lastInit) >= 25*time.Second {
			if err := mainLink.writeData(rawMessageWithPrefix(state.nextSerial(), desktop.Display)); err != nil {
				return result, err
			}
			if err := mainLink.writeData(rawMessageWithPrefix(state.nextSerial(), desktop.Input)); err != nil {
				return result, err
			}
			lastInit = time.Now()
		}
		if time.Since(lastHB) >= hbInterval {
			hb := make([]byte, 18)
			binary.LittleEndian.PutUint16(hb[0:2], 0x0003)
			binary.LittleEndian.PutUint32(hb[2:6], 12)
			binary.LittleEndian.PutUint32(hb[10:14], 0xffffff00)
			binary.LittleEndian.PutUint32(hb[14:18], hbCounter)
			suf := state.lastSuffix
			if len(suf) == 0 {
				suf = []byte{0, 0, 0, 0, 0}
			}
			wire := append(rawMessageWithPrefix(state.nextSerial(), hb), suf...)
			for _, dl := range displayLinks {
				if err := dl.writeData(wire); err != nil {
					result.Errors++
				} else {
					result.Heartbeats++
				}
			}
			hbSeq++
			if hbSeq%5 == 0 {
				hbCounter += 250
			}
			lastHB = time.Now()
		}
	}
	return result, nil
}
