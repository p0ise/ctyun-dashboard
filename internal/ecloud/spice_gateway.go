package ecloud

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// CMSSZTE SPICE + CagMux wire constants verified via static RE of uSmartView_VDI_Client.
const (
	CagCmdData       = byte(0x0A)
	CagCmdAddLink    = byte(0x1A)
	CagCmdDeleteLink = byte(0x2A)

	CagLinkMain    = byte(1)
	CagLinkDisplay = byte(2)
	CagLinkInputs  = byte(3)
	CagLinkCursor  = byte(4)

	SpiceChannelMain     = uint8(1)
	SpiceChannelDisplay  = uint8(2)
	SpiceChannelInputs   = uint8(3)
	SpiceChannelCursor   = uint8(4)
	SpiceChannelPlayback = uint8(5)

	// CMSSZTE SpiceDataHeader is 19 bytes (0x13): u64 serial, u16 type, u32 size, u32 sub_list, u8 flags.
	SpiceFullHeaderSize = 19
	SpiceLinkMessSize   = 0x8F // 143 bytes vendor-extended SpiceLinkMess

	// Common S2C opcodes (all channels)
	SpiceMsgSetAck        = uint16(3)
	SpiceMsgPing          = uint16(4)
	SpiceMsgDisconnecting = uint16(6)
	SpiceMsgNotify        = uint16(7)

	// Common C2S opcodes (all channels)
	SpiceMsgcAckSync       = uint16(1)
	SpiceMsgcAck           = uint16(2)
	SpiceMsgcPong          = uint16(3)
	SpiceMsgcDisconnecting = uint16(5)

	// Main S2C opcodes
	SpiceMsgMainInit         = uint16(103) // 0x67
	SpiceMsgMainChannelsList = uint16(104) // 0x68
	SpiceMsgMainMouseMode    = uint16(105) // 0x69
	SpiceMsgMainVMReboot     = uint16(112) // 0x70
	SpiceMsgMainHeartbeatReq = uint16(116) // 0x74
	SpiceMsgMainVMShutdown   = uint16(126) // 0x7E

	// Main C2S opcodes
	SpiceMsgcMainMouseModeReq   = uint16(103) // 0x67
	SpiceMsgcMainAttachChannels = uint16(104) // 0x68
	SpiceMsgcMainHeartbeatAck   = uint16(121) // 0x79

	// Display S2C opcodes
	SpiceMsgDisplayMode                 = uint16(101) // 0x65
	SpiceMsgDisplayMark                 = uint16(102) // 0x66
	SpiceMsgDisplayReset                = uint16(103) // 0x67
	SpiceMsgDisplayStreamCreate         = uint16(122) // 0x7A
	SpiceMsgDisplayStreamData           = uint16(123) // 0x7B
	SpiceMsgDisplayStreamClip           = uint16(124) // 0x7C
	SpiceMsgDisplayStreamDestroy        = uint16(125) // 0x7D
	SpiceMsgDisplayStreamDestroyAll     = uint16(126) // 0x7E
	SpiceMsgDisplayStreamDataEx         = uint16(127) // 0x7F (CMSSZTE vendor extension)
	SpiceMsgDisplayDrawCopy             = uint16(304) // 0x130
	SpiceMsgDisplaySurfaceCreate        = uint16(314) // 0x13A
	SpiceMsgDisplaySurfaceDestroy       = uint16(315) // 0x13B
	SpiceMsgDisplayStreamDataSized      = uint16(316) // 0x13C
	SpiceMsgDisplayMonitorsConfig       = uint16(317) // 0x13D
	SpiceMsgDisplayStreamActivateReport = uint16(319) // 0x13F

	// Display C2S opcodes
	SpiceMsgcDisplayInit         = uint16(101) // 0x65 (19 bytes in CMSSZTE!)
	SpiceMsgcDisplayStreamReport = uint16(102) // 0x66 (32 bytes)

	// Inputs S2C opcodes
	SpiceMsgInputsInit           = uint16(101) // 0x65
	SpiceMsgInputsKeyModifiers   = uint16(102) // 0x66
	SpiceMsgInputsMouseMotionAck = uint16(111) // 0x6F

	// Inputs C2S opcodes
	SpiceMsgcInputsKeyDown       = uint16(101) // 0x65
	SpiceMsgcInputsKeyUp         = uint16(102) // 0x66
	SpiceMsgcInputsKeyModifiers  = uint16(103) // 0x67
	SpiceMsgcInputsMouseMotion   = uint16(111) // 0x6F
	SpiceMsgcInputsMousePosition = uint16(112) // 0x70
	SpiceMsgcInputsMousePress    = uint16(113) // 0x71
	SpiceMsgcInputsMouseRelease  = uint16(114) // 0x72

	// Mouse modes
	SpiceMouseModeServer = uint16(1)
	SpiceMouseModeClient = uint16(2)

	// CMSSZTE codec_type enum (differs from upstream SPICE!)
	SpiceCodecMJPEG = uint8(1)
	SpiceCodecH264  = uint8(2)
	SpiceCodecH265  = uint8(3)
	SpiceCodecAVS2  = uint8(4)

	// Capability bitmasks
	SpiceCommonCapStreamDataEx = uint32(1 << 9)  // 0x00000200
	SpiceMainCapsDefault       = uint32(0x3E900) // QOE | LESS_HB | RSA_2048 | DISPLAY_NUM | GPU_ENC | 6S_REPORT | BANDSIZE

	SpiceDisplayCapMultiDesktopStream = uint32(1 << 6)  // 0x00000040
	SpiceDisplayCap420EnhanceStream   = uint32(1 << 16) // 0x00010000
	SpiceDisplayCapGPUBegin           = uint32(1 << 17) // 0x00020000 (H.264 GPU stream)
	SpiceDisplayCapGPUHEVC            = uint32(1 << 22) // 0x00400000 (H.265 GPU stream)
	SpiceDisplayCapFrameEx            = uint32(1 << 30) // 0x40000000 (12B prefix before NALs)

	// Default MVP Display caps: force YUV420 H.264 / MJPEG with raw Annex-B (no HEVC, no 12B FRAME_EX)
	SpiceDisplayCapsMVP = SpiceDisplayCapMultiDesktopStream | SpiceDisplayCap420EnhanceStream | SpiceDisplayCapGPUBegin

	// WebSocket binary frame kinds emitted to browser
	RemoteFrameMJPEG    = uint8(1)
	RemoteFrameH264     = uint8(2)
	RemoteFrameH265     = uint8(3)
	RemoteFrameJPEGRect = uint8(4)
)

// RemoteDesktopTarget holds minted connection parameters for an ecloud CMSSZTE desktop.
type RemoteDesktopTarget struct {
	InstanceID  string
	MachineID   string
	MachineName string
	Origin      string
	CAGHost     string
	CAGPort     int
	CSAPIP      string
	PlainText   string
}

// SpiceEndpoint holds parsed VM SPICE parameters from connectStr plaintext.
type SpiceEndpoint struct {
	VMIP       net.IP
	VMPort     uint16
	AuthPort   uint32
	SessionKey string
	VMID       string
}

// ParseSpiceEndpoint extracts hv6/h, proxy-sport/sport, p/pv6, k, and vmid from connectStr plaintext.
func ParseSpiceEndpoint(plainText string) (*SpiceEndpoint, error) {
	flags := ParseConnectPlain(plainText)
	hv := flags["hv6"]
	if hv == "" {
		hv = flags["h"]
	}
	hv = strings.SplitN(strings.TrimSpace(hv), "%", 2)[0]
	ip := net.ParseIP(hv)
	if ip == nil {
		return nil, fmt.Errorf("connectStr 缺少有效 VM IP (hv6/h=%q)", hv)
	}
	k := strings.TrimSpace(flags["k"])
	vmid := strings.TrimSpace(flags["vmid"])
	if vmid == "" {
		vmid = strings.TrimSpace(flags["vm-id"])
	}
	if len(k) != 8 || len(vmid) != 36 {
		return nil, fmt.Errorf("connectStr 参数长度异常 (len(k)=%d, len(vmid)=%d)", len(k), len(vmid))
	}
	authPort := uint32(5100)
	if s := firstNonEmpty(flags["p"], flags["pv6"]); s != "" {
		if n, err := strconv.Atoi(s); err == nil && n > 0 {
			authPort = uint32(n)
		}
	}
	sport := uint16(60063)
	if s := firstNonEmpty(flags["proxy-sport"], flags["sport"]); s != "" {
		if n, err := strconv.Atoi(s); err == nil && n > 0 && n <= 65535 {
			sport = uint16(n)
		}
	}
	return &SpiceEndpoint{
		VMIP:       ip,
		VMPort:     sport,
		AuthPort:   authPort,
		SessionKey: k,
		VMID:       vmid,
	}, nil
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if s := strings.TrimSpace(v); s != "" {
			return s
		}
	}
	return ""
}

// MintRemoteDesktopParams resolves the target desktop and mints a fresh CMSSZTE connectStr.
func (c *Client) MintRemoteDesktopParams(instanceID string) (*RemoteDesktopTarget, error) {
	if err := c.EnsureSession(); err != nil {
		return nil, err
	}
	// The panel's cached desktops can come from a user import. Resolve the
	// instance, machine ID, provider and gateway from one fresh authorized list.
	list, err := GetDesktopList(c.ensureHTTP())
	if err != nil {
		return nil, fmt.Errorf("刷新云电脑归属失败: %w", err)
	}
	var target *Desktop
	for i := range list {
		if instanceID != "" && list[i].InstanceID == instanceID {
			target = &list[i]
			break
		}
	}
	if target == nil || target.MachineID == "" {
		return nil, errors.New("未找到该账号下的云电脑")
	}
	if !strings.EqualFold(strings.TrimSpace(target.OriginCompanyCode), "CMSSZTE") {
		return nil, errors.New("远程桌面仅支持 CMSSZTE 底座")
	}
	mid, mname, origin := target.MachineID, target.MachineName, target.OriginCompanyCode
	gw := ResolveGateway(target.CustomLoginParams, "", 0, "")
	ok, plain, errStr := MintConnectStrInMemory(mid, gw.CAGHost, gw.CAGPort, gw.CSAPIP, 20*time.Second)
	if !ok {
		return nil, fmt.Errorf("获取连接票据失败: %s", errStr)
	}
	return &RemoteDesktopTarget{
		InstanceID:  instanceID,
		MachineID:   mid,
		MachineName: mname,
		Origin:      origin,
		CAGHost:     gw.CAGHost,
		CAGPort:     gw.CAGPort,
		CSAPIP:      gw.CSAPIP,
		PlainText:   plain,
	}, nil
}

// ---------- Wire Builders (Stage 0 Verified) ----------

// ChannelPriority returns CMSSZTE ADD_LINK priority byte (0x1017e2850):
// MAIN(1) & INPUTS(3) -> 1; DISPLAY(2) -> 3; others -> 2.
func ChannelPriority(chType uint8) byte {
	switch chType {
	case SpiceChannelMain, SpiceChannelInputs:
		return 1
	case SpiceChannelDisplay:
		return 3
	default:
		return 2
	}
}

// BuildCagAddLink constructs the exact 108-byte 0x1A ADD_LINK packet.
func BuildCagAddLink(linkID byte, chType uint8, vmIP net.IP, vmPort uint16) []byte {
	pkt := make([]byte, 108)
	pkt[0] = CagCmdAddLink
	pkt[1] = linkID
	binary.LittleEndian.PutUint16(pkt[2:4], 104) // 0x0068
	binary.LittleEndian.PutUint16(pkt[4:6], vmPort)
	pkt[6] = ChannelPriority(chType)
	pkt[7] = 0
	if ip4 := vmIP.To4(); ip4 != nil {
		// Host-order uint32 (ntohl(inet_addr)) at payload+0x04 -> wire[8..11]
		binary.LittleEndian.PutUint32(pkt[8:12], binary.BigEndian.Uint32(ip4))
	} else if ip16 := vmIP.To16(); len(ip16) == 16 {
		// Network-order 16B IPv6 at payload+0x08 -> wire[12..27]
		copy(pkt[12:28], ip16)
	}
	return pkt
}

// BuildCagDeleteLink constructs the exact 8-byte 0x2A DELETE_LINK packet.
func BuildCagDeleteLink(linkID byte) []byte {
	return []byte{CagCmdDeleteLink, linkID, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00}
}

// BuildRedqLinkMess builds CMSSZTE's 16B SpiceLinkHeader + 143B extended SpiceLinkMess + caps.
func BuildRedqLinkMess(connID uint32, chType, chID uint8, commonCaps, channelCaps []uint32, sessionKey, vmID string, monitorsNum uint32) []byte {
	capsBytes := 4 * (len(commonCaps) + len(channelCaps))
	bodyLen := SpiceLinkMessSize + capsBytes
	buf := make([]byte, 16+bodyLen)

	// SpiceLinkHeader (16 bytes)
	copy(buf[0:4], "REDQ")
	binary.LittleEndian.PutUint32(buf[4:8], 2)
	binary.LittleEndian.PutUint32(buf[8:12], 2)
	binary.LittleEndian.PutUint32(buf[12:16], uint32(bodyLen))

	// Extended SpiceLinkMess (143 bytes at buf[16:159])
	msg := buf[16:]
	binary.LittleEndian.PutUint32(msg[0:4], connID)
	msg[4] = chType
	msg[5] = chID
	binary.LittleEndian.PutUint32(msg[6:10], uint32(len(commonCaps)))
	binary.LittleEndian.PutUint32(msg[10:14], uint32(len(channelCaps)))
	binary.LittleEndian.PutUint32(msg[14:18], SpiceLinkMessSize) // 0x8F
	binary.LittleEndian.PutUint32(msg[0x1B:0x1F], 0x14)          // constant 20 (wire 0x2b..0x2e)
	msg[0x20] = 0x01                                             // watch_mode = 1 (wire 0x30)
	copy(msg[0x22:0x2A], []byte(sessionKey))                     // 8B session-key (wire 0x32..0x39)
	copy(msg[0x2A:0x4E], []byte(vmID))                           // 36B vm-id (wire 0x3a..0x5d), +0x4e stays NUL
	if monitorsNum > 0 {
		binary.LittleEndian.PutUint32(msg[0x5F:0x63], monitorsNum) // wire 0x6f..0x72
	}

	off := SpiceLinkMessSize
	for _, c := range commonCaps {
		binary.LittleEndian.PutUint32(msg[off:off+4], c)
		off += 4
	}
	for _, c := range channelCaps {
		binary.LittleEndian.PutUint32(msg[off:off+4], c)
		off += 4
	}
	return buf
}

// PackSpiceFullMsg packs a 19-byte CMSSZTE SpiceDataHeader + body.
func PackSpiceFullMsg(serial uint64, msgType uint16, body []byte) []byte {
	out := make([]byte, SpiceFullHeaderSize+len(body))
	binary.LittleEndian.PutUint64(out[0:8], serial)
	binary.LittleEndian.PutUint16(out[8:10], msgType)
	binary.LittleEndian.PutUint32(out[10:14], uint32(len(body)))
	binary.LittleEndian.PutUint32(out[14:18], 0)
	out[18] = 0
	copy(out[SpiceFullHeaderSize:], body)
	return out
}

// BuildDisplayInitBody builds CMSSZTE's 19-byte SPICE_MSGC_DISPLAY_INIT payload.
func BuildDisplayInitBody(pixmapCacheSize int64, glzWindowSize int32) []byte {
	b := make([]byte, 19)
	b[0] = 1 // pixmap_cache_id
	binary.LittleEndian.PutUint64(b[1:9], uint64(pixmapCacheSize))
	b[9] = 1 // glz_dictionary_id
	binary.LittleEndian.PutUint32(b[10:14], uint32(glzWindowSize))
	binary.LittleEndian.PutUint32(b[14:18], 0) // CMSSZTE ext1
	b[18] = 3                                  // CMSSZTE ext2
	return b
}

// ---------- CagMux Multiplexer ----------

// cagLinkStream is a non-blocking-write buffered byte stream for one CagMux linkId.
// Using a buffered queue instead of unbuffered io.Pipe prevents head-of-line deadlock
// across multiplexed channels (e.g. Main receiving CHANNELS_LIST/HEARTBEAT while Display handshakes).
type cagLinkStream struct {
	mu     sync.Mutex
	cond   *sync.Cond
	chunks [][]byte
	queued int
	closed bool
	err    error
}

func newCagLinkStream() *cagLinkStream {
	s := &cagLinkStream{}
	s.cond = sync.NewCond(&s.mu)
	return s
}

// Push takes ownership of one freshly allocated mux payload. A stalled link
// cannot consume unlimited memory or block delivery to the other channels.
func (s *cagLinkStream) Push(data []byte) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || len(data) == 0 {
		return true
	}
	if s.queued+len(data) > 32<<20 || len(s.chunks) >= 4096 {
		return false
	}
	s.chunks = append(s.chunks, data)
	s.queued += len(data)
	s.cond.Signal()
	return true
}

func (s *cagLinkStream) Read(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for len(s.chunks) == 0 {
		if s.closed {
			if s.err != nil {
				return 0, s.err
			}
			return 0, io.EOF
		}
		s.cond.Wait()
	}
	head := s.chunks[0]
	n := copy(p, head)
	s.queued -= n
	if n == len(head) {
		s.chunks[0] = nil
		s.chunks = s.chunks[1:]
	} else {
		s.chunks[0] = head[n:]
	}
	return n, nil
}

func (s *cagLinkStream) CloseWithError(err error) error {
	s.mu.Lock()
	if !s.closed {
		s.closed = true
		if err != nil {
			s.err = err
		}
		s.cond.Broadcast()
	}
	s.mu.Unlock()
	return nil
}

func (s *cagLinkStream) Close() error {
	return s.CloseWithError(io.EOF)
}

// CagMuxConn multiplexes multiple SPICE channels over one TLS (or raw) connection using
// [cmd u8][linkId u8][len u16 LE][payload] framing.
type CagMuxConn struct {
	conn    net.Conn
	br      *bufio.Reader
	writeMu sync.Mutex

	linksMu sync.RWMutex
	links   map[byte]*cagLinkStream

	closeOnce sync.Once
	closedCh  chan struct{}
}

func NewCagMuxConn(conn net.Conn) *CagMuxConn {
	m := &CagMuxConn{
		conn:     conn,
		br:       bufio.NewReaderSize(conn, 256*1024),
		links:    make(map[byte]*cagLinkStream),
		closedCh: make(chan struct{}),
	}
	go m.readLoop()
	return m
}

// DialCMSSZTETunnel performs TCP dial + ZTEC50/auth220/c116 pre-auth + TLS 1.3 upgrade.
func DialCMSSZTETunnel(ctx context.Context, cagHost string, cagPort int, plainText string) (*CagMuxConn, *SpiceEndpoint, error) {
	ep, err := ParseSpiceEndpoint(plainText)
	if err != nil {
		return nil, nil, err
	}
	pkts, err := buildPacketsFromTemplates(ep.VMIP.String(), ep.VMID, ep.SessionKey, ep.AuthPort, uint32(ep.VMPort))
	if err != nil {
		return nil, nil, fmt.Errorf("构建前置握手包失败: %w", err)
	}
	dialer := &net.Dialer{Timeout: 8 * time.Second}
	rawConn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(cagHost, strconv.Itoa(cagPort)))
	if err != nil {
		return nil, nil, fmt.Errorf("连接 CAG 网关 %s:%d 失败: %w", cagHost, cagPort, err)
	}
	if tc, ok := rawConn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	stopCancel := context.AfterFunc(ctx, func() { _ = rawConn.Close() })
	defer stopCancel()
	cleanupRaw := true
	defer func() {
		if cleanupRaw {
			_ = rawConn.Close()
		}
	}()

	if _, err := rawConn.Write(pkts.ztec50); err != nil {
		return nil, nil, fmt.Errorf("发送 ZTEC50 失败: %w", err)
	}
	ack50 := readExactTimeout(rawConn, 50, 6*time.Second)
	if len(ack50) != 50 || !bytes.HasPrefix(ack50, []byte("ZTEC")) {
		return nil, nil, fmt.Errorf("ZTEC50 握手失败 (recv=%d)", len(ack50))
	}

	if _, err := rawConn.Write(pkts.auth220); err != nil {
		return nil, nil, fmt.Errorf("发送 auth220 失败: %w", err)
	}
	ack36 := readExactTimeout(rawConn, 36, 6*time.Second)
	if len(ack36) != 36 {
		return nil, nil, fmt.Errorf("auth220 应答异常 (recv=%d)", len(ack36))
	}

	if _, err := rawConn.Write(pkts.c116); err != nil {
		return nil, nil, fmt.Errorf("发送 c116 失败: %w", err)
	}
	_ = readDrainTimeout(rawConn, 350*time.Millisecond, 1<<16)

	_ = rawConn.SetDeadline(time.Time{})
	tlsConn := tls.Client(rawConn, &tls.Config{
		MinVersion: tls.VersionTLS13,
		ServerName: cagHost,
	})
	_ = tlsConn.SetDeadline(time.Now().Add(8 * time.Second))
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		return nil, nil, fmt.Errorf("CAG TLS 握手失败: %w", err)
	}
	_ = tlsConn.SetDeadline(time.Time{})
	cleanupRaw = false

	return NewCagMuxConn(tlsConn), ep, nil
}

func (m *CagMuxConn) registerLink(linkID byte) *cagLinkStream {
	s := newCagLinkStream()
	m.linksMu.Lock()
	select {
	case <-m.closedCh:
		m.linksMu.Unlock()
		_ = s.Close()
		return s
	default:
	}
	if old, ok := m.links[linkID]; ok {
		_ = old.Close()
	}
	m.links[linkID] = s
	m.linksMu.Unlock()
	return s
}

func (m *CagMuxConn) OpenLink(linkID byte, chType uint8, vmIP net.IP, vmPort uint16) (*cagLinkStream, error) {
	s := m.registerLink(linkID)
	pkt := BuildCagAddLink(linkID, chType, vmIP, vmPort)
	m.writeMu.Lock()
	_ = m.conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	_, err := m.conn.Write(pkt)
	_ = m.conn.SetWriteDeadline(time.Time{})
	m.writeMu.Unlock()
	if err != nil {
		_ = s.Close()
		return nil, err
	}
	return s, nil
}

func (m *CagMuxConn) WriteData(linkID byte, data []byte) error {
	const maxChunk = 32768
	m.writeMu.Lock()
	defer m.writeMu.Unlock()
	for len(data) > 0 {
		n := len(data)
		if n > maxChunk {
			n = maxChunk
		}
		var hdr [4]byte
		hdr[0] = CagCmdData
		hdr[1] = linkID
		binary.LittleEndian.PutUint16(hdr[2:4], uint16(n))
		_ = m.conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
		if _, err := m.conn.Write(hdr[:]); err != nil {
			return err
		}
		if _, err := m.conn.Write(data[:n]); err != nil {
			return err
		}
		data = data[n:]
	}
	_ = m.conn.SetWriteDeadline(time.Time{})
	return nil
}

func (m *CagMuxConn) CloseLink(linkID byte) {
	pkt := BuildCagDeleteLink(linkID)
	m.writeMu.Lock()
	_ = m.conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
	_, _ = m.conn.Write(pkt)
	_ = m.conn.SetWriteDeadline(time.Time{})
	m.writeMu.Unlock()

	m.linksMu.Lock()
	if s, ok := m.links[linkID]; ok {
		_ = s.Close()
		delete(m.links, linkID)
	}
	m.linksMu.Unlock()
}

func (m *CagMuxConn) Close() error {
	var err error
	m.closeOnce.Do(func() {
		close(m.closedCh)
		err = m.conn.Close()
		m.linksMu.Lock()
		for id, s := range m.links {
			_ = s.CloseWithError(io.EOF)
			delete(m.links, id)
		}
		m.linksMu.Unlock()
	})
	return err
}

func (m *CagMuxConn) readLoop() {
	defer m.Close()
	var hdr [4]byte
	for {
		if _, err := io.ReadFull(m.br, hdr[:]); err != nil {
			m.linksMu.Lock()
			for _, s := range m.links {
				_ = s.CloseWithError(err)
			}
			m.linksMu.Unlock()
			return
		}
		cmd := hdr[0]
		linkID := hdr[1]
		plen := int(binary.LittleEndian.Uint16(hdr[2:4]))
		var pay []byte
		if plen > 0 {
			pay = make([]byte, plen)
			if _, err := io.ReadFull(m.br, pay); err != nil {
				m.linksMu.Lock()
				for _, s := range m.links {
					_ = s.CloseWithError(err)
				}
				m.linksMu.Unlock()
				return
			}
		}
		switch cmd {
		case CagCmdData:
			m.linksMu.RLock()
			s := m.links[linkID]
			m.linksMu.RUnlock()
			if s != nil && !s.Push(pay) {
				_ = s.CloseWithError(errors.New("SPICE link buffer limit exceeded"))
				return
			}
		case CagCmdDeleteLink:
			m.linksMu.Lock()
			if s, ok := m.links[linkID]; ok {
				_ = s.CloseWithError(io.EOF)
				delete(m.links, linkID)
			}
			m.linksMu.Unlock()
		}
	}
}

// ---------- SPICE Channel Wrapper ----------

type spiceChannel struct {
	mux     *CagMuxConn
	linkID  byte
	chType  uint8
	r       *bufio.Reader
	stream  *cagLinkStream
	writeMu sync.Mutex
	serial  uint64

	ackWindow uint32
	ackCount  uint32
}

func openSpiceChannel(mux *CagMuxConn, linkID byte, chType uint8, ep *SpiceEndpoint, connID uint32, commonCaps, channelCaps []uint32) (*spiceChannel, error) {
	stream, err := mux.OpenLink(linkID, chType, ep.VMIP, ep.VMPort)
	if err != nil {
		return nil, fmt.Errorf("ADD_LINK(link=%d,type=%d): %w", linkID, chType, err)
	}
	// A time check around ReadFull cannot interrupt a silent link. Close
	// just this stream on timeout so a missing Inputs reply permits view-only mode.
	timer := time.AfterFunc(10*time.Second, func() { _ = stream.CloseWithError(context.DeadlineExceeded) })
	defer timer.Stop()
	ch := &spiceChannel{
		mux:    mux,
		linkID: linkID,
		chType: chType,
		stream: stream,
		r:      bufio.NewReaderSize(stream, 256*1024),
	}
	monitorsNum := uint32(0)
	if chType == SpiceChannelMain {
		monitorsNum = 1
	}
	linkMess := BuildRedqLinkMess(connID, chType, 0, commonCaps, channelCaps, ep.SessionKey, ep.VMID, monitorsNum)
	if err := mux.WriteData(linkID, linkMess); err != nil {
		_ = stream.Close()
		return nil, fmt.Errorf("send REDQ(type=%d): %w", chType, err)
	}

	// Read SpiceLinkHeader (16B)
	var hdr [16]byte
	if _, err := io.ReadFull(ch.r, hdr[:]); err != nil {
		_ = stream.Close()
		return nil, fmt.Errorf("read LinkReply hdr(type=%d): %w", chType, err)
	}
	if string(hdr[0:4]) != "REDQ" {
		_ = stream.Close()
		return nil, fmt.Errorf("invalid LinkReply magic(type=%d): %q", chType, string(hdr[0:4]))
	}
	replySize := binary.LittleEndian.Uint32(hdr[12:16])
	if replySize < 4 || replySize > 1<<20 {
		_ = stream.Close()
		return nil, fmt.Errorf("invalid LinkReply size(type=%d): %d", chType, replySize)
	}
	replyBody := make([]byte, replySize)
	if _, err := io.ReadFull(ch.r, replyBody); err != nil {
		_ = stream.Close()
		return nil, fmt.Errorf("read LinkReply body(type=%d): %w", chType, err)
	}
	linkErr := binary.LittleEndian.Uint32(replyBody[0:4])
	if linkErr != 0 {
		_ = stream.Close()
		return nil, fmt.Errorf("LinkReply error(type=%d): code=%d", chType, linkErr)
	}

	// Send 128 zero bytes (CMSSZTE ticket, verified at 0x1017e9820)
	if err := mux.WriteData(linkID, make([]byte, 128)); err != nil {
		_ = stream.Close()
		return nil, fmt.Errorf("send 128B ticket(type=%d): %w", chType, err)
	}

	// Read 4-byte link_res
	var resBuf [4]byte
	if _, err := io.ReadFull(ch.r, resBuf[:]); err != nil {
		_ = stream.Close()
		return nil, fmt.Errorf("read link_res(type=%d): %w", chType, err)
	}
	linkRes := binary.LittleEndian.Uint32(resBuf[:])
	if linkRes != 0 {
		_ = stream.Close()
		return nil, fmt.Errorf("auth rejected(type=%d): link_res=%d", chType, linkRes)
	}
	if !timer.Stop() {
		return nil, context.DeadlineExceeded
	}
	return ch, nil
}

func (c *spiceChannel) SendMsg(msgType uint16, body []byte) error {
	c.writeMu.Lock()
	c.serial++
	ser := c.serial
	pkt := PackSpiceFullMsg(ser, msgType, body)
	err := c.mux.WriteData(c.linkID, pkt)
	c.writeMu.Unlock()
	return err
}

type spiceInMsg struct {
	Serial  uint64
	Type    uint16
	Size    uint32
	SubList uint32
	Body    []byte
}

func (c *spiceChannel) ReadMsg() (*spiceInMsg, error) {
	var hdr [SpiceFullHeaderSize]byte
	if _, err := io.ReadFull(c.r, hdr[:]); err != nil {
		return nil, err
	}
	serial := binary.LittleEndian.Uint64(hdr[0:8])
	mtype := binary.LittleEndian.Uint16(hdr[8:10])
	size := binary.LittleEndian.Uint32(hdr[10:14])
	subList := binary.LittleEndian.Uint32(hdr[14:18])
	if size > 32<<20 {
		return nil, fmt.Errorf("spice message too large: %d bytes (type=%d)", size, mtype)
	}
	var body []byte
	if size > 0 {
		body = make([]byte, size)
		if _, err := io.ReadFull(c.r, body); err != nil {
			return nil, err
		}
	}
	// Track SPICE ACK window (essential so server never stalls video streaming!)
	if c.ackWindow > 0 && mtype != SpiceMsgSetAck {
		c.ackCount++
		if c.ackCount >= c.ackWindow {
			c.ackCount = 0
			_ = c.SendMsg(SpiceMsgcAck, nil)
		}
	}
	return &spiceInMsg{
		Serial:  serial,
		Type:    mtype,
		Size:    size,
		SubList: subList,
		Body:    body,
	}, nil
}

func (c *spiceChannel) handleCommonMsg(msg *spiceInMsg) bool {
	switch msg.Type {
	case SpiceMsgSetAck:
		if len(msg.Body) >= 8 {
			gen := binary.LittleEndian.Uint32(msg.Body[0:4])
			win := binary.LittleEndian.Uint32(msg.Body[4:8])
			c.ackWindow = win
			c.ackCount = 0
			var ack [4]byte
			binary.LittleEndian.PutUint32(ack[:], gen)
			_ = c.SendMsg(SpiceMsgcAckSync, ack[:])
		}
		return true
	case SpiceMsgPing:
		if len(msg.Body) >= 12 {
			// Reply with {u32 id, u64 timestamp}
			_ = c.SendMsg(SpiceMsgcPong, msg.Body[0:12])
		}
		return true
	case SpiceMsgDisconnecting, SpiceMsgNotify:
		return true
	}
	return false
}

// ---------- Full Remote Desktop Session (Main + Display + Inputs) ----------

// RemoteEvents receives decoded display/control updates from a SpiceSession.
type RemoteEvents struct {
	OnStatus        func(stage, message string)
	OnSurface       func(width, height uint32)
	OnStreamCreate  func(id uint32, codec string, width, height uint32, x, y, w, h int32)
	OnStreamDestroy func(id uint32)
	OnVideoFrame    func(binPacket []byte)
	OnMouseMode     func(mode uint16)
	OnLog           func(msg string)
}

type spiceStreamState struct {
	ID         uint32
	CodecType  uint8
	Width      uint32
	Height     uint32
	DestLeft   int32
	DestTop    int32
	DestWidth  int32
	DestHeight int32

	// Stream report state (for SPICE_MSG_DISPLAY_STREAM_ACTIVATE_REPORT)
	ReportActive  bool
	ReportUnique  uint32
	ReportWinSize uint32
	ReportTimeout uint32
	ReportStartMM uint32
	ReportFrames  uint32
	ReportLastAt  time.Time
}

type SpiceSession struct {
	mux    *CagMuxConn
	ep     *SpiceEndpoint
	events RemoteEvents

	mainCh      *spiceChannel
	displayCh   *spiceChannel
	inputsCh    *spiceChannel
	inputsReady atomic.Bool

	sessionID uint32

	streamsMu sync.RWMutex
	streams   map[uint32]*spiceStreamState

	closeOnce sync.Once
	doneCh    chan struct{}
}

// StartSpiceSession attaches Main, Display, and Inputs channels over an established CagMuxConn.
func StartSpiceSession(mux *CagMuxConn, ep *SpiceEndpoint, ev RemoteEvents) (*SpiceSession, error) {
	s := &SpiceSession{
		mux:     mux,
		ep:      ep,
		events:  ev,
		streams: make(map[uint32]*spiceStreamState),
		doneCh:  make(chan struct{}),
	}
	s.emitStatus("connecting", "正在建立 SPICE Main 通道...")
	mainCh, err := openSpiceChannel(mux, CagLinkMain, SpiceChannelMain, ep, 0, nil, []uint32{SpiceMainCapsDefault})
	if err != nil {
		return nil, fmt.Errorf("Main 通道握手失败: %w", err)
	}
	s.mainCh = mainCh

	// Wait for SPICE_MSG_MAIN_INIT (0x67) to retrieve session_id
	initTimer := time.AfterFunc(10*time.Second, func() { _ = mainCh.stream.CloseWithError(context.DeadlineExceeded) })
	defer initTimer.Stop()
	gotInit := false
	for !gotInit {
		msg, err := mainCh.ReadMsg()
		if err != nil {
			_ = s.Close()
			return nil, fmt.Errorf("等待 MAIN_INIT 失败: %w", err)
		}
		if mainCh.handleCommonMsg(msg) {
			continue
		}
		switch msg.Type {
		case SpiceMsgMainInit:
			if len(msg.Body) < 16 {
				_ = s.Close()
				return nil, fmt.Errorf("MAIN_INIT 载荷过短: %d", len(msg.Body))
			}
			s.sessionID = binary.LittleEndian.Uint32(msg.Body[0:4])
			currMode := uint16(binary.LittleEndian.Uint32(msg.Body[12:16]))
			if ev.OnMouseMode != nil {
				ev.OnMouseMode(currMode)
			}
			gotInit = true
		case SpiceMsgMainHeartbeatReq:
			_ = mainCh.SendMsg(SpiceMsgcMainHeartbeatAck, []byte{0x01})
		}
	}
	if !initTimer.Stop() {
		_ = s.Close()
		return nil, errors.New("等待 MAIN_INIT 超时")
	}

	// Request ATTACH_CHANNELS (0x68) & absolute CLIENT mouse mode (0x67, mode=2)
	if err := mainCh.SendMsg(SpiceMsgcMainAttachChannels, nil); err != nil {
		_ = s.Close()
		return nil, err
	}
	var mm [2]byte
	binary.LittleEndian.PutUint16(mm[:], SpiceMouseModeClient)
	if err := mainCh.SendMsg(SpiceMsgcMainMouseModeReq, mm[:]); err != nil {
		_ = s.Close()
		return nil, err
	}

	// Open Display channel (linkId=2, priority=3)
	s.emitStatus("connecting", "正在建立 Display 视频通道...")
	displayCh, err := openSpiceChannel(
		mux,
		CagLinkDisplay,
		SpiceChannelDisplay,
		ep,
		s.sessionID,
		[]uint32{SpiceCommonCapStreamDataEx},
		[]uint32{SpiceDisplayCapsMVP},
	)
	if err != nil {
		_ = s.Close()
		return nil, fmt.Errorf("Display 通道握手失败: %w", err)
	}
	s.displayCh = displayCh
	// Send CMSSZTE 19-byte SPICE_MSGC_DISPLAY_INIT (0x65)
	if err := displayCh.SendMsg(SpiceMsgcDisplayInit, BuildDisplayInitBody(20*1024*1024, 16*1024*1024)); err != nil {
		_ = s.Close()
		return nil, fmt.Errorf("发送 DISPLAY_INIT 失败: %w", err)
	}

	// Open Inputs channel (linkId=3, priority=1)
	s.emitStatus("connecting", "正在建立 Inputs 键鼠通道...")
	inputsCh, err := openSpiceChannel(mux, CagLinkInputs, SpiceChannelInputs, ep, s.sessionID, nil, nil)
	if err != nil {
		s.emitLog("Inputs 通道建立失败，当前连接为只读模式")
		s.emitStatus("readonly", "键鼠通道不可用，已进入只读模式")
	} else {
		s.inputsCh = inputsCh
		s.inputsReady.Store(true)
		s.emitStatus("connected", "远程桌面通道已就绪，等待视频帧...")
	}

	go s.mainLoop()
	go s.displayLoop()
	if s.inputsCh != nil {
		go s.inputsLoop()
	}
	return s, nil
}

func (s *SpiceSession) Done() <-chan struct{} {
	return s.doneCh
}

func (s *SpiceSession) Close() error {
	s.closeOnce.Do(func() {
		s.inputsReady.Store(false)
		close(s.doneCh)
		if s.inputsCh != nil {
			s.mux.CloseLink(CagLinkInputs)
		}
		if s.displayCh != nil {
			s.mux.CloseLink(CagLinkDisplay)
		}
		if s.mainCh != nil {
			s.mux.CloseLink(CagLinkMain)
		}
		_ = s.mux.Close()
	})
	return nil
}

func (s *SpiceSession) emitStatus(stage, msg string) {
	if s.events.OnStatus != nil {
		s.events.OnStatus(stage, msg)
	}
}

func (s *SpiceSession) emitLog(msg string) {
	if s.events.OnLog != nil {
		s.events.OnLog(msg)
	}
}

func (s *SpiceSession) mainLoop() {
	defer s.Close()
	for {
		msg, err := s.mainCh.ReadMsg()
		if err != nil {
			return
		}
		if s.mainCh.handleCommonMsg(msg) {
			continue
		}
		switch msg.Type {
		case SpiceMsgMainHeartbeatReq:
			_ = s.mainCh.SendMsg(SpiceMsgcMainHeartbeatAck, []byte{0x01})
		case SpiceMsgMainMouseMode:
			if len(msg.Body) >= 4 && s.events.OnMouseMode != nil {
				curr := binary.LittleEndian.Uint16(msg.Body[2:4])
				s.events.OnMouseMode(curr)
			}
		case SpiceMsgMainVMReboot:
			s.emitStatus("info", "收到云主机重启通知")
		case SpiceMsgMainVMShutdown:
			s.emitStatus("error", "云主机已关机")
			return
		}
	}
}

func (s *SpiceSession) InputsAvailable() bool { return s.inputsReady.Load() }

func (s *SpiceSession) inputsLoop() {
	defer func() {
		if s.inputsReady.Swap(false) {
			s.emitStatus("readonly", "键鼠通道已断开，当前为只读模式")
		}
	}()
	for {
		msg, err := s.inputsCh.ReadMsg()
		if err != nil {
			return
		}
		if msg.Type == SpiceMsgDisconnecting {
			return
		}
		if s.inputsCh.handleCommonMsg(msg) {
			continue
		}
		// S2C 0x65 INIT, 0x66 KEY_MODIFIERS, 0x6F MOUSE_MOTION_ACK handled silently.
	}
}

func (s *SpiceSession) displayLoop() {
	defer s.Close()
	for {
		msg, err := s.displayCh.ReadMsg()
		if err != nil {
			return
		}
		if s.displayCh.handleCommonMsg(msg) {
			continue
		}
		switch msg.Type {
		case SpiceMsgDisplayMode:
			if len(msg.Body) >= 8 && s.events.OnSurface != nil {
				w := binary.LittleEndian.Uint32(msg.Body[0:4])
				h := binary.LittleEndian.Uint32(msg.Body[4:8])
				if w > 0 && h > 0 {
					s.events.OnSurface(w, h)
				}
			}

		case SpiceMsgDisplaySurfaceCreate:
			if len(msg.Body) >= 20 && s.events.OnSurface != nil {
				surfID := binary.LittleEndian.Uint32(msg.Body[0:4])
				w := binary.LittleEndian.Uint32(msg.Body[4:8])
				h := binary.LittleEndian.Uint32(msg.Body[8:12])
				flags := binary.LittleEndian.Uint32(msg.Body[16:20])
				if (surfID == 0 || (flags&1) != 0) && w > 0 && h > 0 {
					s.events.OnSurface(w, h)
				}
			}

		case SpiceMsgDisplayMonitorsConfig:
			// {u16 count, u16 max_allowed, SpiceHead[count] (28B each: id, surface_id, width, height, x, y, flags)}
			if len(msg.Body) >= 4+28 && s.events.OnSurface != nil {
				cnt := binary.LittleEndian.Uint16(msg.Body[0:2])
				if cnt > 0 {
					w := binary.LittleEndian.Uint32(msg.Body[12:16])
					h := binary.LittleEndian.Uint32(msg.Body[16:20])
					if w > 0 && h > 0 {
						s.events.OnSurface(w, h)
					}
				}
			}

		case SpiceMsgDisplayStreamCreate:
			s.handleStreamCreate(msg.Body)

		case SpiceMsgDisplayStreamData:
			s.handleStreamData(msg.Body, false, false)

		case SpiceMsgDisplayStreamDataEx:
			s.handleStreamData(msg.Body, true, false)

		case SpiceMsgDisplayStreamDataSized:
			s.handleStreamData(msg.Body, false, true)

		case SpiceMsgDisplayStreamDestroy:
			if len(msg.Body) >= 4 {
				id := binary.LittleEndian.Uint32(msg.Body[0:4])
				s.streamsMu.Lock()
				delete(s.streams, id)
				s.streamsMu.Unlock()
				if s.events.OnStreamDestroy != nil {
					s.events.OnStreamDestroy(id)
				}
			}

		case SpiceMsgDisplayStreamDestroyAll, SpiceMsgDisplayReset:
			s.streamsMu.Lock()
			for id := range s.streams {
				delete(s.streams, id)
				if s.events.OnStreamDestroy != nil {
					s.events.OnStreamDestroy(id)
				}
			}
			s.streamsMu.Unlock()

		case SpiceMsgDisplayStreamActivateReport:
			if len(msg.Body) >= 16 {
				sid := binary.LittleEndian.Uint32(msg.Body[0:4])
				uid := binary.LittleEndian.Uint32(msg.Body[4:8])
				win := binary.LittleEndian.Uint32(msg.Body[8:12])
				to := binary.LittleEndian.Uint32(msg.Body[12:16])
				s.streamsMu.Lock()
				if st, ok := s.streams[sid]; ok {
					st.ReportActive = true
					st.ReportUnique = uid
					st.ReportWinSize = win
					st.ReportTimeout = to
					st.ReportFrames = 0
					st.ReportLastAt = time.Now()
				}
				s.streamsMu.Unlock()
			}

		case SpiceMsgDisplayDrawCopy:
			s.handleDrawCopyFallback(msg.Body)
		}
	}
}

func codecName(ct uint8) string {
	switch ct {
	case SpiceCodecMJPEG:
		return "mjpeg"
	case SpiceCodecH264:
		return "h264"
	case SpiceCodecH265:
		return "h265"
	case SpiceCodecAVS2:
		return "avs2"
	default:
		return fmt.Sprintf("unknown(%d)", ct)
	}
}

func (s *SpiceSession) handleStreamCreate(b []byte) {
	// Verified layout (0x1019595a0):
	// [0..3] surface_id, [4..7] id, [8] flags, [9] codec_type, [10..17] stamp,
	// [18..21] stream_width, [22..25] stream_height, [26..29] src_width, [30..33] src_height,
	// [34..49] dest SpiceRect (top, left, bottom, right)
	if len(b) < 50 {
		return
	}
	id := binary.LittleEndian.Uint32(b[4:8])
	ct := b[9]
	sw := binary.LittleEndian.Uint32(b[18:22])
	sh := binary.LittleEndian.Uint32(b[22:26])
	top := int32(binary.LittleEndian.Uint32(b[34:38]))
	left := int32(binary.LittleEndian.Uint32(b[38:42]))
	bottom := int32(binary.LittleEndian.Uint32(b[42:46]))
	right := int32(binary.LittleEndian.Uint32(b[46:50]))
	dw := right - left
	dh := bottom - top
	if dw <= 0 {
		dw = int32(sw)
	}
	if dh <= 0 {
		dh = int32(sh)
	}

	st := &spiceStreamState{
		ID:         id,
		CodecType:  ct,
		Width:      sw,
		Height:     sh,
		DestLeft:   left,
		DestTop:    top,
		DestWidth:  dw,
		DestHeight: dh,
	}
	s.streamsMu.Lock()
	s.streams[id] = st
	s.streamsMu.Unlock()

	if s.events.OnStreamCreate != nil {
		s.events.OnStreamCreate(id, codecName(ct), sw, sh, left, top, dw, dh)
	}
}

func (s *SpiceSession) handleStreamData(b []byte, isEx bool, isSized bool) {
	if len(b) < 12 {
		return
	}
	id := binary.LittleEndian.Uint32(b[0:4])
	mmTime := binary.LittleEndian.Uint32(b[4:8])
	off := 8

	var destLeft, destTop, destW, destH int32
	hasCustomDest := false

	if isEx {
		// STREAM_DATA_EX (127 = 0x7f): inline SpiceClip before data_size!
		if off+1 > len(b) {
			return
		}
		clipType := b[off]
		off++
		if clipType == 1 { // SPICE_CLIP_TYPE_RECTS
			if off+4 > len(b) {
				return
			}
			nRects := int(binary.LittleEndian.Uint32(b[off : off+4]))
			off += 4
			need := nRects * 16
			if nRects < 0 || off+need > len(b) {
				return
			}
			off += need
		}
	} else if isSized {
		// STREAM_DATA_SIZED (316 = 0x13c): u32 width, u32 height, SpiceRect dest(16B), then u32 data_size
		if off+24 > len(b) {
			return
		}
		top := int32(binary.LittleEndian.Uint32(b[off+8 : off+12]))
		left := int32(binary.LittleEndian.Uint32(b[off+12 : off+16]))
		bottom := int32(binary.LittleEndian.Uint32(b[off+16 : off+20]))
		right := int32(binary.LittleEndian.Uint32(b[off+20 : off+24]))
		destLeft, destTop, destW, destH = left, top, right-left, bottom-top
		hasCustomDest = true
		off += 24
	}

	if off+4 > len(b) {
		return
	}
	dataSize := int(binary.LittleEndian.Uint32(b[off : off+4]))
	off += 4
	if dataSize <= 0 || off+dataSize > len(b) {
		return
	}
	payload := b[off : off+dataSize]

	s.streamsMu.Lock()
	st := s.streams[id]
	var codecType uint8
	if st != nil {
		codecType = st.CodecType
		if !hasCustomDest {
			destLeft, destTop, destW, destH = st.DestLeft, st.DestTop, st.DestWidth, st.DestHeight
		}
		// Stream report pacing if activated by server
		if st.ReportActive {
			if st.ReportFrames == 0 {
				st.ReportStartMM = mmTime
			}
			st.ReportFrames++
			shouldSend := (st.ReportWinSize > 0 && st.ReportFrames >= st.ReportWinSize) ||
				(st.ReportTimeout > 0 && time.Since(st.ReportLastAt) >= time.Duration(st.ReportTimeout)*time.Millisecond)
			if shouldSend {
				rep := make([]byte, 32)
				binary.LittleEndian.PutUint32(rep[0:4], st.ID)
				binary.LittleEndian.PutUint32(rep[4:8], st.ReportUnique)
				binary.LittleEndian.PutUint32(rep[8:12], st.ReportStartMM)
				binary.LittleEndian.PutUint32(rep[12:16], mmTime)
				binary.LittleEndian.PutUint32(rep[16:20], st.ReportFrames)
				// num_drops=0, last_frame_delay=0, audio_delay=0
				st.ReportFrames = 0
				st.ReportLastAt = time.Now()
				s.streamsMu.Unlock()
				_ = s.displayCh.SendMsg(SpiceMsgcDisplayStreamReport, rep)
				goto emitFrame
			}
		}
	}
	s.streamsMu.Unlock()

emitFrame:
	if st == nil || s.events.OnVideoFrame == nil {
		return
	}

	var kind uint8
	isKey := false
	switch codecType {
	case SpiceCodecMJPEG:
		kind = RemoteFrameMJPEG
		isKey = true
		// Strip 12B FRAME_EX header if JPEG SOI (0xFF 0xD8) starts at offset 12
		if len(payload) > 14 && (payload[0] != 0xFF || payload[1] != 0xD8) && payload[12] == 0xFF && payload[13] == 0xD8 {
			payload = payload[12:]
		}
	case SpiceCodecH264:
		kind = RemoteFrameH264
		payload = stripOptionalFrameExAnnexB(payload)
		isKey = isH264Keyframe(payload)
	case SpiceCodecH265:
		kind = RemoteFrameH265
		payload = stripOptionalFrameExAnnexB(payload)
		isKey = isH265Keyframe(payload)
	default:
		return
	}

	pkt := PackRemoteVideoFrame(kind, isKey, uint16(id), mmTime, destLeft, destTop, destW, destH, payload)
	s.events.OnVideoFrame(pkt)
}

// handleDrawCopyFallback extracts inline SPICE_IMAGE_TYPE_JPEG (105) from DRAW_COPY (304)
// so static pre-stream login screens can render cleanly on the browser canvas.
func (s *SpiceSession) handleDrawCopyFallback(b []byte) {
	// SpiceMsgDisplayDrawCopy starts with SpiceMsgDisplayBase:
	// [0..3] surface_id, [4..19] box SpiceRect (top, left, bottom, right), [20] clip.type
	if len(b) < 25 || s.events.OnVideoFrame == nil {
		return
	}
	surfID := binary.LittleEndian.Uint32(b[0:4])
	if surfID != 0 {
		return
	}
	top := int32(binary.LittleEndian.Uint32(b[4:8]))
	left := int32(binary.LittleEndian.Uint32(b[8:12]))
	bottom := int32(binary.LittleEndian.Uint32(b[12:16]))
	right := int32(binary.LittleEndian.Uint32(b[16:20]))
	off := 21
	if b[20] == 1 { // clip RECTS
		if off+4 > len(b) {
			return
		}
		nr := int(binary.LittleEndian.Uint32(b[off : off+4]))
		off += 4 + nr*16
	}
	// SpiceCopy starts with u32 src_bitmap (offset into message body)
	if off+4 > len(b) {
		return
	}
	imgOff := int(binary.LittleEndian.Uint32(b[off : off+4]))
	// SpiceImageDescriptor (18 bytes): u64 id, u8 type, u8 flags, u32 width, u32 height
	if imgOff <= 0 || imgOff+18+4 > len(b) {
		return
	}
	imgType := b[imgOff+8]
	if imgType != 105 { // SPICE_IMAGE_TYPE_JPEG
		return
	}
	jpgLen := int(binary.LittleEndian.Uint32(b[imgOff+18 : imgOff+22]))
	if jpgLen <= 0 || imgOff+22+jpgLen > len(b) {
		return
	}
	jpg := b[imgOff+22 : imgOff+22+jpgLen]
	pkt := PackRemoteVideoFrame(RemoteFrameJPEGRect, true, 0, 0, left, top, right-left, bottom-top, jpg)
	s.events.OnVideoFrame(pkt)
}

// PackRemoteVideoFrame packs our 24-byte WebSocket binary video frame header + raw payload.
func PackRemoteVideoFrame(kind uint8, isKey bool, streamID uint16, mmTime uint32, x, y, w, h int32, payload []byte) []byte {
	out := make([]byte, 24+len(payload))
	out[0] = kind
	if isKey {
		out[1] = 1
	}
	binary.LittleEndian.PutUint16(out[2:4], streamID)
	binary.LittleEndian.PutUint32(out[4:8], mmTime)
	binary.LittleEndian.PutUint32(out[8:12], uint32(x))
	binary.LittleEndian.PutUint32(out[12:16], uint32(y))
	binary.LittleEndian.PutUint32(out[16:20], uint32(w))
	binary.LittleEndian.PutUint32(out[20:24], uint32(h))
	copy(out[24:], payload)
	return out
}

func hasAnnexBStartCode(b []byte) bool {
	if len(b) >= 4 && b[0] == 0 && b[1] == 0 && b[2] == 0 && b[3] == 1 {
		return true
	}
	if len(b) >= 3 && b[0] == 0 && b[1] == 0 && b[2] == 1 {
		return true
	}
	return false
}

// stripOptionalFrameExAnnexB defensively strips CMSSZTE's 12-byte FRAME_EX prefix if present.
func stripOptionalFrameExAnnexB(b []byte) []byte {
	if hasAnnexBStartCode(b) {
		return b
	}
	if len(b) > 15 && hasAnnexBStartCode(b[12:]) {
		return b[12:]
	}
	return b
}

func isH264Keyframe(b []byte) bool {
	for i := 0; i+4 < len(b); i++ {
		if b[i] == 0 && b[i+1] == 0 {
			var nalIdx int
			if b[i+2] == 1 {
				nalIdx = i + 3
			} else if b[i+2] == 0 && i+4 < len(b) && b[i+3] == 1 {
				nalIdx = i + 4
			} else {
				continue
			}
			nalType := b[nalIdx] & 0x1F
			if nalType == 5 || nalType == 7 { // IDR or SPS
				return true
			}
			i = nalIdx
		}
	}
	return false
}

func isH265Keyframe(b []byte) bool {
	for i := 0; i+4 < len(b); i++ {
		if b[i] == 0 && b[i+1] == 0 {
			var nalIdx int
			if b[i+2] == 1 {
				nalIdx = i + 3
			} else if b[i+2] == 0 && i+4 < len(b) && b[i+3] == 1 {
				nalIdx = i + 4
			} else {
				continue
			}
			nalType := (b[nalIdx] >> 1) & 0x3F
			if nalType == 19 || nalType == 20 || nalType == 32 || nalType == 33 { // IDR_W_RADL, IDR_N_LP, VPS, SPS
				return true
			}
			i = nalIdx
		}
	}
	return false
}

// ---------- Inputs C2S Methods (Stage 0 Verified Wire Structs) ----------

func (s *SpiceSession) SendMousePosition(x, y uint32, buttons uint16, displayID uint8) error {
	if !s.InputsAvailable() {
		return errors.New("键鼠通道不可用")
	}
	var b [11]byte
	binary.LittleEndian.PutUint32(b[0:4], x)
	binary.LittleEndian.PutUint32(b[4:8], y)
	binary.LittleEndian.PutUint16(b[8:10], buttons)
	b[10] = displayID
	return s.inputsCh.SendMsg(SpiceMsgcInputsMousePosition, b[:])
}

func (s *SpiceSession) SendMouseMotion(dx, dy int32, buttons uint16) error {
	if !s.InputsAvailable() {
		return errors.New("键鼠通道不可用")
	}
	var b [10]byte
	binary.LittleEndian.PutUint32(b[0:4], uint32(dx))
	binary.LittleEndian.PutUint32(b[4:8], uint32(dy))
	binary.LittleEndian.PutUint16(b[8:10], buttons)
	return s.inputsCh.SendMsg(SpiceMsgcInputsMouseMotion, b[:])
}

func (s *SpiceSession) SendMousePress(button uint8, buttons uint16) error {
	if !s.InputsAvailable() {
		return errors.New("键鼠通道不可用")
	}
	var b [3]byte
	b[0] = button
	binary.LittleEndian.PutUint16(b[1:3], buttons)
	return s.inputsCh.SendMsg(SpiceMsgcInputsMousePress, b[:])
}

func (s *SpiceSession) SendMouseRelease(button uint8, buttons uint16) error {
	if !s.InputsAvailable() {
		return errors.New("键鼠通道不可用")
	}
	var b [3]byte
	b[0] = button
	binary.LittleEndian.PutUint16(b[1:3], buttons)
	return s.inputsCh.SendMsg(SpiceMsgcInputsMouseRelease, b[:])
}

func (s *SpiceSession) SendKeyDown(scancode uint32) error {
	if !s.InputsAvailable() {
		return errors.New("键鼠通道不可用")
	}
	var b [4]byte
	binary.LittleEndian.PutUint32(b[0:4], scancode)
	return s.inputsCh.SendMsg(SpiceMsgcInputsKeyDown, b[:])
}

func (s *SpiceSession) SendKeyUp(scancode uint32) error {
	if !s.InputsAvailable() {
		return errors.New("键鼠通道不可用")
	}
	var b [4]byte
	binary.LittleEndian.PutUint32(b[0:4], scancode)
	return s.inputsCh.SendMsg(SpiceMsgcInputsKeyUp, b[:])
}

func (s *SpiceSession) SendKeyModifiers(mods uint16) error {
	if !s.InputsAvailable() {
		return errors.New("键鼠通道不可用")
	}
	var b [2]byte
	binary.LittleEndian.PutUint16(b[0:2], mods)
	return s.inputsCh.SendMsg(SpiceMsgcInputsKeyModifiers, b[:])
}
