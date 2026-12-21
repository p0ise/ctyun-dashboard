package ydpc

import (
	"ctyun-dashboard/internal/config"

	"bufio"
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

const (
	ScgCemBaseURL = "https://api.soho.komect.com:1443"
	ScgCemSDKUA   = "cdpsdk-macos-2.18.21(2.18.21.159)"
	ScgTLSSNI     = "scg.soho.komect.com"

	scgDataType    = byte(1)
	scgControlType = byte(2)
	scgTrunkSwitch = byte(5)

	scgChMain    = uint64(1)
	scgChDisplay = uint64(2)
	scgChInputs  = uint64(3)
	scgChCursor  = uint64(4)
)

type cemCredentials struct {
	clientID  string
	publicKey *rsa.PublicKey
}

func readCEM() (*cemCredentials, error) {
	const name = "ydpc-cem.json"
	var cfg struct {
		ClientID  string               `json:"client_id"`
		PublicKey config.PlatformBytes `json:"public_key"`
	}
	if err := config.ReadPlatform(name, &cfg); err != nil {
		return nil, err
	}
	if len(cfg.ClientID) != 16 {
		return nil, config.InvalidPlatform(name)
	}
	for _, r := range cfg.ClientID {
		if r < 33 || r > 126 {
			return nil, config.InvalidPlatform(name)
		}
	}
	pub, err := x509.ParsePKIXPublicKey(cfg.PublicKey)
	key, ok := pub.(*rsa.PublicKey)
	if err != nil || !ok || key.Size() < 128 {
		return nil, config.InvalidPlatform(name)
	}
	return &cemCredentials{cfg.ClientID, key}, nil
}

type scgResources struct {
	Ext    config.PlatformBytes `json:"ext"`
	Client config.PlatformBytes `json:"client"`
	Attach config.PlatformBytes `json:"attach"`
	Mouse  config.PlatformBytes `json:"mouse"`
	block  cipher.Block
	base   uint64
}

func scgControl(kind uint16, words ...uint32) []byte {
	b := make([]byte, 6+4*len(words))
	binary.LittleEndian.PutUint16(b, kind)
	binary.LittleEndian.PutUint32(b[2:], uint32(len(b)-6))
	for i, v := range words {
		binary.LittleEndian.PutUint32(b[6+i*4:], v)
	}
	return b
}

func scgExtension() []byte {
	b := []byte{1, 0, 0}
	field := func(tag byte, value []byte) {
		b = append(b, tag)
		b = binary.BigEndian.AppendUint16(b, uint16(len(value)))
		b = append(b, value...)
	}
	field(0xf3, binary.BigEndian.AppendUint64(nil, 0x10820))
	field(0xf1, []byte{1})
	field(0xf2, []byte{4})
	binary.BigEndian.PutUint16(b[1:], uint16(len(b)-3))
	return b
}

func readSCG() (*scgResources, error) {
	const name = "ydpc-scg.json"
	var cfg struct {
		scgResources
		Key     config.PlatformBytes `json:"key"`
		Counter config.PlatformBytes `json:"counter"`
	}
	if err := config.ReadPlatform(name, &cfg); err != nil {
		return nil, err
	}
	// beta.1 accepted a complete set of four extra frame fields. Validate
	// their legacy lengths, but never transmit operator-provided frames.
	legacy := cfg.Ext != nil || cfg.Client != nil || cfg.Attach != nil || cfg.Mouse != nil
	if len(cfg.Key) != 16 || len(cfg.Counter) != 8 || legacy && (len(cfg.Ext) != 22 || len(cfg.Client) != 26 || len(cfg.Attach) != 6 || len(cfg.Mouse) != 10) {
		return nil, config.InvalidPlatform(name)
	}
	block, err := aes.NewCipher(cfg.Key)
	if err != nil {
		return nil, config.InvalidPlatform(name)
	}
	cfg.Attach = scgControl(104)
	cfg.Mouse = scgControl(105, 2)
	cfg.Client = scgControl(114, 16, 100, 8, 0x10820, 0)
	cfg.Ext = scgExtension()
	cfg.block = block
	cfg.base = binary.LittleEndian.Uint64(cfg.Counter)
	return &cfg.scgResources, nil
}

type ScgMaterialPresence struct {
	ScAuthCode bool
	VmID       bool
	ScgIP      bool
	ScgPort    bool
}

func DescribeScgMaterialPresence(firmAuth map[string]any) ScgMaterialPresence {
	if firmAuth == nil {
		return ScgMaterialPresence{}
	}
	return ScgMaterialPresence{
		ScAuthCode: strings.TrimSpace(strOf(firmAuth["scAuthCode"])) != "",
		VmID:       firstNonEmpty(strOf(firmAuth["vmId"]), strOf(firmAuth["vmID"]), strOf(firmAuth["uuid"])) != "",
		ScgIP:      firstNonEmpty(strOf(firmAuth["scgIp"]), strOf(firmAuth["scgIpv6"])) != "",
		ScgPort:    intOf(firmAuth["scgTcpPort"], intOf(firmAuth["scgPort"], 0)) > 0,
	}
}

func (c *cemCredentials) encryptVmID(vmID string) (string, error) {
	ct, err := rsa.EncryptPKCS1v15(rand.Reader, c.publicKey, []byte(vmID))
	if err != nil {
		return "", err
	}
	return "{rsa}" + base64.StdEncoding.EncodeToString(ct), nil
}

func cemRequest(method, path string, hdr http.Header, body []byte, timeout time.Duration) (int, map[string]any, error) {
	u := ScgCemBaseURL + path
	tr := &http.Transport{}
	defer tr.CloseIdleConnections()
	cli := &http.Client{Transport: tr, Timeout: timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequest(method, u, bytes.NewReader(body))
	if err != nil {
		return 0, nil, err
	}
	req.Header = hdr.Clone()
	resp, err := cli.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	var out map[string]any
	if err := config.DecodeObject(raw, &out); err != nil {
		return resp.StatusCode, nil, err
	}
	return resp.StatusCode, out, nil
}

func (c *cemCredentials) headers(accessToken string) http.Header {
	h := http.Header{}
	h.Set("Content-Type", "application/json")
	h.Set("gzs-client-id", c.clientID)
	h.Set("gzs-timestamp", strconv.FormatInt(time.Now().UnixMilli(), 10))
	h.Set("sc-terminal-sn", "")
	h.Set("sc-network-type", "2")
	h.Set("sc-unit-type", "MacBookPro")
	h.Set("User-Agent", ScgCemSDKUA)
	if accessToken != "" {
		h.Set("Authorization", "Bearer "+accessToken)
	}
	return h
}

type CemBootResult struct {
	OK         bool
	Pending    bool
	Host       string
	Port       int
	ScAuthCode string
	VmID       string
	Message    string
}

func (c *cemCredentials) bootVM(firmAuth map[string]any, maxWaitSeconds int) CemBootResult {
	if maxWaitSeconds <= 0 {
		maxWaitSeconds = 180
	}
	scAuthCode := strings.TrimSpace(strOf(firmAuth["scAuthCode"]))
	vmID := firstNonEmpty(strOf(firmAuth["vmId"]), strOf(firmAuth["vmID"]), strOf(firmAuth["uuid"]))
	bizCode := firstNonEmpty(strOf(firmAuth["bizCode"]), "10002")
	if scAuthCode == "" || vmID == "" {
		return CemBootResult{Message: "SCG_CEM_MATERIAL_MISSING: 缺少 scAuthCode 或 vmId"}
	}

	// Step 1: OAuth ext-grant
	form := url.Values{}
	form.Set("grant_type", "ext")
	form.Set("client_id", c.clientID)
	form.Set("bizCode", bizCode)
	form.Set("token", scAuthCode)
	form.Set("source", "biz")
	h1 := http.Header{"Content-Type": []string{"application/x-www-form-urlencoded"}, "User-Agent": []string{ScgCemSDKUA}}
	_, obj1, err := cemRequest(http.MethodPost, "/gzs/auth/oauth/token", h1, []byte(form.Encode()), 20*time.Second)
	if err != nil {
		return CemBootResult{Message: "CEM OAuth 失败: " + err.Error()}
	}
	if strOf(obj1["code"]) != "00000" {
		return CemBootResult{Message: fmt.Sprintf("CEM OAuth 错误: %s", strOf(obj1["msg"]))}
	}
	d1, _ := obj1["data"].(map[string]any)
	accessToken := strOf(d1["access_token"])
	if accessToken == "" {
		return CemBootResult{Message: "CEM OAuth 未返回 access_token"}
	}

	encVmID, err := c.encryptVmID(vmID)
	if err != nil {
		return CemBootResult{Message: err.Error()}
	}

	// Step 2: getConnectInfo (with cold-boot retries)
	deadline := time.Now().Add(time.Duration(maxWaitSeconds) * time.Second)
	var connData map[string]any
	for time.Now().Before(deadline) {
		body2, _ := json.Marshal(map[string]any{"vmId": encVmID})
		status, obj2, err2 := cemRequest(http.MethodPost, "/sc/open-portal/openapi/terminal/v1/getConnectInfo", c.headers(accessToken), body2, 120*time.Second)
		if err2 == nil && status < 500 && strOf(obj2["code"]) == "00000" {
			if d2, ok := obj2["data"].(map[string]any); ok {
				connData = d2
				break
			}
		}
		if err2 != nil || status >= 500 {
			if time.Until(deadline) <= 5*time.Second {
				return CemBootResult{Pending: true, Message: "CEM 正在开机准备中"}
			}
			time.Sleep(5 * time.Second)
			continue
		}
		return CemBootResult{Message: fmt.Sprintf("CEM getConnectInfo 失败: %s", strOf(obj2["msg"]))}
	}
	if connData == nil {
		return CemBootResult{Pending: true, Message: "CEM getConnectInfo 等待超时"}
	}

	host := firstNonEmpty(strOf(connData["scgIp"]), strOf(connData["scgIpv6"]))
	port := intOf(connData["scgTcpPort"], intOf(connData["scgPort"], 0))
	sessCode := firstNonEmpty(strOf(connData["scAuthCode"]), scAuthCode)
	traceID := strOf(connData["traceId"])
	readyStatus := strOf(connData["readyStatus"])

	// Step 3: Poll getVmReadyStatus if needed
	if traceID != "" && readyStatus != "1" {
		for polls := 0; polls < 12 && time.Now().Before(deadline); polls++ {
			time.Sleep(5 * time.Second)
			body3, _ := json.Marshal(map[string]any{"vmId": encVmID, "traceId": traceID})
			_, obj3, err3 := cemRequest(http.MethodPost, "/sc/open-portal/openapi/terminal/v1/getVmReadyStatus", c.headers(accessToken), body3, 20*time.Second)
			if err3 != nil || obj3 == nil {
				continue
			}
			if d3, ok := obj3["data"].(map[string]any); ok {
				if c := strOf(d3["scAuthCode"]); c != "" {
					sessCode = c
				}
				if strOf(d3["readyStatus"]) == "1" {
					readyStatus = "1"
					break
				}
			}
		}
	}

	if readyStatus != "1" {
		return CemBootResult{Pending: true, Message: fmt.Sprintf("CEM 等待开机就绪（readyStatus=%s）", readyStatus)}
	}
	if host == "" || port <= 0 || sessCode == "" {
		return CemBootResult{Pending: true, Message: "SCG_CEM_MATERIAL_MISSING: CEM 未返回完整拨号材料"}
	}
	return CemBootResult{
		OK:         true,
		Host:       host,
		Port:       port,
		ScAuthCode: sessCode,
		VmID:       vmID,
		Message:    "SCG CEM 会话就绪",
	}
}

// ---------- S2 Custom AES-128-CTR Auth + TLS Upgrade ----------

func (resrc *scgResources) scgAesCtrStream(plain []byte) []byte {

	out := make([]byte, len(plain))
	var ctrBlock [16]byte
	var ks [16]byte
	base := resrc.base
	for i := 0; i < len(plain); i += 16 {
		blkIdx := uint64(i / 16)
		binary.LittleEndian.PutUint64(ctrBlock[0:8], base+blkIdx)
		binary.LittleEndian.PutUint64(ctrBlock[8:16], base)
		resrc.block.Encrypt(ks[:], ctrBlock[:])
		end := i + 16
		if end > len(plain) {
			end = len(plain)
		}
		for j := i; j < end; j++ {
			out[j] = plain[j] ^ ks[j-i]
		}
	}
	return out
}

func (resrc *scgResources) buildScgAuthPacket(scAuthCode, vmID string) []byte {
	tlv := []byte(scAuthCode + "|" + vmID)
	inner := make([]byte, 13+len(tlv))
	binary.BigEndian.PutUint16(inner[0:2], 0x0002)
	binary.BigEndian.PutUint64(inner[2:10], uint64(time.Now().Unix()))
	inner[10] = 0x03
	binary.BigEndian.PutUint16(inner[11:13], uint16(len(tlv)))
	copy(inner[13:], tlv)

	enc := resrc.scgAesCtrStream(inner)
	pkt := make([]byte, 2+len(enc))
	pkt[0] = 0x01
	pkt[1] = byte(len(enc) & 0xff)
	copy(pkt[2:], enc)
	return pkt
}

func (resrc *scgResources) scgConnect(host string, port int, scAuthCode, vmID string, timeout time.Duration) (*tls.Conn, uint32, error) {
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	cfg, err := config.GatewayTLS(ScgTLSSNI)
	if err != nil {
		return nil, 0, err
	}
	raw, err := net.DialTimeout("tcp", net.JoinHostPort(host, strconv.Itoa(port)), timeout)
	if err != nil {
		return nil, 0, err
	}
	_ = raw.SetDeadline(time.Now().Add(timeout))
	if _, err := raw.Write(resrc.buildScgAuthPacket(scAuthCode, vmID)); err != nil {
		_ = raw.Close()
		return nil, 0, err
	}
	reply := make([]byte, 128)
	n, err := raw.Read(reply)
	if err != nil && n == 0 {
		_ = raw.Close()
		return nil, 0, errors.New("SCG_AUTH_NO_RESPONSE")
	}
	resp := reply[:n]
	if len(resp) == 0 {
		_ = raw.Close()
		return nil, 0, errors.New("SCG_AUTH_NO_RESPONSE")
	}
	if resp[0] == 0x0b {
		_ = raw.Close()
		return nil, 0, errors.New("SCG_AUTH_DOWNGRADE")
	}
	if resp[0] != 0x00 {
		_ = raw.Close()
		return nil, 0, fmt.Errorf("SCG_AUTH_FAILED(0x%02x)", resp[0])
	}
	if len(resp) < 9 {
		_ = raw.Close()
		return nil, 0, errors.New("SCG_AUTH_SHORT_REPLY")
	}
	sid := (uint32(resp[6]) << 16) | (uint32(resp[7]) << 8) | uint32(resp[8])
	_ = raw.SetDeadline(time.Time{})

	tc := tls.Client(raw, cfg)
	_ = tc.SetDeadline(time.Now().Add(timeout))
	if err := tc.Handshake(); err != nil {
		_ = raw.Close()
		return nil, 0, err
	}
	_ = tc.SetDeadline(time.Time{})
	return tc, sid, nil
}

// ---------- S3 Chuanyun 24B Trunk + SPICE ----------

type scgFrame struct {
	PktType byte
	Field1  uint64
	Field2  uint64
	Payload []byte
}

func packScgFrame(pktType byte, field1, field2 uint64, payload []byte) []byte {
	out := make([]byte, 24+len(payload))
	out[0] = 1
	out[1] = pktType
	binary.LittleEndian.PutUint16(out[2:4], uint16(len(payload)))
	binary.LittleEndian.PutUint64(out[8:16], field1)
	binary.LittleEndian.PutUint64(out[16:24], field2)
	copy(out[24:], payload)
	return out
}

// Peek through the entire frame before consuming anything. A read deadline
// can expire in either the header or the payload during the hold loop.
func (s *scgSession) readFrame(timeout time.Duration) (*scgFrame, error) {
	if err := s.conn.SetReadDeadline(time.Now().Add(timeout)); err != nil {
		return nil, err
	}
	const header = 24
	if s.reader == nil {
		s.reader = bufio.NewReaderSize(s.conn, header+65535)
	}
	hdr, err := s.reader.Peek(header)
	if err != nil {
		return nil, err
	}
	n := header + int(binary.LittleEndian.Uint16(hdr[2:4]))
	raw, err := s.reader.Peek(n)
	if err != nil {
		return nil, err
	}
	fr := &scgFrame{
		PktType: raw[1],
		Field1:  binary.LittleEndian.Uint64(raw[8:16]),
		Field2:  binary.LittleEndian.Uint64(raw[16:24]),
		Payload: bytes.Clone(raw[header:]),
	}
	_, err = s.reader.Discard(n)
	return fr, err
}

type scgSession struct {
	reader                      *bufio.Reader
	conn                        net.Conn
	sid                         uint64
	resources                   *scgResources
	result                      ScgSessionResult
	markReceived, surfaceOrCopy bool
}

func (s *scgSession) send(channel uint64, payload []byte) error {
	if _, err := s.conn.Write(packScgFrame(scgDataType, s.sid, channel, payload)); err != nil {
		return err
	}
	s.result.Responses++
	return nil
}

// A control request can arrive while waiting for either authentication
// response, MAIN_INIT, CHANNELS_LIST or a display MARK.
func (s *scgSession) reply(fr *scgFrame) error {
	if fr.PktType != scgDataType || len(fr.Payload) < 6 {
		return nil
	}
	switch binary.LittleEndian.Uint16(fr.Payload) {
	case 4: // PING
		pong := append([]byte(nil), fr.Payload...)
		binary.LittleEndian.PutUint16(pong, 3)
		binary.LittleEndian.PutUint32(pong[2:], uint32(len(pong)-6))
		return s.send(fr.Field2, pong)
	case 3: // SET_ACK
		var generation uint32
		if len(fr.Payload) >= 10 {
			generation = binary.LittleEndian.Uint32(fr.Payload[6:])
		}
		return s.send(fr.Field2, scgControl(1, generation))
	}
	return nil
}

func (s *scgSession) display(payload []byte) error {
	for _, msg := range decodeScgDisplayPayload(payload) {
		if response := observeScgDisplayMessage(msg, &s.markReceived, &s.surfaceOrCopy); len(response) > 0 {
			if err := s.send(scgChDisplay, response); err != nil {
				return err
			}
		}
	}
	return nil
}

func (s *scgSession) readHandshake(deadline time.Time, target uint64) (*scgFrame, error) {
	fr, err := s.readFrame(time.Until(deadline))
	if err != nil {
		return nil, err
	}
	s.result.Frames++
	if err := s.reply(fr); err != nil {
		return nil, err
	}
	// While authenticating other channels, DISPLAY can already be active.
	if fr.PktType == scgDataType && fr.Field2 == scgChDisplay && target != scgChDisplay {
		if err := s.display(fr.Payload); err != nil {
			return nil, err
		}
	}
	return fr, nil
}

func (s *scgSession) scgAuthChannel(chID uint64, chType byte, connID uint32, vmIDInt uint32, timeout time.Duration) error {
	conn, sid := s.conn, s.sid
	ext := append([]byte{}, s.resources.Ext...)
	ext[len(ext)-1] = chType
	if vmIDInt > 0 {
		binary.BigEndian.PutUint32(ext[10:14], vmIDInt)
	}
	if _, err := conn.Write(packScgFrame(scgDataType, sid, chID, ext)); err != nil {
		return err
	}

	var redq []byte
	if chType == 1 || chType == 2 || chType == 5 || chType == 6 {
		redq = make([]byte, 42)
		copy(redq[0:4], "REDQ")
		binary.LittleEndian.PutUint32(redq[4:8], 2)
		binary.LittleEndian.PutUint32(redq[8:12], 2)
		binary.LittleEndian.PutUint32(redq[12:16], 26)
		binary.LittleEndian.PutUint32(redq[16:20], connID)
		redq[20] = chType
		binary.LittleEndian.PutUint32(redq[22:26], 1)
		binary.LittleEndian.PutUint32(redq[26:30], 1)
		binary.LittleEndian.PutUint32(redq[30:34], 18)
		binary.LittleEndian.PutUint32(redq[34:38], 0x09)
		binary.LittleEndian.PutUint32(redq[38:42], 0x0f)
	} else {
		redq = make([]byte, 38)
		copy(redq[0:4], "REDQ")
		binary.LittleEndian.PutUint32(redq[4:8], 2)
		binary.LittleEndian.PutUint32(redq[8:12], 2)
		binary.LittleEndian.PutUint32(redq[12:16], 22)
		binary.LittleEndian.PutUint32(redq[16:20], connID)
		redq[20] = chType
		binary.LittleEndian.PutUint32(redq[22:26], 1)
		binary.LittleEndian.PutUint32(redq[30:34], 14)
		binary.LittleEndian.PutUint32(redq[34:38], 0x09)
	}
	f2 := make([]byte, 16+len(redq))
	_, _ = rand.Read(f2[:16])
	copy(f2[16:], redq)
	if _, err := conn.Write(packScgFrame(scgDataType, sid, chID, f2)); err != nil {
		return err
	}

	deadline := time.Now().Add(timeout)
	var spki []byte
	for time.Now().Before(deadline) {
		fr, err := s.readHandshake(deadline, chID)
		if err != nil {
			return err
		}
		if fr.PktType == scgDataType && fr.Field2 == chID && bytes.Contains(fr.Payload, []byte("REDQ")) {
			idx := bytes.Index(fr.Payload, []byte{0x30, 0x81, 0x9f, 0x30, 0x0d})
			if idx >= 0 && idx+162 <= len(fr.Payload) {
				spki = fr.Payload[idx : idx+162]
				break
			}
		}
	}
	if len(spki) == 0 {
		return fmt.Errorf("scg ch %d missing REDQ SPKI", chID)
	}
	pubAny, err := x509.ParsePKIXPublicKey(spki)
	if err != nil {
		return err
	}
	pub, ok := pubAny.(*rsa.PublicKey)
	if !ok {
		return errors.New("scg SPKI not RSA")
	}
	ticket, err := rsa.EncryptOAEP(sha1.New(), rand.Reader, pub, []byte{}, nil)
	if err != nil {
		return err
	}
	var authType [4]byte
	binary.LittleEndian.PutUint32(authType[:], 1)
	if _, err := conn.Write(packScgFrame(scgDataType, sid, chID, authType[:])); err != nil {
		return err
	}
	if _, err := conn.Write(packScgFrame(scgDataType, sid, chID, ticket)); err != nil {
		return err
	}
	for time.Now().Before(deadline) {
		fr, err := s.readHandshake(deadline, chID)
		if err != nil {
			return err
		}
		if fr.PktType == scgDataType && fr.Field2 == chID && len(fr.Payload) == 4 {
			if binary.LittleEndian.Uint32(fr.Payload) == 0 {
				return nil
			}
			return fmt.Errorf("scg ch %d auth code=%d", chID, binary.LittleEndian.Uint32(fr.Payload))
		}
	}
	return fmt.Errorf("scg ch %d auth timeout", chID)
}

type ScgSessionOptions struct {
	FirmAuth    map[string]any
	HoldSeconds int
	Timeout     time.Duration
	OnSlowPlane func()
	ShouldStop  func() bool
}

type ScgSessionResult struct {
	SessionID     uint32
	Channels      []string
	DisplayProven bool
	Frames        int
	Responses     int
}

type scgDisplayMessage struct {
	typ      uint16
	body     []byte
	consumed int
}

func decodeScgDisplayMessage(data []byte) (scgDisplayMessage, bool) {
	if len(data) >= 18 {
		typ := binary.LittleEndian.Uint16(data[8:10])
		size := uint64(binary.LittleEndian.Uint32(data[10:14]))
		if isKnownScgDisplayType(typ) && size <= uint64(len(data)-18) {
			end := 18 + int(size)
			return scgDisplayMessage{typ: typ, body: data[18:end], consumed: end}, true
		}
	}
	if len(data) >= 6 {
		typ := binary.LittleEndian.Uint16(data[0:2])
		size := uint64(binary.LittleEndian.Uint32(data[2:6]))
		if isKnownScgDisplayType(typ) && size <= uint64(len(data)-6) {
			end := 6 + int(size)
			return scgDisplayMessage{typ: typ, body: data[6:end], consumed: end}, true
		}
	}
	return scgDisplayMessage{}, false
}

func isKnownScgDisplayType(typ uint16) bool {
	switch typ {
	case 0x0001, 0x0003, 0x0004, 0x0005, 0x0006, 0x0065, 0x0066, 0x0130, 0x013a:
		return true
	default:
		return false
	}
}

func decodeScgDisplayPayload(payload []byte) []scgDisplayMessage {
	messages, ok := decodeScgDisplayMessages(payload)
	if ok {
		return messages
	}
	if len(payload) > 6 && payload[0] == 0 && payload[1] == 1 {
		messages, _ = decodeScgDisplayMessages(payload[6:])
	}
	return messages
}

func decodeScgDisplayMessages(payload []byte) ([]scgDisplayMessage, bool) {
	var messages []scgDisplayMessage
	for len(payload) > 0 {
		message, ok := decodeScgDisplayMessage(payload)
		if !ok {
			return messages, len(messages) > 0
		}
		messages = append(messages, message)
		payload = payload[message.consumed:]
	}
	return messages, len(messages) > 0
}

func observeScgDisplayMessage(message scgDisplayMessage, markReceived, surfaceOrCopy *bool) []byte {
	switch message.typ {
	case 0x0066:
		*markReceived = true
	case 0x013a, 0x0130:
		*surfaceOrCopy = true
	case 0x0004:
		payload := make([]byte, 6+len(message.body))
		binary.LittleEndian.PutUint16(payload[0:2], 0x0005)
		binary.LittleEndian.PutUint32(payload[2:6], uint32(len(message.body)))
		copy(payload[6:], message.body)
		return payload
	case 0x0003:
		gen := uint32(1)
		if len(message.body) >= 4 {
			gen = binary.LittleEndian.Uint32(message.body[:4])
		}
		payload := make([]byte, 10)
		binary.LittleEndian.PutUint16(payload[0:2], 0x0006)
		binary.LittleEndian.PutUint32(payload[2:6], 4)
		binary.LittleEndian.PutUint32(payload[6:10], gen)
		return payload
	}
	return nil
}

func RunScgSession(opts ScgSessionOptions) (ScgSessionResult, error) {
	resrc, err := readSCG()
	if err != nil {
		return ScgSessionResult{}, err
	}
	cem, err := readCEM()
	if err != nil {
		return ScgSessionResult{}, err
	}
	boot := cem.bootVM(opts.FirmAuth, 60)
	if !boot.OK {
		return ScgSessionResult{}, errors.New("SCG_CEM_NOT_READY: " + boot.Message)
	}
	tc, sessionID, err := resrc.scgConnect(boot.Host, boot.Port, boot.ScAuthCode, boot.VmID, opts.Timeout)
	if err != nil {
		return ScgSessionResult{}, err
	}
	defer tc.Close()

	sess := scgSession{conn: tc, resources: resrc, result: ScgSessionResult{SessionID: sessionID}}
	first, err := sess.readFrame(3 * time.Second)
	if err != nil {
		return ScgSessionResult{}, err
	}
	sess.sid = first.Field1
	vmIDNum, _ := strconv.ParseUint(boot.VmID, 10, 32)

	if err := sess.handshake(uint32(vmIDNum)); err != nil {
		return sess.result, err
	}
	return sess.hold(opts)
}

func (s *scgSession) handshake(vmID uint32) error {
	if err := s.scgAuthChannel(scgChMain, 1, 0, vmID, 40*time.Second); err != nil {
		return err
	}
	s.result.Channels = append(s.result.Channels, "MAIN")
	var spiceSessionID uint32
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		fr, err := s.readHandshake(deadline, scgChMain)
		if err != nil {
			return fmt.Errorf("SCG MAIN_INIT: %w", err)
		}
		if fr.PktType != scgDataType || fr.Field2 != scgChMain || len(fr.Payload) < 10 || binary.LittleEndian.Uint16(fr.Payload) != 0x67 {
			continue
		}
		size := binary.LittleEndian.Uint32(fr.Payload[2:6])
		if size < 4 || size > uint32(len(fr.Payload)-6) {
			return errors.New("invalid SCG MAIN_INIT size")
		}
		spiceSessionID = binary.LittleEndian.Uint32(fr.Payload[6:])
		break
	}
	if spiceSessionID == 0 {
		return errors.New("SCG MAIN_INIT missing nonzero session ID")
	}
	if err := s.send(scgChMain, s.resources.Client); err != nil {
		return err
	}
	if err := s.send(scgChMain, s.resources.Attach); err != nil {
		return err
	}

	// CHANNELS_LIST and MARK are optional in the legacy handshake.
	deadline = time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		fr, err := s.readHandshake(deadline, scgChMain)
		if err != nil {
			if errors.Is(err, os.ErrDeadlineExceeded) {
				break
			}
			return err
		}
		if fr.PktType == scgDataType && fr.Field2 == scgChMain && len(fr.Payload) >= 6 && binary.LittleEndian.Uint16(fr.Payload) == 0x68 {
			break
		}
	}
	if err := s.scgAuthChannel(scgChDisplay, 2, spiceSessionID, vmID, 120*time.Second); err != nil {
		return err
	}
	s.result.Channels = append(s.result.Channels, "DISPLAY")
	dinit := make([]byte, 20)
	binary.LittleEndian.PutUint16(dinit[0:2], 0x0065)
	binary.LittleEndian.PutUint32(dinit[2:6], 14)
	dinit[6] = 1
	binary.LittleEndian.PutUint64(dinit[7:15], 20*1024*1024)
	dinit[15] = 1
	binary.LittleEndian.PutUint32(dinit[16:20], 0x7ffc00)

	if err := s.send(scgChDisplay, dinit); err != nil {
		return err
	}
	deadline = time.Now().Add(40 * time.Second)
	for i := 0; i < 20 && time.Now().Before(deadline) && !s.markReceived; i++ {
		if _, err := s.readHandshake(deadline, 0); err != nil {
			if errors.Is(err, os.ErrDeadlineExceeded) {
				break
			}
			return err
		}
	}
	if err := s.scgAuthChannel(scgChInputs, 3, spiceSessionID, vmID, 60*time.Second); err == nil {
		s.result.Channels = append(s.result.Channels, "INPUTS")
	}
	if err := s.scgAuthChannel(scgChCursor, 4, spiceSessionID, vmID, 60*time.Second); err == nil {
		s.result.Channels = append(s.result.Channels, "CURSOR")
	}
	return nil
}

func (s *scgSession) hold(opts ScgSessionOptions) (ScgSessionResult, error) {
	tc := s.conn
	// Dual-plane hold (1s fast / 25s slow)
	hold := opts.HoldSeconds
	if hold <= 0 {
		hold = 900
	}
	endAt := time.Now().Add(time.Duration(hold) * time.Second)
	lastSlow := time.Time{}

	for time.Now().Before(endAt) {
		if opts.ShouldStop != nil && opts.ShouldStop() {
			break
		}
		if lastSlow.IsZero() || time.Since(lastSlow) >= 25*time.Second {
			if err := s.send(scgChMain, s.resources.Mouse); err != nil {
				return s.result, err
			}
			if opts.OnSlowPlane != nil {
				opts.OnSlowPlane()
			}
			lastSlow = time.Now()
		}
		fr, err := s.readFrame(time.Second)
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			break
		}
		s.result.Frames++
		if fr.PktType == scgTrunkSwitch && len(fr.Payload) >= 32 {
			pay := append([]byte{}, fr.Payload[:32]...)
			if pay[20] > 6 {
				pay[20] = 6
			}
			_, _ = tc.Write(packScgFrame(scgTrunkSwitch, fr.Field1, fr.Field2, pay))
			s.result.Responses++
			continue
		}
		if fr.PktType == scgDataType && fr.Field2 == scgChDisplay {
			if err := s.display(fr.Payload); err != nil {
				return s.result, err
			}
		} else if err := s.reply(fr); err != nil {
			return s.result, err
		}
	}
	s.result.DisplayProven = s.markReceived && s.surfaceOrCopy
	return s.result, nil
}
