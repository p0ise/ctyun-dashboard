package ydpc

import (
	"bytes"
	"crypto/aes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	ScgCemBaseURL   = "https://api.soho.komect.com:1443"
	ScgCemClientID  = "sc-user-5e38ece5"
	ScgCemSDKUA     = "cdpsdk-macos-2.18.21(2.18.21.159)"
	ScgCemRSAPubB64 = "MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQDRwADvpa+s20CapaSeDeWAfRKbK5zD91jIUxNDe/2twuvKdQA+Ln3VWFtL8opVod0ebqQanpVb/uITI56GcoVdSzis2IgqIkVvN+iOPH+on/FK+6EXYeIZn3MYmVxsmS0IVifVl2EGLeOCRMwjPmy9fHB+gByQtGnxAsknwBKUqQIDAQAB"
	ScgTLSSNI       = "scg.soho.komect.com"

	scgDataType    = byte(1)
	scgControlType = byte(2)
	scgTrunkSwitch = byte(5)

	scgChMain    = uint64(1)
	scgChDisplay = uint64(2)
	scgChInputs  = uint64(3)
	scgChCursor  = uint64(4)
)

var (
	scgExtInfoTpl, _   = hex.DecodeString("010013f300080000000000010820f1000101f2000104")
	scgClientInfo, _   = hex.DecodeString("7200140000001000000064000000080000002008010000000000")
	scgAttachMsg, _    = hex.DecodeString("680000000000")
	scgMouseModeReq, _ = hex.DecodeString("69000400000002000000")
)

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

func cemEncryptVmID(vmID string) (string, error) {
	pub, err := parseSPKIPublicKeyFromB64(ScgCemRSAPubB64)
	if err != nil {
		return "", err
	}
	ct, err := rsa.EncryptPKCS1v15(rand.Reader, pub, []byte(vmID))
	if err != nil {
		return "", err
	}
	return "{rsa}" + base64.StdEncoding.EncodeToString(ct), nil
}

func cemRequest(method, path string, hdr http.Header, body []byte, timeout time.Duration, onLog func(string, string, string)) (int, map[string]any, error) {
	u := ScgCemBaseURL + path
	doReq := func(insecure bool) (*http.Response, error) {
		tr := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: insecure}}
		cli := &http.Client{Transport: tr, Timeout: timeout}
		req, err := http.NewRequest(method, u, bytes.NewReader(body))
		if err != nil {
			return nil, err
		}
		req.Header = hdr.Clone()
		return cli.Do(req)
	}
	resp, err := doReq(false)
	if err != nil && isCertChainError(err) {
		if onLog != nil {
			onLog("SCG", fmt.Sprintf("CEM TLS 证书校验降级: %v", err), "warning")
		}
		resp, err = doReq(true)
	}
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	var out map[string]any
	_ = json.Unmarshal(raw, &out)
	return resp.StatusCode, out, nil
}

func cemHeaders(accessToken string) http.Header {
	h := http.Header{}
	h.Set("Content-Type", "application/json")
	h.Set("gzs-client-id", ScgCemClientID)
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

func CemBootVm(firmAuth map[string]any, maxWaitSeconds int, onLog func(string, string, string)) CemBootResult {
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
	form.Set("client_id", ScgCemClientID)
	form.Set("bizCode", bizCode)
	form.Set("token", scAuthCode)
	form.Set("source", "biz")
	h1 := http.Header{"Content-Type": []string{"application/x-www-form-urlencoded"}, "User-Agent": []string{ScgCemSDKUA}}
	_, obj1, err := cemRequest(http.MethodPost, "/gzs/auth/oauth/token", h1, []byte(form.Encode()), 20*time.Second, onLog)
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

	encVmID, err := cemEncryptVmID(vmID)
	if err != nil {
		return CemBootResult{Message: err.Error()}
	}

	// Step 2: getConnectInfo (with cold-boot retries)
	deadline := time.Now().Add(time.Duration(maxWaitSeconds) * time.Second)
	var connData map[string]any
	for time.Now().Before(deadline) {
		body2, _ := json.Marshal(map[string]any{"vmId": encVmID})
		status, obj2, err2 := cemRequest(http.MethodPost, "/sc/open-portal/openapi/terminal/v1/getConnectInfo", cemHeaders(accessToken), body2, 120*time.Second, onLog)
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
			_, obj3, err3 := cemRequest(http.MethodPost, "/sc/open-portal/openapi/terminal/v1/getVmReadyStatus", cemHeaders(accessToken), body3, 20*time.Second, onLog)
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

func scgAesCtrStream(plain []byte) []byte {
	key := bytes.Repeat([]byte{0xFE}, 16)
	block, _ := aes.NewCipher(key)
	out := make([]byte, len(plain))
	var ctrBlock [16]byte
	var ks [16]byte
	base := uint64(0xfefefefefefefefe)
	for i := 0; i < len(plain); i += 16 {
		blkIdx := uint64(i / 16)
		binary.LittleEndian.PutUint64(ctrBlock[0:8], base+blkIdx)
		binary.LittleEndian.PutUint64(ctrBlock[8:16], base)
		block.Encrypt(ks[:], ctrBlock[:])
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

func buildScgAuthPacket(scAuthCode, vmID string) []byte {
	tlv := []byte(scAuthCode + "|" + vmID)
	inner := make([]byte, 13+len(tlv))
	binary.BigEndian.PutUint16(inner[0:2], 0x0002)
	binary.BigEndian.PutUint64(inner[2:10], uint64(time.Now().Unix()))
	inner[10] = 0x03
	binary.BigEndian.PutUint16(inner[11:13], uint16(len(tlv)))
	copy(inner[13:], tlv)

	enc := scgAesCtrStream(inner)
	pkt := make([]byte, 2+len(enc))
	pkt[0] = 0x01
	pkt[1] = byte(len(enc) & 0xff)
	copy(pkt[2:], enc)
	return pkt
}

func scgConnect(host string, port int, scAuthCode, vmID string, timeout time.Duration, onLog func(string, string, string)) (*tls.Conn, uint32, error) {
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	dialOnce := func(insecure bool) (*tls.Conn, uint32, error) {
		raw, err := net.DialTimeout("tcp", net.JoinHostPort(host, strconv.Itoa(port)), timeout)
		if err != nil {
			return nil, 0, err
		}
		_ = raw.SetDeadline(time.Now().Add(timeout))
		if _, err := raw.Write(buildScgAuthPacket(scAuthCode, vmID)); err != nil {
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

		tc := tls.Client(raw, &tls.Config{
			ServerName:         ScgTLSSNI,
			InsecureSkipVerify: insecure,
		})
		_ = tc.SetDeadline(time.Now().Add(timeout))
		if err := tc.Handshake(); err != nil {
			_ = raw.Close()
			return nil, 0, err
		}
		_ = tc.SetDeadline(time.Time{})
		return tc, sid, nil
	}
	tc, sid, err := dialOnce(false)
	if err != nil && isCertChainError(err) {
		if onLog != nil {
			onLog("SCG", fmt.Sprintf("SCG TLS 证书降级重试: %v", err), "warning")
		}
		return dialOnce(true)
	}
	return tc, sid, err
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

func readScgFrame(conn net.Conn, timeout time.Duration) (*scgFrame, error) {
	_ = conn.SetReadDeadline(time.Now().Add(timeout))
	var hdr [24]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return nil, err
	}
	plen := int(binary.LittleEndian.Uint16(hdr[2:4]))
	pay := make([]byte, plen)
	if plen > 0 {
		if _, err := io.ReadFull(conn, pay); err != nil {
			return nil, err
		}
	}
	return &scgFrame{
		PktType: hdr[1],
		Field1:  binary.LittleEndian.Uint64(hdr[8:16]),
		Field2:  binary.LittleEndian.Uint64(hdr[16:24]),
		Payload: pay,
	}, nil
}

func scgAuthChannel(conn net.Conn, sid, chID uint64, chType byte, connID uint32, vmIDInt uint32, timeout time.Duration) error {
	ext := append([]byte{}, scgExtInfoTpl...)
	ext[20] = chType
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
		fr, err := readScgFrame(conn, time.Until(deadline))
		if err != nil {
			return err
		}
		if fr.Field2 == chID && bytes.Contains(fr.Payload, []byte("REDQ")) {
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
		fr, err := readScgFrame(conn, time.Until(deadline))
		if err != nil {
			return err
		}
		if fr.Field2 == chID && len(fr.Payload) == 4 {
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
	OnLog       func(label, msg, level string)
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
	boot := CemBootVm(opts.FirmAuth, 60, opts.OnLog)
	if !boot.OK {
		return ScgSessionResult{}, errors.New("SCG_CEM_NOT_READY: " + boot.Message)
	}
	tc, sessionID, err := scgConnect(boot.Host, boot.Port, boot.ScAuthCode, boot.VmID, opts.Timeout, opts.OnLog)
	if err != nil {
		return ScgSessionResult{}, err
	}
	defer tc.Close()

	first, err := readScgFrame(tc, 3*time.Second)
	if err != nil {
		return ScgSessionResult{}, err
	}
	sid := first.Field1
	vmIDNum, _ := strconv.ParseUint(boot.VmID, 10, 32)
	res := ScgSessionResult{SessionID: sessionID}

	if err := scgAuthChannel(tc, sid, scgChMain, 1, 0, uint32(vmIDNum), 40*time.Second); err != nil {
		return res, err
	}
	res.Channels = append(res.Channels, "MAIN")

	// Wait MAIN_INIT (0x0067)
	var spiceSessionID uint32
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		fr, err := readScgFrame(tc, time.Until(deadline))
		if err != nil {
			break
		}
		if fr.Field2 == scgChMain && len(fr.Payload) >= 10 && binary.LittleEndian.Uint16(fr.Payload[0:2]) == 0x0067 {
			spiceSessionID = binary.LittleEndian.Uint32(fr.Payload[6:10])
			break
		}
	}
	_, _ = tc.Write(packScgFrame(scgDataType, sid, scgChMain, scgClientInfo))
	_, _ = tc.Write(packScgFrame(scgDataType, sid, scgChMain, scgAttachMsg))

	// Wait CHANNELS_LIST (0x0068)
	dl2 := time.Now().Add(20 * time.Second)
	for time.Now().Before(dl2) {
		fr, err := readScgFrame(tc, time.Until(dl2))
		if err != nil {
			break
		}
		if fr.Field2 == scgChMain && len(fr.Payload) >= 2 && binary.LittleEndian.Uint16(fr.Payload[0:2]) == 0x0068 {
			break
		}
	}

	// Auth DISPLAY + send DISPLAY_INIT
	displayInitSent := false
	markReceived := false
	surfaceOrCopy := false
	if err := scgAuthChannel(tc, sid, scgChDisplay, 2, spiceSessionID, uint32(vmIDNum), 120*time.Second); err == nil {
		res.Channels = append(res.Channels, "DISPLAY")
		dinit := make([]byte, 20)
		binary.LittleEndian.PutUint16(dinit[0:2], 0x0065)
		binary.LittleEndian.PutUint32(dinit[2:6], 14)
		dinit[6] = 1
		binary.LittleEndian.PutUint64(dinit[7:15], 20*1024*1024)
		dinit[15] = 1
		binary.LittleEndian.PutUint32(dinit[16:20], 0x7ffc00)
		_, _ = tc.Write(packScgFrame(scgDataType, sid, scgChDisplay, dinit))
		displayInitSent = true

		dl3 := time.Now().Add(40 * time.Second)
		for i := 0; i < 20 && time.Now().Before(dl3); i++ {
			fr, err := readScgFrame(tc, time.Until(dl3))
			if err != nil {
				break
			}
			if fr.Field2 == scgChDisplay {
				for _, message := range decodeScgDisplayPayload(fr.Payload) {
					response := observeScgDisplayMessage(message, &markReceived, &surfaceOrCopy)
					if len(response) > 0 {
						_, _ = tc.Write(packScgFrame(scgDataType, sid, scgChDisplay, response))
						res.Responses++
					}
				}
			}
		}
	}

	if err := scgAuthChannel(tc, sid, scgChInputs, 3, spiceSessionID, uint32(vmIDNum), 60*time.Second); err == nil {
		res.Channels = append(res.Channels, "INPUTS")
	}
	if err := scgAuthChannel(tc, sid, scgChCursor, 4, spiceSessionID, uint32(vmIDNum), 60*time.Second); err == nil {
		res.Channels = append(res.Channels, "CURSOR")
	}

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
			_, _ = tc.Write(packScgFrame(scgDataType, sid, scgChMain, scgMouseModeReq))
			if opts.OnSlowPlane != nil {
				opts.OnSlowPlane()
			}
			lastSlow = time.Now()
		}
		fr, err := readScgFrame(tc, time.Second)
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			break
		}
		res.Frames++
		if fr.PktType == scgTrunkSwitch && len(fr.Payload) >= 32 {
			pay := append([]byte{}, fr.Payload[:32]...)
			if pay[20] > 6 {
				pay[20] = 6
			}
			_, _ = tc.Write(packScgFrame(scgTrunkSwitch, fr.Field1, fr.Field2, pay))
			res.Responses++
			continue
		}
		if fr.PktType == scgDataType && len(fr.Payload) >= 6 {
			if fr.Field2 == scgChDisplay {
				for _, message := range decodeScgDisplayPayload(fr.Payload) {
					response := observeScgDisplayMessage(message, &markReceived, &surfaceOrCopy)
					if len(response) > 0 {
						_, _ = tc.Write(packScgFrame(scgDataType, sid, scgChDisplay, response))
						res.Responses++
					}
				}
			}
			if fr.Field2 != scgChDisplay {
				mt := binary.LittleEndian.Uint16(fr.Payload[0:2])
				sz := binary.LittleEndian.Uint32(fr.Payload[2:6])
				if mt == 0x0004 && int(6+sz) <= len(fr.Payload) {
					pong := make([]byte, 6+sz)
					binary.LittleEndian.PutUint16(pong[0:2], 0x0003)
					binary.LittleEndian.PutUint32(pong[2:6], sz)
					copy(pong[6:], fr.Payload[6:6+sz])
					_, _ = tc.Write(packScgFrame(scgDataType, sid, fr.Field2, pong))
					res.Responses++
				} else if mt == 0x0003 {
					gen := uint32(1)
					if len(fr.Payload) >= 10 {
						gen = binary.LittleEndian.Uint32(fr.Payload[6:10])
					}
					ack := make([]byte, 10)
					binary.LittleEndian.PutUint16(ack[0:2], 0x0001)
					binary.LittleEndian.PutUint32(ack[2:6], 4)
					binary.LittleEndian.PutUint32(ack[6:10], gen)
					_, _ = tc.Write(packScgFrame(scgDataType, sid, fr.Field2, ack))
					res.Responses++
				}
			}
		}
	}

	res.DisplayProven = displayInitSent && markReceived && surfaceOrCopy
	return res, nil
}
