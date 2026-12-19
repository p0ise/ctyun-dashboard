package ecloud

import (
	"bufio"
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/md5"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"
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
	SpiceMsgMainInit                 = uint16(103) // 0x67
	SpiceMsgMainChannelsList         = uint16(104) // 0x68
	SpiceMsgMainMouseMode            = uint16(105) // 0x69
	SpiceMsgMainAgentConnected       = uint16(107) // 0x6B
	SpiceMsgMainAgentDisconnected    = uint16(108) // 0x6C
	SpiceMsgMainAgentData            = uint16(109) // 0x6D
	SpiceMsgMainAgentToken           = uint16(110) // 0x6E
	SpiceMsgMainVMReboot             = uint16(112) // 0x70
	SpiceMsgMainAgentConnectedTokens = uint16(115) // 0x73
	SpiceMsgMainHeartbeatReq         = uint16(116) // 0x74
	SpiceMsgMainVMShutdown           = uint16(126) // 0x7E

	// Main C2S opcodes
	SpiceMsgcMainMouseModeReq   = uint16(105) // 0x69 (verified at _spice_main_send_server_mouse_mode 0x10181b35e)
	SpiceMsgcMainAttachChannels = uint16(104) // 0x68
	SpiceMsgcMainAgentStart     = uint16(106) // 0x6A
	SpiceMsgcMainAgentData      = uint16(107) // 0x6B
	SpiceMsgcMainAgentToken     = uint16(108) // 0x6C
	SpiceMsgcMainHeartbeatAck   = uint16(121) // 0x79

	// VDAgent protocol constants (verified from uSmartView_VDI_Client)
	VDAgentProtocolVal            = uint32(1)
	VDAgentAnnounceCaps           = uint32(6)
	VDAgentAnnounceUserLogonState = uint32(0x10)
	VDAgentUserLogonInfo          = uint32(0x13)
	VDAgentUserLogonType          = uint32(0x52)
	VDAgentUserLogonNoAD          = uint32(0x55)
	VDAgentClientCapsWord0        = uint32(0x0A008037)
	VDAgentMaxChunkSize           = 2048 // 0x800 per SPICE_MSGC_MAIN_AGENT_DATA

	cmssUasAESKey = "56Acf4c3498fD4c5a0B1fb26947e2daB"
	cmssUasAESIV  = "3498fD4c5a0B1fbA"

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

	// SPICE Inputs motion ACK pacing (SPICE_INPUTS_MOTION_ACK_BUNCH = 4)
	SpiceInputsMotionAckBunch    = 4
	SpiceInputsMotionMaxInFlight = 8 // 2 * SPICE_INPUTS_MOTION_ACK_BUNCH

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
	InstanceID    string
	MachineID     string
	MachineName   string
	Origin        string
	CAGHost       string
	CAGPort       int
	CSAPIP        string
	GatewaySource string
	PlainText        string
	ADUser           string `json:"-"`
	ADPassword       string `json:"-"`
	ADDomain         string `json:"-"`
	ADUserDecodeMode string   `json:"-"`
	ADPassDecodeMode string   `json:"-"`
	LogonNoAD        string   `json:"-"`
	UacToken         string   `json:"-"`
	LogonType        int      `json:"-"`
	CustomParamKeys  []string `json:"-"`
	CustomLoginKeys  []string `json:"-"`
}

// SpiceEndpoint holds parsed VM SPICE parameters from connectStr plaintext.
type SpiceEndpoint struct {
	VMIP                  net.IP
	VMPort                uint16
	AuthPort              uint32
	SessionKey            string
	VMID                  string
	GuestUser             string   `json:"-"`
	GuestPassword         string   `json:"-"`
	GuestDomain           string   `json:"-"`
	GuestUserPreEncoded   bool     `json:"-"`
	GuestPassPreEncoded   bool     `json:"-"`
	GuestDomainPreEncoded bool     `json:"-"`
	GuestUserDecodeMode   string   `json:"-"`
	GuestPassDecodeMode   string   `json:"-"`
	LogonNoAD             string   `json:"-"`
	UacToken              string   `json:"-"`
	LogonType             int      `json:"-"`
	ConnectFlagKeys       []string `json:"-"`
	CustomParamKeys       []string `json:"-"`
	CustomLoginKeys       []string `json:"-"`
}

// ParseSpiceEndpoint extracts hv6/h, proxy-sport/sport, p/pv6, k, vmid, and optional logon flags from connectStr plaintext.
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
	if s := firstNonEmpty(flags["proxy-port"], flags["p"], flags["pv6"]); s != "" {
		if n, err := strconv.Atoi(s); err == nil && n > 0 {
			authPort = uint32(n)
		}
	}
	sport := uint16(60063)
	if s := firstNonEmpty(flags["proxy-sport"], flags["sport"], flags["s"], flags["tls-port"]); s != "" {
		if n, err := strconv.Atoi(s); err == nil && n > 0 && n <= 65535 {
			sport = uint16(n)
		}
	} else if authPort != 5100 && authPort <= 65535 {
		sport = uint16(authPort)
	}
	flagKeys := make([]string, 0, len(flags))
	for fk := range flags {
		flagKeys = append(flagKeys, fk)
	}
	sort.Strings(flagKeys)
	ep := &SpiceEndpoint{
		VMIP:            ip,
		VMPort:          sport,
		AuthPort:        authPort,
		SessionKey:      k,
		VMID:            vmid,
		LogonNoAD:       firstNonEmpty(flags["logon-noAD"], flags["al"]),
		UacToken:        strings.TrimSpace(flags["uactoken"]),
		ConnectFlagKeys: flagKeys,
	}
	if s := firstNonEmpty(flags["logon-type"], flags["logon_type"]); s != "" {
		if n, err := strconv.Atoi(s); err == nil && n >= 0 && n <= 255 {
			ep.LogonType = n
		}
	}
	// If connectStr already includes hex+XOR encoded guest credentials, decode them to URL-encoded form.
	_, xorKey := calcCMSSSessionXorKey(k)
	if gUser := strings.TrimSpace(flags["guest-usr"]); gUser != "" {
		if dec, ok := decodeHexXORString(gUser, xorKey); ok {
			ep.GuestUser = dec
			ep.GuestUserPreEncoded = true
			ep.GuestUserDecodeMode = "connectStr_hex"
		} else {
			ep.GuestUser = gUser
			ep.GuestUserDecodeMode = "connectStr_plain"
		}
	}
	if gPass := strings.TrimSpace(flags["guest-passwd"]); gPass != "" {
		if dec, ok := decodeHexXORString(gPass, xorKey); ok {
			ep.GuestPassword = dec
			ep.GuestPassPreEncoded = true
			ep.GuestPassDecodeMode = "connectStr_hex"
		} else {
			ep.GuestPassword = gPass
			ep.GuestPassDecodeMode = "connectStr_plain"
		}
	}
	if gDom := firstNonEmpty(flags["guest-domain"], flags["domain"]); gDom != "" {
		if dec, ok := decodeHexXORString(gDom, xorKey); ok {
			ep.GuestDomain = dec
			ep.GuestDomainPreEncoded = true
		} else {
			ep.GuestDomain = gDom
		}
	}
	return ep, nil
}

// ApplyTargetCredentials fills SpiceEndpoint logon credentials from RemoteDesktopTarget
// when connectStr itself did not supply them (CMSSZTE /user/getDeviceInfo flow).
func ApplyTargetCredentials(ep *SpiceEndpoint, target *RemoteDesktopTarget) {
	if ep == nil || target == nil {
		return
	}
	if ep.GuestUser == "" && target.ADUser != "" {
		ep.GuestUser = target.ADUser
		ep.GuestUserPreEncoded = false
		ep.GuestUserDecodeMode = target.ADUserDecodeMode
	}
	if ep.GuestPassword == "" && target.ADPassword != "" {
		ep.GuestPassword = target.ADPassword
		ep.GuestPassPreEncoded = false
		ep.GuestPassDecodeMode = target.ADPassDecodeMode
	}
	if ep.GuestDomain == "" && target.ADDomain != "" {
		ep.GuestDomain = target.ADDomain
		ep.GuestDomainPreEncoded = false
	}
	if ep.LogonNoAD == "" && target.LogonNoAD != "" {
		ep.LogonNoAD = target.LogonNoAD
	}
	if ep.LogonType == 0 && target.LogonType != 0 {
		ep.LogonType = target.LogonType
	}
	if ep.UacToken == "" && target.UacToken != "" {
		ep.UacToken = target.UacToken
	}
	ep.CustomParamKeys = target.CustomParamKeys
	ep.CustomLoginKeys = target.CustomLoginKeys
}

func decodeHexXORString(hexStr string, xorKey byte) (string, bool) {
	if len(hexStr) < 2 || len(hexStr)%2 != 0 {
		return "", false
	}
	b, err := hex.DecodeString(hexStr)
	if err != nil || len(b) == 0 {
		return "", false
	}
	for i := range b {
		b[i] ^= xorKey
	}
	if !utf8.Valid(b) {
		return "", false
	}
	return string(b), true
}

// decodeCMSSAesCbcField decrypts hex-encoded AES-256-CBC PKCS7 credentials produced by CMSSZTE SDK.
// Non-ciphertext values are returned unchanged (matching libEncryptDll _AesCbcDecode behavior).
func decodeCMSSAesCbcField(raw string) string {
	val, _ := decodeCMSSAesCbcFieldWithMode(raw)
	return val
}

// decodeCMSSAesCbcFieldWithMode decrypts hex-encoded AES-256-CBC PKCS7 credentials and reports
// the decode mode ("empty", "aes", or "plain") for safe non-secret diagnostics.
func decodeCMSSAesCbcFieldWithMode(raw string) (string, string) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", "empty"
	}
	if len(s) < 32 || len(s)%2 != 0 {
		return s, "plain"
	}
	ct, err := hex.DecodeString(s)
	if err != nil || len(ct) == 0 || len(ct)%aes.BlockSize != 0 {
		return s, "plain"
	}
	block, err := aes.NewCipher([]byte(cmssUasAESKey))
	if err != nil {
		return s, "plain"
	}
	pt := make([]byte, len(ct))
	cipher.NewCBCDecrypter(block, []byte(cmssUasAESIV)).CryptBlocks(pt, ct)
	pad := int(pt[len(pt)-1])
	if pad < 1 || pad > aes.BlockSize || pad > len(pt) {
		return s, "plain"
	}
	for i := len(pt) - pad; i < len(pt); i++ {
		if int(pt[i]) != pad {
			return s, "plain"
		}
	}
	out := pt[:len(pt)-pad]
	if !utf8.Valid(out) {
		return s, "plain"
	}
	return string(out), "aes"
}

// calcCMSSSessionXorKey reproduces _calc_key (0x101809fd0) + _calc_session_key (0x101809f10).
func calcCMSSSessionXorKey(sessionKey string) (md5Hex string, xorKey byte) {
	sum := md5.Sum([]byte(sessionKey))
	md5Hex = hex.EncodeToString(sum[:]) // 32 lowercase ASCII hex chars
	var k byte
	for i := 0; i < len(md5Hex); i++ {
		k ^= md5Hex[i]
	}
	k ^= 0x05
	if k == 0 {
		k ^= 0x0a
	}
	return md5Hex, k
}

// zteUrlEncode reproduces libvdconn.dylib UrlEncode: [A-Za-z0-9] verbatim, all other bytes %XX uppercase.
func zteUrlEncode(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	const upperHex = "0123456789ABCDEF"
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') {
			b.WriteByte(c)
		} else {
			b.WriteByte('%')
			b.WriteByte(upperHex[c>>4])
			b.WriteByte(upperHex[c&0x0F])
		}
	}
	return b.String()
}

// BuildVDAgentUserLogonInfo builds the CMSSZTE VD_AGENT_USER_LOGON_INFO (0x13) payload
// matching spice_main_send_agent_user_logon_info (0x101807910).
func BuildVDAgentUserLogonInfo(userEnc, passEnc, domainPlain, sessionKey string, rsaPubKeyDER []byte) ([]byte, bool, error) {
	md5Hex, xorKey := calcCMSSSessionXorKey(sessionKey)
	dom := domainPlain
	if dom == "" {
		dom = "."
	}
	usrBytes := append([]byte(userEnc), 0)
	var pwdBytes []byte
	if passEnc != "" {
		pwdBytes = append([]byte(passEnc), 0)
	} else {
		pwdBytes = []byte{0}
	}
	domBytes := append([]byte(dom), 0)
	keyBytes := append([]byte(md5Hex), 0)

	total := 16 + len(usrBytes) + len(pwdBytes) + len(domBytes) + len(keyBytes)
	buf := make([]byte, total)
	binary.BigEndian.PutUint32(buf[0:4], uint32(len(usrBytes)))
	binary.BigEndian.PutUint32(buf[4:8], uint32(len(pwdBytes)))
	binary.BigEndian.PutUint32(buf[8:12], uint32(len(domBytes)))
	binary.BigEndian.PutUint32(buf[12:16], uint32(len(keyBytes)))

	off := 16
	off += copy(buf[off:], usrBytes)
	off += copy(buf[off:], pwdBytes)
	off += copy(buf[off:], domBytes)
	copy(buf[off:], keyBytes)

	for i := range buf {
		buf[i] ^= xorKey
	}

	if len(rsaPubKeyDER) == 0x126 {
		pubAny, err := x509.ParsePKIXPublicKey(rsaPubKeyDER)
		if err != nil {
			return nil, false, fmt.Errorf("解析 SPICE RSA-2048 公钥失败: %w", err)
		}
		rsaPub, ok := pubAny.(*rsa.PublicKey)
		if !ok {
			return nil, false, errors.New("SPICE LinkReply 公钥非 RSA 类型")
		}
		ct, err := rsa.EncryptOAEP(sha1.New(), rand.Reader, rsaPub, buf, nil)
		if err != nil {
			return nil, false, fmt.Errorf("RSA-2048 OAEP 加密自动登录凭据失败: %w", err)
		}
		return ct, true, nil
	}
	return buf, false, nil
}

func parseSourceMap(src any) map[string]any {
	var m map[string]any
	switch v := src.(type) {
	case map[string]any:
		m = v
	case string:
		s := strings.TrimSpace(v)
		if s == "" {
			return nil
		}
		if err := json.Unmarshal([]byte(s), &m); err != nil || m == nil {
			flags := ParseConnectPlain(s)
			if len(flags) > 0 {
				m = make(map[string]any, len(flags))
				for fk, fv := range flags {
					m[fk] = fv
				}
			}
		}
	}
	return m
}

func extractSourceKeys(src any) []string {
	m := parseSourceMap(src)
	if len(m) == 0 {
		return nil
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func isPrintableASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7E {
			return false
		}
	}
	return true
}

func extractCustomLogonFlags(sources ...any) (logonType int, logonNoAD string, skipAES bool) {
	for _, src := range sources {
		m := parseSourceMap(src)
		if m == nil {
			continue
		}
		for k, raw := range m {
			if raw == nil {
				continue
			}
			nk := strings.ToLower(strings.TrimLeft(strings.TrimSpace(k), "-"))
			switch nk {
			case "logontype", "logon-type", "logon_type":
				if logonType == 0 {
					if n, err := strconv.Atoi(strings.TrimSpace(fmt.Sprint(raw))); err == nil && n >= 0 && n <= 255 {
						logonType = n
					}
				}
			case "logonnoad", "logon-noad", "logon_noad", "al":
				if logonNoAD == "" {
					if s := strings.TrimSpace(fmt.Sprint(raw)); s != "" && s != "<nil>" {
						logonNoAD = s
					}
				}
			case "encry":
				if !skipAES {
					if n, err := strconv.Atoi(strings.TrimSpace(fmt.Sprint(raw))); err == nil && n == 1 {
						skipAES = true
					}
				}
			}
		}
	}
	return logonType, logonNoAD, skipAES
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
	list, err := c.getDesktopListWithRelogin()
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
		return nil, fmt.Errorf("获取连接票据失败 (CAG=%s:%d source=%s): %s", gw.CAGHost, gw.CAGPort, gw.Source, errStr)
	}
	logonType, logonNoAD, skipAES := extractCustomLogonFlags(target.CustomLoginParams, target.CustomParams)
	var adUser, adPass, adDom, userMode, passMode string
	if skipAES {
		adUser = strings.TrimSpace(target.ADUser)
		if adUser == "" {
			userMode = "empty"
		} else {
			userMode = "plain_encry1"
		}
		adPass = strings.TrimSpace(target.ADPassword)
		if adPass == "" {
			passMode = "empty"
		} else {
			passMode = "plain_encry1"
		}
		adDom = strings.TrimSpace(target.ADDomain)
	} else {
		adUser, userMode = decodeCMSSAesCbcFieldWithMode(target.ADUser)
		adPass, passMode = decodeCMSSAesCbcFieldWithMode(target.ADPassword)
		adDom, _ = decodeCMSSAesCbcFieldWithMode(target.ADDomain)
	}
	return &RemoteDesktopTarget{
		InstanceID:       instanceID,
		MachineID:        mid,
		MachineName:      mname,
		Origin:           origin,
		CAGHost:          gw.CAGHost,
		CAGPort:          gw.CAGPort,
		CSAPIP:           gw.CSAPIP,
		GatewaySource:    gw.Source,
		PlainText:        plain,
		ADUser:           adUser,
		ADPassword:       adPass,
		ADDomain:         adDom,
		ADUserDecodeMode: userMode,
		ADPassDecodeMode: passMode,
		LogonNoAD:        logonNoAD,
		LogonType:        logonType,
		CustomParamKeys:  extractSourceKeys(target.CustomParams),
		CustomLoginKeys:  extractSourceKeys(target.CustomLoginParams),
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

// isCAGCertChainError reports whether err is specifically a TLS certificate chain/identity
// validation failure (matching CMSSZTE CAG's internal leaf cert: MissingIntermediate /
// OtherTrustValidityPeriod / SSLHostname / ServerAuthEKU). Non-cert errors stay fail-closed.
func isCAGCertChainError(err error) bool {
	if err == nil {
		return false
	}
	var ua x509.UnknownAuthorityError
	var ci x509.CertificateInvalidError
	var he x509.HostnameError
	var se x509.SystemRootsError
	if errors.As(err, &ua) || errors.As(err, &ci) || errors.As(err, &he) || errors.As(err, &se) {
		return true
	}
	low := strings.ToLower(err.Error())
	for _, k := range []string{
		"x509:",
		"certificate",
		"unknown authority",
		"missingintermediate",
		"othertrustvalidityperiod",
		"sslhostname",
		"serverautheku",
		"trust evaluate failure",
	} {
		if strings.Contains(low, k) {
			return true
		}
	}
	return false
}

func summarizePeerCert(cs tls.ConnectionState) string {
	if len(cs.PeerCertificates) == 0 {
		return "no-peer-cert"
	}
	leaf := cs.PeerCertificates[0]
	fp := sha256.Sum256(leaf.Raw)
	return fmt.Sprintf("subject=%q issuer=%q notAfter=%s sha256=%s",
		leaf.Subject.String(), leaf.Issuer.String(),
		leaf.NotAfter.UTC().Format("2006-01-02"),
		hex.EncodeToString(fp[:8]))
}

// DialCMSSZTETunnel performs TCP dial + ZTEC50/auth220/c116 pre-auth + TLS upgrade.
// TLS uses strict verification first and falls back to InsecureSkipVerify ONLY on
// certificate-chain/identity errors (matching official uSmartView_VDI_Client's SSL_VERIFY_NONE
// on internal ZTE CAG leaf certs) while logging stage-by-stage diagnostics.
func DialCMSSZTETunnel(ctx context.Context, cagHost string, cagPort int, plainText string, onLog ...func(string)) (*CagMuxConn, *SpiceEndpoint, error) {
	logf := func(format string, args ...any) {
		if len(onLog) > 0 && onLog[0] != nil {
			onLog[0](fmt.Sprintf(format, args...))
		}
	}
	ep, err := ParseSpiceEndpoint(plainText)
	if err != nil {
		return nil, nil, fmt.Errorf("[stage=parse_connectStr] %w", err)
	}
	pkts, err := buildPacketsFromTemplates(ep.VMIP.String(), ep.VMID, ep.SessionKey, ep.AuthPort, uint32(ep.VMPort))
	if err != nil {
		return nil, nil, fmt.Errorf("[stage=build_preauth] 构建前置握手包失败: %w", err)
	}
	logf("[stage=preauth] target CAG=%s:%d vmIP=%s authPort=%d vmPort=%d", cagHost, cagPort, ep.VMIP.String(), ep.AuthPort, ep.VMPort)

	dialOnce := func(insecureTLS bool) (*tls.Conn, error) {
		dialer := &net.Dialer{Timeout: 8 * time.Second}
		rawConn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(cagHost, strconv.Itoa(cagPort)))
		if err != nil {
			return nil, fmt.Errorf("[stage=tcp_dial] 连接 CAG 网关 %s:%d 失败: %w", cagHost, cagPort, err)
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
			return nil, fmt.Errorf("[stage=ztec50] 发送 ZTEC50 失败: %w", err)
		}
		ack50 := readExactTimeout(rawConn, 50, 6*time.Second)
		if len(ack50) != 50 || !bytes.HasPrefix(ack50, []byte("ZTEC")) {
			return nil, fmt.Errorf("[stage=ztec50] ZTEC50 握手失败 (recv=%d)", len(ack50))
		}

		if _, err := rawConn.Write(pkts.auth220); err != nil {
			return nil, fmt.Errorf("[stage=auth220] 发送 auth220 失败: %w", err)
		}
		ack36 := readExactTimeout(rawConn, 36, 6*time.Second)
		if len(ack36) != 36 {
			return nil, fmt.Errorf("[stage=auth220] auth220 应答异常 (recv=%d)", len(ack36))
		}
		if ack36[4] != 0x01 && ack36[4] != 0x00 {
			logf("[stage=auth220] ack36[4]=0x%02x (non-standard status byte)", ack36[4])
		}

		if _, err := rawConn.Write(pkts.c116); err != nil {
			return nil, fmt.Errorf("[stage=c116] 发送 c116 失败: %w", err)
		}
		_ = readDrainTimeout(rawConn, 350*time.Millisecond, 1<<16)

		_ = rawConn.SetDeadline(time.Time{})
		tlsCfg := &tls.Config{
			InsecureSkipVerify: insecureTLS,
			MinVersion:         tls.VersionTLS12,
			ServerName:         cagHost,
		}
		tlsConn := tls.Client(rawConn, tlsCfg)
		_ = tlsConn.SetDeadline(time.Now().Add(8 * time.Second))
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			return nil, fmt.Errorf("[stage=tls_handshake] CAG TLS 握手失败: %w", err)
		}
		_ = tlsConn.SetDeadline(time.Time{})
		cleanupRaw = false
		return tlsConn, nil
	}

	tlsConn, err := dialOnce(false)
	if err != nil && isCAGCertChainError(err) {
		logf("⚠️ [stage=tls_handshake] CAG 严格证书校验失败（%v）→ 命中 CAG 内部证书缺陷白名单（与官方客户端 udt_init_ssl_link SSL_VERIFY_NONE 一致），受控降级重连一次", err)
		tlsConn, err = dialOnce(true)
		if err != nil {
			return nil, nil, err
		}
		cs := tlsConn.ConnectionState()
		logf("⚠️ [stage=tls_handshake] CAG TLS 已按受控降级建立 (ver=0x%04x, %s)", cs.Version, summarizePeerCert(cs))
	} else if err != nil {
		return nil, nil, err
	} else {
		cs := tlsConn.ConnectionState()
		logf("✅ [stage=tls_handshake] CAG TLS 严格校验通过 (ver=0x%04x, %s)", cs.Version, summarizePeerCert(cs))
	}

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
				_ = s.CloseWithError(fmt.Errorf("CAG 网关主动关闭了通道 (DELETE_LINK link=%d)", linkID))
				delete(m.links, linkID)
			}
			m.linksMu.Unlock()
		}
	}
}

// ---------- SPICE Channel Wrapper ----------

type spiceChannel struct {
	mux          *CagMuxConn
	linkID       byte
	chType       uint8
	r            *bufio.Reader
	stream       *cagLinkStream
	writeMu      sync.Mutex
	serial            uint64
	rsaPubKeyDER      []byte
	replySize         uint32
	serverCommonCaps  []uint32
	serverChannelCaps []uint32

	ackWindow uint32
	ackCount  uint32
}

func openSpiceChannel(mux *CagMuxConn, linkID byte, chType uint8, ep *SpiceEndpoint, connID uint32, commonCaps, channelCaps []uint32) (*spiceChannel, error) {
	return openSpiceChannelTimeout(mux, linkID, chType, ep, connID, commonCaps, channelCaps, 10*time.Second)
}

func openSpiceChannelTimeout(mux *CagMuxConn, linkID byte, chType uint8, ep *SpiceEndpoint, connID uint32, commonCaps, channelCaps []uint32, timeout time.Duration) (*spiceChannel, error) {
	stream, err := mux.OpenLink(linkID, chType, ep.VMIP, ep.VMPort)
	if err != nil {
		return nil, fmt.Errorf("[stage=add_link] ADD_LINK(link=%d,type=%d): %w", linkID, chType, err)
	}
	// A time check around ReadFull cannot interrupt a silent link. Close
	// just this stream on timeout so a missing Inputs reply permits view-only mode.
	timer := time.AfterFunc(timeout, func() { _ = stream.CloseWithError(context.DeadlineExceeded) })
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
		return nil, fmt.Errorf("[stage=redq_send] send REDQ(type=%d): %w", chType, err)
	}

	// Read SpiceLinkHeader (16B)
	var hdr [16]byte
	if _, err := io.ReadFull(ch.r, hdr[:]); err != nil {
		_ = stream.Close()
		return nil, fmt.Errorf("[stage=redq_reply] read LinkReply hdr(type=%d): %w", chType, err)
	}
	if string(hdr[0:4]) != "REDQ" {
		_ = stream.Close()
		return nil, fmt.Errorf("[stage=redq_reply] invalid LinkReply magic(type=%d): %q", chType, string(hdr[0:4]))
	}
	replySize := binary.LittleEndian.Uint32(hdr[12:16])
	if replySize < 4 || replySize > 1<<20 {
		_ = stream.Close()
		return nil, fmt.Errorf("[stage=redq_reply] invalid LinkReply size(type=%d): %d", chType, replySize)
	}
	replyBody := make([]byte, replySize)
	if _, err := io.ReadFull(ch.r, replyBody); err != nil {
		_ = stream.Close()
		return nil, fmt.Errorf("[stage=redq_reply] read LinkReply body(type=%d): %w", chType, err)
	}
	linkErr := binary.LittleEndian.Uint32(replyBody[0:4])
	if linkErr != 0 {
		_ = stream.Close()
		return nil, fmt.Errorf("[stage=redq_reply] LinkReply error(type=%d): code=%d", chType, linkErr)
	}
	ch.replySize = replySize
	var numCommon, numChannel, capsOffset uint32
	if len(replyBody) >= 314 {
		ch.rsaPubKeyDER = make([]byte, 0x126)
		copy(ch.rsaPubKeyDER, replyBody[4:4+0x126])
		numCommon = binary.LittleEndian.Uint32(replyBody[0x12A:0x12E])
		numChannel = binary.LittleEndian.Uint32(replyBody[0x12E:0x132])
		capsOffset = binary.LittleEndian.Uint32(replyBody[0x136:0x13A])
	} else if len(replyBody) >= 0xB6 {
		numCommon = binary.LittleEndian.Uint32(replyBody[0xA6:0xAA])
		numChannel = binary.LittleEndian.Uint32(replyBody[0xAA:0xAE])
		capsOffset = binary.LittleEndian.Uint32(replyBody[0xB2:0xB6])
	}
	if numCommon > 16 {
		numCommon = 16
	}
	if numChannel > 16 {
		numChannel = 16
	}
	off := int(capsOffset)
	if off >= 0 && off <= len(replyBody) {
		for i := uint32(0); i < numCommon && off+4 <= len(replyBody); i++ {
			ch.serverCommonCaps = append(ch.serverCommonCaps, binary.LittleEndian.Uint32(replyBody[off:off+4]))
			off += 4
		}
		for i := uint32(0); i < numChannel && off+4 <= len(replyBody); i++ {
			ch.serverChannelCaps = append(ch.serverChannelCaps, binary.LittleEndian.Uint32(replyBody[off:off+4]))
			off += 4
		}
	}

	// Send 128 zero bytes (CMSSZTE ticket, verified at 0x1017e9820)
	if err := mux.WriteData(linkID, make([]byte, 128)); err != nil {
		_ = stream.Close()
		return nil, fmt.Errorf("[stage=redq_ticket] send 128B ticket(type=%d): %w", chType, err)
	}

	// Read 4-byte link_res
	var resBuf [4]byte
	if _, err := io.ReadFull(ch.r, resBuf[:]); err != nil {
		_ = stream.Close()
		return nil, fmt.Errorf("[stage=redq_auth] read link_res(type=%d): %w", chType, err)
	}
	linkRes := binary.LittleEndian.Uint32(resBuf[:])
	if linkRes != 0 {
		_ = stream.Close()
		return nil, fmt.Errorf("[stage=redq_auth] auth rejected(type=%d): link_res=%d", chType, linkRes)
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

	mainCh           *spiceChannel
	displayCh        *spiceChannel
	inputsMu         sync.RWMutex
	inputsCh         *spiceChannel
	inputsLinkID     byte
	nextInputsLinkID byte // starts at 5, wraps 5..250 on reconnect
	inputsReady      atomic.Bool

	motionMu          sync.Mutex
	motionInFlight    int
	motionTimer       *time.Timer
	hasPendingPos     bool
	pendingPosX       uint32
	pendingPosY       uint32
	pendingPosButtons uint16
	pendingPosDisplay uint8
	hasPendingRel     bool
	pendingRelDX      int32
	pendingRelDY      int32
	pendingRelButtons uint16
	motionAcks        atomic.Uint64

	sessionID uint32

	agentStarted     atomic.Bool
	logonSentCount   atomic.Int32
	unexpectedAgentN atomic.Int32
	agentBuf         []byte

	streamsMu sync.RWMutex
	streams   map[uint32]*spiceStreamState

	closeOnce sync.Once
	doneCh    chan struct{}
}

// StartSpiceSession attaches Main, Display, and Inputs channels over an established CagMuxConn.
func StartSpiceSession(mux *CagMuxConn, ep *SpiceEndpoint, ev RemoteEvents) (*SpiceSession, error) {
	s := &SpiceSession{
		mux:              mux,
		ep:               ep,
		events:           ev,
		nextInputsLinkID: 5,
		streams:          make(map[uint32]*spiceStreamState),
		doneCh:           make(chan struct{}),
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
	agentConnected := false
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
			if len(msg.Body) >= 20 && binary.LittleEndian.Uint32(msg.Body[16:20]) != 0 {
				agentConnected = true
			}
			var agentTokens uint32
			if len(msg.Body) >= 24 {
				agentTokens = binary.LittleEndian.Uint32(msg.Body[20:24])
			}
			s.emitLog(fmt.Sprintf("[stage=vdagent] MAIN_INIT: agentConn=%v agentTokens=%d replySize=%d srvChCaps=%x connectKeys=%v customLoginKeys=%v customParamKeys=%v",
				agentConnected, agentTokens, mainCh.replySize, mainCh.serverChannelCaps, ep.ConnectFlagKeys, ep.CustomLoginKeys, ep.CustomParamKeys))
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

	// Request ATTACH_CHANNELS (0x68) & absolute CLIENT mouse mode (0x69, mode=2)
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
	if agentConnected {
		s.startAgentAndLogon()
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
		s.emitLog(fmt.Sprintf("[stage=inputs] Inputs 通道建立失败: %v，当前连接为只读模式", err))
		s.emitStatus("readonly", "键鼠通道不可用，已进入只读模式")
	} else {
		s.setInputsCh(inputsCh, CagLinkInputs)
		s.inputsReady.Store(true)
		s.emitLog(fmt.Sprintf("[stage=inputs] Inputs 通道已就绪 (link=%d replySize=%d srvChCaps=%x)", CagLinkInputs, inputsCh.replySize, inputsCh.serverChannelCaps))
		s.emitStatus("connected", "远程桌面通道已就绪，等待视频帧...")
	}

	go s.mainLoop()
	go s.displayLoop()
	if s.currentInputsCh() != nil {
		go s.inputsLoop()
	}
	return s, nil
}

func (s *SpiceSession) Done() <-chan struct{} {
	return s.doneCh
}

func (s *SpiceSession) currentInputsCh() *spiceChannel {
	s.inputsMu.RLock()
	ch := s.inputsCh
	s.inputsMu.RUnlock()
	return ch
}

func (s *SpiceSession) currentInputsLink() (*spiceChannel, byte) {
	s.inputsMu.RLock()
	ch := s.inputsCh
	id := s.inputsLinkID
	s.inputsMu.RUnlock()
	return ch, id
}

func (s *SpiceSession) setInputsCh(ch *spiceChannel, linkID byte) {
	s.inputsMu.Lock()
	s.inputsCh = ch
	s.inputsLinkID = linkID
	s.inputsMu.Unlock()
}

func (s *SpiceSession) allocInputsLinkID() byte {
	s.inputsMu.Lock()
	id := s.nextInputsLinkID
	if id < 5 || id > 250 {
		id = 5
	}
	if id >= 250 {
		s.nextInputsLinkID = 5
	} else {
		s.nextInputsLinkID = id + 1
	}
	s.inputsMu.Unlock()
	return id
}

func (s *SpiceSession) Close() error {
	s.closeOnce.Do(func() {
		s.inputsReady.Store(false)
		s.resetMotionState()
		close(s.doneCh)
		inputsCh, inputsLinkID := s.currentInputsLink()
		if inputsCh != nil && inputsLinkID != 0 {
			s.mux.CloseLink(inputsLinkID)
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

func (s *SpiceSession) sendAgentData(vtype uint32, payload []byte) error {
	if s.mainCh == nil {
		return errors.New("main channel not ready")
	}
	pkt := make([]byte, 20+len(payload))
	binary.LittleEndian.PutUint32(pkt[0:4], VDAgentProtocolVal)
	binary.LittleEndian.PutUint32(pkt[4:8], vtype)
	// opaque [8:16] = 0
	binary.LittleEndian.PutUint32(pkt[16:20], uint32(len(payload)))
	copy(pkt[20:], payload)

	for len(pkt) > 0 {
		n := len(pkt)
		if n > VDAgentMaxChunkSize {
			n = VDAgentMaxChunkSize
		}
		if err := s.mainCh.SendMsg(SpiceMsgcMainAgentData, pkt[:n]); err != nil {
			return err
		}
		pkt = pkt[n:]
	}
	return nil
}

func (s *SpiceSession) sendAgentCapabilities(request uint32) error {
	var body [20]byte
	binary.LittleEndian.PutUint32(body[0:4], request)
	binary.LittleEndian.PutUint32(body[4:8], VDAgentClientCapsWord0)
	return s.sendAgentData(VDAgentAnnounceCaps, body[:])
}

func (s *SpiceSession) sendAutoLogon() {
	if s.ep == nil || s.ep.GuestUser == "" {
		s.emitLog("[stage=vdagent] 未提供自动登录用户名（adUser/guest-usr 为空），跳过 Windows 自动登录")
		return
	}
	if s.logonSentCount.Add(1) > 2 {
		return
	}
	noAD := s.ep.LogonNoAD != "" && s.ep.LogonNoAD != "0"
	if noAD {
		_ = s.sendAgentData(VDAgentUserLogonNoAD, []byte{0x01})
	}
	var wireLogonType byte
	if s.ep.GuestPassword != "" {
		// Official uSmartView_VDI_Client (_spice_main_send_agent_user_logon_type, 0x10180c173):
		// whenever guest-passwd is present, ALWAYS send 1-byte 0x00 (password logon),
		// ignoring customLoginParams.logonType (which is a launcher/API flag, not wire 0x52).
		wireLogonType = 0x00
		_ = s.sendAgentData(VDAgentUserLogonType, []byte{0x00})
	} else if s.ep.UacToken != "" {
		wireLogonType = 0x01
		var lt [257]byte
		lt[0] = 0x01
		copy(lt[1:256], s.ep.UacToken)
		_ = s.sendAgentData(VDAgentUserLogonType, lt[:])
	} else if s.ep.LogonType == 2 {
		wireLogonType = 0x01
		var lt [257]byte
		lt[0] = 0x01
		_ = s.sendAgentData(VDAgentUserLogonType, lt[:])
	} else {
		wireLogonType = 0x00
		_ = s.sendAgentData(VDAgentUserLogonType, []byte{0x00})
	}
	userEnc := s.ep.GuestUser
	if !s.ep.GuestUserPreEncoded {
		userEnc = zteUrlEncode(userEnc)
	}
	passEnc := s.ep.GuestPassword
	if passEnc != "" && !s.ep.GuestPassPreEncoded {
		passEnc = zteUrlEncode(passEnc)
	}
	domEnc := s.ep.GuestDomain
	if domEnc != "" && domEnc != "." && !s.ep.GuestDomainPreEncoded {
		domEnc = zteUrlEncode(domEnc)
	}
	payload, usedRSA, err := BuildVDAgentUserLogonInfo(userEnc, passEnc, domEnc, s.ep.SessionKey, s.mainCh.rsaPubKeyDER)
	if err != nil {
		s.emitLog(fmt.Sprintf("[stage=vdagent] 构建自动登录凭据失败: %v", err))
		return
	}
	if err := s.sendAgentData(VDAgentUserLogonInfo, payload); err != nil {
		s.emitLog(fmt.Sprintf("[stage=vdagent] 发送自动登录凭据失败: %v", err))
		return
	}
	_ = s.sendAgentData(VDAgentAnnounceUserLogonState, []byte{0, 0, 0, 0})
	userMode := s.ep.GuestUserDecodeMode
	if userMode == "" {
		userMode = "raw"
	}
	passMode := s.ep.GuestPassDecodeMode
	if passMode == "" {
		passMode = "raw"
	}
	s.emitLog(fmt.Sprintf("[stage=vdagent] 已发送 Windows 自动登录凭据 (hasUser=true userLen=%d userDec=%s userASCII=%v hasPass=%v passLen=%d passDec=%s passASCII=%v hasDom=%v rsa2048=%v wireLogonType=%d cfgLogonType=%d noAD=%v(raw=%q) len=%d)",
		len(s.ep.GuestUser), userMode, isPrintableASCII(s.ep.GuestUser), s.ep.GuestPassword != "", len(s.ep.GuestPassword), passMode, isPrintableASCII(s.ep.GuestPassword), s.ep.GuestDomain != "", usedRSA, wireLogonType, s.ep.LogonType, noAD, s.ep.LogonNoAD, len(payload)))
}

func (s *SpiceSession) startAgentAndLogon() {
	if s.agentStarted.CompareAndSwap(false, true) {
		var startBody [4]byte
		binary.LittleEndian.PutUint32(startBody[:], 0xFFFFFFFF)
		_ = s.mainCh.SendMsg(SpiceMsgcMainAgentStart, startBody[:])
		_ = s.sendAgentCapabilities(1)
		s.emitLog("[stage=vdagent] VDAgent 已就绪，启动自动登录流程")
	}
	s.sendAutoLogon()
}

func (s *SpiceSession) handleAgentData(chunk []byte) {
	var tok [4]byte
	binary.LittleEndian.PutUint32(tok[:], 1)
	_ = s.mainCh.SendMsg(SpiceMsgcMainAgentToken, tok[:])

	if len(s.agentBuf)+len(chunk) > 1<<20 {
		s.agentBuf = nil
		return
	}
	s.agentBuf = append(s.agentBuf, chunk...)
	for len(s.agentBuf) >= 20 {
		proto := binary.LittleEndian.Uint32(s.agentBuf[0:4])
		vtype := binary.LittleEndian.Uint32(s.agentBuf[4:8])
		vsize := binary.LittleEndian.Uint32(s.agentBuf[16:20])
		if proto != VDAgentProtocolVal || vsize > 1<<20 {
			s.agentBuf = nil
			return
		}
		total := 20 + int(vsize)
		if len(s.agentBuf) < total {
			return
		}
		vbody := s.agentBuf[20:total]
		switch vtype {
		case VDAgentAnnounceCaps:
			if len(vbody) >= 4 {
				req := binary.LittleEndian.Uint32(vbody[0:4])
				var caps []uint32
				for off := 4; off+4 <= len(vbody) && len(caps) < 8; off += 4 {
					caps = append(caps, binary.LittleEndian.Uint32(vbody[off:off+4]))
				}
				s.emitLog(fmt.Sprintf("[stage=vdagent] 收到云电脑 VDAgent 能力通告: req=%d caps=%x", req, caps))
				if req != 0 {
					_ = s.sendAgentCapabilities(0)
				}
			}
		case VDAgentAnnounceUserLogonState:
			if len(vbody) >= 4 {
				st := binary.LittleEndian.Uint32(vbody[0:4])
				s.emitLog(fmt.Sprintf("[stage=vdagent] 云电脑上报登录状态: state=%d", st))
				if st == 0 {
					s.sendAutoLogon()
				}
			}
		default:
			if s.unexpectedAgentN.Add(1) <= 10 {
				s.emitLog(fmt.Sprintf("[stage=vdagent] 收到 VDAgent 消息: type=0x%x size=%d", vtype, vsize))
			}
		}
		remaining := copy(s.agentBuf, s.agentBuf[total:])
		s.agentBuf = s.agentBuf[:remaining]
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
		case SpiceMsgMainAgentConnected, SpiceMsgMainAgentConnectedTokens:
			s.startAgentAndLogon()
		case SpiceMsgMainAgentData:
			s.handleAgentData(msg.Body)
		case SpiceMsgMainHeartbeatReq:
			_ = s.mainCh.SendMsg(SpiceMsgcMainHeartbeatAck, []byte{0x01})
		case SpiceMsgMainMouseMode:
			if len(msg.Body) >= 4 {
				supported := binary.LittleEndian.Uint16(msg.Body[0:2])
				curr := binary.LittleEndian.Uint16(msg.Body[2:4])
				s.emitLog(fmt.Sprintf("[stage=inputs] Main 通告鼠标模式: supported=0x%x curr=%d", supported, curr))
				if curr != SpiceMouseModeClient && (supported&SpiceMouseModeClient) != 0 {
					var mm [2]byte
					binary.LittleEndian.PutUint16(mm[:], SpiceMouseModeClient)
					_ = s.mainCh.SendMsg(SpiceMsgcMainMouseModeReq, mm[:])
				}
				if s.events.OnMouseMode != nil {
					s.events.OnMouseMode(curr)
				}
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
	ch, linkID := s.currentInputsLink()
	if ch == nil {
		return
	}
	readMsgs := 0
	for {
		msg, err := ch.ReadMsg()
		if err == nil {
			readMsgs++
			if msg.Type == SpiceMsgDisconnecting {
				var ts uint64
				var reason uint32
				if len(msg.Body) >= 12 {
					ts = binary.LittleEndian.Uint64(msg.Body[0:8])
					reason = binary.LittleEndian.Uint32(msg.Body[8:12])
				}
				// Matches uSmartView_VDI_Client_CMSS (0x1017ecb80): log disconnecting notice without tearing down prematurely.
				s.emitLog(fmt.Sprintf("[stage=inputs] 收到 SPICE_MSG_DISCONNECTING (link=%d time=%d reason=%d readMsgs=%d acks=%d)", linkID, ts, reason, readMsgs, s.motionAcks.Load()))
				continue
			}
			if ch.handleCommonMsg(msg) {
				continue
			}
			switch msg.Type {
			case SpiceMsgInputsInit:
				var mods uint16
				if len(msg.Body) >= 2 {
					mods = binary.LittleEndian.Uint16(msg.Body[0:2])
				}
				s.emitLog(fmt.Sprintf("[stage=inputs] 收到 SPICE_MSG_INPUTS_INIT (link=%d modifiers=0x%x)", linkID, mods))
			case SpiceMsgInputsMouseMotionAck:
				s.motionAcks.Add(1)
				s.onInputsMotionAck()
			}
			continue
		}

		// Session closing: exit silently without emitting readonly.
		select {
		case <-s.doneCh:
			s.inputsReady.Store(false)
			s.setInputsCh(nil, 0)
			s.resetMotionState()
			return
		default:
		}

		s.emitLog(fmt.Sprintf("[stage=inputs] Inputs 通道断开 (link=%d readMsgs=%d acks=%d): %v", linkID, readMsgs, s.motionAcks.Load(), err))
		s.inputsReady.Store(false)
		s.setInputsCh(nil, 0)
		s.resetMotionState()
		if linkID != 0 {
			s.mux.CloseLink(linkID)
		}
		// Immediately notify UI so held keys/buttons are released without unbinding listeners.
		s.emitStatus("readonly", "键鼠通道已断开，正在尝试自动重连...")

		backoffs := []time.Duration{250 * time.Millisecond, 500 * time.Millisecond, 1000 * time.Millisecond}
		var lastErr error
		reconnected := false
		for i, wait := range backoffs {
			timer := time.NewTimer(wait)
			select {
			case <-s.doneCh:
				timer.Stop()
				return
			case <-timer.C:
			}
			newLinkID := s.allocInputsLinkID()
			newCh, reconnErr := openSpiceChannelTimeout(s.mux, newLinkID, SpiceChannelInputs, s.ep, s.sessionID, nil, nil, 3*time.Second)
			if reconnErr != nil {
				lastErr = reconnErr
				select {
				case <-s.doneCh:
					return
				default:
				}
				s.emitLog(fmt.Sprintf("[stage=inputs] Inputs 自动重连第 %d 次失败 (link=%d): %v", i+1, newLinkID, reconnErr))
				continue
			}
			select {
			case <-s.doneCh:
				s.mux.CloseLink(newLinkID)
				return
			default:
			}
			s.setInputsCh(newCh, newLinkID)
			s.inputsReady.Store(true)
			s.emitLog(fmt.Sprintf("[stage=inputs] Inputs 键鼠通道已自动重连 (link=%d replySize=%d srvChCaps=%x)", newLinkID, newCh.replySize, newCh.serverChannelCaps))
			s.emitStatus("connected", "键鼠通道已恢复连接")
			ch = newCh
			linkID = newLinkID
			readMsgs = 0
			reconnected = true
			break
		}
		if !reconnected {
			select {
			case <-s.doneCh:
				return
			default:
			}
			s.emitLog(fmt.Sprintf("[stage=inputs] Inputs 键鼠通道自动重连失败 (%v)，当前保持只读模式", lastErr))
			s.emitStatus("readonly", "键鼠通道已断开，当前为只读模式")
			return
		}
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

func sendMousePositionDirect(ch *spiceChannel, x, y uint32, buttons uint16, displayID uint8) error {
	var b [11]byte
	binary.LittleEndian.PutUint32(b[0:4], x)
	binary.LittleEndian.PutUint32(b[4:8], y)
	binary.LittleEndian.PutUint16(b[8:10], buttons)
	b[10] = displayID
	return ch.SendMsg(SpiceMsgcInputsMousePosition, b[:])
}

func sendMouseMotionDirect(ch *spiceChannel, dx, dy int32, buttons uint16) error {
	var b [10]byte
	binary.LittleEndian.PutUint32(b[0:4], uint32(dx))
	binary.LittleEndian.PutUint32(b[4:8], uint32(dy))
	binary.LittleEndian.PutUint16(b[8:10], buttons)
	return ch.SendMsg(SpiceMsgcInputsMouseMotion, b[:])
}

const spiceInputsMotionFallbackInterval = 50 * time.Millisecond

func (s *SpiceSession) armMotionTimerLocked() {
	if s.motionTimer == nil {
		s.motionTimer = time.AfterFunc(spiceInputsMotionFallbackInterval, s.onMotionFallbackTick)
		return
	}
	s.motionTimer.Reset(spiceInputsMotionFallbackInterval)
}

func (s *SpiceSession) resetMotionState() {
	s.motionMu.Lock()
	if s.motionTimer != nil {
		s.motionTimer.Stop()
		s.motionTimer = nil
	}
	s.motionInFlight = 0
	s.hasPendingPos = false
	s.hasPendingRel = false
	s.pendingRelDX = 0
	s.pendingRelDY = 0
	s.motionMu.Unlock()
}

func (s *SpiceSession) flushMotionCredits(fromTimer bool) {
	ch := s.currentInputsCh()
	type pendingPos struct {
		ok      bool
		x, y    uint32
		buttons uint16
		display uint8
	}
	type pendingRel struct {
		ok      bool
		dx, dy  int32
		buttons uint16
	}
	var pos pendingPos
	var rel pendingRel

	s.motionMu.Lock()
	if fromTimer {
		s.motionTimer = nil
	}
	s.motionInFlight -= SpiceInputsMotionAckBunch
	if s.motionInFlight < 0 {
		s.motionInFlight = 0
	}
	if ch != nil && s.InputsAvailable() {
		if s.hasPendingPos && s.motionInFlight < SpiceInputsMotionMaxInFlight {
			pos = pendingPos{
				ok:      true,
				x:       s.pendingPosX,
				y:       s.pendingPosY,
				buttons: s.pendingPosButtons,
				display: s.pendingPosDisplay,
			}
			s.hasPendingPos = false
			s.motionInFlight++
		}
		if s.hasPendingRel && s.motionInFlight < SpiceInputsMotionMaxInFlight {
			rel = pendingRel{
				ok:      true,
				dx:      s.pendingRelDX,
				dy:      s.pendingRelDY,
				buttons: s.pendingRelButtons,
			}
			s.hasPendingRel = false
			s.pendingRelDX = 0
			s.pendingRelDY = 0
			s.motionInFlight++
		}
	}
	if s.motionInFlight > 0 || s.hasPendingPos || s.hasPendingRel {
		if s.InputsAvailable() && ch != nil {
			s.armMotionTimerLocked()
		}
	} else if s.motionTimer != nil {
		s.motionTimer.Stop()
		s.motionTimer = nil
	}
	s.motionMu.Unlock()

	if pos.ok {
		_ = sendMousePositionDirect(ch, pos.x, pos.y, pos.buttons, pos.display)
	}
	if rel.ok {
		_ = sendMouseMotionDirect(ch, rel.dx, rel.dy, rel.buttons)
	}
}

func (s *SpiceSession) onInputsMotionAck() {
	s.flushMotionCredits(false)
}

func (s *SpiceSession) onMotionFallbackTick() {
	select {
	case <-s.doneCh:
		return
	default:
	}
	if !s.InputsAvailable() {
		s.resetMotionState()
		return
	}
	s.flushMotionCredits(true)
}

func (s *SpiceSession) flushPendingMotionBeforeClick(ch *spiceChannel) error {
	var hasPos, hasRel bool
	var px, py uint32
	var pb uint16
	var pd uint8
	var dx, dy int32
	var rb uint16

	s.motionMu.Lock()
	if s.hasPendingPos {
		hasPos = true
		px, py, pb, pd = s.pendingPosX, s.pendingPosY, s.pendingPosButtons, s.pendingPosDisplay
		s.hasPendingPos = false
		if s.motionInFlight < SpiceInputsMotionMaxInFlight {
			s.motionInFlight++
		}
		s.armMotionTimerLocked()
	}
	if s.hasPendingRel {
		hasRel = true
		dx, dy, rb = s.pendingRelDX, s.pendingRelDY, s.pendingRelButtons
		s.hasPendingRel = false
		s.pendingRelDX, s.pendingRelDY = 0, 0
		if s.motionInFlight < SpiceInputsMotionMaxInFlight {
			s.motionInFlight++
		}
		s.armMotionTimerLocked()
	}
	s.motionMu.Unlock()

	if hasPos {
		if err := sendMousePositionDirect(ch, px, py, pb, pd); err != nil {
			return err
		}
	}
	if hasRel {
		if err := sendMouseMotionDirect(ch, dx, dy, rb); err != nil {
			return err
		}
	}
	return nil
}

func (s *SpiceSession) SendMousePosition(x, y uint32, buttons uint16, displayID uint8) error {
	ch := s.currentInputsCh()
	if !s.InputsAvailable() || ch == nil {
		return errors.New("键鼠通道不可用")
	}
	s.motionMu.Lock()
	if s.motionInFlight < SpiceInputsMotionMaxInFlight {
		s.motionInFlight++
		s.hasPendingPos = false
		s.armMotionTimerLocked()
		s.motionMu.Unlock()
		return sendMousePositionDirect(ch, x, y, buttons, displayID)
	}
	s.hasPendingPos = true
	s.pendingPosX = x
	s.pendingPosY = y
	s.pendingPosButtons = buttons
	s.pendingPosDisplay = displayID
	s.armMotionTimerLocked()
	s.motionMu.Unlock()
	return nil
}

func (s *SpiceSession) SendMouseMotion(dx, dy int32, buttons uint16) error {
	ch := s.currentInputsCh()
	if !s.InputsAvailable() || ch == nil {
		return errors.New("键鼠通道不可用")
	}
	s.motionMu.Lock()
	if s.motionInFlight < SpiceInputsMotionMaxInFlight {
		s.motionInFlight++
		s.hasPendingRel = false
		s.pendingRelDX = 0
		s.pendingRelDY = 0
		s.armMotionTimerLocked()
		s.motionMu.Unlock()
		return sendMouseMotionDirect(ch, dx, dy, buttons)
	}
	s.hasPendingRel = true
	s.pendingRelDX += dx
	s.pendingRelDY += dy
	s.pendingRelButtons = buttons
	s.armMotionTimerLocked()
	s.motionMu.Unlock()
	return nil
}

func (s *SpiceSession) SendMousePress(button uint8, buttons uint16) error {
	ch := s.currentInputsCh()
	if !s.InputsAvailable() || ch == nil {
		return errors.New("键鼠通道不可用")
	}
	if err := s.flushPendingMotionBeforeClick(ch); err != nil {
		return err
	}
	var b [3]byte
	b[0] = button
	binary.LittleEndian.PutUint16(b[1:3], buttons)
	return ch.SendMsg(SpiceMsgcInputsMousePress, b[:])
}

func (s *SpiceSession) SendMouseRelease(button uint8, buttons uint16) error {
	ch := s.currentInputsCh()
	if !s.InputsAvailable() || ch == nil {
		return errors.New("键鼠通道不可用")
	}
	if err := s.flushPendingMotionBeforeClick(ch); err != nil {
		return err
	}
	var b [3]byte
	b[0] = button
	binary.LittleEndian.PutUint16(b[1:3], buttons)
	return ch.SendMsg(SpiceMsgcInputsMouseRelease, b[:])
}

func (s *SpiceSession) SendKeyDown(scancode uint32) error {
	ch := s.currentInputsCh()
	if !s.InputsAvailable() || ch == nil {
		return errors.New("键鼠通道不可用")
	}
	var b [4]byte
	binary.LittleEndian.PutUint32(b[0:4], scancode)
	return ch.SendMsg(SpiceMsgcInputsKeyDown, b[:])
}

func (s *SpiceSession) SendKeyUp(scancode uint32) error {
	ch := s.currentInputsCh()
	if !s.InputsAvailable() || ch == nil {
		return errors.New("键鼠通道不可用")
	}
	var b [4]byte
	binary.LittleEndian.PutUint32(b[0:4], scancode)
	return ch.SendMsg(SpiceMsgcInputsKeyUp, b[:])
}

func (s *SpiceSession) SendKeyModifiers(mods uint16) error {
	ch := s.currentInputsCh()
	if !s.InputsAvailable() || ch == nil {
		return errors.New("键鼠通道不可用")
	}
	var b [2]byte
	binary.LittleEndian.PutUint16(b[0:2], mods)
	return ch.SendMsg(SpiceMsgcInputsKeyModifiers, b[:])
}
