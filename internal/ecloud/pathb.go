package ecloud

import (
	"bytes"
	"crypto/aes"
	"crypto/tls"
	"ctyun-dashboard/internal/config"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	DefaultCAGHost = "36.212.224.105"
	DefaultCAGPort = 8899
	DefaultCSAPIP  = "192.168.1.200:30087"
	DefaultOpType  = 3

	MsgcMainAgentData   = uint16(0x6B)
	TypeS53HeartReq     = uint16(0x74)
	TypeC49HeartAck     = uint16(0x79)
	TypeMsgMainVMReboot = uint16(0x70)

	VDAgentProtocol  = uint32(1)
	VDAgentHeartbeat = uint32(0x7D)

	HeartWirePad = 20
	SpiceDataHdr = 16
)

var (
	banMarkers    = []string{"jtydn", "爱家", "komect", ":9223"}
	reIPv4        = regexp.MustCompile(`^\d{1,3}(?:\.\d{1,3}){3}$`)
	reUUID        = regexp.MustCompile(`(?i)[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`)
	reNonHexChars = regexp.MustCompile(`[^0-9a-fA-F]`)
)

func PathBEnabled() bool {
	return envTruthy("ECLOUD_PATH_B", true)
}

func isBannedGateway(s string) bool {
	low := strings.ToLower(s)
	for _, b := range banMarkers {
		if strings.Contains(low, b) {
			return true
		}
	}
	return false
}

// ---------- AES-128-ECB helpers ----------

func aesECBEncryptPKCS7(key, plain []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	pad := aes.BlockSize - (len(plain) % aes.BlockSize)
	padded := make([]byte, len(plain)+pad)
	copy(padded, plain)
	for i := len(plain); i < len(padded); i++ {
		padded[i] = byte(pad)
	}
	out := make([]byte, len(padded))
	for i := 0; i < len(padded); i += aes.BlockSize {
		block.Encrypt(out[i:i+aes.BlockSize], padded[i:i+aes.BlockSize])
	}
	return out, nil
}

func aesECBDecryptPKCS7(key, ct []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	if len(ct) == 0 {
		return nil, nil
	}
	if rem := len(ct) % aes.BlockSize; rem != 0 {
		padded := make([]byte, len(ct)+(aes.BlockSize-rem))
		copy(padded, ct)
		ct = padded
	}
	out := make([]byte, len(ct))
	for i := 0; i < len(ct); i += aes.BlockSize {
		block.Decrypt(out[i:i+aes.BlockSize], ct[i:i+aes.BlockSize])
	}
	n := int(out[len(out)-1])
	if n >= 1 && n <= aes.BlockSize && len(out) >= n {
		valid := true
		for i := len(out) - n; i < len(out); i++ {
			if int(out[i]) != n {
				valid = false
				break
			}
		}
		if valid {
			return out[:len(out)-n], nil
		}
	}
	return bytes.TrimRight(out, "\x00"), nil
}

func readCSAPRequestKey() ([]byte, error) {
	const name = "ecloud-csap.json"
	var cfg struct {
		Key config.PlatformBytes `json:"key"`
	}
	if err := config.ReadPlatform(name, &cfg); err != nil {
		return nil, err
	}
	if len(cfg.Key) != aes.BlockSize {
		return nil, config.InvalidPlatform(name)
	}
	return cfg.Key, nil
}

// AESEncodeForCSAP implements libEncryptDll AesEncodeForCsap: AES-128-ECB + PKCS7 + Base64.
func AESEncodeForCSAP(plain []byte) (string, error) {
	key, err := readCSAPRequestKey()
	if err != nil {
		return "", err
	}
	ct, err := aesECBEncryptPKCS7(key, plain)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(ct), nil
}

// AESDecodeForCSAP is the inverse for offline testing.
func AESDecodeForCSAP(paramB64 string) ([]byte, error) {
	ct, err := base64.StdEncoding.DecodeString(strings.TrimSpace(paramB64))
	if err != nil {
		return nil, err
	}
	key, err := readCSAPRequestKey()
	if err != nil {
		return nil, err
	}
	return aesECBDecryptPKCS7(key, ct)
}

func BuildSuoperParam(vmid string, opType int, timestamp string, pretty bool) (map[string]any, error) {
	if timestamp == "" {
		timestamp = strconv.FormatInt(time.Now().UnixMilli(), 10)
	}
	var plain string
	if pretty {
		plain = fmt.Sprintf("{\n\t\"opType\" : %d,\n\t\"timestamp\" : \"%s\",\n\t\"vmid\" : \"%s\"\n}\n",
			opType, timestamp, vmid)
	} else {
		b, _ := json.Marshal(map[string]any{"opType": opType, "timestamp": timestamp, "vmid": vmid})
		plain = string(b)
	}
	param, err := AESEncodeForCSAP([]byte(plain))
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"encrypt":   7,
		"language":  "zh",
		"param":     param,
		"timestamp": timestamp,
	}, nil
}

func GetCSAPKey(explicitINIPath string) ([]byte, error) {
	path := explicitINIPath
	if path == "" {
		path = strings.TrimSpace(os.Getenv("INSTALLINFO_PATH"))
	}
	if path == "" {
		path = strings.TrimSpace(os.Getenv("ECLOUD_INSTALLINFO"))
	}
	if path == "" {
		path = filepath.Join(config.DefaultDataDir(), "config", "installinfo.ini")
	}
	key, err := config.ReadCSAPKey(path)
	if err != nil {
		return nil, fmt.Errorf("移动公众请检查 INSTALLINFO_PATH: %w", err)
	}
	return key, nil
}

func AESDecodeConnStr(cipherHex string, key []byte) (string, error) {
	if len(key) == 0 {
		var err error
		key, err = GetCSAPKey("")
		if err != nil {
			return "", err
		}
	}
	h := reNonHexChars.ReplaceAllString(cipherHex, "")
	if h == "" {
		return "", nil
	}
	if len(h)%2 != 0 {
		h = "0" + h
	}
	raw, err := hex.DecodeString(h)
	if err != nil {
		return "", err
	}
	pt, err := aesECBDecryptPKCS7(key, raw)
	if err != nil {
		return "", err
	}
	return string(pt), nil
}

func AESEncodeConnStr(plain string, key []byte) (string, error) {
	if len(key) == 0 {
		var err error
		key, err = GetCSAPKey("")
		if err != nil {
			return "", err
		}
	}
	ct, err := aesECBEncryptPKCS7(key, []byte(plain))
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(ct), nil
}

// ---------- Gateway resolution ----------

type GatewayEndpoints struct {
	CAGHost string `json:"cagHost"`
	CAGPort int    `json:"cagPort"`
	CSAPIP  string `json:"csapip"`
	Source  string `json:"source"`
}

func GatewayFromCustomLoginParams(clp any) *GatewayEndpoints {
	if clp == nil {
		return nil
	}
	var m map[string]any
	switch v := clp.(type) {
	case string:
		s := strings.TrimSpace(v)
		if s == "" {
			return nil
		}
		if err := json.Unmarshal([]byte(s), &m); err != nil {
			return nil
		}
	case map[string]any:
		m = v
	default:
		return nil
	}
	if m == nil {
		return nil
	}
	rawSample, _ := json.Marshal(m)
	if isBannedGateway(string(rawSample)) {
		return nil
	}

	host := ""
	port := DefaultCAGPort
	cagRaw := m["cagList"]
	if cagRaw == nil {
		cagRaw = m["cag_list"]
	}
	if list, ok := cagRaw.([]any); ok {
		for _, it := range list {
			im, ok := it.(map[string]any)
			if !ok {
				continue
			}
			addr := ""
			for _, k := range []string{"addr", "ip", "host"} {
				if s, ok := im[k].(string); ok && strings.TrimSpace(s) != "" {
					addr = strings.TrimSpace(s)
					break
				}
			}
			if addr == "" || strings.Contains(addr, ":") {
				continue
			}
			if reIPv4.MatchString(addr) {
				host = addr
				switch pv := im["port"].(type) {
				case float64:
					if int(pv) > 0 {
						port = int(pv)
					}
				case int:
					if pv > 0 {
						port = pv
					}
				case string:
					if n, err := strconv.Atoi(strings.TrimSpace(pv)); err == nil && n > 0 {
						port = n
					}
				}
				break
			}
		}
	}

	csap := ""
	for _, k := range []string{"csapip", "csapIp", "csap_ip"} {
		if s, ok := m[k].(string); ok && strings.TrimSpace(s) != "" {
			csap = strings.TrimSpace(s)
			break
		}
	}
	if strings.Count(csap, ":") > 1 {
		csap = ""
	}
	if host == "" && csap == "" {
		return nil
	}
	if host == "" {
		host = DefaultCAGHost
		port = DefaultCAGPort
	}
	if csap == "" {
		csap = DefaultCSAPIP
	}
	return &GatewayEndpoints{
		CAGHost: host,
		CAGPort: port,
		CSAPIP:  csap,
		Source:  "device_customLoginParams",
	}
}

func ResolveGateway(customLoginParams any, cagHost string, cagPort int, csapip string) GatewayEndpoints {
	if strings.TrimSpace(cagHost) != "" && !isBannedGateway(fmt.Sprintf("%s:%d:%s", cagHost, cagPort, csapip)) {
		if cagPort <= 0 {
			cagPort = DefaultCAGPort
		}
		if strings.TrimSpace(csapip) == "" {
			csapip = DefaultCSAPIP
		}
		return GatewayEndpoints{
			CAGHost: strings.TrimSpace(cagHost),
			CAGPort: cagPort,
			CSAPIP:  strings.TrimSpace(csapip),
			Source:  "explicit",
		}
	}
	if gw := GatewayFromCustomLoginParams(customLoginParams); gw != nil {
		if strings.TrimSpace(csapip) != "" && !isBannedGateway(csapip) {
			gw.CSAPIP = strings.TrimSpace(csapip)
		}
		return *gw
	}
	envHost := strings.TrimSpace(os.Getenv("ECLOUD_CAG_HOST"))
	if envHost == "" {
		envHost = strings.TrimSpace(os.Getenv("CAG_HOST"))
	}
	envPortStr := strings.TrimSpace(os.Getenv("ECLOUD_CAG_PORT"))
	if envPortStr == "" {
		envPortStr = strings.TrimSpace(os.Getenv("CAG_PORT"))
	}
	envCSAP := strings.TrimSpace(os.Getenv("ECLOUD_CSAPIP"))
	if envCSAP == "" {
		envCSAP = strings.TrimSpace(os.Getenv("CSAPIP"))
	}
	if (envHost != "" || envCSAP != "") && !isBannedGateway(envHost+":"+envPortStr+":"+envCSAP) {
		p := DefaultCAGPort
		if n, err := strconv.Atoi(envPortStr); err == nil && n > 0 {
			p = n
		}
		if envHost == "" {
			envHost = DefaultCAGHost
		}
		if envCSAP == "" {
			envCSAP = DefaultCSAPIP
		}
		return GatewayEndpoints{CAGHost: envHost, CAGPort: p, CSAPIP: envCSAP, Source: "env"}
	}
	return GatewayEndpoints{
		CAGHost: DefaultCAGHost,
		CAGPort: DefaultCAGPort,
		CSAPIP:  DefaultCSAPIP,
		Source:  "default",
	}
}

// ---------- SPICE Frame Builder ----------

func Pack0a01(payload []byte) []byte {
	out := make([]byte, 4)
	out[0] = 0x0a
	out[1] = 0x01
	binary.LittleEndian.PutUint16(out[2:4], uint16(len(payload)))
	return out
}

func PackSpiceHeader(serial uint64, msgType uint16, body []byte) []byte {
	out := make([]byte, SpiceDataHdr+len(body))
	binary.LittleEndian.PutUint64(out[0:8], serial)
	binary.LittleEndian.PutUint16(out[8:10], msgType)
	binary.LittleEndian.PutUint16(out[10:12], uint16(len(body)))
	binary.LittleEndian.PutUint32(out[12:16], 0)
	copy(out[16:], body)
	return out
}

func BuildHeartAck(serial uint64) []byte {
	frame := PackSpiceHeader(serial, TypeC49HeartAck, []byte{0x00})
	if len(frame) < HeartWirePad {
		padded := make([]byte, HeartWirePad)
		copy(padded, frame)
		return padded
	}
	return frame
}

func BuildHeartReq(serial uint64) []byte {
	frame := PackSpiceHeader(serial, TypeS53HeartReq, []byte{0x00})
	if len(frame) < HeartWirePad {
		padded := make([]byte, HeartWirePad)
		copy(padded, frame)
		return padded
	}
	return frame
}

func BuildAgentHeartbeat(serial uint64) []byte {
	vd := make([]byte, 20)
	binary.BigEndian.PutUint32(vd[0:4], VDAgentProtocol)
	binary.BigEndian.PutUint32(vd[4:8], VDAgentHeartbeat)
	binary.BigEndian.PutUint64(vd[8:16], 0)
	binary.BigEndian.PutUint32(vd[16:20], 0)
	return PackSpiceHeader(serial, MsgcMainAgentData, vd)
}

type SpiceFrame struct {
	Serial    uint64
	Type      uint16
	Size      uint16
	SubList   uint32
	Body      []byte
	Truncated bool
}

func ParseSpiceFrame(buf []byte, off int) *SpiceFrame {
	if off+SpiceDataHdr > len(buf) {
		return nil
	}
	serial := binary.LittleEndian.Uint64(buf[off : off+8])
	typ := binary.LittleEndian.Uint16(buf[off+8 : off+10])
	size := binary.LittleEndian.Uint16(buf[off+10 : off+12])
	subList := binary.LittleEndian.Uint32(buf[off+12 : off+16])
	bodyOff := off + SpiceDataHdr
	end := bodyOff + int(size)
	truncated := end > len(buf)
	if truncated {
		end = len(buf)
	}
	return &SpiceFrame{
		Serial:    serial,
		Type:      typ,
		Size:      size,
		SubList:   subList,
		Body:      buf[bodyOff:end],
		Truncated: truncated,
	}
}

func peelSpiceFrames(buf []byte) []*SpiceFrame {
	var found []*SpiceFrame
	i := 0
	for i+4 <= len(buf) {
		if buf[i] != 0x0a || buf[i+1] != 0x01 {
			idx := bytes.Index(buf[i+1:], []byte{0x0a, 0x01})
			if idx < 0 {
				break
			}
			i = i + 1 + idx
			continue
		}
		plen := int(binary.LittleEndian.Uint16(buf[i+2 : i+4]))
		end := i + 4 + plen
		if end > len(buf) {
			end = len(buf)
		}
		pay := buf[i+4 : end]
		off := 0
		for off+SpiceDataHdr <= len(pay) {
			fr := ParseSpiceFrame(pay, off)
			if fr == nil || fr.Truncated {
				break
			}
			found = append(found, fr)
			off += SpiceDataHdr + int(fr.Size)
		}
		i += 4 + plen
	}
	return found
}

// ---------- Template Loading & Patching ----------

// Only the operator can supply these opaque, provider-specific inputs.
func readPreamble(name string, size int) ([]byte, error) {
	dir := strings.TrimSpace(os.Getenv("ECLOUD_PREAMBLE_DIR"))
	if dir == "" {
		dir = filepath.Join(config.DefaultDataDir(), "config", "pre")
	}
	b, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil || len(b) != size {
		return nil, fmt.Errorf("移动公众连接资源缺失或长度不正确：%s", name)
	}
	return b, nil
}

func ParseConnectPlain(text string) map[string]string {
	parts := strings.Fields(text)
	flags := make(map[string]string)
	for i := 0; i < len(parts); {
		t := parts[i]
		if strings.HasPrefix(t, "--") {
			if k, v, ok := strings.Cut(t[2:], "="); ok {
				flags[k] = v
				i++
			} else {
				k := t[2:]
				if i+1 < len(parts) && !strings.HasPrefix(parts[i+1], "-") {
					flags[k] = parts[i+1]
					i += 2
				} else {
					flags[k] = "true"
					i++
				}
			}
		} else if strings.HasPrefix(t, "-") && len(t) == 2 {
			k := t[1:]
			if i+1 < len(parts) && !strings.HasPrefix(parts[i+1], "-") {
				flags[k] = parts[i+1]
				i += 2
			} else {
				flags[k] = "true"
				i++
			}
		} else {
			i++
		}
	}
	if flags["vmid"] == "" && flags["vm-id"] == "" {
		if m := reUUID.FindString(text); m != "" {
			flags["vmid"] = m
		}
	}
	return flags
}

type pathBPackets struct {
	ztec50  []byte
	auth220 []byte
	c116    []byte
	c108    []byte
	hdr163  []byte
	redq163 []byte
	hdr128  []byte
}

func buildPacketsFromTemplates(hv6, vmid, k string, port, sport uint32) (*pathBPackets, error) {
	ipStr := strings.SplitN(hv6, "%", 2)[0]
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return nil, fmt.Errorf("invalid hv6 address: %s", hv6)
	}
	ip16 := ip.To16()
	if len(ip16) != 16 {
		return nil, fmt.Errorf("invalid IPv6 length for %s", hv6)
	}

	if len(vmid) != 36 || len(k) != 8 {
		return nil, errors.New("invalid session parameters")
	}
	t50, err := readPreamble("f20_C2S_50.bin", 50)
	if err != nil {
		return nil, err
	}
	t220, err := readPreamble("f23_C2S_220.bin", 220)
	if err != nil {
		return nil, err
	}
	t116, err := readPreamble("f26_C2S_116.bin", 116)
	if err != nil {
		return nil, err
	}
	binary.LittleEndian.PutUint32(t220[0:4], port)
	if ip4 := ip.To4(); ip4 != nil {
		copy(t220[4:8], ip4)
		for i := 8; i < 20; i++ {
			t220[i] = 0
		}
	} else {
		copy(t220[4:20], ip16)
	}
	copy(t220[20:56], []byte(vmid))
	copy(t220[56:60], []byte{0, 0, 0, 0})
	binary.LittleEndian.PutUint32(t116[8:12], sport)

	// Build exact 108B 0x1A ADD_LINK supporting both IPv4 ([8..11] host-order) and IPv6 ([12..27])
	b108 := BuildCagAddLink(CagLinkMain, SpiceChannelMain, ip, uint16(sport))
	b163 := BuildRedqLinkMess(0, SpiceChannelMain, 0, nil, []uint32{SpiceMainCapsDefault}, k, vmid, 1)
	hdr163 := Pack0a01(b163)
	hdr128 := Pack0a01(make([]byte, 128))

	return &pathBPackets{
		ztec50:  t50,
		auth220: t220,
		c116:    t116,
		c108:    b108,
		hdr163:  hdr163,
		redq163: b163,
		hdr128:  hdr128,
	}, nil
}

// ---------- Path B Mint & Short-Lived Check-In ----------

type PathBCheckinResult struct {
	OK            bool           `json:"ok"`
	Attempted     bool           `json:"attempted"`
	CAGHost       string         `json:"cagHost"`
	CAGPort       int            `json:"cagPort"`
	CSAPIP        string         `json:"csapip"`
	GatewaySource string         `json:"gatewaySource"`
	MintOK        bool           `json:"mintOk"`
	OKZTEC50      bool           `json:"okZtec50"`
	OKAuth220     bool           `json:"okAuth220"`
	OKTLS         bool           `json:"okTls"`
	TLSVersion    string         `json:"tlsVersion"`
	OKRedqS2C     bool           `json:"okRedqS2c"`
	HeartCount    int            `json:"heartCount"`
	ElapsedS      float64        `json:"elapsedS"`
	Error         string         `json:"error"`
	S2CTypeHist   map[string]int `json:"s2cTypeHist,omitempty"`
}

func MintConnectStrInMemory(vmid, cagHost string, cagPort int, csapip string, timeout time.Duration) (bool, string, string) {
	if strings.TrimSpace(vmid) == "" {
		return false, "", "vmid_required"
	}
	if timeout <= 0 {
		timeout = 20 * time.Second
		if v := strings.TrimSpace(os.Getenv("ECLOUD_MINT_TIMEOUT_S")); v != "" {
			if f, err := strconv.ParseFloat(v, 64); err == nil && f > 0 {
				timeout = time.Duration(f * float64(time.Second))
			}
		}
	}
	bodyObj, err := BuildSuoperParam(vmid, DefaultOpType, "", true)
	if err != nil {
		return false, "", "mint_encode_err:" + err.Error()
	}
	responseKey, err := GetCSAPKey("")
	if err != nil {
		return false, "", "mint_config_err:" + err.Error()
	}
	bodyBytes, _ := json.Marshal(bodyObj)
	endpoint := fmt.Sprintf("http://%s:%d/cs/cs_suOperDesktop.action", cagHost, cagPort)

	tr := &http.Transport{}
	if TrustEnvEnabled() {
		tr.Proxy = http.ProxyFromEnvironment
	}
	cli := &http.Client{Transport: tr, Timeout: timeout}
	req, err := http.NewRequest(http.MethodPost, endpoint, bytes.NewReader(bodyBytes))
	if err != nil {
		return false, "", "mint_req_err:" + err.Error()
	}
	req.Header.Set("Accept", "*/*")
	req.Header.Set("Content-Type", "application/xml") // vendor quirk: header says xml, body is JSON
	req.Header.Set("X-Ap-sHost", csapip)

	resp, err := cli.Do(req)
	if err != nil {
		return false, "", "mint_http_err:" + err.Error()
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		return false, "", fmt.Sprintf("mint_http_status:%d", resp.StatusCode)
	}
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err != nil {
		return false, "", "mint_json_err"
	}
	resultCode := strings.TrimSpace(fmt.Sprint(obj["result"]))
	connectHex, _ := obj["connectStr"].(string)
	connectHex = strings.TrimSpace(connectHex)
	if connectHex == "" {
		mesg := strings.TrimSpace(fmt.Sprint(obj["mesg"]))
		if len(mesg) > 120 {
			mesg = mesg[:120]
		}
		if resultCode == "501" {
			return false, "", "mint_501:no_connectStr(桌面可能已关机或未就绪)"
		}
		return false, "", fmt.Sprintf("mint_no_connectStr:result=%s:%s", resultCode, mesg)
	}
	plain, err := AESDecodeConnStr(connectHex, responseKey)
	if err != nil {
		return false, "", "mint_decrypt_err:" + err.Error()
	}
	if plain == "" || !strings.Contains(plain, "-k") {
		return false, "", "mint_plain_invalid"
	}
	return true, plain, ""
}

func readExactTimeout(conn net.Conn, n int, timeout time.Duration) []byte {
	_ = conn.SetReadDeadline(time.Now().Add(timeout))
	buf := make([]byte, 0, n)
	tmp := make([]byte, n)
	for len(buf) < n {
		got, err := conn.Read(tmp[:n-len(buf)])
		if got > 0 {
			buf = append(buf, tmp[:got]...)
		}
		if err != nil {
			break
		}
	}
	return buf
}

func readDrainTimeout(conn net.Conn, initialTimeout time.Duration, maxBytes int) []byte {
	_ = conn.SetReadDeadline(time.Now().Add(initialTimeout))
	buf := make([]byte, 0, 4096)
	tmp := make([]byte, 8192)
	for len(buf) < maxBytes {
		n, err := conn.Read(tmp)
		if n > 0 {
			buf = append(buf, tmp[:n]...)
			_ = conn.SetReadDeadline(time.Now().Add(400 * time.Millisecond))
		}
		if err != nil {
			break
		}
	}
	return buf
}

// PathBConnectOnce runs the full CMSSZTE CAG ZTEC50 -> auth220 -> c116 -> TLS1.3 -> c108 -> REDQ163
// -> 128B zero ticket -> nudge -> wait for S2C 0x74 HEART & reply C2S 0x79 ACK, then closes immediately.
func PathBConnectOnce(host string, cagPort int, plainText string, heartListen time.Duration, stopAfterHearts int) PathBCheckinResult {
	tStart := time.Now()
	res := PathBCheckinResult{
		Attempted:   true,
		CAGHost:     host,
		CAGPort:     cagPort,
		MintOK:      true,
		S2CTypeHist: make(map[string]int),
	}
	defer func() {
		res.ElapsedS = float64(int(time.Since(tStart).Seconds()*100+0.5)) / 100
	}()

	flags := ParseConnectPlain(plainText)
	hv6 := flags["hv6"]
	if hv6 == "" {
		hv6 = flags["h"]
	}
	k := flags["k"]
	vmid := flags["vmid"]
	if vmid == "" {
		vmid = flags["vm-id"]
	}
	port := uint32(5100)
	if s := firstNonEmpty(flags["proxy-port"], flags["p"], flags["pv6"]); s != "" {
		if n, err := strconv.Atoi(s); err == nil && n > 0 {
			port = uint32(n)
		}
	}
	sport := uint32(60063)
	if s := firstNonEmpty(flags["proxy-sport"], flags["sport"], flags["s"], flags["tls-port"]); s != "" {
		if n, err := strconv.Atoi(s); err == nil && n > 0 {
			sport = uint32(n)
		}
	} else if port != 5100 {
		sport = port
	}
	if hv6 == "" || k == "" || vmid == "" {
		res.Error = "missing_hv6_k_vmid"
		return res
	}

	pkts, err := buildPacketsFromTemplates(hv6, vmid, k, port, sport)
	if err != nil {
		res.Error = "template_err:" + err.Error()
		return res
	}

	tlsCfg, err := config.GatewayTLS(host)
	if err != nil {
		res.Error = "tls_config:" + err.Error()
		return res
	}
	rawConn, err := net.DialTimeout("tcp", net.JoinHostPort(host, strconv.Itoa(cagPort)), 6*time.Second)
	if err != nil {
		res.Error = "dial_err:" + err.Error()
		return res
	}
	if tc, ok := rawConn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	var tlsConn *tls.Conn
	defer func() {
		if tlsConn != nil {
			_ = tlsConn.Close()
		} else {
			_ = rawConn.Close()
		}
	}()

	if _, err := rawConn.Write(pkts.ztec50); err != nil {
		res.Error = "ztec50_write:" + err.Error()
		return res
	}
	ack50 := readExactTimeout(rawConn, 50, 5*time.Second)
	res.OKZTEC50 = len(ack50) == 50 && bytes.HasPrefix(ack50, []byte("ZTEC"))
	if !res.OKZTEC50 {
		res.Error = fmt.Sprintf("ztec50_ack_failed(recv=%d)", len(ack50))
		return res
	}

	if _, err := rawConn.Write(pkts.auth220); err != nil {
		res.Error = "auth220_write:" + err.Error()
		return res
	}
	ack36 := readExactTimeout(rawConn, 36, 5*time.Second)
	res.OKAuth220 = len(ack36) == 36

	if _, err := rawConn.Write(pkts.c116); err != nil {
		res.Error = "c116_write:" + err.Error()
		return res
	}
	_ = readDrainTimeout(rawConn, 400*time.Millisecond, 1<<16)

	_ = rawConn.SetDeadline(time.Time{})
	tlsConn = tls.Client(rawConn, tlsCfg)
	_ = tlsConn.SetDeadline(time.Now().Add(8 * time.Second))
	if err := tlsConn.Handshake(); err != nil {
		res.Error = "tls_handshake:" + err.Error()
		return res
	}
	_ = tlsConn.SetDeadline(time.Time{})
	res.OKTLS = true
	switch tlsConn.ConnectionState().Version {
	case tls.VersionTLS13:
		res.TLSVersion = "TLSv1.3"
	case tls.VersionTLS12:
		res.TLSVersion = "TLSv1.2"
	default:
		res.TLSVersion = fmt.Sprintf("0x%04x", tlsConn.ConnectionState().Version)
	}

	if _, err := tlsConn.Write(pkts.c108); err != nil {
		res.Error = "c108_write:" + err.Error()
		return res
	}
	// Send 0x0A mux header + 163B REDQ LinkMess contiguously without swallowing server frames after c108
	redqFrame := make([]byte, len(pkts.hdr163)+len(pkts.redq163))
	copy(redqFrame, pkts.hdr163)
	copy(redqFrame[len(pkts.hdr163):], pkts.redq163)
	if _, err := tlsConn.Write(redqFrame); err != nil {
		res.Error = "redq163_write:" + err.Error()
		return res
	}
	s2c := readDrainTimeout(tlsConn, 4*time.Second, 1<<16)
	res.OKRedqS2C = bytes.Contains(s2c, []byte("REDQ")) && len(s2c) >= 100
	if !res.OKRedqS2C {
		if len(s2c) >= 4 && s2c[0] == CagCmdDeleteLink {
			res.Error = fmt.Sprintf("cag_delete_link_after_add_link(link=%d,port=%d,sport=%d,hex=%x)", s2c[1], port, sport, s2c[:min(len(s2c), 16)])
		} else {
			res.Error = fmt.Sprintf("redq_s2c_failed(recv=%d,port=%d,sport=%d,hex=%x)", len(s2c), port, sport, s2c[:min(len(s2c), 16)])
		}
		return res
	}

	if _, err := tlsConn.Write(pkts.hdr128); err != nil {
		res.Error = "hdr128_write:" + err.Error()
		return res
	}
	if _, err := tlsConn.Write(make([]byte, 128)); err != nil {
		res.Error = "ticket128_write:" + err.Error()
		return res
	}
	_ = readDrainTimeout(tlsConn, 1500*time.Millisecond, 1<<16)

	if heartListen <= 0 {
		res.OK = res.OKRedqS2C
		return res
	}
	if stopAfterHearts < 1 {
		stopAfterHearts = 1
	}

	// Session nudge: empty VDAgent heartbeat (0x6b / 0x7d)
	hb0 := BuildAgentHeartbeat(100)
	_, _ = tlsConn.Write(append(Pack0a01(hb0), hb0...))

	deadline := time.Now().Add(heartListen)
	for time.Now().Before(deadline) {
		chunk := readDrainTimeout(tlsConn, 1500*time.Millisecond, 1<<16)
		if len(chunk) == 0 {
			continue
		}
		for _, fr := range peelSpiceFrames(chunk) {
			key := fmt.Sprintf("0x%02x", fr.Type)
			res.S2CTypeHist[key]++
			if fr.Type != TypeS53HeartReq {
				continue
			}
			ack := BuildHeartAck(fr.Serial)
			if _, err := tlsConn.Write(append(Pack0a01(ack), ack...)); err != nil {
				res.Error = "ack_write:" + err.Error()
				return res
			}
			res.HeartCount++
			if res.HeartCount >= stopAfterHearts {
				break
			}
		}
		if res.HeartCount >= stopAfterHearts {
			break
		}
	}
	res.OK = res.HeartCount >= stopAfterHearts
	if !res.OK && res.Error == "" {
		res.Error = fmt.Sprintf("heart_timeout(got=%d,need=%d)", res.HeartCount, stopAfterHearts)
	}
	return res
}

func RunCmsszteCheckin(vmid string, customLoginParams any, cagHost string, cagPort int, csapip string) PathBCheckinResult {
	gw := ResolveGateway(customLoginParams, cagHost, cagPort, csapip)
	mintOK, plain, mintErr := MintConnectStrInMemory(vmid, gw.CAGHost, gw.CAGPort, gw.CSAPIP, 0)
	if !mintOK {
		return PathBCheckinResult{
			OK:            false,
			Attempted:     true,
			CAGHost:       gw.CAGHost,
			CAGPort:       gw.CAGPort,
			CSAPIP:        gw.CSAPIP,
			GatewaySource: gw.Source,
			MintOK:        false,
			Error:         mintErr,
		}
	}
	listenS := 35.0
	if v := strings.TrimSpace(os.Getenv("ECLOUD_PATH_B_HEART_LISTEN_S")); v != "" {
		if f, err := strconv.ParseFloat(v, 64); err == nil && f > 0 {
			listenS = f
		}
	}
	targetHearts := 1
	if v := strings.TrimSpace(os.Getenv("ECLOUD_PATH_B_TARGET_HEARTS")); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 1 {
			targetHearts = n
		}
	}
	res := PathBConnectOnce(gw.CAGHost, gw.CAGPort, plain, time.Duration(listenS*float64(time.Second)), targetHearts)
	res.CSAPIP = gw.CSAPIP
	res.GatewaySource = gw.Source
	return res
}
