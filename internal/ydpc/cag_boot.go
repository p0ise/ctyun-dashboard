package ydpc

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"ctyun-dashboard/internal/config"
)

const (
	DefaultCagPort  = 8899
	CsapVersion     = "V7.25.22"
	CsapRequestFrom = "9"
	CsapLanguage    = "zh"
)

func pkcs7Pad(in []byte, bs int) []byte {
	pad := bs - (len(in) % bs)
	out := make([]byte, len(in)+pad)
	copy(out, in)
	for i := len(in); i < len(out); i++ {
		out[i] = byte(pad)
	}
	return out
}

func pkcs7Unpad(in []byte) []byte {
	if len(in) == 0 {
		return in
	}
	n := int(in[len(in)-1])
	if n >= 1 && n <= 16 && len(in) >= n {
		ok := true
		for i := len(in) - n; i < len(in); i++ {
			if int(in[i]) != n {
				ok = false
				break
			}
		}
		if ok {
			return in[:len(in)-n]
		}
	}
	return bytes.TrimRight(in, "\x00")
}

type cagUAS struct{ *config.UAS }

func (u cagUAS) encryptBody(body any) string {
	var raw []byte
	switch v := body.(type) {
	case string:
		raw = []byte(v)
	default:
		// Go json.Marshal sorts map keys lexicographically with compact separators
		raw, _ = json.Marshal(v)
	}
	padded := pkcs7Pad(raw, aes.BlockSize)
	out := make([]byte, len(padded))
	cipher.NewCBCEncrypter(u.Block, u.IV).CryptBlocks(out, padded)
	return strings.ToUpper(hex.EncodeToString(out))
}

func (u cagUAS) decryptSecurityParams(hexStr string) (map[string]any, error) {
	raw, err := hex.DecodeString(strings.TrimSpace(hexStr))
	if err != nil {
		return nil, err
	}
	if len(raw)%aes.BlockSize != 0 {
		return nil, errors.New("invalid ciphertext block size")
	}
	pt := make([]byte, len(raw))
	cipher.NewCBCDecrypter(u.Block, u.IV).CryptBlocks(pt, raw)
	pt = bytes.TrimRight(pkcs7Unpad(pt), "\x00")
	var out map[string]any
	if err := config.DecodeObject(pt, &out); err != nil {
		return nil, err
	}
	return out, nil
}

var errCAGCredentials = errors.New("CAG 响应解码失败，请检查 ydpc-zte.json")

func (u cagUAS) decodeResponse(status int, text string) (map[string]any, error) {
	if status < 200 || status >= 300 {
		return nil, fmt.Errorf("CAG HTTP %d", status)
	}
	t := strings.TrimSpace(text)
	var outer map[string]any
	if err := config.DecodeObject([]byte(t), &outer); err != nil {
		s := strings.Index(t, "{")
		e := strings.LastIndex(t, "}")
		if s >= 0 && e > s {
			if err := config.DecodeObject([]byte(t[s:e+1]), &outer); err != nil {
				return nil, errors.New("CAG 响应格式错误")
			}
		}
	}
	if outer == nil {
		return nil, errors.New("CAG 响应为空或格式错误")
	}
	if value, present := outer["ZTE_Security_Params"]; present {
		sp, ok := value.(string)
		if !ok || strings.TrimSpace(sp) == "" {
			return nil, errCAGCredentials
		}
		inner, err := u.decryptSecurityParams(sp)
		if err != nil || inner == nil {
			return nil, errCAGCredentials
		}
		inner["_securityParams"] = true
		return inner, nil
	}
	return outer, nil
}

// jsEncodeURIComponent matches JavaScript encodeURIComponent (RFC3986 leaving -_.!~*'() unescaped).
func jsEncodeURIComponent(s string) string {
	var sb strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
			c == '-' || c == '_' || c == '.' || c == '!' || c == '~' || c == '*' || c == '\'' || c == '(' || c == ')' {
			sb.WriteByte(c)
		} else {
			fmt.Fprintf(&sb, "%%%02X", c)
		}
	}
	return sb.String()
}

type cagCredentials struct {
	csap cipher.Block
	cagUAS
}

func readCAGKey() ([]byte, error) {
	path := strings.TrimSpace(os.Getenv("YDPC_INSTALLINFO"))
	explicit := path != ""
	if path == "" {
		path = filepath.Join(config.DefaultDataDir(), "config", "ydpc", "installinfo.ini")
	}
	key, err := config.ReadCSAPKey(path, explicit)
	if err != nil {
		return nil, fmt.Errorf("%w：移动爱家 ZTE 请检查 YDPC_INSTALLINFO: %w", config.ErrPlatformConfig, err)
	}
	return key, nil
}

func operatorCAGCipher() (*cagCredentials, error) {
	key, err := readCAGKey()
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	uas, err := config.ReadUAS("ydpc-zte.json")
	if err != nil {
		return nil, err
	}
	return &cagCredentials{block, cagUAS{uas}}, nil
}

func zteCsapEncryptQueryValue(block cipher.Block, val string) string {
	escaped := jsEncodeURIComponent(val)
	padded := pkcs7Pad([]byte(escaped), aes.BlockSize)
	out := make([]byte, len(padded))
	for i := 0; i < len(padded); i += aes.BlockSize {
		block.Encrypt(out[i:i+aes.BlockSize], padded[i:i+aes.BlockSize])
	}
	b64 := base64.StdEncoding.EncodeToString(out)
	return strings.ReplaceAll(b64, "+", "%2B")
}

func zteDecodeConnectStr(block cipher.Block, hexStr string) string {
	raw, err := hex.DecodeString(strings.TrimSpace(hexStr))
	if err != nil || len(raw) == 0 {
		return ""
	}
	if rem := len(raw) % aes.BlockSize; rem != 0 {
		raw = append(raw, make([]byte, aes.BlockSize-rem)...)
	}
	pt := make([]byte, len(raw))
	for i := 0; i < len(raw); i += aes.BlockSize {
		block.Decrypt(pt[i:i+aes.BlockSize], raw[i:i+aes.BlockSize])
	}
	clean := string(bytes.TrimRight(pkcs7Unpad(pt), "\x00"))
	if unesc, err := url.PathUnescape(clean); err == nil {
		return unesc
	}
	return clean
}

type ParsedConnectCommand struct {
	SessionKey  string
	HostV4      string
	HostV6      string
	SpiceHost   string
	SpicePort   int
	KcpDestPort int
	VmID        string
	AccessToken string
	ConnSerial  string
	TraceID     string
	ParentID    string
}

func ParseConnectCommand(cmdText string) ParsedConnectCommand {
	parts := strings.Fields(cmdText)
	flags := make(map[string]string)
	for i := 0; i < len(parts); {
		t := parts[i]
		if strings.HasPrefix(t, "--") {
			k := t[2:]
			if i+1 < len(parts) && !strings.HasPrefix(parts[i+1], "-") {
				flags[k] = parts[i+1]
				i += 2
			} else {
				flags[k] = "true"
				i++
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
	out := ParsedConnectCommand{
		SessionKey:  firstNonEmpty(flags["k"], flags["session-key"]),
		HostV4:      flags["h"],
		HostV6:      flags["hv6"],
		SpicePort:   intOf(flags["proxy-sport"], 0),
		KcpDestPort: intOf(firstNonEmpty(flags["pv6"], flags["p"]), 0),
		VmID:        firstNonEmpty(flags["vmid"], flags["vm-id"]),
		AccessToken: flags["accessToken"],
		ConnSerial:  flags["sn"],
		TraceID:     flags["otlp-trace-id"],
		ParentID:    flags["otlp-parent-id"],
	}
	if out.HostV4 != "" {
		out.SpiceHost = out.HostV4
	} else {
		out.SpiceHost = out.HostV6
	}
	return out
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func findKeyRecursive(v any, keys []string, depth int) string {
	if depth > 6 || v == nil {
		return ""
	}
	switch x := v.(type) {
	case map[string]any:
		for _, k := range keys {
			if val, ok := x[k]; ok && val != nil {
				s := strings.TrimSpace(strOf(val))
				if s != "" && s != "<nil>" {
					return s
				}
			}
		}
		for _, val := range x {
			if found := findKeyRecursive(val, keys, depth+1); found != "" {
				return found
			}
		}
	case []any:
		for _, it := range x {
			if found := findKeyRecursive(it, keys, depth+1); found != "" {
				return found
			}
		}
	}
	return ""
}

func findDesktopListRecursive(v any, depth int) []map[string]any {
	if depth > 6 || v == nil {
		return nil
	}
	switch x := v.(type) {
	case []any:
		var out []map[string]any
		for _, it := range x {
			if m, ok := it.(map[string]any); ok {
				if strOf(m["uuid"]) != "" || strOf(m["vmId"]) != "" || strOf(m["vmid"]) != "" {
					out = append(out, m)
				}
			}
		}
		if len(out) > 0 {
			return out
		}
	case map[string]any:
		for _, val := range x {
			if found := findDesktopListRecursive(val, depth+1); len(found) > 0 {
				return found
			}
		}
	}
	return nil
}

func encodeQueryPairs(pairs [][2]string) string {
	parts := make([]string, 0, len(pairs))
	for _, p := range pairs {
		if p[1] == "" {
			continue
		}
		parts = append(parts, jsEncodeURIComponent(p[0])+"="+jsEncodeURIComponent(p[1]))
	}
	return strings.Join(parts, "&")
}

func cagAssignRelation(userID, groupID, poolID string) string {
	return fmt.Sprintf("%s,%s,%s", firstNonEmpty(userID, "0"), firstNonEmpty(groupID, "-1"), firstNonEmpty(poolID, "0"))
}

func randomHexBytes(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func localIdentity() (mac, ip, host, snCode string) {
	mac = "00-00-00-00-00-00"
	ip = "127.0.0.1"
	host, _ = os.Hostname()
	if host == "" {
		host = "ctyun-dashboard"
	}
	snCode = strings.ToUpper(config.NewUUID())

	ifaces, err := net.Interfaces()
	if err == nil {
		for _, iface := range ifaces {
			if (iface.Flags&net.FlagLoopback) != 0 || (iface.Flags&net.FlagUp) == 0 {
				continue
			}
			if len(iface.HardwareAddr) > 0 && mac == "00-00-00-00-00-00" {
				mac = strings.ReplaceAll(strings.ToUpper(iface.HardwareAddr.String()), ":", "-")
			}
			addrs, _ := iface.Addrs()
			for _, a := range addrs {
				if ipNet, ok := a.(*net.IPNet); ok && ipNet.IP.To4() != nil && !ipNet.IP.IsLoopback() {
					ip = ipNet.IP.To4().String()
					break
				}
			}
		}
	}
	return
}

type CagBootOptions struct {
	BootWait       int
	PollIntervalMS int
	ConnectRetries int
}

type CagBootResult struct {
	ConfigErr     error  `json:"-"`
	Success       bool   `json:"success"`
	ConnectStr    string `json:"connectStr"`
	AccessToken   string `json:"accessToken"`
	WaitedSeconds int    `json:"waitedSeconds"`
	Message       string `json:"message"`
}

func cagResponseFailure(err error) CagBootResult {
	r := CagBootResult{Message: err.Error()}
	if errors.Is(err, errCAGCredentials) {
		r.ConfigErr = err
	}
	return r
}

func cagHTTPSRequest(cagHost string, cagPort int, pathWithQuery, body, apHost string, cookies map[string]string) (int, string, error) {
	u := "https://" + net.JoinHostPort(cagHost, fmt.Sprint(cagPort)) + pathWithQuery
	cfg, err := config.GatewayTLS(cagHost)
	if err != nil {
		return 0, "", err
	}
	tr := &http.Transport{TLSClientConfig: cfg}
	defer tr.CloseIdleConnections()
	cli := &http.Client{Transport: tr, Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequest(http.MethodPost, u, strings.NewReader(body))
	if err != nil {
		return 0, "", err
	}
	req.Header.Set("Accept", "*/*")
	req.Header.Set("Content-Type", "application/xml")
	req.Header.Set("process_id", "2")
	req.Header.Set("serialNum", strings.ToUpper(config.NewUUID()))
	req.Header.Set("otlp_trace_id", randomHexBytes(16))
	req.Header.Set("otlp_parent_id", randomHexBytes(8))
	if apHost != "" {
		req.Header.Set("X-Ap-sHost", apHost)
	}
	if len(cookies) > 0 {
		keys := make([]string, 0, len(cookies))
		for k := range cookies {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		pairs := make([]string, 0, len(keys))
		for _, k := range keys {
			pairs = append(pairs, k+"="+cookies[k])
		}
		req.Header.Set("Cookie", strings.Join(pairs, "; "))
	}
	resp, err := cli.Do(req)
	if err != nil {
		var requestErr *url.Error
		if errors.As(err, &requestErr) {
			err = requestErr.Err
		}
		return 0, "", fmt.Errorf("CAG HTTPS 请求失败: %w", err)
	}
	defer resp.Body.Close()
	for _, sc := range resp.Cookies() {
		cookies[sc.Name] = sc.Value
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return resp.StatusCode, "", errors.New("CAG 响应读取失败")
	}
	return resp.StatusCode, string(raw), nil
}

// bootVM executes the 5-step ZTE CSAP HTTPS boot / connectStr retrieval flow.
func (u *cagCredentials) bootVM(firmAuth map[string]any, opts CagBootOptions) CagBootResult {
	started := time.Now()
	cagHost := strings.TrimSpace(firstNonEmpty(strOf(firmAuth["cagIp"]), strOf(firmAuth["cagHost"])))
	if cagHost == "" {
		return CagBootResult{Success: false, Message: "该机器未暴露 CAG 连接材料（cagIp 缺失），无法开机"}
	}
	cagPort := intOf(firmAuth["cagPort"], DefaultCagPort)
	if cagPort <= 0 {
		cagPort = DefaultCagPort
	}
	vmcIP := strings.TrimSpace(firstNonEmpty(strOf(firmAuth["vmcIp"]), strOf(firmAuth["vmcHost"])))
	vmcPort := intOf(firmAuth["vmcPort"], 0)
	apHost := ""
	if vmcIP != "" {
		if vmcPort > 0 {
			apHost = fmt.Sprintf("%s:%d", vmcIP, vmcPort)
		} else {
			apHost = vmcIP
		}
	}
	vmID := firstNonEmpty(strOf(firmAuth["vmId"]), strOf(firmAuth["vmID"]), strOf(firmAuth["uuid"]))
	vmUser := strOf(firmAuth["vmUserName"])
	vmPwd := strOf(firmAuth["vmPassword"])

	if opts.BootWait <= 0 {
		opts.BootWait = 180
	}
	if opts.PollIntervalMS < 1000 {
		opts.PollIntervalMS = 3000
	}
	if opts.ConnectRetries <= 0 {
		opts.ConnectRetries = 3
	}

	mac, clientIP, hostName, snCode := localIdentity()
	cookies := make(map[string]string)

	// Step 1: cs_sysConfig.action
	q1 := encodeQueryPairs([][2]string{
		{"version", CsapVersion},
		{"language", CsapLanguage},
		{"requestFrom", CsapRequestFrom},
		{"name", vmUser},
		{"RspSecurity", "1"},
	})
	status, _, err := cagHTTPSRequest(cagHost, cagPort, "/cs/cs_sysConfig.action?"+q1, u.encryptBody(""), apHost, cookies)
	if err != nil {
		return CagBootResult{Success: false, Message: "cs_sysConfig 失败: " + err.Error()}
	}

	if status < 200 || status >= 300 {
		return CagBootResult{Message: fmt.Sprintf("CAG HTTP %d", status)}
	}
	// Step 2: cs_getToken.action
	encPwd := zteCsapEncryptQueryValue(u.csap, vmPwd)
	q2 := encodeQueryPairs([][2]string{
		{"username", vmUser},
		{"password", encPwd},
		{"version", CsapVersion},
		{"language", CsapLanguage},
		{"encrypt", "4"},
		{"requestFrom", CsapRequestFrom},
		{"mac", mac},
		{"clientIp", clientIP},
		{"hostName", hostName},
		{"newVersionCtrl", "1"},
		{"netflags", "1"},
		{"unityType", "1"},
		{"isvm", "0"},
		{"RspSecurity", "1"},
	})
	body2 := u.encryptBody(map[string]any{"clienttype": 5, "hardware": 25, "nettype": 2, "ostype": 10})
	status, txt2, err := cagHTTPSRequest(cagHost, cagPort, "/cs/cs_getToken.action?"+q2, body2, apHost, cookies)
	if err != nil {
		return CagBootResult{Success: false, Message: "cs_getToken 失败: " + err.Error()}
	}
	obj2, err := u.decodeResponse(status, txt2)
	if err != nil {
		return cagResponseFailure(err)
	}
	accessToken := findKeyRecursive(obj2, []string{"accessToken", "token"}, 0)

	// Step 3: cs_getDesktopList.action
	uuidVal := vmID
	userID := ""
	groupID := "-1"
	poolID := ""
	connType := "0"
	desktopType := "1"
	if accessToken == "" {
		return CagBootResult{Message: "CAG 登录未返回访问令牌"}
	}
	q3 := encodeQueryPairs([][2]string{
		{"accessToken", accessToken},
		{"language", CsapLanguage},
		{"requestFrom", CsapRequestFrom},
		{"isvm", "0"},
		{"RspSecurity", "1"},
	})
	status, txt3, err3 := cagHTTPSRequest(cagHost, cagPort, "/cs/cs_getDesktopList.action?"+q3, u.encryptBody(""), apHost, cookies)
	if err3 != nil {
		return CagBootResult{Message: "cs_getDesktopList 请求失败"}
	}
	obj3, err := u.decodeResponse(status, txt3)
	if err != nil {
		return cagResponseFailure(err)
	}
	list := findDesktopListRecursive(obj3, 0)
	if len(list) > 0 {
		chosen := list[0]
		for _, it := range list {
			if strOf(it["vmId"]) == vmID || strOf(it["uuid"]) == vmID || strOf(it["vmid"]) == vmID {
				chosen = it
				break
			}
		}
		if u := strOf(chosen["uuid"]); u != "" {
			uuidVal = u
		}
		userID = strOf(chosen["userId"])
		if g := strOf(chosen["groupId"]); g != "" {
			groupID = g
		}
		poolID = strOf(chosen["poolId"])
		if ct := strOf(chosen["connectionType"]); ct != "" {
			connType = ct
		}
		if dt := strOf(chosen["desktopType"]); dt != "" {
			desktopType = dt
		}
	}

	assignRel := cagAssignRelation(userID, groupID, poolID)
	rapType := "1"
	if connType == "0" {
		rapType = "2"
	}

	startDesktop := func() (map[string]any, error) {
		q4 := encodeQueryPairs([][2]string{
			{"accessToken", accessToken},
			{"uuid", uuidVal},
			{"vmid", vmID},
			{"type", desktopType},
			{"connectionType", connType},
			{"assignRelationtoString", assignRel},
			{"version", CsapVersion},
			{"language", CsapLanguage},
			{"requestFrom", CsapRequestFrom},
			{"isvm", "0"},
			{"encryption", "1"},
			{"prover", "1"},
			{"supportAsync", "1"},
			{"allowSwitchRap", "1"},
			{"raptype", rapType},
			{"SNcode", snCode},
			{"hostName", hostName},
			{"localipandmac", clientIP + "," + mac},
			{"diskNo", snCode},
			{"newpara", "1"},
			{"newcharsetparse", "1"},
			{"upmnew", "1"},
			{"watermarkType", "1"},
			{"allowExtUSBPolicy", "1"},
			{"verifyTerminalBind", "11"},
			{"RspSecurity", "1"},
		})
		status, txt, err := cagHTTPSRequest(cagHost, cagPort, "/cs/cs_startDesktop.action?"+q4, u.encryptBody(""), apHost, cookies)
		if err != nil {
			return nil, err
		}
		return u.decodeResponse(status, txt)
	}

	// Step 4: cs_startDesktop.action
	obj4, err := startDesktop()
	if err != nil {
		return cagResponseFailure(err)
	}
	if cs := findKeyRecursive(obj4, []string{"connectStr", "connectstr"}, 0); cs != "" {
		return CagBootResult{
			Success:       true,
			ConnectStr:    cs,
			AccessToken:   accessToken,
			WaitedSeconds: int(time.Since(started).Seconds()),
			Message:       "成功获取 connectStr",
		}
	}

	lastMsg := findKeyRecursive(obj4, []string{"mesg", "message", "msg", "errMsg"}, 0)
	// Fast fail on billing exhaustion
	if strings.Contains(lastMsg, "用完") || strings.Contains(lastMsg, "已用尽") || strings.Contains(lastMsg, "计费周期") || strings.Contains(lastMsg, "欠费") {
		return CagBootResult{Success: false, Message: lastMsg}
	}

	// Step 5: Poll async_query (or fallback to retrying startDesktop on 404)
	deadline := time.Now().Add(time.Duration(opts.BootWait) * time.Second)
	asyncUnavailable := false
	retryCount := 0
	for time.Now().Before(deadline) {
		time.Sleep(time.Duration(opts.PollIntervalMS) * time.Millisecond)
		if asyncUnavailable {
			retryCount++
			if retryCount > opts.ConnectRetries {
				break
			}
			obj, err := startDesktop()
			if errors.Is(err, errCAGCredentials) {
				return cagResponseFailure(err)
			}
			if err == nil {
				if cs := findKeyRecursive(obj, []string{"connectStr", "connectstr"}, 0); cs != "" {
					return CagBootResult{Success: true, ConnectStr: cs, AccessToken: accessToken, WaitedSeconds: int(time.Since(started).Seconds())}
				}
				if m := findKeyRecursive(obj, []string{"mesg", "message", "msg"}, 0); m != "" {
					lastMsg = m
				}
			}
			continue
		}
		q5 := encodeQueryPairs([][2]string{
			{"accessToken", accessToken},
			{"language", CsapLanguage},
			{"isvm", "0"},
			{"vmid", vmID},
			{"prover", "1"},
			{"allowSwitchRap", "1"},
			{"RspSecurity", "1"},
		})
		status, txt5, err5 := cagHTTPSRequest(cagHost, cagPort, "/cs/cs_startDesktop_async_query.action?"+q5, u.encryptBody(""), apHost, cookies)
		if err5 != nil {
			continue
		}
		if status == http.StatusNotFound {
			asyncUnavailable = true
			continue
		}
		obj5, err := u.decodeResponse(status, txt5)
		if err != nil {
			return cagResponseFailure(err)
		}
		if cs := findKeyRecursive(obj5, []string{"connectStr", "connectstr"}, 0); cs != "" {
			return CagBootResult{Success: true, ConnectStr: cs, AccessToken: accessToken, WaitedSeconds: int(time.Since(started).Seconds())}
		}
		if m := findKeyRecursive(obj5, []string{"mesg", "message", "msg"}, 0); m != "" {
			lastMsg = m
		}
	}

	if lastMsg == "" {
		lastMsg = "等待 connectStr 超时"
	}
	return CagBootResult{Success: false, WaitedSeconds: int(time.Since(started).Seconds()), Message: lastMsg}
}
