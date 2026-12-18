package ydpc

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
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
	"sort"
	"strings"
	"sync"
	"time"

	"ctyun-dashboard/internal/config"
)

const (
	DefaultCagPort  = 8899
	CsapVersion     = "V7.25.22"
	CsapRequestFrom = "9"
	CsapLanguage    = "zh"
	ZteUasKey       = "56Acf4c3498fD4c5a0B1fb26947e2daB"
	ZteUasIV        = "3498fD4c5a0B1fbA"
	ZteCsapID       = "3fec8a54-7e49-48"
)

var (
	certWarnMu sync.Mutex
	certWarned = make(map[string]bool)
)

func isCertChainError(err error) bool {
	if err == nil {
		return false
	}
	var ua x509.UnknownAuthorityError
	var ci x509.CertificateInvalidError
	var he x509.HostnameError
	if errors.As(err, &ua) || errors.As(err, &ci) || errors.As(err, &he) {
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "certificate") || strings.Contains(msg, "x509:")
}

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

func ZteEncryptBody(body any) string {
	var raw []byte
	switch v := body.(type) {
	case string:
		raw = []byte(v)
	default:
		// Go json.Marshal sorts map keys lexicographically with compact separators
		raw, _ = json.Marshal(v)
	}
	block, _ := aes.NewCipher([]byte(ZteUasKey))
	padded := pkcs7Pad(raw, aes.BlockSize)
	out := make([]byte, len(padded))
	cipher.NewCBCEncrypter(block, []byte(ZteUasIV)).CryptBlocks(out, padded)
	return strings.ToUpper(hex.EncodeToString(out))
}

func ZteEncryptEmptyBody() string {
	return ZteEncryptBody("")
}

func ZteDecryptSecurityParams(hexStr string) (map[string]any, error) {
	raw, err := hex.DecodeString(strings.TrimSpace(hexStr))
	if err != nil {
		return nil, err
	}
	if len(raw)%aes.BlockSize != 0 {
		return nil, errors.New("invalid ciphertext block size")
	}
	block, _ := aes.NewCipher([]byte(ZteUasKey))
	pt := make([]byte, len(raw))
	cipher.NewCBCDecrypter(block, []byte(ZteUasIV)).CryptBlocks(pt, raw)
	pt = bytes.TrimRight(pkcs7Unpad(pt), "\x00")
	var out map[string]any
	if err := json.Unmarshal(pt, &out); err != nil {
		return nil, err
	}
	return out, nil
}

func DecodeCagResponse(text string) map[string]any {
	t := strings.TrimSpace(text)
	var outer map[string]any
	if err := json.Unmarshal([]byte(t), &outer); err != nil {
		s := strings.Index(t, "{")
		e := strings.LastIndex(t, "}")
		if s >= 0 && e > s {
			_ = json.Unmarshal([]byte(t[s:e+1]), &outer)
		}
	}
	if outer == nil {
		return map[string]any{"_raw": text}
	}
	if sp, ok := outer["ZTE_Security_Params"].(string); ok && strings.TrimSpace(sp) != "" {
		if inner, err := ZteDecryptSecurityParams(sp); err == nil && inner != nil {
			inner["_securityParams"] = true
			return inner
		}
	}
	return outer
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

func ZteCsapEncryptQueryValue(val string) string {
	escaped := jsEncodeURIComponent(val)
	block, _ := aes.NewCipher([]byte(ZteCsapID))
	padded := pkcs7Pad([]byte(escaped), aes.BlockSize)
	out := make([]byte, len(padded))
	for i := 0; i < len(padded); i += aes.BlockSize {
		block.Encrypt(out[i:i+aes.BlockSize], padded[i:i+aes.BlockSize])
	}
	b64 := base64.StdEncoding.EncodeToString(out)
	return strings.ReplaceAll(b64, "+", "%2B")
}

func ZteDecodeConnectStr(hexStr string) string {
	raw, err := hex.DecodeString(strings.TrimSpace(hexStr))
	if err != nil || len(raw) == 0 {
		return ""
	}
	if rem := len(raw) % aes.BlockSize; rem != 0 {
		raw = append(raw, make([]byte, aes.BlockSize-rem)...)
	}
	block, _ := aes.NewCipher([]byte(ZteCsapID))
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
	OnLog          func(label, msg, level string)
}

type CagBootResult struct {
	Success       bool   `json:"success"`
	ConnectStr    string `json:"connectStr"`
	AccessToken   string `json:"accessToken"`
	WaitedSeconds int    `json:"waitedSeconds"`
	Message       string `json:"message"`
}

func cagHTTPSRequest(cagHost string, cagPort int, pathWithQuery, body, apHost string, cookies map[string]string, onLog func(string, string, string)) (int, string, error) {
	u := fmt.Sprintf("https://%s:%d%s", cagHost, cagPort, pathWithQuery)
	doReq := func(insecure bool) (*http.Response, error) {
		tr := &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: insecure},
		}
		cli := &http.Client{Transport: tr, Timeout: 15 * time.Second}
		req, err := http.NewRequest(http.MethodPost, u, strings.NewReader(body))
		if err != nil {
			return nil, err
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
		return cli.Do(req)
	}

	resp, err := doReq(false)
	if err != nil && isCertChainError(err) {
		hostKey := fmt.Sprintf("%s:%d", cagHost, cagPort)
		certWarnMu.Lock()
		already := certWarned[hostKey]
		certWarned[hostKey] = true
		certWarnMu.Unlock()
		if !already && onLog != nil {
			onLog("CAGBOOT", fmt.Sprintf("TLS 证书链告警 (%s)，降级重试: %v", hostKey, err), "warning")
		}
		resp, err = doReq(true)
	}
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	for _, sc := range resp.Cookies() {
		cookies[sc.Name] = sc.Value
	}
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	return resp.StatusCode, string(raw), nil
}

// CagBootVm executes the 5-step ZTE CSAP HTTPS boot / connectStr retrieval flow.
func CagBootVm(firmAuth map[string]any, opts CagBootOptions) CagBootResult {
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
	_, _, err := cagHTTPSRequest(cagHost, cagPort, "/cs/cs_sysConfig.action?"+q1, ZteEncryptEmptyBody(), apHost, cookies, opts.OnLog)
	if err != nil {
		return CagBootResult{Success: false, Message: "cs_sysConfig 失败: " + err.Error()}
	}

	// Step 2: cs_getToken.action
	encPwd := ZteCsapEncryptQueryValue(vmPwd)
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
	body2 := ZteEncryptBody(map[string]any{"clienttype": 5, "hardware": 25, "nettype": 2, "ostype": 10})
	_, txt2, err := cagHTTPSRequest(cagHost, cagPort, "/cs/cs_getToken.action?"+q2, body2, apHost, cookies, opts.OnLog)
	if err != nil {
		return CagBootResult{Success: false, Message: "cs_getToken 失败: " + err.Error()}
	}
	obj2 := DecodeCagResponse(txt2)
	accessToken := findKeyRecursive(obj2, []string{"accessToken", "token"}, 0)

	// Step 3: cs_getDesktopList.action
	uuidVal := vmID
	userID := ""
	groupID := "-1"
	poolID := ""
	connType := "0"
	desktopType := "1"
	if accessToken != "" {
		q3 := encodeQueryPairs([][2]string{
			{"accessToken", accessToken},
			{"language", CsapLanguage},
			{"requestFrom", CsapRequestFrom},
			{"isvm", "0"},
			{"RspSecurity", "1"},
		})
		if _, txt3, err3 := cagHTTPSRequest(cagHost, cagPort, "/cs/cs_getDesktopList.action?"+q3, ZteEncryptEmptyBody(), apHost, cookies, opts.OnLog); err3 == nil {
			list := findDesktopListRecursive(DecodeCagResponse(txt3), 0)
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
		_, txt, err := cagHTTPSRequest(cagHost, cagPort, "/cs/cs_startDesktop.action?"+q4, ZteEncryptEmptyBody(), apHost, cookies, opts.OnLog)
		if err != nil {
			return nil, err
		}
		return DecodeCagResponse(txt), nil
	}

	// Step 4: cs_startDesktop.action
	obj4, err := startDesktop()
	if err != nil {
		return CagBootResult{Success: false, Message: "cs_startDesktop 失败: " + err.Error()}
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
		status, txt5, err5 := cagHTTPSRequest(cagHost, cagPort, "/cs/cs_startDesktop_async_query.action?"+q5, ZteEncryptEmptyBody(), apHost, cookies, opts.OnLog)
		if err5 != nil {
			continue
		}
		if status == http.StatusNotFound {
			asyncUnavailable = true
			continue
		}
		obj5 := DecodeCagResponse(txt5)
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
