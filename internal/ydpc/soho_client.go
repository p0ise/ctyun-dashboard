package ydpc

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math"
	"math/big"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"ctyun-dashboard/internal/config"
)

const (
	SohoBaseURL  = "https://soho.komect.com"
	SohoPointURL = "https://point.soho.komect.com/point/custom/cc/v1"

	SohoVersion    = "2.18.21"
	SohoVersionNum = "2182100"
	SohoUserAgent  = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"
)

var sohoHeaderOrder = []string{
	"X-SOHO-AppKey",
	"X-SOHO-AppType",
	"X-SOHO-ClientVersion",
	"X-SOHO-DeviceId",
	"X-SOHO-RomVersion",
	"X-SOHO-SohoToken",
	"X-SOHO-Timestamp",
	"X-SOHO-UserId",
	"X-SOHO-Uuid",
	"X-SOHO-VersionNum",
}

type SohoClient struct {
	mu            sync.Mutex
	httpCli       *http.Client
	DeviceID      string
	AppType       string
	RomVersion    string
	PublicKey     *rsa.PublicKey
	SohoToken     string
	UserID        string
	AccountType   string
	SavedUsername string
	SavedPassword string
}

func NewSohoClient(deviceID string) *SohoClient {
	if strings.TrimSpace(deviceID) == "" {
		deviceID = genSohoDeviceID()
	}
	timeoutMS := 15000
	if v := strings.TrimSpace(os.Getenv("CTYUN_SOHO_TIMEOUT_MS")); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 1000 {
			timeoutMS = n
		}
	}

	tr := &http.Transport{
		MaxIdleConns:    16,
		IdleConnTimeout: 60 * time.Second,
	}
	return &SohoClient{
		httpCli:     &http.Client{Transport: tr, Timeout: time.Duration(timeoutMS) * time.Millisecond},
		DeviceID:    deviceID,
		AppType:     fmt.Sprintf("windows|10.0.19045|x64|0|-1|%s|", deviceID),
		RomVersion:  "-10.0.19045",
		AccountType: "main",
	}
}

func genSohoDeviceID() string {
	var b1 [6]byte
	var b2 [6]byte
	_, _ = rand.Read(b1[:])
	_, _ = rand.Read(b2[:])
	p1 := strings.ToUpper(hex.EncodeToString(b1[:]))[:11]
	mac := fmt.Sprintf("%02x:%02x:%02x:%02x:%02x:%02x", b2[0], b2[1], b2[2], b2[3], b2[4], b2[5])
	return p1 + "-" + mac
}

func genSohoUUID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return "uuid_" + strings.ToUpper(hex.EncodeToString(b[:]))
}

func parseSPKIPublicKeyFromB64(b64 string) (*rsa.PublicKey, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
	if err != nil {
		// Might already be PEM
		block, _ := pem.Decode([]byte(b64))
		if block == nil {
			return nil, err
		}
		raw = block.Bytes
	}
	pub, err := x509.ParsePKIXPublicKey(raw)
	if err != nil {
		if rk, err2 := x509.ParsePKCS1PublicKey(raw); err2 == nil {
			return rk, nil
		}
		return nil, err
	}
	rk, ok := pub.(*rsa.PublicKey)
	if !ok {
		return nil, errors.New("not an RSA public key")
	}
	return rk, nil
}

// rsaNoPaddingEncryptBlock performs textbook RSA encryption with left zero-padding to 128 bytes.
func rsaNoPaddingEncryptBlock(pub *rsa.PublicKey, block []byte) []byte {
	k := pub.Size()
	if k <= 0 {
		k = 128
	}
	padded := make([]byte, k)
	if len(block) > k {
		block = block[:k]
	}
	copy(padded[k-len(block):], block)
	m := new(big.Int).SetBytes(padded)
	e := big.NewInt(int64(pub.E))
	c := new(big.Int).Exp(m, e, pub.N)
	out := make([]byte, k)
	c.FillBytes(out)
	return out
}

func rsaEncryptBody(pub *rsa.PublicKey, plain []byte) string {
	var out bytes.Buffer
	if len(plain) == 0 {
		out.Write(rsaNoPaddingEncryptBlock(pub, nil))
		return base64.StdEncoding.EncodeToString(out.Bytes())
	}
	for i := 0; i < len(plain); i += 117 {
		end := i + 117
		if end > len(plain) {
			end = len(plain)
		}
		out.Write(rsaNoPaddingEncryptBlock(pub, plain[i:end]))
	}
	return base64.StdEncoding.EncodeToString(out.Bytes())
}

func rsaEncryptPassword(pub *rsa.PublicKey, pwd string) string {
	return base64.StdEncoding.EncodeToString(rsaNoPaddingEncryptBlock(pub, []byte(pwd)))
}

type sohoCredentials struct {
	AppKey string               `json:"app_key"`
	Secret config.PlatformBytes `json:"secret"`
}

func readSOHO() (*sohoCredentials, error) {
	const name = "ydpc-soho.json"
	var cfg sohoCredentials
	if err := config.ReadPlatform(name, &cfg); err != nil {
		return nil, err
	}
	if _, err := hex.DecodeString(cfg.AppKey); err != nil || len(cfg.AppKey) != 64 || len(cfg.Secret) != 32 {
		return nil, config.InvalidPlatform(name)
	}

	return &cfg, nil
}
func (s *SohoClient) buildHeadersAndSign(method, signPath, bodyPayload string, includeAuth bool) (http.Header, error) {
	cfg, err := readSOHO()
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	tok := s.SohoToken
	uid := s.UserID
	s.mu.Unlock()

	vals := map[string]string{
		"X-SOHO-AppKey":        cfg.AppKey,
		"X-SOHO-AppType":       s.AppType,
		"X-SOHO-ClientVersion": SohoVersion,
		"X-SOHO-DeviceId":      s.DeviceID,
		"X-SOHO-RomVersion":    s.RomVersion,
		"X-SOHO-Timestamp":     strconv.FormatInt(time.Now().UnixMilli(), 10),
		"X-SOHO-Uuid":          genSohoUUID(),
		"X-SOHO-VersionNum":    SohoVersionNum,
	}
	if includeAuth && tok != "" {
		vals["X-SOHO-SohoToken"] = tok
	}
	if includeAuth && uid != "" {
		vals["X-SOHO-UserId"] = uid
	}

	parts := make([]string, 0, len(sohoHeaderOrder))
	hdr := http.Header{}
	hdr.Set("Content-Type", "application/json")
	hdr.Set("User-Agent", SohoUserAgent)

	for _, k := range sohoHeaderOrder {
		if v := vals[k]; v != "" {
			parts = append(parts, k+"="+v)
			hdr.Set(k, v)
		}
	}
	signSrc := fmt.Sprintf("%s&%s&%s", method, signPath, strings.Join(parts, "&"))
	if bodyPayload != "" {
		signSrc += "&body=" + bodyPayload
	}
	mac := hmac.New(sha256.New, cfg.Secret)
	mac.Write([]byte(signSrc))
	hdr.Set("X-SOHO-Signature", hex.EncodeToString(mac.Sum(nil)))
	return hdr, nil
}

func (s *SohoClient) BootstrapPublicKey() error {
	hdr, err := s.buildHeadersAndSign(http.MethodPost, "/login/encryptKey/v1", "", false)
	if err != nil {
		return err
	}
	req, err := http.NewRequest(http.MethodPost, SohoBaseURL+"/terminal/login/encryptKey/v1", nil)
	if err != nil {
		return err
	}
	req.Header = hdr
	resp, err := s.httpCli.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	var res map[string]any
	if err := config.DecodeObject(raw, &res); err != nil {
		return err
	}
	if intOf(res["code"], -1) != 2000 {
		return fmt.Errorf("bootstrapPublicKey failed: %s", strOf(res["msg"]))
	}
	pub, err := parseSPKIPublicKeyFromB64(strOf(res["data"]))
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.PublicKey = pub
	s.mu.Unlock()
	return nil
}

func (s *SohoClient) fetchAPI(signPath string, payload any, isRetry bool) (map[string]any, error) {
	s.mu.Lock()
	pub := s.PublicKey
	s.mu.Unlock()
	if pub == nil {
		if err := s.BootstrapPublicKey(); err != nil {
			return nil, err
		}
		s.mu.Lock()
		pub = s.PublicKey
		s.mu.Unlock()
	}

	var encB64 string
	var bodyBytes []byte
	if payload != nil {
		plain, err := json.Marshal(payload)
		if err != nil {
			return nil, err
		}
		encB64 = rsaEncryptBody(pub, plain)
		bodyBytes, _ = json.Marshal(map[string]string{"data": encB64})
	}

	hdr, err := s.buildHeadersAndSign(http.MethodPost, signPath, encB64, true)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequest(http.MethodPost, SohoBaseURL+"/terminal"+signPath, bytes.NewReader(bodyBytes))
	if err != nil {
		return nil, err
	}
	req.Header = hdr
	resp, err := s.httpCli.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	var res map[string]any
	if err := config.DecodeObject(raw, &res); err != nil {
		return nil, fmt.Errorf("HTTP %d non-JSON: %s", resp.StatusCode, string(raw))
	}

	code := intOf(res["code"], -1)
	msg := strOf(res["msg"])
	if !isRetry && (code == 4001 || code == 4003 || strings.Contains(msg, "未登录") || strings.Contains(msg, "已失效")) {
		s.mu.Lock()
		u, p, at := s.SavedUsername, s.SavedPassword, s.AccountType
		s.mu.Unlock()
		if u != "" && p != "" {
			if _, err := s.Login(u, p, at, "", ""); err == nil {
				return s.fetchAPI(signPath, payload, true)
			}
		}
	}
	return res, nil
}

func (s *SohoClient) GetLoginPublicKey() (*rsa.PublicKey, error) {
	res, err := s.fetchAPI("/login/publicKey/v1", map[string]any{"type": 1}, false)
	if err != nil {
		return nil, err
	}
	if intOf(res["code"], -1) != 2000 {
		return nil, fmt.Errorf("getLoginPublicKey failed: %s", strOf(res["msg"]))
	}
	return parseSPKIPublicKeyFromB64(strOf(res["data"]))
}

func (s *SohoClient) GetVerificationCode() (image string, randomCode string, err error) {
	if err := s.BootstrapPublicKey(); err != nil {
		return "", "", err
	}
	res, err := s.fetchAPI("/login/verificationCode/v1", map[string]any{}, false)
	if err != nil {
		return "", "", err
	}
	if intOf(res["code"], -1) != 2000 {
		return "", "", fmt.Errorf("%s", strOf(res["msg"]))
	}
	data, _ := res["data"].(map[string]any)
	return strOf(data["verificationCode"]), strOf(data["randomCode"]), nil
}

func (s *SohoClient) Login(username, password, accountType, verificationCode, randomCode string) (map[string]any, error) {
	if accountType == "" {
		accountType = "main"
	}
	if err := s.BootstrapPublicKey(); err != nil {
		return nil, err
	}
	loginPub, err := s.GetLoginPublicKey()
	if err != nil {
		return nil, err
	}
	encPwd := rsaEncryptPassword(loginPub, password)

	callLogin := func(isSub bool) (map[string]any, error) {
		if isSub {
			return s.fetchAPI("/login/home/namePwdLogin/v1", map[string]any{
				"subAccount":       username,
				"password":         encPwd,
				"verificationCode": verificationCode,
				"randomCode":       randomCode,
			}, true)
		}
		return s.fetchAPI("/login/namePwdLogin/v1", map[string]any{
			"username":         username,
			"password":         encPwd,
			"verificationCode": verificationCode,
			"randomCode":       randomCode,
		}, true)
	}

	isSub := accountType == "sub"
	res, err := callLogin(isSub)
	if err != nil {
		return nil, err
	}
	if intOf(res["code"], -1) != 2000 && !isSub && !strings.Contains(strOf(res["msg"]), "验证码") {
		if resSub, errSub := callLogin(true); errSub == nil && intOf(resSub["code"], -1) == 2000 {
			res = resSub
			accountType = "sub"
		}
	}
	if intOf(res["code"], -1) != 2000 {
		return nil, fmt.Errorf("SOHO 登录失败: %s (code=%v)", strOf(res["msg"]), res["code"])
	}
	data, _ := res["data"].(map[string]any)
	s.mu.Lock()
	s.UserID = strOf(data["userId"])
	s.SohoToken = strOf(data["sohoToken"])
	s.AccountType = accountType
	s.SavedUsername = username
	s.SavedPassword = password
	s.mu.Unlock()
	return data, nil
}

func (s *SohoClient) ListCloudPcs() ([]map[string]any, error) {
	res, err := s.fetchAPI("/cc/cloudPc/list/v6", map[string]any{"pageNum": 1}, false)
	if err != nil {
		return nil, err
	}
	if intOf(res["code"], -1) != 2000 {
		return nil, fmt.Errorf("listCloudPcs failed: %s", strOf(res["msg"]))
	}
	data, _ := res["data"].(map[string]any)
	rawList, _ := data["list"].([]any)
	out := make([]map[string]any, 0, len(rawList))
	for _, it := range rawList {
		vm, ok := it.(map[string]any)
		if !ok {
			continue
		}
		statusCode := intOf(vm["vmStatus"], -1)
		statusStr := strings.TrimSpace(strOf(vm["vmStatusShow"]))
		if statusStr == "" {
			switch statusCode {
			case 1:
				statusStr = "运行中"
			case 23, 16:
				statusStr = "已关机"
			case 0:
				statusStr = "未开机"
			default:
				if statusCode >= 0 {
					statusStr = fmt.Sprintf("状态(%d)", statusCode)
				} else {
					statusStr = "未知"
				}
			}
		}
		durMode := "permanent"
		remainHours := 0.0
		remainText := "♾️ 永久使用"
		rawDur := vm["remainDurationTime"]
		if rawDur != nil {
			rawStr := strings.TrimSpace(strOf(rawDur))
			if rawStr != "" && rawStr != "None" && rawStr != "<nil>" {
				if sec, err := strconv.ParseInt(rawStr, 10, 64); err == nil {
					durMode = "limited"
					remainHours = math.Round((float64(sec)/3600.0)*10) / 10
					if sec <= 0 {
						remainText = "⏱️ 0小时"
					} else {
						remainText = fmt.Sprintf("⏱️ 剩余 %.1f 小时", remainHours)
					}
				}
			}
		}
		vmName := strings.TrimSpace(strOf(vm["vmName"]))
		if vmName == "" {
			vmName = "中国移动云电脑"
		}
		expireAt := strOf(vm["expireTime"])
		if expireAt == "" {
			expireAt = strOf(vm["expireAt"])
		}
		out = append(out, map[string]any{
			"userServiceId":     int64Of(vm["userServiceId"]),
			"vmName":            vmName,
			"vmStatus":          statusStr,
			"vmStatusCode":      statusCode,
			"spuCode":           strOf(vm["spuCode"]),
			"skuName":           strOf(vm["skuName"]),
			"cpu":               vm["cpu"],
			"memory":            vm["memory"],
			"expireAt":          expireAt,
			"durationMode":      durMode,
			"remainHours":       remainHours,
			"remainText":        remainText,
			"rawRemainDuration": rawDur,
			"raw":               vm,
		})
	}
	return out, nil
}

func (s *SohoClient) GetFirmAuth(userServiceID int64) (map[string]any, error) {
	res, err := s.fetchAPI("/cc/getFirmAuth/v1", map[string]any{"userServiceId": userServiceID}, false)
	if err != nil {
		return nil, err
	}
	if intOf(res["code"], -1) != 2000 {
		return nil, fmt.Errorf("getFirmAuth failed: %s (code=%v)", strOf(res["msg"]), res["code"])
	}
	data, _ := res["data"].(map[string]any)
	return data, nil
}

func (s *SohoClient) Heartbeat(userServiceID int64) (map[string]any, error) {
	return s.fetchAPI("/cc/cloudPc/heartbeat/v2", map[string]any{"userServiceId": userServiceID}, false)
}

func (s *SohoClient) GetMqttConnectInfo() (map[string]any, error) {
	res, err := s.fetchAPI("/system/mqttConnect/v1", map[string]any{}, false)
	if err != nil {
		return nil, err
	}
	if intOf(res["code"], -1) != 2000 {
		return nil, fmt.Errorf("getMqttConnectInfo failed: %s", strOf(res["msg"]))
	}
	data, _ := res["data"].(map[string]any)
	return data, nil
}

func (s *SohoClient) PointEvent(eventName string, extra map[string]any) map[string]any {
	s.mu.Lock()
	pub := s.PublicKey
	uname := s.SavedUsername
	accType := s.AccountType
	s.mu.Unlock()
	if pub == nil {
		return map[string]any{"code": -1, "msg": "no pubkey"}
	}
	atLabel := "Main_account"
	if accType == "sub" {
		atLabel = "Sub_account"
	}
	inner := map[string]any{
		"clientTime":   config.BeijingTimeString(),
		"phone":        uname,
		"Account":      uname,
		"Account_type": atLabel,
	}
	for k, v := range extra {
		inner[k] = v
	}
	innerBytes, _ := json.Marshal(inner)
	outer, _ := json.Marshal(map[string]any{
		"eventName": eventName,
		"data":      string(innerBytes),
	})
	encB64 := rsaEncryptBody(pub, outer)
	bodyBytes, _ := json.Marshal(map[string]string{"data": encB64})
	hdr, err := s.buildHeadersAndSign(http.MethodPost, "/custom/cc/v1", encB64, true)
	if err != nil {
		return map[string]any{"code": -1, "msg": err.Error()}
	}
	req, err := http.NewRequest(http.MethodPost, SohoPointURL, bytes.NewReader(bodyBytes))
	if err != nil {
		return map[string]any{"code": -1, "msg": err.Error()}
	}
	req.Header = hdr
	resp, err := s.httpCli.Do(req)
	if err != nil {
		return map[string]any{"code": -1, "msg": err.Error()}
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	var res map[string]any
	if err := config.DecodeObject(raw, &res); err != nil {
		return map[string]any{"code": -1, "msg": err.Error()}
	}
	return res
}

func (s *SohoClient) BootVm(userServiceID int64) (bool, string) {
	res, err := s.fetchAPI("/cc/activate/v1", map[string]any{"userServiceId": userServiceID}, false)
	if err != nil {
		return false, err.Error()
	}
	code := intOf(res["code"], -1)
	return code == 2000 || code == 0, strOf(res["msg"])
}

func (s *SohoClient) RebootVm(userServiceID int64) (bool, string) {
	res, err := s.fetchAPI("/cc/getRebootAuth/v1", map[string]any{"userServiceId": userServiceID}, false)
	if err != nil {
		return false, err.Error()
	}
	code := intOf(res["code"], -1)
	return code == 2000 || code == 0, strOf(res["msg"])
}

func (s *SohoClient) ShutdownVm(userServiceID int64) (bool, string) {
	res, err := s.fetchAPI("/cc/cloudPc/logout/v2", map[string]any{"userServiceId": userServiceID}, false)
	if err != nil {
		return false, err.Error()
	}
	code := intOf(res["code"], -1)
	return code == 2000 || code == 0, strOf(res["msg"])
}
