package ecloud

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
)

const (
	DefaultBaseURL       = "https://cloudpc.ecloud.10086.cn"
	DefaultAPIPath       = "/api/query/cem/gateway/outer/cem-webapi"
	APIPathSpline        = "/api/cem/gateway/outer/cem-webapi"
	DefaultSocketAddress = "Cloud-computer-h3-admin01-dongguan.cmecloud.cn"
	DefaultSocketPort    = 8090
	TCPMagic             = uint32(0x12345678)

	RSAEncryptChunk = 117
	RSADecryptChunk = 128

	SignMethod    = "HmacSHA1"
	SignVersion   = "V2.0"
	HMACKeyPrefix = "BC_SIGNATURE&"

	CompanyCode    = "ECloud"
	ClientVersion  = "3.8.5"
	ChannelVersion = "23"
	SDKVersionCMSS = "V2.3.2.1.0"
	SDKVersionZTE  = "V1.2.241104"

	UserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) EcloudCloudComputer/3.8.5"

	APITimeout   = 30 * time.Second
	LoginTimeout = 10 * time.Second
)

var BackupDomains = []string{
	"https://cloudpc1.ecloud.10086.cn",
	"https://cloudpc2.ecloud.10086.cn",
}

// Endpoint paths synced with official Ecloud Cloud Computer v3.8.5.
const (
	EpLoginCheckUserPassword = "/login/verify"
	EpLoginGetToken          = "/login/verifyAccessTicket"
	EpLoginCheckMobile       = "/login/checkMobile"
	EpLoginSendSMS           = "/login/sendVerifySms"
	EpLoginVerifySMS         = "/login/verifySms"
	EpLoginQRCode            = "/login/getQRCode"
	EpLoginQRLoginResult     = "/login/getQRLoginResult"
	EpLoginTrustDevice       = "/login/trustDevice"
	EpLoginTemporaryDevice   = "/login/trustOrTemporaryDevice"
	EpLoginAuthTwoFactorGet  = "/login/special/getSecondauthSms"
	EpLoginAuthTwoFactor     = "/login/verifyTwoFactorAuthSms"
	EpLoginAuth4ASMS         = "/user/getUserNameBySmsAuth"
	EpLoginAuth4A            = "/login/special/secondauthBy4a"
	EpLoginEnhanceSMS        = "/login/verifyLoginEnhanceSms"
	EpLoginADLogin           = "/login/adUserLogin"
	EpLoginRecordDeviceInfo  = "/login/recordDeviceInfo"
	EpLogout                 = "/login/logout"

	EpUserGetInfo        = "/user/getLoginUserInfo"
	EpGetSysConfig       = "/client/getSysConfig"
	EpUserGetDeviceInfo  = "/user/getDeviceInfo"
	EpGetSysTime         = "/user/getSysTime"
	EpProbeQKKBatchPush  = "/login/batchPushLoginQkk"
	EpDesktopUptime      = "/resource/desktopUptime"
	EpSessionMachineConn = "/session/machineConnect"
	EpPushConnectEvent   = "/machine/pushConnectEventData"
	EpGetDesktopList     = "/resource/getDesktopList"
	EpGetDeviceInfo      = "/user/getDeviceInfo"
	EpGetDesktopStatus   = "/user/getDesktopStatus"
	EpResourceOperate    = "/resource/operate"
	EpUpdateSessionStat  = "/session/updateSessionStatus"
)

const (
	ErrCodeUntrustedDevice  = "30002009"
	ErrCodeTwoFactorAuth    = "30002060"
	ErrCodeEnhancedStrategy = "30002063"
)

var loginFailoverPaths = map[string]bool{
	EpLoginCheckUserPassword: true,
	EpLoginQRCode:            true,
	EpLoginCheckMobile:       true,
	EpLoginADLogin:           true,
}

var (
	embeddedMu sync.RWMutex
	embeddedFS fs.FS
)

// SetEmbeddedAssets registers the embedded filesystem containing public_credentials.json,
// installinfo.ini, and Path B pre/post templates.
func SetEmbeddedAssets(assets fs.FS) {
	embeddedMu.Lock()
	embeddedFS = assets
	embeddedMu.Unlock()
}

func getEmbeddedFS() fs.FS {
	embeddedMu.RLock()
	defer embeddedMu.RUnlock()
	return embeddedFS
}

func envTruthy(name string, def bool) bool {
	raw, ok := os.LookupEnv(name)
	if !ok {
		return def
	}
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "1", "true", "yes", "on":
		return true
	default:
		return false
	}
}

func UseLegacyHMACSign() bool {
	return envTruthy("ECLOUD_LEGACY_SIGN", false)
}

func TrustEnvEnabled() bool {
	return envTruthy("ECLOUD_TRUST_ENV", false)
}

func BaseURL() string {
	if v := strings.TrimSpace(os.Getenv("ECLOUD_BASE_URL")); v != "" {
		return strings.TrimRight(v, "/")
	}
	return DefaultBaseURL
}

func APIPath() string {
	if v := strings.TrimSpace(os.Getenv("ECLOUD_API_PATH")); v != "" {
		return v
	}
	return DefaultAPIPath
}

// Credentials holds the official public RSA-1024 keys and optional legacy AK/SK.
type Credentials struct {
	AccessKey     string          `json:"accessKey"`
	SecretKey     string          `json:"secretKey"`
	RSAPublicPEM  string          `json:"rsaPublicPem"`
	RSAPrivatePEM string          `json:"rsaPrivatePem"`
	PubKey        *rsa.PublicKey  `json:"-"`
	PrivKey       *rsa.PrivateKey `json:"-"`
}

var (
	credMu     sync.Mutex
	cachedCred *Credentials
)

// LoadCredentials resolves credentials with priority:
// 1. Env vars (ECLOUD_ACCESS_KEY, ECLOUD_SECRET_KEY, ECLOUD_RSA_PUBLIC_PEM/_FILE, ECLOUD_RSA_PRIVATE_PEM/_FILE)
// 2. Override file (ECLOUD_CRED_FILE or data/ecloud_credentials.json)
// 3. Bundled embedded app/ecloud_engine/public_credentials.json (or disk fallback)
func LoadCredentials() (*Credentials, error) {
	credMu.Lock()
	defer credMu.Unlock()
	if cachedCred != nil {
		return cachedCred, nil
	}

	readPEM := func(envContent, envFile string) string {
		if v := strings.TrimSpace(os.Getenv(envContent)); v != "" {
			return v
		}
		if p := strings.TrimSpace(os.Getenv(envFile)); p != "" {
			if b, err := os.ReadFile(p); err == nil {
				return string(b)
			}
		}
		return ""
	}

	ak := strings.TrimSpace(os.Getenv("ECLOUD_ACCESS_KEY"))
	sk := strings.TrimSpace(os.Getenv("ECLOUD_SECRET_KEY"))
	pubPEM := readPEM("ECLOUD_RSA_PUBLIC_PEM", "ECLOUD_RSA_PUBLIC_PEM_FILE")
	privPEM := readPEM("ECLOUD_RSA_PRIVATE_PEM", "ECLOUD_RSA_PRIVATE_PEM_FILE")

	mergeJSON := func(raw []byte) error {
		var tmp Credentials
		if err := json.Unmarshal(raw, &tmp); err != nil {
			return err
		}
		if ak == "" {
			ak = tmp.AccessKey
		}
		if sk == "" {
			sk = tmp.SecretKey
		}
		if pubPEM == "" {
			pubPEM = tmp.RSAPublicPEM
		}
		if privPEM == "" {
			privPEM = tmp.RSAPrivatePEM
		}
		return nil
	}

	// Override file on disk
	credPaths := []string{}
	if v := strings.TrimSpace(os.Getenv("ECLOUD_CRED_FILE")); v != "" {
		credPaths = append(credPaths, v)
	}
	credPaths = append(credPaths,
		filepath.Join("data", "ecloud_credentials.json"),
		filepath.Join("app", "ecloud_engine", "credentials.json"),
	)
	for _, p := range credPaths {
		if ak != "" && sk != "" && pubPEM != "" && privPEM != "" {
			break
		}
		if b, err := os.ReadFile(p); err == nil {
			if err := mergeJSON(b); err != nil {
				return nil, fmt.Errorf("ecloud credentials parse error (%s): %w", p, err)
			}
		}
	}

	// Embedded fallback
	if pubPEM == "" || privPEM == "" || (UseLegacyHMACSign() && (ak == "" || sk == "")) {
		if efs := getEmbeddedFS(); efs != nil {
			if b, err := fs.ReadFile(efs, "app/ecloud_engine/public_credentials.json"); err == nil {
				_ = mergeJSON(b)
			}
		}
	}
	// Disk fallback for tests running outside main.go
	if pubPEM == "" || privPEM == "" {
		for _, rel := range []string{
			filepath.Join("app", "ecloud_engine", "public_credentials.json"),
			filepath.Join("..", "..", "app", "ecloud_engine", "public_credentials.json"),
		} {
			if b, err := os.ReadFile(rel); err == nil {
				_ = mergeJSON(b)
				break
			}
		}
	}

	if pubPEM == "" || privPEM == "" {
		return nil, errors.New("移动公众协议凭据缺失: RSA 公私钥未就绪")
	}
	if UseLegacyHMACSign() && (ak == "" || sk == "") {
		return nil, errors.New("移动公众旧版 HMAC 签名模式缺少 AccessKey/SecretKey")
	}

	pubKey, err := parseRSAPublicKey(pubPEM)
	if err != nil {
		return nil, fmt.Errorf("解析 ecloud RSA 公钥失败: %w", err)
	}
	privKey, err := parseRSAPrivateKey(privPEM)
	if err != nil {
		return nil, fmt.Errorf("解析 ecloud RSA 私钥失败: %w", err)
	}

	cachedCred = &Credentials{
		AccessKey:     ak,
		SecretKey:     sk,
		RSAPublicPEM:  pubPEM,
		RSAPrivatePEM: privPEM,
		PubKey:        pubKey,
		PrivKey:       privKey,
	}
	return cachedCred, nil
}

func parseRSAPublicKey(pemStr string) (*rsa.PublicKey, error) {
	block, _ := pem.Decode([]byte(pemStr))
	if block == nil {
		return nil, errors.New("invalid PEM public key")
	}
	if pub, err := x509.ParsePKIXPublicKey(block.Bytes); err == nil {
		if rk, ok := pub.(*rsa.PublicKey); ok {
			return rk, nil
		}
	}
	if rk, err := x509.ParsePKCS1PublicKey(block.Bytes); err == nil {
		return rk, nil
	}
	return nil, errors.New("unsupported RSA public key format")
}

func parseRSAPrivateKey(pemStr string) (*rsa.PrivateKey, error) {
	block, _ := pem.Decode([]byte(pemStr))
	if block == nil {
		return nil, errors.New("invalid PEM private key")
	}
	if rk, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return rk, nil
	}
	if pk, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		if rk, ok := pk.(*rsa.PrivateKey); ok {
			return rk, nil
		}
	}
	return nil, errors.New("unsupported RSA private key format")
}

// RSAEncrypt encrypts plaintext in 117-byte PKCS#1 v1.5 chunks and returns Base64.
func RSAEncrypt(plaintext string) (string, error) {
	cred, err := LoadCredentials()
	if err != nil {
		return "", err
	}
	return RSAEncryptWithKey(cred.PubKey, plaintext)
}

func RSAEncryptWithKey(pub *rsa.PublicKey, plaintext string) (string, error) {
	data := []byte(plaintext)
	var out bytes.Buffer
	if len(data) == 0 {
		chunk, err := rsa.EncryptPKCS1v15(rand.Reader, pub, []byte{})
		if err != nil {
			return "", err
		}
		return base64.StdEncoding.EncodeToString(chunk), nil
	}
	for i := 0; i < len(data); i += RSAEncryptChunk {
		end := i + RSAEncryptChunk
		if end > len(data) {
			end = len(data)
		}
		enc, err := rsa.EncryptPKCS1v15(rand.Reader, pub, data[i:end])
		if err != nil {
			return "", err
		}
		out.Write(enc)
	}
	return base64.StdEncoding.EncodeToString(out.Bytes()), nil
}

// RSADecrypt decrypts a Base64 RSA-1024 PKCS#1 v1.5 chunked payload.
func RSADecrypt(ciphertextB64 string) (string, error) {
	cred, err := LoadCredentials()
	if err != nil {
		return "", err
	}
	return RSADecryptWithKey(cred.PrivKey, ciphertextB64)
}

func RSADecryptWithKey(priv *rsa.PrivateKey, ciphertextB64 string) (string, error) {
	ct, err := base64.StdEncoding.DecodeString(strings.TrimSpace(ciphertextB64))
	if err != nil {
		return "", err
	}
	var out bytes.Buffer
	for i := 0; i < len(ct); i += RSADecryptChunk {
		end := i + RSADecryptChunk
		if end > len(ct) {
			end = len(ct)
		}
		dec, err := rsa.DecryptPKCS1v15(rand.Reader, priv, ct[i:end])
		if err != nil {
			// Match PyCryptodome sentinel=b"" tolerance on trailing/bad blocks
			continue
		}
		out.Write(dec)
	}
	return out.String(), nil
}

func newUUIDv4() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func newUUIDHex() string {
	return strings.ReplaceAll(newUUIDv4(), "-", "")
}

// BuildURL builds the v3.8.5 request URL (or legacy HMAC URL when ECLOUD_LEGACY_SIGN=1).
func BuildURL(endpoint string, baseOverride string) (string, error) {
	base := BaseURL()
	if strings.TrimSpace(baseOverride) != "" {
		base = strings.TrimRight(strings.TrimSpace(baseOverride), "/")
	}
	apiPath := APIPath()
	nowUTC8 := time.Now().UTC().Add(8 * time.Hour)
	ts := nowUTC8.Format("2006-01-02T15:04:05Z")
	nonce := newUUIDHex()

	if !UseLegacyHMACSign() {
		q := url.Values{}
		q.Set("Timestamp", ts)
		q.Set("SignatureNonce", nonce)
		return fmt.Sprintf("%s%s%s?%s", base, apiPath, endpoint, q.Encode()), nil
	}

	cred, err := LoadCredentials()
	if err != nil {
		return "", err
	}
	// Preserve exact insertion/alphabetical order matching Python urllib.parse.urlencode
	canonical := fmt.Sprintf("AccessKey=%s&SignatureMethod=%s&SignatureNonce=%s&SignatureVersion=%s&Timestamp=%s",
		url.QueryEscape(cred.AccessKey),
		url.QueryEscape(SignMethod),
		url.QueryEscape(nonce),
		url.QueryEscape(SignVersion),
		url.QueryEscape(ts),
	)
	fullAPIPath := apiPath + endpoint
	encodedPath := url.QueryEscape(fullAPIPath)
	h := sha256.Sum256([]byte(canonical))
	hashHex := hex.EncodeToString(h[:])
	stringToSign := fmt.Sprintf("POST\n%s\n%s", encodedPath, hashHex)

	mac := hmac.New(sha1.New, []byte(HMACKeyPrefix+cred.SecretKey))
	mac.Write([]byte(stringToSign))
	sig := hex.EncodeToString(mac.Sum(nil))

	return fmt.Sprintf("%s%s%s?%s&Signature=%s", base, apiPath, endpoint, canonical, url.QueryEscape(sig)), nil
}

// APIError represents a server-side non-OK response or HTTP failure.
type APIError struct {
	Code    string
	Message string
	Resp    map[string]any
}

func (e *APIError) Error() string {
	return fmt.Sprintf("[%s] %s", e.Code, e.Message)
}

func IsTokenExpired(err error) bool {
	if err == nil {
		return false
	}
	var ae *APIError
	msg := err.Error()
	if errors.As(err, &ae) {
		msg = ae.Message
	}
	low := strings.ToLower(msg)
	for _, hint := range []string{"token", "登录失效", "未登录", "请重新登录", "授权", "过期"} {
		if strings.Contains(low, hint) {
			return true
		}
	}
	return false
}

// CommonParams generates device fingerprint params merged into every API call.
func CommonParams(deviceUID string) map[string]any {
	if strings.TrimSpace(deviceUID) == "" {
		deviceUID = newUUIDv4()
	}
	hostname, _ := os.Hostname()
	if hostname == "" {
		hostname = "keepalive"
	}
	clientType := "linux_x86-64"
	osName := "Linux"
	switch runtime.GOOS {
	case "windows":
		clientType = "pc_windows_64_yt"
		osName = "Windows"
	case "darwin":
		clientType = "pc_mac"
		osName = "Darwin"
	default:
		if runtime.GOARCH == "arm64" {
			clientType = "linux_arm64"
		}
	}
	return map[string]any{
		"companyCode":        CompanyCode,
		"clientType":         clientType,
		"clientVersion":      ClientVersion,
		"deviceUid":          deviceUID,
		"deviceName":         hostname,
		"deviceType":         "pc",
		"operatingSystem":    osName,
		"cores":              4,
		"ram":                8,
		"systemArchitecture": runtime.GOARCH,
		"deviceCompany":      "Unknown",
		"deviceModel":        "Server",
		"deviceSystem":       "Unknown",
		"operatingVersion":   "unknown",
		"processor":          "Unknown",
		"diskTotal":          500.0,
		"diskUsed":           250.0,
		"ipAddress":          "127.0.0.1",
		"macAddress":         "00:00:00:00:00:00",
	}
}

// HTTPClient is a 1:1 port of EcloudHttpUtil.
type HTTPClient struct {
	mu           sync.RWMutex
	CommonParams map[string]any
	accessToken  string
	baseURL      string // optional test override
	client       *http.Client
	loginClient  *http.Client
	grayTag      bool
}

func NewHTTPClient(commonParams map[string]any) *HTTPClient {
	transport := &http.Transport{
		MaxIdleConns:        16,
		IdleConnTimeout:     60 * time.Second,
		TLSHandshakeTimeout: 10 * time.Second,
	}
	if TrustEnvEnabled() {
		transport.Proxy = http.ProxyFromEnvironment
	}
	if commonParams == nil {
		commonParams = CommonParams("")
	}
	return &HTTPClient{
		CommonParams: commonParams,
		client:       &http.Client{Transport: transport, Timeout: APITimeout},
		loginClient:  &http.Client{Transport: transport, Timeout: LoginTimeout},
		grayTag:      envTruthy("ECLOUD_GRAY_TAG", false),
	}
}

func (h *HTTPClient) SetBaseURL(u string) {
	h.mu.Lock()
	h.baseURL = strings.TrimRight(strings.TrimSpace(u), "/")
	h.mu.Unlock()
}

func (h *HTTPClient) SetToken(token string) {
	t := strings.TrimSpace(token)
	if t == "" {
		return
	}
	h.mu.Lock()
	h.accessToken = t
	h.mu.Unlock()
}

func (h *HTTPClient) ClearToken() {
	h.mu.Lock()
	h.accessToken = ""
	h.mu.Unlock()
}

func (h *HTTPClient) AccessToken() string {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.accessToken
}

// Post sends an RSA-encrypted POST and returns the decoded "body" (which may be a map, string, slice, or nil).
func (h *HTTPClient) Post(endpoint string, payload map[string]any) (any, error) {
	return h.PostWithBase(endpoint, payload, "")
}

// PostWithBase posts to a specific base URL override.
func (h *HTTPClient) PostWithBase(endpoint string, payload map[string]any, baseOverride string) (any, error) {
	h.mu.RLock()
	tok := h.accessToken
	if baseOverride == "" {
		baseOverride = h.baseURL
	}
	cp := make(map[string]any, len(h.CommonParams)+len(payload)+1)
	for k, v := range payload {
		cp[k] = v
	}
	for k, v := range h.CommonParams {
		cp[k] = v
	}
	if tok != "" {
		cp["accessToken"] = tok
	}
	h.mu.RUnlock()

	plainBytes, err := json.Marshal(cp)
	if err != nil {
		return nil, err
	}
	enc, err := RSAEncrypt(string(plainBytes))
	if err != nil {
		return nil, err
	}
	wireBytes, err := json.Marshal(map[string]string{"params": enc})
	if err != nil {
		return nil, err
	}

	reqURL, err := BuildURL(endpoint, baseOverride)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequest(http.MethodPost, reqURL, bytes.NewReader(wireBytes))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", UserAgent)
	if h.grayTag {
		req.Header.Set("x-gw-grayTag", "cem_all")
	}

	cli := h.client
	if loginFailoverPaths[endpoint] {
		cli = h.loginClient
	}
	resp, err := cli.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	rawBody, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, err
	}
	return h.handleResponse(resp.StatusCode, string(rawBody), endpoint)
}

func (h *HTTPClient) PostWithFailover(endpoint string, payload map[string]any) (any, error) {
	body, err := h.Post(endpoint, payload)
	if err == nil || !loginFailoverPaths[endpoint] {
		return body, err
	}
	lastErr := err
	for _, backup := range BackupDomains {
		b, err2 := h.PostWithBase(endpoint, payload, backup)
		if err2 == nil {
			return b, nil
		}
		lastErr = err2
	}
	return nil, lastErr
}

func (h *HTTPClient) handleResponse(statusCode int, rawText, endpoint string) (any, error) {
	if statusCode != http.StatusOK || strings.TrimSpace(rawText) == "" {
		snip := rawText
		if len(snip) > 200 {
			snip = snip[:200]
		}
		return nil, &APIError{
			Code:    fmt.Sprintf("%d", statusCode),
			Message: fmt.Sprintf("HTTP %d: %s", statusCode, snip),
		}
	}
	var env map[string]any
	if err := json.Unmarshal([]byte(rawText), &env); err != nil {
		snip := rawText
		if len(snip) > 200 {
			snip = snip[:200]
		}
		return nil, &APIError{Code: "PARSE_ERROR", Message: "非 JSON 响应: " + snip}
	}
	paramsStr, ok := env["params"].(string)
	if !ok {
		return nil, makeAPIError(env)
	}
	plain, err := RSADecrypt(paramsStr)
	if err != nil {
		return nil, &APIError{Code: "DECRYPT_ERROR", Message: err.Error()}
	}
	var obj map[string]any
	if err := json.Unmarshal([]byte(plain), &obj); err != nil {
		snip := plain
		if len(snip) > 200 {
			snip = snip[:200]
		}
		return nil, &APIError{Code: "PARSE_ERROR", Message: "解密后非 JSON: " + snip}
	}

	if st, _ := obj["state"].(string); st != "" && st != "OK" {
		return nil, makeAPIError(obj)
	}
	if em, _ := obj["errorMessage"].(string); em != "" {
		return nil, makeAPIError(obj)
	}

	body, hasBody := obj["body"]
	if !hasBody {
		body = obj
	}
	if endpoint == EpLoginGetToken {
		if bm, ok := body.(map[string]any); ok {
			if tok, _ := bm["accessToken"].(string); tok != "" {
				h.SetToken(tok)
			}
		}
	}
	return body, nil
}

func makeAPIError(obj map[string]any) *APIError {
	code := fmt.Sprint(obj["errorCode"])
	if code == "<nil>" {
		code = ""
	}
	msg := fmt.Sprint(obj["errorMessage"])
	if msg == "<nil>" || msg == "" {
		b, _ := json.Marshal(obj)
		msg = string(b)
	}
	return &APIError{Code: code, Message: msg, Resp: obj}
}
