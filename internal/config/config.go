package config

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

var BeijingLoc = time.FixedZone("CST", 8*3600)

func BeijingNow() time.Time {
	return time.Now().In(BeijingLoc)
}

func BeijingDateStr() string {
	return BeijingNow().Format("2006-01-02")
}

func BeijingTimeString() string {
	return BeijingNow().Format("2006-01-02 15:04:05")
}

func BeijingClockString() string {
	return BeijingNow().Format("15:04:05")
}

func GenerateDeviceCode() string {
	const chars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	var buf [32]byte
	_, _ = rand.Read(buf[:])
	out := make([]byte, 32)
	for i, b := range buf {
		out[i] = chars[int(b)%len(chars)]
	}
	return "web_" + string(out)
}

func NewUUID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func ShortID(prefix string) string {
	u := strings.ReplaceAll(NewUUID(), "-", "")
	return prefix + u[:8]
}

// AtomicWriteFile writes data to a temp file and atomically renames it into place.
func AtomicWriteFile(path string, data []byte, perm os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp := fmt.Sprintf("%s.tmp.%d.%d", path, os.Getpid(), time.Now().UnixNano())
	defer os.Remove(tmp)
	if err := os.WriteFile(tmp, data, perm); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	return nil
}

// ---------- Authoritative Task Feature Gate (server.js resolveTaskEnabled) ----------

var TaskFeatureKey = map[string]string{
	"keepAlive":           "keepAlive",
	"sign":                "autoSign",
	"aiChat":              "aiChat",
	"cloudHang":           "cloudHang",
	"ecloudL1AccountKeep": "ecloudL1AccountKeep",
	"ecloudL2DesktopReg":  "ecloudL2DesktopReg",
}

var TaskCNName = map[string]string{
	"keepAlive":           "保活守护",
	"sign":                "登录打卡",
	"aiChat":              "AI 对话",
	"cloudHang":           "云电脑挂机",
	"ecloudL1AccountKeep": "移动公众 L1 账号保活",
	"ecloudL2DesktopReg":  "移动公众 L2 桌面登记",
}

func BuildEcloudDefaultFeatures() map[string]any {
	return map[string]any{
		"keepAlive":           true,
		"ecloudL1AccountKeep": true,
		"ecloudL2DesktopReg":  true,
		"autoBoot":            true,
	}
}

func BuildYdpcDefaultFeatures() map[string]any {
	return map[string]any{
		"keepAlive":             true,
		"controlPlaneKeepalive": true,
		"mqttKeepAlive":         true,
		"dataPlaneKeepalive":    true,
	}
}

func BuildCtyunDefaultFeatures() map[string]any {
	return map[string]any{
		"keepAlive":  true,
		"autoSign":   true,
		"aiChat":     true,
		"cloudHang":  false,
		"autoRedeem": false,
		"autoBoot":   true,
	}
}

// ResolveTaskEnabled is the single authoritative gate for task/keepalive switches across all 3 platforms.
func ResolveTaskEnabled(account map[string]any, desktop map[string]any, taskType string) (bool, string) {
	if account == nil {
		return false, "账号不存在"
	}
	if en, ok := account["enabled"].(bool); ok && !en {
		return false, "账号已停用"
	}
	key, known := TaskFeatureKey[taskType]
	if !known {
		return false, "未知任务类型: " + taskType
	}
	cn := TaskCNName[taskType]
	if cn == "" {
		cn = taskType
	}
	if feats, ok := account["features"].(map[string]any); ok {
		if b, ok := feats[key].(bool); ok && !b {
			return false, fmt.Sprintf("账号级【%s】开关已关闭", cn)
		}
		if taskType == "ecloudL1AccountKeep" || taskType == "ecloudL2DesktopReg" {
			if ka, ok := feats["keepAlive"].(bool); ok && !ka {
				return false, "账号级【保活守护】总开关已关闭"
			}
		}
	}
	if desktop != nil {
		if taskType == "keepAlive" || taskType == "ecloudL1AccountKeep" || taskType == "ecloudL2DesktopReg" {
			if b, ok := desktop["keepaliveEnabled"].(bool); ok && !b {
				return false, "单机【保活】开关已关闭"
			}
		} else {
			if b, ok := desktop["taskEnabled"].(bool); ok && !b {
				return false, "单机【🎯 任务】开关已关闭"
			}
		}
	}
	return true, ""
}

// ---------- Master Key & AES-256-GCM Password-At-Rest ----------

type Manager struct {
	mu                    sync.RWMutex
	DataDir               string
	ConfigPath            string
	BackupPath            string
	LegacyAcc             string
	SessionPath           string
	masterKey             []byte
	failedPasswordDecrypt map[string]string
	Data                  map[string]any
	ConfigRecoveryBlocked bool
}

func (m *Manager) StateMu() *sync.RWMutex { return &m.mu }

func DefaultDataDir() string {
	if d := strings.TrimSpace(os.Getenv("CTYUN_DATA_DIR")); d != "" {
		return d
	}
	cwd, err := os.Getwd()
	if err != nil {
		return "data"
	}
	return filepath.Join(cwd, "data")
}

func NewManager(dataDir string) *Manager {
	if strings.TrimSpace(dataDir) == "" {
		dataDir = DefaultDataDir()
	}
	_ = os.MkdirAll(dataDir, 0o755)
	_ = os.MkdirAll(filepath.Join(dataDir, "devices"), 0o755)
	_ = os.MkdirAll(filepath.Join(dataDir, "logs"), 0o755)

	m := &Manager{
		DataDir:     dataDir,
		ConfigPath:  filepath.Join(dataDir, "app_config.json"),
		BackupPath:  filepath.Join(dataDir, "app_config.json.bak"),
		LegacyAcc:   filepath.Join(dataDir, "accounts.json"),
		SessionPath: filepath.Join(dataDir, "auth_sessions.json"),
	}
	m.masterKey = m.loadOrCreateMasterKey()
	m.Data = m.loadConfig()
	return m
}

func OpenManager(dataDir string) (*Manager, error) {
	m := NewManager(dataDir)
	if m.ConfigRecoveryBlocked {
		return nil, fmt.Errorf("configuration files exist but neither app_config.json nor app_config.json.bak is usable in %s", m.DataDir)
	}
	return m, nil
}

func accountPasswordKey(account map[string]any) string {
	if id, ok := account["id"].(string); ok && id != "" {
		return "id:" + id
	}
	return ""
}

func (m *Manager) loadOrCreateMasterKey() []byte {
	keyPath := filepath.Join(m.DataDir, ".master.key")
	bakPath := filepath.Join(m.DataDir, ".master.key.bak")

	tryRead := func(p string) []byte {
		b, err := os.ReadFile(p)
		if err != nil {
			return nil
		}
		raw, err := hex.DecodeString(strings.TrimSpace(string(b)))
		if err != nil || len(raw) != 32 {
			return nil
		}
		return raw
	}

	if k := tryRead(keyPath); k != nil {
		if tryRead(bakPath) == nil {
			_ = AtomicWriteFile(bakPath, []byte(hex.EncodeToString(k)), 0o600)
		}
		return k
	}
	if k := tryRead(bakPath); k != nil {
		_ = AtomicWriteFile(keyPath, []byte(hex.EncodeToString(k)), 0o600)
		return k
	}
	k := make([]byte, 32)
	_, _ = rand.Read(k)
	hexStr := hex.EncodeToString(k)
	_ = AtomicWriteFile(keyPath, []byte(hexStr), 0o600)
	_ = AtomicWriteFile(bakPath, []byte(hexStr), 0o600)
	return k
}

func (m *Manager) EncryptPassword(plain string) string {
	if plain == "" || strings.HasPrefix(plain, "ENC:") {
		return plain
	}
	block, err := aes.NewCipher(m.masterKey)
	if err != nil {
		return plain
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return plain
	}
	iv := make([]byte, 12)
	_, _ = rand.Read(iv)
	sealed := gcm.Seal(nil, iv, []byte(plain), nil)
	tagSize := gcm.Overhead()
	ct := sealed[:len(sealed)-tagSize]
	tag := sealed[len(sealed)-tagSize:]
	return fmt.Sprintf("ENC:%s:%s:%s", hex.EncodeToString(iv), hex.EncodeToString(tag), hex.EncodeToString(ct))
}

func (m *Manager) DecryptPassword(enc string) string {
	if !strings.HasPrefix(enc, "ENC:") {
		return enc
	}
	plain, ok := m.decryptPassword(enc)
	if !ok {
		parts := strings.Split(enc, ":")
		if len(parts) != 4 {
			return enc
		}
		return ""
	}
	return plain
}

func (m *Manager) decryptPassword(enc string) (string, bool) {
	if !strings.HasPrefix(enc, "ENC:") {
		return enc, true
	}
	parts := strings.Split(enc, ":")
	if len(parts) != 4 {
		return "", false
	}
	iv, err1 := hex.DecodeString(parts[1])
	tag, err2 := hex.DecodeString(parts[2])
	ct, err3 := hex.DecodeString(parts[3])
	if err1 != nil || err2 != nil || err3 != nil || len(iv) != 12 || len(tag) != 16 {
		return "", false
	}
	block, err := aes.NewCipher(m.masterKey)
	if err != nil {
		return "", false
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", false
	}
	combined := append(append([]byte{}, ct...), tag...)
	plain, err := gcm.Open(nil, iv, combined, nil)
	if err != nil {
		return "", false
	}
	return string(plain), true
}

func DefaultConfig() map[string]any {
	return map[string]any{
		"version": "1.0.0",
		"settings": map[string]any{
			"webPort":              8571,
			"keepAliveSeconds":     60,
			"pulseIntervalSeconds": 30,
			"allowRegistration":    false,
			"defaultQuota":         2,
			"cron": map[string]any{
				"executeTime":   "01:20",
				"enableSubCron": false,
				"signCron":      "0 2 * * *",
				"aiChatCron":    "0 3,20 * * *",
				"cloudHangCron": "0 4,6 * * *",
				"redeemCron":    "0 7 * * *",
			},
			"notify": map[string]any{
				"enabled":               false,
				"channel":               "webhook",
				"webhookUrl":            "",
				"secret":                "",
				"customTitleTemplate":   "",
				"customContentTemplate": "",
			},
			"systemTitle":    "天翼云/移动云电脑保活签到中心",
			"systemSubtitle": "多账号长连接保活守护 · 多运营商支持 · 每日签到打卡 · 智能挂机",
		},
		"users":    []any{},
		"accounts": []any{},
	}
}

func (m *Manager) loadConfig() map[string]any {
	parseFile := func(p string) (map[string]any, error) {
		b, err := os.ReadFile(p)
		if err != nil {
			return nil, err
		}
		var obj map[string]any
		if err := json.Unmarshal(b, &obj); err != nil {
			return nil, err
		}
		if obj == nil {
			return nil, fmt.Errorf("empty config")
		}
		return obj, nil
	}

	var cfg map[string]any
	loadedFromBackup := false
	_, primaryStatErr := os.Stat(m.ConfigPath)
	primaryExists := primaryStatErr == nil
	_, backupStatErr := os.Stat(m.BackupPath)
	backupExists := backupStatErr == nil
	if primaryExists {
		if parsed, err := parseFile(m.ConfigPath); err == nil && hasRecognizedConfig(parsed) {
			cfg = parsed
			if !hasCollections(parsed) && backupExists {
				if bak, err := parseFile(m.BackupPath); err == nil && hasCollections(bak) {
					cfg = bak
					loadedFromBackup = true
				}
			}
		} else {
			// Backup corrupted file and try .bak
			corrupt := filepath.Join(m.DataDir, fmt.Sprintf("app_config.corrupt.%d.json", time.Now().UnixMilli()))
			if raw, rerr := os.ReadFile(m.ConfigPath); rerr == nil {
				_ = os.WriteFile(corrupt, raw, 0o600)
			}
			if bak, berr := parseFile(m.BackupPath); berr == nil && hasRecognizedConfig(bak) {
				cfg = bak
				loadedFromBackup = true
			}
		}
	} else if bak, berr := parseFile(m.BackupPath); berr == nil && hasRecognizedConfig(bak) {
		cfg = bak
		loadedFromBackup = true
	}

	if cfg == nil {
		if primaryExists || backupExists {
			m.ConfigRecoveryBlocked = true
			return DefaultConfig()
		}
		cfg = DefaultConfig()
	}

	// Ensure default nested structures exist
	def := DefaultConfig()
	if settings, ok := cfg["settings"].(map[string]any); !ok {
		cfg["settings"] = deepClone(def["settings"])
	} else {
		defSettings := deepClone(def["settings"]).(map[string]any)
		for k, v := range defSettings {
			if _, exists := settings[k]; !exists {
				settings[k] = v
			}
		}
	}
	if _, ok := cfg["users"].([]any); !ok {
		cfg["users"] = []any{}
	}
	if _, ok := cfg["accounts"].([]any); !ok {
		cfg["accounts"] = []any{}
	}
	if _, ok := cfg["version"]; !ok {
		cfg["version"] = def["version"]
	}

	accounts := cfg["accounts"].([]any)
	m.failedPasswordDecrypt = make(map[string]string)
	for _, item := range accounts {
		acc, ok := item.(map[string]any)
		if !ok {
			continue
		}
		if strValue(acc["ownerId"]) == "" {
			acc["ownerId"] = "u_admin"
		}
		if strValue(acc["platform"]) == "" {
			acc["platform"] = "ctyun"
		}
		if strValue(acc["id"]) == "" {
			acc["id"] = ShortID("acc_")
		}
		if pwd, ok := acc["password"].(string); ok && strings.HasPrefix(pwd, "ENC:") {
			plain, ok := m.decryptPassword(pwd)
			if !ok {
				m.failedPasswordDecrypt[accountPasswordKey(acc)] = pwd
				acc["password"] = ""
			} else {
				acc["password"] = plain
			}
		}
	}

	settings := cfg["settings"].(map[string]any)
	if notify, ok := settings["notify"].(map[string]any); ok && notify["enabled"] == true {
		users := cfg["users"].([]any)
		for _, item := range users {
			user, ok := item.(map[string]any)
			if !ok {
				continue
			}
			if user["username"] == "admin" || user["role"] == "admin" {
				if _, exists := user["notify"]; !exists {
					user["notify"] = deepClone(notify)
				}
				break
			}
		}
	}

	if loadedFromBackup {
		m.writeConfigCopies(cfg)
	} else {
		m.writeConfigFile(m.BackupPath, cfg)
	}
	return cfg
}

func hasCollections(cfg map[string]any) bool {
	_, hasUsers := cfg["users"].([]any)
	_, hasAccounts := cfg["accounts"].([]any)
	return hasUsers || hasAccounts
}

func hasRecognizedConfig(cfg map[string]any) bool {
	_, hasSettings := cfg["settings"].(map[string]any)
	return hasSettings || hasCollections(cfg)
}

func strValue(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}

func deepClone(v any) any {
	b, err := json.Marshal(v)
	if err != nil {
		return v
	}
	var out any
	if err := json.Unmarshal(b, &out); err != nil {
		return v
	}
	return out
}

func (m *Manager) Lock()    { m.mu.Lock() }
func (m *Manager) Unlock()  { m.mu.Unlock() }
func (m *Manager) RLock()   { m.mu.RLock() }
func (m *Manager) RUnlock() { m.mu.RUnlock() }

// CommitDataLocked persists a complete candidate while the caller holds m.mu.
// The in-memory state changes only after the primary config is durably replaced.
func (m *Manager) CommitDataLocked(data map[string]any) error {
	if m.ConfigRecoveryBlocked {
		return fmt.Errorf("configuration recovery is blocked")
	}
	// Password recovery state must roll back with a failed import too.
	oldPasswords := maps.Clone(m.failedPasswordDecrypt)
	committed := false
	defer func() {
		if !committed {
			m.failedPasswordDecrypt = oldPasswords
		}
	}()
	disk, err := m.diskConfigClone(data)
	if err != nil {
		return err
	}
	raw, err := json.MarshalIndent(disk, "", "  ")
	if err != nil {
		return err
	}
	oldBackup, readErr := os.ReadFile(m.BackupPath)
	if readErr != nil && !os.IsNotExist(readErr) {
		return readErr
	}
	if err := AtomicWriteFile(m.BackupPath, raw, 0o600); err != nil {
		return err
	}
	if err := AtomicWriteFile(m.ConfigPath, raw, 0o600); err != nil {
		var rollbackErr error
		if readErr == nil {
			rollbackErr = AtomicWriteFile(m.BackupPath, oldBackup, 0o600)
		} else {
			rollbackErr = os.Remove(m.BackupPath)
		}
		if rollbackErr != nil {
			return fmt.Errorf("config update failed: %w, backup rollback failed: %w", err, rollbackErr)
		}
		return err
	}
	m.Data = data
	committed = true
	m.writeLegacyAccounts(disk)
	return nil
}

func (m *Manager) Save() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.saveLocked()
}

func (m *Manager) SaveLocked() {
	m.saveLocked()
}

func (m *Manager) saveLocked() {
	if m.ConfigRecoveryBlocked {
		return
	}
	cloned, err := m.diskConfigClone(m.Data)
	if err != nil {
		return
	}
	raw, err := json.MarshalIndent(cloned, "", "  ")
	if err != nil {
		return
	}
	if err := AtomicWriteFile(m.ConfigPath, raw, 0o600); err != nil {
		return
	}
	_ = AtomicWriteFile(m.BackupPath, raw, 0o600)

	m.writeLegacyAccounts(cloned)
}

func (m *Manager) writeLegacyAccounts(cloned map[string]any) {
	legacyAccounts := make([]map[string]any, 0)
	if accs, ok := cloned["accounts"].([]any); ok {
		for _, item := range accs {
			acc, ok := item.(map[string]any)
			if !ok {
				continue
			}
			en := true
			if enabled, ok := acc["enabled"].(bool); ok {
				en = enabled
			}
			platform, _ := acc["platform"].(string)
			if en && (platform == "" || platform == "ctyun") {
				legacyAccounts = append(legacyAccounts, map[string]any{"name": acc["name"], "user": acc["user"], "password": acc["password"], "deviceCode": acc["deviceCode"]})
			}
		}
	}
	kaSec := 60
	if settings, ok := cloned["settings"].(map[string]any); ok {
		if v, ok := settings["keepAliveSeconds"].(float64); ok && int(v) > 0 {
			kaSec = int(v)
		}
	}
	legacyBytes, err := json.MarshalIndent(map[string]any{
		"keepAliveSeconds": kaSec,
		"accounts":         legacyAccounts,
	}, "", "  ")
	if err == nil {
		_ = AtomicWriteFile(m.LegacyAcc, legacyBytes, 0o600)
	}
}

func (m *Manager) writeConfigCopies(cfg map[string]any) {
	raw, err := m.marshalConfigDisk(cfg)
	if err != nil {
		return
	}
	if err := AtomicWriteFile(m.ConfigPath, raw, 0o600); err != nil {
		return
	}
	_ = AtomicWriteFile(m.BackupPath, raw, 0o600)
}

func (m *Manager) writeConfigFile(path string, cfg map[string]any) {
	raw, err := m.marshalConfigDisk(cfg)
	if err == nil {
		_ = AtomicWriteFile(path, raw, 0o600)
	}
}

func (m *Manager) marshalConfigDisk(cfg map[string]any) ([]byte, error) {
	cloned, err := m.diskConfigClone(cfg)
	if err != nil {
		return nil, err
	}
	return json.MarshalIndent(cloned, "", "  ")
}

func (m *Manager) diskConfigClone(cfg map[string]any) (map[string]any, error) {
	raw, err := json.Marshal(cfg)
	if err != nil {
		return nil, err
	}
	var cloned map[string]any
	if err := json.Unmarshal(raw, &cloned); err != nil {
		return nil, err
	}
	if accounts, ok := cloned["accounts"].([]any); ok {
		for _, item := range accounts {
			account, ok := item.(map[string]any)
			if !ok {
				continue
			}
			key := accountPasswordKey(account)
			if password, ok := account["password"].(string); ok && password != "" {
				account["password"] = m.EncryptPassword(password)
				delete(m.failedPasswordDecrypt, key)
			} else if encrypted, ok := m.failedPasswordDecrypt[key]; ok && key != "" {
				account["password"] = encrypted
			}
		}
	}
	return cloned, nil
}

func (m *Manager) Settings() map[string]any {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if s, ok := m.Data["settings"].(map[string]any); ok {
		return deepClone(s).(map[string]any)
	}
	return map[string]any{}
}

func (m *Manager) Accounts() []map[string]any {
	m.mu.RLock()
	defer m.mu.RUnlock()
	raw, _ := m.Data["accounts"].([]any)
	out := make([]map[string]any, 0, len(raw))
	for _, it := range raw {
		if acc, ok := it.(map[string]any); ok {
			out = append(out, deepClone(acc).(map[string]any))
		}
	}
	return out
}

func (m *Manager) FindAccount(id string) map[string]any {
	m.mu.RLock()
	defer m.mu.RUnlock()
	raw, _ := m.Data["accounts"].([]any)
	for _, it := range raw {
		if acc, ok := it.(map[string]any); ok && fmt.Sprint(acc["id"]) == id {
			return deepClone(acc).(map[string]any)
		}
	}
	return nil
}

// LiveAccounts exposes the owned account maps to callers that coordinate access with StateMu.
func (m *Manager) LiveAccounts() []map[string]any {
	m.mu.RLock()
	defer m.mu.RUnlock()
	raw, _ := m.Data["accounts"].([]any)
	out := make([]map[string]any, 0, len(raw))
	for _, item := range raw {
		if account, ok := item.(map[string]any); ok {
			out = append(out, account)
		}
	}
	return out
}

// FindLiveAccount returns the owned account map to callers coordinating access with StateMu.
func (m *Manager) FindLiveAccount(id string) map[string]any {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.FindLiveAccountLocked(id)
}

// FindLiveAccountLocked requires the caller to hold StateMu throughout the operation.
func (m *Manager) FindLiveAccountLocked(id string) map[string]any {
	raw, _ := m.Data["accounts"].([]any)
	for _, item := range raw {
		if account, ok := item.(map[string]any); ok && fmt.Sprint(account["id"]) == id {
			return account
		}
	}
	return nil
}

func (m *Manager) AddAccount(acc map[string]any) {
	m.mu.Lock()
	raw, _ := m.Data["accounts"].([]any)
	m.Data["accounts"] = append(raw, acc)
	m.saveLocked()
	m.mu.Unlock()
}

func (m *Manager) RemoveAccount(id string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	raw, _ := m.Data["accounts"].([]any)
	out := make([]any, 0, len(raw))
	removed := false
	for _, it := range raw {
		if acc, ok := it.(map[string]any); ok && fmt.Sprint(acc["id"]) == id {
			removed = true
			continue
		}
		out = append(out, it)
	}
	if removed {
		m.Data["accounts"] = out
		m.saveLocked()
	}
	return removed
}

func (m *Manager) Users() []map[string]any {
	m.mu.RLock()
	defer m.mu.RUnlock()
	raw, _ := m.Data["users"].([]any)
	out := make([]map[string]any, 0, len(raw))
	for _, it := range raw {
		if u, ok := it.(map[string]any); ok {
			out = append(out, deepClone(u).(map[string]any))
		}
	}
	return out
}

// ---------- Persistent Auth Session Store ----------

func (m *Manager) LoadAuthSessions() map[string]any {
	b, err := os.ReadFile(m.SessionPath)
	if err != nil {
		return nil
	}
	var out map[string]any
	if err := json.Unmarshal(b, &out); err != nil {
		return nil
	}
	return out
}

func (m *Manager) SaveAuthSessions(sessions map[string]any) {
	if len(sessions) == 0 {
		_ = os.Remove(m.SessionPath)
		return
	}
	raw, err := json.MarshalIndent(sessions, "", "  ")
	if err != nil {
		return
	}
	_ = AtomicWriteFile(m.SessionPath, raw, 0o600)
}
