package auth

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"

	"ctyun-dashboard/internal/config"
)

// Only used to recognize accounts created with the old public password.
const legacyAdminPassword = "admin123"

func validAdminPassword(s string) bool {
	return utf8.ValidString(s) && utf8.RuneCountInString(strings.TrimSpace(s)) >= 12 && !strings.ContainsAny(s, "\x00\r\n")
}

func initialPassword(dir string) (string, error) {
	path := strings.TrimSpace(os.Getenv("CTYUN_ADMIN_PASSWORD_FILE"))
	if path == "" {
		path = filepath.Join(dir, "admin-password")
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return "", errors.New("管理员尚未完成初始化，请检查 CTYUN_ADMIN_PASSWORD_FILE 或数据目录中的 admin-password 文件")
	}
	password := strings.TrimSuffix(strings.TrimSuffix(strings.TrimPrefix(string(b), "\uFEFF"), "\n"), "\r")
	if !validAdminPassword(password) {
		return "", errors.New("管理员尚未完成初始化，密码文件须为单行 UTF-8 文本，密码至少 12 个字符")
	}
	return password, nil
}

// Revoke old remembered tokens before replacing a known password. On a failed
// commit the next start will still require the operator's password file.
func revokeBootstrapSessions(path, uid string) error {
	raw, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	var records map[string]json.RawMessage
	if err := json.Unmarshal(raw, &records); err != nil {
		return err
	}
	before := len(records)
	for tok, entry := range records {
		var sess struct {
			UserID string `json:"userId"`
		}
		if err := json.Unmarshal(entry, &sess); err != nil {
			return err
		}
		if sess.UserID == uid {
			delete(records, tok)
		}
	}
	if len(records) == before {
		return nil
	}
	raw, err = json.Marshal(records)
	if err != nil {
		return err
	}
	return config.AtomicWriteFile(path, raw, 0600)
}

// adminTarget identifies a legacy administrator or the insertion point for
// a new one. A negative index means all existing administrators are ready.
func adminTarget(current []any) (int, error) {
	index := -1
	var reserved, hasAdmin bool
	for i, it := range current {
		u, ok := it.(map[string]any)
		if !ok {
			return -1, errors.New("用户记录格式错误")
		}
		if u["role"] != "admin" {
			if u["id"] == "u_admin" || u["username"] == "admin" {
				reserved = true
			}
			continue
		}
		hasAdmin = true
		if strFromAny(u["id"]) == "" || strFromAny(u["username"]) == "" || strFromAny(u["passwordHash"]) == "" {
			return -1, errors.New("管理员记录不完整，请检查配置备份")
		}
		if u["passwordHash"] != HashPassword(legacyAdminPassword) {
			continue
		}
		if index >= 0 {
			return -1, errors.New("多个管理员仍在使用旧版默认密码，请先在隔离环境中逐个修改")
		}
		index = i
	}
	if hasAdmin {
		return index, nil
	}
	if reserved {
		return -1, errors.New("管理员标识已被其他账号占用，无法初始化")
	}
	return len(current), nil
}

// Keep the validated hash local to one startup. The mounted secret can
// rotate between preflight and commit, so never read it twice.
type bootstrap struct {
	dir  string
	hash string
}

func (b *bootstrap) loadPassword() error {
	if b.hash != "" {
		return nil
	}
	password, err := initialPassword(b.dir)
	if err != nil {
		return err
	}
	b.hash = HashPassword(password)
	return nil
}

func (b *bootstrap) check(users []any, fresh bool) error {
	index, err := adminTarget(users)
	if err != nil || index < 0 {
		return err
	}
	err = b.loadPassword()
	if err != nil && fresh {
		return fmt.Errorf("%w。全新安装请先运行 ctyun-dashboard init，或配置有效的 admin-password 文件", err)
	}
	return err
}

// CheckStartup returns whether startup will need to bootstrap an admin.
func CheckStartup(dir string) (bool, error) {
	b := bootstrap{dir: dir}
	err := config.CheckDataDir(dir, b.check)
	return b.hash != "", err
}

// Open checks both config recovery and administrator readiness before
// provisioning keys, creating backups or restoring remembered sessions.
func Open(dir string) (*config.Manager, *Manager, error) {
	b := bootstrap{dir: dir}
	cfg, err := config.OpenManager(dir, b.check)
	if err != nil {
		return nil, nil, err
	}
	m, err := newManager(cfg, &b)
	if err != nil {
		return nil, nil, err
	}
	return cfg, m, nil
}

func (m *Manager) initAdminUser(b *bootstrap) error {
	m.cfg.Lock()
	defer m.cfg.Unlock()
	current, ok := m.cfg.Data["users"].([]any)
	if !ok {
		return errors.New("用户配置格式错误")
	}
	index, err := adminTarget(current)
	if err != nil || index < 0 {
		return err
	}
	if err := b.loadPassword(); err != nil {
		return err
	}
	users := append([]any(nil), current...)
	var admin map[string]any
	if index == len(users) {
		admin = newAdmin()
		users = append(users, admin)
	} else {
		admin = maps.Clone(current[index].(map[string]any))
		users[index] = admin
	}
	admin["passwordHash"] = b.hash
	candidate := maps.Clone(m.cfg.Data)
	candidate["users"] = users
	if err := revokeBootstrapSessions(m.cfg.SessionPath, strFromAny(admin["id"])); err != nil {
		return fmt.Errorf("撤销旧管理员会话失败: %w", err)
	}
	return m.cfg.CommitDataLocked(candidate)
}

// Initialize is the explicit, offline alternative to password-file bootstrap.
func Initialize(dir, password string) error {
	if !validAdminPassword(password) {
		return errors.New("管理员密码须为单行 UTF-8 文本，至少 12 个字符")
	}
	cfg := config.DefaultConfig()
	admin := newAdmin()
	admin["passwordHash"] = HashPassword(password)
	cfg["users"] = []any{admin}
	return config.Initialize(dir, cfg)
}

func newAdmin() map[string]any {
	return map[string]any{"id": "u_admin", "username": "admin", "role": "admin", "maxQuota": 999, "avatar": "", "createdAt": time.Now().UTC().Format(time.RFC3339)}
}
