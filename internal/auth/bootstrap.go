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
		return "", fmt.Errorf("首次启动或旧管理员仍使用默认密码，请设置 CTYUN_ADMIN_PASSWORD_FILE 或在数据目录中创建 admin-password 文件：%w", err)
	}
	password := strings.TrimSuffix(strings.TrimSuffix(strings.TrimPrefix(string(b), "\uFEFF"), "\n"), "\r")
	if !validAdminPassword(password) {
		return "", errors.New("管理员密码文件须为单行 UTF-8 文本，密码至少 12 个字符")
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

func (m *Manager) initAdminUser() error {
	m.cfg.Lock()
	defer m.cfg.Unlock()
	current, ok := m.cfg.Data["users"].([]any)
	if !ok {
		return errors.New("用户配置格式错误")
	}
	users := append([]any(nil), current...)
	var admin map[string]any
	var reserved, hasAdmin bool
	for i, it := range current {
		u, ok := it.(map[string]any)
		if !ok {
			return errors.New("用户记录格式错误")
		}
		if u["role"] != "admin" {
			if u["id"] == "u_admin" || u["username"] == "admin" {
				reserved = true
			}
			continue
		}
		hasAdmin = true
		if strFromAny(u["id"]) == "" || strFromAny(u["username"]) == "" || strFromAny(u["passwordHash"]) == "" {
			return errors.New("管理员记录不完整，请检查配置备份")
		}
		if u["passwordHash"] != HashPassword(legacyAdminPassword) {
			continue
		}
		if admin != nil {
			return errors.New("多个管理员仍在使用旧版默认密码，请先在隔离环境中逐个修改")
		}
		admin = maps.Clone(u)
		users[i] = admin
	}
	if hasAdmin && admin == nil {
		return nil
	}
	if admin == nil {
		if reserved {
			return errors.New("管理员标识已被其他账号占用，无法初始化")
		}
		admin = map[string]any{"id": "u_admin", "username": "admin", "role": "admin", "maxQuota": 999, "avatar": "", "createdAt": time.Now().UTC().Format(time.RFC3339)}
		users = append(users, admin)
	}
	password, err := initialPassword(m.cfg.DataDir)
	if err != nil {
		return err
	}
	admin["passwordHash"] = HashPassword(password)
	candidate := maps.Clone(m.cfg.Data)
	candidate["users"] = users
	if err := revokeBootstrapSessions(m.cfg.SessionPath, strFromAny(admin["id"])); err != nil {
		return fmt.Errorf("撤销旧管理员会话失败: %w", err)
	}
	return m.cfg.CommitDataLocked(candidate)
}
