package auth

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"sync"
	"time"

	"ctyun-dashboard/internal/config"
)

const DefaultSalt = "ctyun_salt_2026"

func HashPassword(password string) string {
	sum := sha256.Sum256([]byte(password + DefaultSalt))
	return hex.EncodeToString(sum[:])
}

type Session struct {
	UserID    string `json:"userId"`
	Username  string `json:"username"`
	Role      string `json:"role"`
	MaxQuota  int    `json:"maxQuota"`
	Avatar    string `json:"avatar"`
	Remember  bool   `json:"remember"`
	CreatedAt int64  `json:"createdAt"`
	ExpiresAt int64  `json:"expiresAt"`
}

type Manager struct {
	mu       sync.RWMutex
	cfg      *config.Manager
	sessions map[string]*Session
}

func NewManager(cfg *config.Manager) *Manager {
	m := &Manager{
		cfg:      cfg,
		sessions: make(map[string]*Session),
	}
	m.initAdminUser()
	m.restoreSessions()
	return m
}

func (m *Manager) initAdminUser() {
	m.cfg.Lock()
	defer m.cfg.Unlock()

	rawUsers, _ := m.cfg.Data["users"].([]any)
	for _, it := range rawUsers {
		if u, ok := it.(map[string]any); ok && fmt.Sprint(u["role"]) == "admin" {
			return
		}
	}
	admin := map[string]any{
		"id":           "u_admin",
		"username":     "admin",
		"passwordHash": HashPassword("admin123"),
		"role":         "admin",
		"maxQuota":     999,
		"avatar":       "",
		"createdAt":    time.Now().UTC().Format(time.RFC3339),
	}
	m.cfg.Data["users"] = append(rawUsers, admin)
	m.cfg.SaveLocked()
}

func (m *Manager) restoreSessions() {
	data := m.cfg.LoadAuthSessions()
	if data == nil {
		return
	}
	now := time.Now().UnixMilli()
	m.mu.Lock()
	defer m.mu.Unlock()
	for tok, raw := range data {
		sm, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		uid, _ := sm["userId"].(string)
		exp := int64FromAny(sm["expiresAt"])
		if uid == "" || exp <= now {
			continue
		}
		uname, _ := sm["username"].(string)
		m.sessions[tok] = &Session{
			UserID:    uid,
			Username:  uname,
			MaxQuota:  2,
			Remember:  true,
			CreatedAt: int64FromAny(sm["createdAt"]),
			ExpiresAt: exp,
		}
	}
}

func (m *Manager) persistSessionsLocked() {
	out := make(map[string]any)
	for tok, s := range m.sessions {
		if !s.Remember {
			continue
		}
		out[tok] = map[string]any{
			"userId":    s.UserID,
			"username":  s.Username,
			"createdAt": s.CreatedAt,
			"expiresAt": s.ExpiresAt,
		}
	}
	m.cfg.SaveAuthSessions(out)
}

func (m *Manager) CreateSession(user map[string]any, remember bool) string {
	tok := strings.ReplaceAll(config.NewUUID(), "-", "")
	now := time.Now().UnixMilli()
	s := &Session{
		UserID:    fmt.Sprint(user["id"]),
		Username:  fmt.Sprint(user["username"]),
		Role:      fmt.Sprint(user["role"]),
		MaxQuota:  intFromAny(user["maxQuota"], 2),
		Avatar:    strFromAny(user["avatar"]),
		Remember:  remember,
		CreatedAt: now,
		ExpiresAt: now + 30*24*3600*1000,
	}
	m.mu.Lock()
	m.sessions[tok] = s
	if remember {
		m.persistSessionsLocked()
	}
	m.mu.Unlock()
	return tok
}

func (m *Manager) DestroySession(token string) {
	if token == "" {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.sessions[token]; ok {
		delete(m.sessions, token)
		m.persistSessionsLocked()
	}
}

func (m *Manager) VerifySession(token string) *Session {
	if token == "" {
		return nil
	}
	m.mu.Lock()
	s, ok := m.sessions[token]
	if !ok {
		m.mu.Unlock()
		return nil
	}
	if time.Now().UnixMilli() > s.ExpiresAt {
		delete(m.sessions, token)
		m.persistSessionsLocked()
		m.mu.Unlock()
		return nil
	}
	uid := s.UserID
	m.mu.Unlock()

	user := m.GetUserByID(uid)
	if user == nil {
		m.mu.Lock()
		delete(m.sessions, token)
		m.persistSessionsLocked()
		m.mu.Unlock()
		return nil
	}
	m.mu.Lock()
	s.Role = strFromAny(user["role"])
	s.MaxQuota = intFromAny(user["maxQuota"], 2)
	s.Avatar = strFromAny(user["avatar"])
	s.Username = strFromAny(user["username"])
	cp := *s
	m.mu.Unlock()
	return &cp
}

func (m *Manager) Login(username, password string, remember bool) map[string]any {
	var found map[string]any
	for _, u := range m.cfg.Users() {
		if strFromAny(u["username"]) == username {
			found = u
			break
		}
	}
	if found == nil {
		return map[string]any{"success": false, "error": "用户不存在"}
	}
	if strFromAny(found["passwordHash"]) != HashPassword(password) {
		return map[string]any{"success": false, "error": "密码错误"}
	}
	tok := m.CreateSession(found, remember)
	return map[string]any{
		"success":  true,
		"token":    tok,
		"remember": remember,
		"user": map[string]any{
			"id":       strFromAny(found["id"]),
			"username": strFromAny(found["username"]),
			"role":     strFromAny(found["role"]),
			"maxQuota": intFromAny(found["maxQuota"], 2),
			"avatar":   strFromAny(found["avatar"]),
		},
	}
}

func (m *Manager) Register(username, password string) map[string]any {
	settings := m.cfg.Settings()
	allow, _ := settings["allowRegistration"].(bool)
	if !allow {
		return map[string]any{"success": false, "error": "管理员未开放新用户自行注册功能，请联系管理员！"}
	}
	cleanUser := strings.TrimSpace(username)
	if cleanUser == "" || password == "" {
		return map[string]any{"success": false, "error": "用户名和密码不能为空"}
	}
	m.cfg.Lock()
	rawUsers, _ := m.cfg.Data["users"].([]any)
	for _, it := range rawUsers {
		if u, ok := it.(map[string]any); ok && strFromAny(u["username"]) == cleanUser {
			m.cfg.Unlock()
			return map[string]any{"success": false, "error": "该用户名已被注册，请直接登录"}
		}
	}
	defQuota := intFromAny(settings["defaultQuota"], 2)
	newUser := map[string]any{
		"id":           config.ShortID("u_"),
		"username":     cleanUser,
		"passwordHash": HashPassword(password),
		"role":         "user",
		"maxQuota":     defQuota,
		"avatar":       "",
		"createdAt":    time.Now().UTC().Format(time.RFC3339),
	}
	m.cfg.Data["users"] = append(rawUsers, newUser)
	m.cfg.SaveLocked()
	m.cfg.Unlock()

	tok := m.CreateSession(newUser, false)
	return map[string]any{
		"success": true,
		"token":   tok,
		"user": map[string]any{
			"id":       strFromAny(newUser["id"]),
			"username": cleanUser,
			"role":     "user",
			"maxQuota": defQuota,
			"avatar":   "",
		},
	}
}

func (m *Manager) GetUserByID(userID string) map[string]any {
	for _, u := range m.cfg.Users() {
		if strFromAny(u["id"]) == userID {
			return u
		}
	}
	return nil
}

func (m *Manager) GetUserNotify(userID string) map[string]any {
	u := m.GetUserByID(userID)
	if u == nil {
		return nil
	}
	n, _ := u["notify"].(map[string]any)
	return n
}

func (m *Manager) UpdateUserNotify(userID string, notifyCfg map[string]any) bool {
	m.cfg.Lock()
	defer m.cfg.Unlock()
	rawUsers, _ := m.cfg.Data["users"].([]any)
	for _, it := range rawUsers {
		u, ok := it.(map[string]any)
		if !ok || strFromAny(u["id"]) != userID {
			continue
		}
		en, _ := notifyCfg["enabled"].(bool)
		ch := strings.TrimSpace(strFromAny(notifyCfg["channel"]))
		if ch == "" {
			ch = "webhook"
		}
		u["notify"] = map[string]any{
			"enabled":               en,
			"channel":               ch,
			"webhookUrl":            strings.TrimSpace(strFromAny(notifyCfg["webhookUrl"])),
			"secret":                strings.TrimSpace(strFromAny(notifyCfg["secret"])),
			"customTitleTemplate":   strings.TrimSpace(strFromAny(notifyCfg["customTitleTemplate"])),
			"customContentTemplate": strings.TrimSpace(strFromAny(notifyCfg["customContentTemplate"])),
		}
		m.cfg.SaveLocked()
		return true
	}
	return false
}

func (m *Manager) GetUsers() []map[string]any {
	users := m.cfg.Users()
	accounts := m.cfg.Accounts()
	out := make([]map[string]any, 0, len(users))
	for _, u := range users {
		uid := strFromAny(u["id"])
		cnt := 0
		for _, a := range accounts {
			if strFromAny(a["ownerId"]) == uid {
				cnt++
			}
		}
		out = append(out, map[string]any{
			"id":            uid,
			"username":      strFromAny(u["username"]),
			"role":          strFromAny(u["role"]),
			"maxQuota":      intFromAny(u["maxQuota"], 2),
			"accountsCount": cnt,
			"createdAt":     u["createdAt"],
		})
	}
	return out
}

func (m *Manager) UpdateUserQuota(userID string, maxQuota int) bool {
	if maxQuota <= 0 {
		maxQuota = 2
	}
	m.cfg.Lock()
	defer m.cfg.Unlock()
	rawUsers, _ := m.cfg.Data["users"].([]any)
	for _, it := range rawUsers {
		if u, ok := it.(map[string]any); ok && strFromAny(u["id"]) == userID {
			u["maxQuota"] = maxQuota
			m.cfg.SaveLocked()
			return true
		}
	}
	return false
}

func (m *Manager) UpdateUserPassword(userID, newPassword string) bool {
	m.cfg.Lock()
	defer m.cfg.Unlock()
	rawUsers, _ := m.cfg.Data["users"].([]any)
	for _, it := range rawUsers {
		if u, ok := it.(map[string]any); ok && strFromAny(u["id"]) == userID {
			u["passwordHash"] = HashPassword(newPassword)
			m.cfg.SaveLocked()
			return true
		}
	}
	return false
}

func (m *Manager) UpdateUserAvatar(userID, avatar string) bool {
	clean := strings.TrimSpace(avatar)
	m.cfg.Lock()
	rawUsers, _ := m.cfg.Data["users"].([]any)
	found := false
	for _, it := range rawUsers {
		if u, ok := it.(map[string]any); ok && strFromAny(u["id"]) == userID {
			u["avatar"] = clean
			m.cfg.SaveLocked()
			found = true
			break
		}
	}
	m.cfg.Unlock()
	if !found {
		return false
	}
	m.mu.Lock()
	for _, s := range m.sessions {
		if s.UserID == userID {
			s.Avatar = clean
		}
	}
	m.mu.Unlock()
	return true
}

func (m *Manager) UpdateAdminUsername(oldUsername, newUsername string) map[string]any {
	cleanNew := strings.TrimSpace(newUsername)
	if cleanNew == "" {
		return map[string]any{"success": false, "error": "新管理员用户名不能为空"}
	}
	m.cfg.Lock()
	rawUsers, _ := m.cfg.Data["users"].([]any)
	var admin map[string]any
	for _, it := range rawUsers {
		u, ok := it.(map[string]any)
		if !ok {
			continue
		}
		uname := strFromAny(u["username"])
		if uname == cleanNew && uname != oldUsername {
			m.cfg.Unlock()
			return map[string]any{"success": false, "error": "该用户名已被其他账号占用"}
		}
		if uname == oldUsername && strFromAny(u["role"]) == "admin" {
			admin = u
		}
	}
	if admin == nil {
		m.cfg.Unlock()
		return map[string]any{"success": false, "error": "管理员账号不存在"}
	}
	admin["username"] = cleanNew
	adminID := strFromAny(admin["id"])
	m.cfg.SaveLocked()
	m.cfg.Unlock()

	m.mu.Lock()
	for _, s := range m.sessions {
		if s.UserID == adminID {
			s.Username = cleanNew
		}
	}
	m.persistSessionsLocked()
	m.mu.Unlock()

	return map[string]any{"success": true, "newUsername": cleanNew}
}

func (m *Manager) DeleteUser(userID string) bool {
	m.cfg.Lock()
	rawUsers, _ := m.cfg.Data["users"].([]any)
	out := make([]any, 0, len(rawUsers))
	deleted := false
	for _, it := range rawUsers {
		u, ok := it.(map[string]any)
		if ok && strFromAny(u["id"]) == userID {
			if strFromAny(u["role"]) == "admin" {
				m.cfg.Unlock()
				return false
			}
			deleted = true
			continue
		}
		out = append(out, it)
	}
	if !deleted {
		m.cfg.Unlock()
		return false
	}
	m.cfg.Data["users"] = out
	m.cfg.SaveLocked()
	m.cfg.Unlock()

	m.mu.Lock()
	for tok, s := range m.sessions {
		if s.UserID == userID {
			delete(m.sessions, tok)
		}
	}
	m.persistSessionsLocked()
	m.mu.Unlock()
	return true
}

func strFromAny(v any) string {
	if v == nil {
		return ""
	}
	if s, ok := v.(string); ok {
		return s
	}
	return fmt.Sprint(v)
}

func intFromAny(v any, def int) int {
	switch n := v.(type) {
	case int:
		if n > 0 {
			return n
		}
	case int64:
		if n > 0 {
			return int(n)
		}
	case float64:
		if int(n) > 0 {
			return int(n)
		}
	}
	return def
}

func int64FromAny(v any) int64 {
	switch n := v.(type) {
	case int64:
		return n
	case int:
		return int64(n)
	case float64:
		return int64(n)
	}
	return 0
}
