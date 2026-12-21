package ecloud

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	RateLimitWindowSec   = 600 // 10 minutes
	RateLimitMaxAttempts = 3
)

type rateLimitFile struct {
	WindowSec   int                  `json:"window_sec"`
	MaxAttempts int                  `json:"max_attempts"`
	UpdatedAt   string               `json:"updated_at"`
	Accounts    map[string][]float64 `json:"accounts"`
}

// LoginRateLimiter enforces at most 3 interactive password logins per username within 10 minutes.
type LoginRateLimiter struct {
	mu    sync.Mutex
	path  string
	state map[string][]float64
}

func NewLoginRateLimiter(path string) *LoginRateLimiter {
	if strings.TrimSpace(path) == "" {
		path = strings.TrimSpace(os.Getenv("ECLOUD_LOGIN_RATE_LIMIT_FILE"))
	}
	if path == "" {
		dataDir := strings.TrimSpace(os.Getenv("CTYUN_DATA_DIR"))
		if dataDir == "" {
			dataDir = "data"
		}
		path = filepath.Join(dataDir, "ecloud_login_rate_limit.json")
	}
	r := &LoginRateLimiter{
		path:  path,
		state: make(map[string][]float64),
	}
	r.loadLocked()
	return r
}

func (r *LoginRateLimiter) prune(list []float64, now float64) []float64 {
	cutoff := now - RateLimitWindowSec
	out := make([]float64, 0, len(list))
	for _, t := range list {
		if t > cutoff {
			out = append(out, t)
		}
	}
	return out
}

func (r *LoginRateLimiter) loadLocked() {
	b, err := os.ReadFile(r.path)
	if err != nil {
		return
	}
	var f rateLimitFile
	if err := json.Unmarshal(b, &f); err != nil {
		return
	}
	now := float64(time.Now().UnixNano()) / 1e9
	for user, ts := range f.Accounts {
		if user == "" {
			continue
		}
		if pruned := r.prune(ts, now); len(pruned) > 0 {
			r.state[user] = pruned
		}
	}
}

func (r *LoginRateLimiter) saveLocked() {
	now := float64(time.Now().UnixNano()) / 1e9
	acc := make(map[string][]float64)
	for u, ts := range r.state {
		if p := r.prune(ts, now); len(p) > 0 {
			acc[u] = p
		}
	}
	payload := rateLimitFile{
		WindowSec:   RateLimitWindowSec,
		MaxAttempts: RateLimitMaxAttempts,
		UpdatedAt:   time.Now().Format("2006-01-02T15:04:05"),
		Accounts:    acc,
	}
	if err := os.MkdirAll(filepath.Dir(r.path), 0o755); err != nil {
		return
	}
	b, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		return
	}
	tmp := r.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return
	}
	_ = os.Rename(tmp, r.path)
}

// GuardLogin atomically checks lock status and records one attempt if allowed.
// Returns nil when allowed, or a structured locked response map when blocked.
func (r *LoginRateLimiter) GuardLogin(username string) map[string]any {
	user := strings.TrimSpace(username)
	if user == "" {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()

	now := float64(time.Now().UnixNano()) / 1e9
	ts := r.prune(r.state[user], now)
	if len(ts) >= RateLimitMaxAttempts {
		r.state[user] = ts
		unlockIn := int(ts[0]+RateLimitWindowSec-now) + 1
		if unlockIn < 0 {
			unlockIn = 0
		}
		mins := (unlockIn + 59) / 60
		if mins < 1 {
			mins = 1
		}
		return map[string]any{
			"status":        "locked",
			"ok":            false,
			"error":         fmt.Sprintf("账号已锁定：10 分钟内重登不得超过 %d 次，请约 %d 分钟后再试（剩余约 %ds）", RateLimitMaxAttempts, mins, unlockIn),
			"locked":        true,
			"unlock_in_sec": unlockIn,
			"max_attempts":  RateLimitMaxAttempts,
			"window_sec":    RateLimitWindowSec,
		}
	}
	ts = append(ts, now)
	r.state[user] = ts
	r.saveLocked()
	return nil
}

func (r *LoginRateLimiter) Reset(username string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if username == "" {
		r.state = make(map[string][]float64)
	} else {
		delete(r.state, strings.TrimSpace(username))
	}
	r.saveLocked()
}
