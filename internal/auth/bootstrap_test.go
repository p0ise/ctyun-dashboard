package auth

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
	"time"

	"ctyun-dashboard/internal/config"
)

func TestBootstrapRequiresOperatorSecret(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("CTYUN_ADMIN_PASSWORD_FILE", "")
	cfg := config.NewManager(dir)
	path := filepath.Join(dir, "admin-password")
	for _, text := range []string{"", legacyAdminPassword, "one long line\nsecond line"} {
		if text != "" {
			if err := os.WriteFile(path, []byte(text), 0600); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := NewManager(cfg); err == nil || len(cfg.Users()) != 0 {
			t.Fatal("initialized without a valid password")
		}
	}
	const passwd = "test-bootstrap-unique"
	if err := os.WriteFile(path, []byte(passwd+"\r\n"), 0600); err != nil {
		t.Fatal(err)
	}
	m, err := NewManager(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if m.Login("admin", legacyAdminPassword, false)["success"] != false || m.Login("admin", passwd, false)["success"] != true {
		t.Fatal("bootstrap login mismatch")
	}
	if m.UpdateUserPassword("u_admin", legacyAdminPassword) {
		t.Fatal("legacy password restored")
	}
	for _, path := range []string{cfg.ConfigPath, cfg.BackupPath} {
		data, err := os.ReadFile(path)
		if err != nil || bytes.Contains(data, []byte(passwd)) {
			t.Fatal("plaintext or missing config")
		}
	}
	t.Setenv("CTYUN_ADMIN_PASSWORD_FILE", filepath.Join(dir, "missing"))
	restarted, err := NewManager(config.NewManager(dir))
	if err != nil || restarted.Login("admin", passwd, false)["success"] != true {
		t.Fatal("existing administrator should not require bootstrap file")
	}
}

func TestUpgradeReplacesLegacyPasswordAndRevokesOnlyItsSessions(t *testing.T) {
	dir := t.TempDir()
	cfg := config.NewManager(dir)
	cfg.Data["users"] = []any{
		map[string]any{"id": "old", "username": "renamed", "role": "admin", "passwordHash": HashPassword(legacyAdminPassword)},
		map[string]any{"id": "member", "username": "other", "role": "user", "passwordHash": HashPassword("other-password")},
	}
	cfg.Save()
	expires := time.Now().Add(time.Hour).UnixMilli()
	cfg.SaveAuthSessions(map[string]any{"old-token": map[string]any{"userId": "old", "expiresAt": expires}, "other-token": map[string]any{"userId": "member", "expiresAt": expires}})
	f := filepath.Join(dir, "test-secret")
	t.Setenv("CTYUN_ADMIN_PASSWORD_FILE", f)
	if _, err := NewManager(cfg); err == nil {
		t.Fatal("legacy password accepted")
	}
	if err := os.WriteFile(f, []byte("test-new-password"), 0600); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		m, err := NewManager(config.NewManager(dir))
		if err != nil {
			t.Fatal(err)
		}
		if m.VerifySession("old-token") != nil || m.VerifySession("other-token") == nil {
			t.Fatal("incorrect session invalidation")
		}
		if m.Login("renamed", legacyAdminPassword, false)["success"] != false || m.Login("renamed", "test-new-password", false)["success"] != true {
			t.Fatal("failed to preserve renamed administrator")
		}
	}
}

func TestBootstrapStopsOnWriteFailure(t *testing.T) {
	dir := t.TempDir()
	cfg := config.NewManager(dir)
	path := filepath.Join(dir, "password")
	t.Setenv("CTYUN_ADMIN_PASSWORD_FILE", path)
	if err := os.WriteFile(path, []byte("test-secret-only"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg.ConfigPath = dir
	if _, err := NewManager(cfg); err == nil || len(cfg.Users()) != 0 {
		t.Fatal("failed commit created a usable administrator")
	}
}
