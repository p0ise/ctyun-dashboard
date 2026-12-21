package auth

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"strings"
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
	if _, err := CheckStartup(dir); err == nil {
		t.Fatal("self-check accepted legacy password without migration secret")
	}
	if _, err := NewManager(cfg); err == nil {
		t.Fatal("legacy password accepted")
	}
	if err := os.WriteFile(f, []byte("test-new-password"), 0600); err != nil {
		t.Fatal(err)
	}
	if pending, err := CheckStartup(dir); err != nil || !pending {
		t.Fatal("missing migration status", err)
	}
	for range 2 {
		_, m, err := Open(dir)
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

func TestExplicitInit(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "new")
	const password = "offline-test-password"
	if Initialize(dir, "short") == nil {
		t.Fatal("weak password")
	}
	if err := Initialize(dir, password); err != nil {
		t.Fatal(err)
	}
	if err := Initialize(dir, "new-offline-password"); err == nil {
		t.Fatal("reinitialization succeeded")
	}
	for _, file := range []string{"app_config.json", "app_config.json.bak", ".master.key", ".master.key.bak"} {
		path := filepath.Join(dir, file)
		b, err := os.ReadFile(path)
		if err != nil || bytes.Contains(b, []byte(password)) {
			t.Fatal("bad file", file)
		}
		if fi, e := os.Stat(path); e != nil || runtime.GOOS != "windows" && fi.Mode().Perm() != 0600 {
			t.Fatal("insecure mode")
		}
	}
	cfg, err := config.OpenManager(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewManager(cfg); err != nil || cfg.Users()[0]["passwordHash"] != HashPassword(password) {
		t.Fatal("administrator not persisted", err)
	}
	stale := filepath.Join(t.TempDir(), "old")
	if err := os.Mkdir(stale, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stale, "auth_sessions.json"), []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := Initialize(stale, password); err == nil {
		t.Fatal("inherited stale sessions")
	}
}

func TestStartupBeforeExplicitInit(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	t.Setenv("CTYUN_ADMIN_PASSWORD_FILE", "")
	if _, _, err := Open(dir); err == nil || !strings.Contains(err.Error(), "ctyun-dashboard init") {
		t.Fatal("missing init guidance", err)
	}
	if _, err := CheckStartup(dir); err == nil {
		t.Fatal("uninitialized directory passed")
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatal("failed startup or diagnostics wrote data")
	}
	if err := Initialize(dir, "offline-test-password"); err != nil {
		t.Fatal(err)
	}
	if pending, err := CheckStartup(dir); err != nil || pending {
		t.Fatal("provisioned administrator was not recognized", err)
	}
}

func TestBackupOnlyBootstrap(t *testing.T) {
	dir := t.TempDir()
	// Reproduce the original beta.2 state without bootstrapping an administrator.
	cfg := config.NewManager(dir)
	file := filepath.Join(dir, "admin-password")
	t.Setenv("CTYUN_ADMIN_PASSWORD_FILE", "")
	before, err := os.ReadFile(cfg.BackupPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, text := range []string{"", "too-short", "local-only-password"} {
		if text != "" {
			if err := os.WriteFile(file, []byte(text), 0600); err != nil {
				t.Fatal(err)
			}
		}
		pending, err := CheckStartup(dir)
		if text == "local-only-password" {
			if err != nil || !pending {
				t.Fatal("valid bootstrap file not recognized", err)
			}
		} else {
			if err == nil || !strings.Contains(err.Error(), "管理员尚未完成初始化") {
				t.Fatal("expected admin error", err)
			}
			if _, _, err := Open(dir); err == nil {
				t.Fatal("started with invalid bootstrap input")
			}
		}
		after, err := os.ReadFile(cfg.BackupPath)
		if err != nil || !bytes.Equal(before, after) {
			t.Fatal("backup changed")
		}
		if _, err := os.Stat(cfg.ConfigPath); !os.IsNotExist(err) {
			t.Fatal("unexpected primary config")
		}
	}
	_, m, err := Open(dir)
	if err != nil || m.Login("admin", "local-only-password", false)["success"] != true {
		t.Fatal("could not finish existing bootstrap", err)
	}
}
