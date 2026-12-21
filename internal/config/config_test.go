package config

import (
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeJSONFile(t *testing.T, path string, value any) {
	t.Helper()
	raw, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

func readConfigFile(t *testing.T, path string) map[string]any {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var cfg map[string]any
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatal(err)
	}
	return cfg
}

func TestLoadConfigRestoresBackupAndPreservesUndecryptablePassword(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "app_config.json")
	backupPath := configPath + ".bak"
	if err := os.WriteFile(configPath, []byte("{broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".master.key"), []byte(strings.Repeat("00", 32)), 0600); err != nil {
		t.Fatal(err)
	}
	brokenConfig := DefaultConfig()
	brokenConfig["accounts"] = []any{map[string]any{
		"id":       "acc-1",
		"name":     "Ctyun account",
		"password": "ENC:malformed-ciphertext",
	}}
	writeJSONFile(t, backupPath, brokenConfig)

	m := NewManager(dir)
	acc := m.FindAccount("acc-1")
	if acc == nil {
		t.Fatal("account was not restored from backup")
	}
	if acc["password"] != "" {
		t.Fatalf("failed decryption exposed ciphertext as account password: %v", acc["password"])
	}
	if acc["ownerId"] != "u_admin" || acc["platform"] != "ctyun" {
		t.Fatalf("legacy account defaults were not restored: owner=%v platform=%v", acc["ownerId"], acc["platform"])
	}

	for _, p := range []string{configPath, backupPath} {
		recovered := readConfigFile(t, p)
		accounts := recovered["accounts"].([]any)
		password := accounts[0].(map[string]any)["password"]
		if password != "ENC:malformed-ciphertext" {
			t.Fatalf("recovery overwrote encrypted password in %s: %v", filepath.Base(p), password)
		}
	}
}

func TestWrongMasterKeyDoesNotReplaceEncryptedPasswordsAfterReordering(t *testing.T) {
	dir := t.TempDir()
	original := NewManager(filepath.Join(dir, "original"))
	firstCipher := original.EncryptPassword("first-secret")
	secondCipher := original.EncryptPassword("second-secret")
	dataDir := filepath.Join(dir, "wrong-key")
	if err := os.MkdirAll(dataDir, 0o755); err != nil {
		t.Fatal(err)
	}
	writeJSONFile(t, filepath.Join(dataDir, "app_config.json"), map[string]any{
		"accounts": []any{
			map[string]any{"id": "first", "password": firstCipher},
			map[string]any{"id": "second", "password": secondCipher},
		},
	})
	if err := os.WriteFile(filepath.Join(dataDir, ".master.key"), []byte(strings.Repeat("00", 32)), 0o600); err != nil {
		t.Fatal(err)
	}

	if _, err := OpenManager(dataDir, nil); err == nil {
		t.Fatal("startup should reject a mismatched key")
	}
	// Exercise the lower-level preservation logic independently of startup.
	m := &Manager{DataDir: dataDir, ConfigPath: filepath.Join(dataDir, "app_config.json"), BackupPath: filepath.Join(dataDir, "app_config.json.bak"), LegacyAcc: filepath.Join(dataDir, "accounts.json"), masterKey: make([]byte, 32)}
	m.Data = m.loadConfig()
	if m.FindAccount("first")["password"] != "" || m.FindAccount("second")["password"] != "" {
		t.Fatal("ciphertext became an account password after a wrong-key decrypt")
	}
	m.Lock()
	accounts := m.Data["accounts"].([]any)
	m.Data["accounts"] = []any{accounts[1], accounts[0]}
	m.SaveLocked()
	m.Unlock()

	for _, path := range []string{filepath.Join(dataDir, "app_config.json"), filepath.Join(dataDir, "app_config.json.bak")} {
		saved := readConfigFile(t, path)["accounts"].([]any)
		got := map[string]string{}
		for _, item := range saved {
			account := item.(map[string]any)
			got[account["id"].(string)] = account["password"].(string)
		}
		if got["first"] != firstCipher || got["second"] != secondCipher {
			t.Fatalf("wrong-key save replaced a retained cipher in %s: %v", filepath.Base(path), got)
		}
	}
}

func TestSettingsOnlyConfigIsUsableAndRetained(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "app_config.json")
	writeJSONFile(t, path, map[string]any{"settings": map[string]any{"systemTitle": "Existing title"}})

	m, err := OpenManager(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	if m.Settings()["systemTitle"] != "Existing title" {
		t.Fatalf("settings-only config was discarded: %v", m.Settings()["systemTitle"])
	}
	if _, err := os.Stat(path + ".bak"); err != nil {
		t.Fatalf("settings-only config backup not synchronized: %v", err)
	}
}

func TestOpenManagerRejectsTwoUnusableConfigsWithoutReplacingThem(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "app_config.json")
	backupPath := configPath + ".bak"
	if err := os.WriteFile(configPath, []byte("primary-corrupt"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(backupPath, []byte("backup-corrupt"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenManager(dir, nil); err == nil {
		t.Fatal("expected startup to reject two unusable configuration files")
	}
	for path, want := range map[string]string{configPath: "primary-corrupt", backupPath: "backup-corrupt"} {
		got, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != want {
			t.Fatalf("startup replaced %s: %q", filepath.Base(path), got)
		}
	}
}

func TestAtomicWriteFileReturnsRenameErrorAndPreservesTarget(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "existing-directory")
	if err := os.Mkdir(target, 0o755); err != nil {
		t.Fatal(err)
	}
	sentinel := filepath.Join(target, "sentinel")
	if err := os.WriteFile(sentinel, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := AtomicWriteFile(target, []byte("replace"), 0o600); err == nil {
		t.Fatal("expected atomic rename to fail for a directory target")
	}
	got, err := os.ReadFile(sentinel)
	if err != nil || string(got) != "keep" {
		t.Fatalf("failed write modified the original target: %q, %v", got, err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if strings.Contains(entry.Name(), ".tmp.") {
			t.Fatalf("temporary write file was not cleaned up: %s", entry.Name())
		}
	}
}

func TestLoadConfigMigratesNotifyAndRefreshesBackup(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "app_config.json")
	valid := map[string]any{
		"settings": map[string]any{"notify": map[string]any{
			"enabled": true, "channel": "webhook", "webhookUrl": "https://example.test/hook",
		}},
		"users":    []any{map[string]any{"id": "u_admin", "username": "admin", "role": "admin"}},
		"accounts": []any{},
	}
	writeJSONFile(t, configPath, valid)

	m := NewManager(dir)
	user := m.Users()[0]
	if notify, ok := user["notify"].(map[string]any); !ok || notify["webhookUrl"] != "https://example.test/hook" {
		t.Fatalf("admin notify migration did not retain settings: %v", user["notify"])
	}

	for _, p := range []string{configPath, configPath + ".bak"} {
		if _, err := os.Stat(p); err != nil {
			t.Fatalf("expected synchronized config copy %s: %v", filepath.Base(p), err)
		}
	}
	backup := readConfigFile(t, configPath+".bak")
	backupUsers := backup["users"].([]any)
	backupAdmin := backupUsers[0].(map[string]any)
	backupNotify := backupAdmin["notify"].(map[string]any)
	if backupNotify["webhookUrl"] != "https://example.test/hook" {
		t.Fatalf("backup does not include normalized admin notify settings: %v", backupNotify)
	}
}

// Keep the account and desktop switches independent, including legacy sign fields.
func TestTaskGateCompatibility(t *testing.T) {
	acc := map[string]any{"features": map[string]any{"autoSign": false, "sign": true, "keepAlive": false}}
	device := map[string]any{"keepaliveEnabled": false, "taskEnabled": true}
	for _, tc := range []struct {
		task string
		want bool
	}{{"sign", false}, {"aiChat", true}, {"cloudHang", true}, {"keepAlive", false}} {
		if ok, _ := ResolveTaskEnabled(acc, device, tc.task); ok != tc.want {
			t.Errorf("%s: got %v", tc.task, ok)
		}
	}
	acc["features"] = map[string]any{"sign": false}
	if ok, _ := ResolveTaskEnabled(acc, nil, "sign"); !ok {
		t.Fatal("legacy sign key overrode the autoSign default")
	}
	device["taskEnabled"] = false
	device["keepaliveEnabled"] = true
	for _, task := range []string{"keepAlive", "ecloudL1AccountKeep", "ecloudL2DesktopReg"} {
		if ok, _ := ResolveTaskEnabled(acc, device, task); !ok {
			t.Errorf("%s was disabled by the task switch", task)
		}
	}
	acc["enabled"] = false
	if ok, _ := ResolveTaskEnabled(acc, device, "keepAlive"); ok {
		t.Fatal("disabled account still active")
	}
}

func TestEcloudAccountAndDeviceVetoes(t *testing.T) {
	for _, task := range []string{"ecloudL1AccountKeep", "ecloudL2DesktopReg"} {
		for _, disabled := range []string{"keepAlive", task, "keepaliveEnabled"} {
			acc := map[string]any{"features": map[string]any{disabled: false}}
			device := map[string]any{disabled: false}
			if ok, reason := ResolveTaskEnabled(acc, device, task); ok || reason == "" {
				t.Fatalf("%s ignored %s", task, disabled)
			}
		}
	}
}

func TestRecoveryDoesNotReplaceLostKeys(t *testing.T) {
	for _, name := range []string{"app_config.json", "app_config.json.bak", "accounts.json"} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			writeJSONFile(t, filepath.Join(dir, name), map[string]any{"accounts": []any{map[string]any{"password": "ENC:unreadable"}}})
			if name == "app_config.json.bak" {
				for _, f := range []string{".master.key", ".master.key.bak"} {
					if err := os.WriteFile(filepath.Join(dir, f), []byte("broken"), 0600); err != nil {
						t.Fatal(err)
					}
				}
			}
			snapshot := func() map[string]string {
				entries, err := os.ReadDir(dir)
				if err != nil {
					t.Fatal(err)
				}
				out := map[string]string{}
				for _, e := range entries {
					b, err := os.ReadFile(filepath.Join(dir, e.Name()))
					if err != nil {
						t.Fatal(err)
					}
					out[e.Name()] = string(b)
				}
				return out
			}
			before := snapshot()
			if CheckDataDir(dir, nil) == nil {
				t.Fatal("lost key accepted")
			}
			if _, err := OpenManager(dir, nil); err == nil || !strings.Contains(err.Error(), ".master.key") {
				t.Fatal("expected recovery advice")
			}
			if !maps.Equal(snapshot(), before) {
				t.Fatal("recovery changed files")
			}
		})
	}
}

func TestOfflineCheckDoesNotRepair(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "new")
	if CheckDataDir(dir, nil) == nil {
		t.Fatal("empty directory should require init")
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatal("check created directory")
	}
	m, err := OpenManager(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	m.Data["accounts"] = []any{map[string]any{"id": "example", "password": "example-pass"}}
	m.Save()
	key := filepath.Join(dir, ".master.key")
	if err := os.Remove(key); err != nil {
		t.Fatal(err)
	}
	if err := CheckDataDir(dir, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(key); !os.IsNotExist(err) {
		t.Fatal("offline check repaired key")
	}
	reopened, err := OpenManager(dir, nil)
	if err != nil || reopened.FindAccount("example")["password"] != "example-pass" {
		t.Fatal("backup recovery failed", err)
	}
}

func TestPlatformIDsSurviveConfigRoundTrip(t *testing.T) {
	dir := t.TempDir()
	cfg := DefaultConfig()
	cfg["accounts"] = []any{map[string]any{"id": "acct", "savedLoginInfo": map[string]any{"userId": int64(9007199254740993), "tenantId": "000007"}, "vms": []any{map[string]any{"userServiceId": int64(9007199254740995), "remainHours": 1.25}}}}
	writeJSONFile(t, filepath.Join(dir, "app_config.json"), cfg)
	m, err := OpenManager(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	m.Save()
	m, err = OpenManager(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	a := m.FindAccount("acct")
	login := a["savedLoginInfo"].(map[string]any)
	vm := a["vms"].([]any)[0].(map[string]any)
	if login["userId"] != int64(9007199254740993) || login["tenantId"] != "000007" || vm["userServiceId"] != int64(9007199254740995) || vm["remainHours"] != 1.25 {
		t.Fatal("account changed during reload", a)
	}
	var obj map[string]any
	if DecodeObject([]byte(`{"userId":1} {}`), &obj) == nil {
		t.Fatal("trailing JSON accepted")
	}
}
