package config

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// PublishPrivate publishes only complete files and never replaces an existing
// name, including when two processes initialize the same empty directory.
func PublishPrivate(path string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".init-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Link(f.Name(), path)
}

var errRestoreKey = errors.New("主密钥缺失、损坏或与密文不匹配，请从对应备份恢复 .master.key，勿重新初始化")

func readKey(path string) ([]byte, error) {
	b, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		if _, e := os.Lstat(path); os.IsNotExist(e) {
			return nil, nil
		}
	}
	if err != nil {
		return nil, errRestoreKey
	}
	k, err := hex.DecodeString(strings.TrimSpace(string(b)))
	if err != nil || len(k) != 32 {
		return nil, nil
	}
	return k, nil
}

// StartupCheck validates the users of the selected config before the first
// write. A fresh install may bootstrap with an operator password file.
type StartupCheck func(users []any, fresh bool) error

// inspectData is shared by startup and offline diagnostics. Never generate a
// key when either copy may contain encrypted data, even if JSON is damaged.
func inspectData(dir string, repair bool, check StartupCheck) ([]byte, error) {
	primary := filepath.Join(dir, ".master.key")
	backup := primary + ".bak"
	a, err := readKey(primary)
	if err != nil {
		return nil, err
	}
	b, err := readKey(backup)
	if err != nil {
		return nil, err
	}
	if a != nil && b != nil && !bytes.Equal(a, b) {
		return nil, errRestoreKey
	}
	k := a
	if k == nil {
		k = b
	}
	m := Manager{masterKey: k}
	var exists, encrypted bool
	var selected map[string]any
	for _, name := range []string{"app_config.json", "app_config.json.bak"} {
		path := filepath.Join(dir, name)
		raw, err := os.ReadFile(path)
		if os.IsNotExist(err) {
			if _, e := os.Lstat(path); os.IsNotExist(e) {
				continue
			}
		}
		if err != nil {
			return nil, errors.New("无法读取配置，请检查主备文件及权限")
		}
		exists = true
		var cfg map[string]any
		if DecodeObject(raw, &cfg) != nil || !hasRecognizedConfig(cfg) {
			encrypted = encrypted || bytes.Contains(raw, []byte("ENC:"))
			continue
		}
		if selected == nil || preferBackup(selected, cfg) {
			selected = cfg
		}
		accounts, _ := cfg["accounts"].([]any)
		for _, v := range accounts {
			account, _ := v.(map[string]any)
			pwd, _ := account["password"].(string)
			if !strings.HasPrefix(pwd, "ENC:") {
				continue
			}
			encrypted = true
			// Preserve legacy malformed ciphertext for manual recovery. A valid
			// envelope that fails authentication must never trigger a key repair.
			if _, ok := m.decryptPassword(pwd); !ok && (!repair || len(strings.Split(pwd, ":")) == 4) {
				return nil, errRestoreKey
			}
		}
	}
	// accounts.json is an export, never a bootstrap source. Without either
	// config copy a normal start would overwrite the last recoverable accounts.
	if !exists {
		if _, e := os.Lstat(filepath.Join(dir, "accounts.json")); !os.IsNotExist(e) {
			return nil, errors.New("仅找到旧账号副本，请从备份恢复 app_config.json 和 .master.key，勿重新初始化")
		}
	}
	if a == nil && b == nil {
		for _, path := range []string{primary, backup} {
			if _, e := os.Lstat(path); !os.IsNotExist(e) {
				return nil, errRestoreKey
			}
		}
	}
	if encrypted && k == nil {
		return nil, errRestoreKey
	}
	if exists && selected == nil {
		return nil, errors.New("配置主备文件均不可用，请从备份恢复 app_config.json")
	}
	if check != nil {
		users, _ := selected["users"].([]any)
		if err := check(users, !exists && k == nil); err != nil {
			return nil, err
		}
	}
	if !repair {
		if check != nil && !exists {
			return nil, nil
		}
		if !exists {
			return nil, errors.New("尚未初始化，请运行 init 或配置管理员密码文件")
		}
		if k == nil {
			return nil, errRestoreKey
		}
		return k, nil
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	if k == nil {
		k = make([]byte, 32)
		rand.Read(k)
	}
	for _, item := range []struct {
		path string
		key  []byte
	}{{primary, a}, {backup, b}} {
		if item.key != nil {
			continue
		}
		raw := []byte(hex.EncodeToString(k))
		if _, e := os.Lstat(item.path); os.IsNotExist(e) {
			err = PublishPrivate(item.path, raw)
		} else if a != nil || b != nil {
			err = AtomicWriteFile(item.path, raw, 0600)
		} else {
			return nil, errRestoreKey
		}
		if err != nil {
			return nil, errors.New("无法安全写入主密钥或备份，请检查数据目录权限")
		}
	}
	return k, nil
}

func CheckDataDir(dir string, check StartupCheck) error {
	_, err := inspectData(dir, false, check)
	return err
}

func Initialize(dir string, cfg map[string]any) error {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() {
		return errors.New("需要独立的私有数据目录")
	}
	for _, name := range []string{".master.key", ".master.key.bak", "app_config.json", "app_config.json.bak", "auth_sessions.json", "accounts.json", "admin-password"} {
		if _, err := os.Lstat(filepath.Join(dir, name)); !os.IsNotExist(err) {
			return errors.New("数据目录已有配置、密钥、密码或会话，拒绝覆盖")
		}
	}
	if info.Mode().Perm()&0077 != 0 && runtime.GOOS != "windows" {
		return errors.New("已有数据目录权限过宽，请使用私有目录（0700）")
	}
	raw, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	k := make([]byte, 32)
	rand.Read(k)
	key := []byte(hex.EncodeToString(k))
	for _, item := range []struct {
		name string
		data []byte
	}{{".master.key", key}, {".master.key.bak", key}, {"app_config.json", raw}, {"app_config.json.bak", raw}} {
		if err := PublishPrivate(filepath.Join(dir, item.name), item.data); err != nil {
			return errors.New("无法独占创建初始化文件，请检查目录内容及权限")
		}
	}
	return nil
}
