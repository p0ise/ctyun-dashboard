package config

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// Platform files are selected by application code only, never by request input.
// Errors can appear in task logs. Do not include paths, values or parser errors.
var ErrPlatformConfig = errors.New("平台配置不可用")

func InvalidPlatform(name string) error {
	return fmt.Errorf("%w：请检查 %s 的字段、编码和长度", ErrPlatformConfig, name)
}

var ErrMissing = errors.New("未配置")

func platformDir() string {
	dir := strings.TrimSpace(os.Getenv("CTYUN_PLATFORM_DIR"))
	if dir == "" {
		dir = filepath.Join(DefaultDataDir(), "config", "platform")
	}
	return dir
}

func strictJSON(raw []byte, target any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(target); err != nil {
		return err
	}
	if dec.Decode(new(any)) != io.EOF {
		return ErrPlatformConfig
	}
	return nil
}

func readJSON(name string, target any) error {
	path := filepath.Join(platformDir(), name)
	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			if _, e := os.Lstat(path); os.IsNotExist(e) {
				return fmt.Errorf("%w：无法读取 %s (%w)", ErrPlatformConfig, name, ErrMissing)
			}
		}
		return fmt.Errorf("%w：无法读取 %s", ErrPlatformConfig, name)
	}
	defer f.Close()
	const maxSize = 16384
	b, err := io.ReadAll(io.LimitReader(f, maxSize+1))
	if err != nil || len(b) > maxSize || strictJSON(b, target) != nil {
		return InvalidPlatform(name)
	}
	return nil
}

var sections = map[string]map[string]string{
	"ydpc.json":   {"soho": "ydpc-soho.json", "zte": "ydpc-zte.json", "scg": "ydpc-scg.json", "cem": "ydpc-cem.json"},
	"ecloud.json": {"credentials": "ecloud_credentials.json", "csap": "ecloud-csap.json", "desktop": "ecloud-desktop.json"},
}

// ReadBundle returns false only for an absent bundle. A present bundle is
// authoritative: never mix a partial or damaged deployment with old files.
func ReadBundle(bundle, section string, target any) (bool, error) {
	if sections[bundle][section] == "" {
		return true, ErrPlatformConfig
	}
	var parts map[string]json.RawMessage
	err := readJSON(bundle, &parts)
	if errors.Is(err, ErrMissing) {
		return false, nil
	}
	if err != nil {
		return true, err
	}
	if parts == nil {
		return true, InvalidPlatform(bundle)
	}
	for k := range parts {
		if sections[bundle][k] == "" {
			return true, InvalidPlatform(bundle)
		}
	}
	raw, ok := parts[section]
	name := bundle + " / " + section
	if !ok {
		return true, fmt.Errorf("%w：%s %w", ErrPlatformConfig, name, ErrMissing)
	}
	if len(raw) == 0 || raw[0] != '{' || strictJSON(raw, target) != nil {
		return true, InvalidPlatform(name)
	}
	return true, nil
}

func ReadPlatform(name string, target any) error {
	for bundle, fields := range sections {
		for k, file := range fields {
			if file == name {
				if found, err := ReadBundle(bundle, k, target); found {
					return err
				}
				return readJSON(name, target)
			}
		}
	}
	return ErrPlatformConfig
}

// PlatformBytes accepts only Base64 strings. Go's default []byte decoder
// also accepts arrays of numbers, which are not part of the file format.
type PlatformBytes []byte

func (b *PlatformBytes) UnmarshalJSON(raw []byte) error {
	var text string
	if err := json.Unmarshal(raw, &text); err != nil {
		return err
	}
	data, err := base64.StdEncoding.Strict().DecodeString(text)
	if err != nil {
		return err
	}
	*b = data
	return nil
}

type UAS struct {
	Block cipher.Block
	IV    []byte
}

func ReadUAS(name string) (*UAS, error) {
	var cfg struct {
		Key PlatformBytes `json:"key"`
		IV  PlatformBytes `json:"iv"`
	}
	if err := ReadPlatform(name, &cfg); err != nil {
		return nil, err
	}
	if len(cfg.Key) != 32 || len(cfg.IV) != aes.BlockSize {
		return nil, InvalidPlatform(name)
	}
	block, err := aes.NewCipher(cfg.Key)
	if err != nil {
		return nil, InvalidPlatform(name)
	}
	return &UAS{Block: block, IV: cfg.IV}, nil
}
