package config

import (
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

func ReadPlatform(name string, target any) error {
	dir := strings.TrimSpace(os.Getenv("CTYUN_PLATFORM_DIR"))
	if dir == "" {
		dir = filepath.Join(DefaultDataDir(), "config", "platform")
	}
	f, err := os.Open(filepath.Join(dir, name))
	if err != nil {
		return fmt.Errorf("%w：无法读取 %s", ErrPlatformConfig, name)
	}
	defer f.Close()
	const maxSize = 16384
	reader := &io.LimitedReader{R: f, N: maxSize + 1}
	dec := json.NewDecoder(reader)
	dec.DisallowUnknownFields()
	if dec.Decode(target) != nil || dec.Decode(new(any)) != io.EOF || reader.N == 0 {
		return InvalidPlatform(name)
	}
	return nil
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
