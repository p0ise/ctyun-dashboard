package config

import (
	"errors"
	"fmt"
	"os"
	"strings"
)

// ReadCSAPKey reads only the configured installation file. Callers select
// their own provider-specific path and never fall back to another account.
func ReadCSAPKey(path string, explicit bool) ([]byte, error) {
	raw, err := os.ReadFile(path)
	if os.IsNotExist(err) && !explicit {
		return nil, fmt.Errorf("无法读取 installinfo.ini：%w", ErrMissing)
	}
	if err != nil {
		return nil, errors.New("无法读取 installinfo.ini")
	}
	key := parseInstallInfo(string(raw))["PublicKey"]["csap_id"]
	if len(key) != 16 {
		return nil, errors.New("installinfo.ini 缺少有效的 PublicKey.csap_id")
	}
	return []byte(key), nil
}

func parseInstallInfo(content string) map[string]map[string]string {
	out := make(map[string]map[string]string)
	sec := ""
	for _, rawLine := range strings.Split(content, "\n") {
		ln := strings.TrimSpace(rawLine)
		if ln == "" || strings.HasPrefix(ln, "#") || strings.HasPrefix(ln, ";") {
			continue
		}
		if strings.HasPrefix(ln, "[") && strings.HasSuffix(ln, "]") {
			sec = ln[1 : len(ln)-1]
			if _, ok := out[sec]; !ok {
				out[sec] = make(map[string]string)
			}
			continue
		}
		if sec != "" {
			if k, v, ok := strings.Cut(ln, "="); ok {
				out[sec][strings.TrimSpace(k)] = strings.TrimSpace(v)
			}
		}
	}
	return out
}
