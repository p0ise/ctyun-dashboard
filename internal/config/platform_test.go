package config

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPlatformInputErrorsAreRedacted(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("CTYUN_DATA_DIR", dir)
	t.Setenv("CTYUN_PLATFORM_DIR", "")
	base := filepath.Join(dir, "config", "platform")
	if err := os.MkdirAll(base, 0700); err != nil {
		t.Fatal(err)
	}
	const name = "ydpc-zte.json"
	for _, bad := range []string{"", `{"private-marker":true}`, `{"key":"private-marker"}`, `{"key":"AA==","iv":"AA=="}`, `{"key":[1]}`, `{} {}`, strings.Repeat(" ", 16384) + "{}"} {
		if err := os.WriteFile(filepath.Join(base, name), []byte(bad), 0600); err != nil {
			t.Fatal(err)
		}
		_, err := ReadUAS(name)
		if !errors.Is(err, ErrPlatformConfig) || !strings.Contains(err.Error(), name) || strings.Contains(err.Error(), dir) || strings.Contains(err.Error(), "private-marker") || strings.Contains(err.Error(), "无法读取") {
			t.Fatalf("unexpected diagnostic: %v", err)
		}
	}
}

func TestAuthoritativeBundle(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("CTYUN_PLATFORM_DIR", dir)
	legacy := "ydpc-zte.json"
	fields := map[string]any{"key": make([]byte, 32), "iv": make([]byte, 16)}
	writeJSONFile(t, filepath.Join(dir, legacy), fields)
	if _, err := ReadUAS(legacy); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "ydpc.json")
	for _, bad := range []string{"{", "null", `{"soho":{}}`, `{"zte":{"extra":true}}`, `{"csap":{}}`} {
		if err := os.WriteFile(path, []byte(bad), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := ReadUAS(legacy); err == nil {
			t.Fatal("bundle silently fell back")
		}
	}
	fields["iv"] = []byte("example-only-key")
	writeJSONFile(t, path, map[string]any{"zte": fields})
	u, err := ReadUAS(legacy)
	if err != nil || string(u.IV) != "example-only-key" {
		t.Fatal("bundle precedence", err)
	}
	if _, err := ReadUAS("ecloud-desktop.json"); !errors.Is(err, ErrMissing) {
		t.Fatal("platform crossover")
	}
}
