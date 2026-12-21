package ydpc

import (
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"ctyun-dashboard/internal/config"
)

var terminalUUID = regexp.MustCompile("^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")

// Only an actual IPv4 TLS session may provision the local terminal identity.
func terminalID(create bool) (string, error) {
	path := filepath.Join(config.DefaultDataDir(), "terminal.uuid")
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		if _, e := os.Lstat(path); os.IsNotExist(e) {
			if !create {
				return "", nil
			}
			if e := config.PublishPrivate(path, []byte(strings.ToUpper(config.NewUUID()))); e != nil && !os.IsExist(e) {
				return "", config.InvalidPlatform("terminal.uuid")
			}
		}
		// A concurrent first session may publish between ReadFile and Lstat.
		// Always re-read the winning identity, including after EEXIST.
		b, err = os.ReadFile(path)
	}
	id := strings.TrimSpace(string(b))
	if err != nil || !terminalUUID.MatchString(id) {
		return "", config.InvalidPlatform("terminal.uuid")
	}
	return id, nil
}
