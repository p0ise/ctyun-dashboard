package tasks

import (
	"strings"
	"testing"

	"ctyun-dashboard/internal/ctyun"
)

func TestHangReportsMissingPlatformFile(t *testing.T) {
	t.Setenv("CTYUN_PLATFORM_DIR", t.TempDir())
	cli := ctyun.NewClient(map[string]any{}, ctyun.Deps{})
	count := 0
	result, err := ExecuteNativeHang(cli, nil, func(src, msg, level string) {
		if src == "Hang" && strings.Contains(msg, "ctyun.json") && level == "warning" {
			count++
		}
	})
	if err == nil || result.Success || count != 1 {
		t.Fatalf("result=%v err=%v warnings=%d", result, err, count)
	}
}
