package tasks

import (
	"testing"

	"ctyun-dashboard/internal/ctyun"
)

func TestHangWithoutProbeFile(t *testing.T) {
	t.Setenv("CTYUN_PLATFORM_DIR", t.TempDir())
	cli := ctyun.NewClient(map[string]any{}, ctyun.Deps{})
	cli.IsTaskHanging = true
	result, err := ExecuteNativeHang(cli, nil, nil)
	if err != nil || !result.Success || result.Message != "挂机任务已在执行中" {
		t.Fatalf("result=%v err=%v", result, err)
	}
}
