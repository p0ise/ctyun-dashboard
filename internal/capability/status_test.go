package capability

import (
	"ctyun-dashboard/internal/config"
	"testing"
)

func TestMixedRoutes(t *testing.T) {
	checks := map[string]error{}
	for name := range labels {
		checks[name] = nil
	}
	checks["terminal"] = config.ErrPlatformConfig
	checks["scg"] = config.ErrMissing
	checks["desktop"] = config.ErrMissing
	r := evaluate(checks, false)
	z := map[string]any{"spuCode": "zte-01"}
	if r.Device("ydpc", z, "raw")["data"].State != "ready" || r.Device("ydpc", z, "tls")["data"].State != "invalid" || r.Device("ydpc", z, "")["data"].State != "conditional" {
		t.Fatal("ZTE path requirements")
	}
	scg := r.Device("ydpc", map[string]any{"vendor": "SCG"}, "")
	if scg["boot"].State != "ready" || scg["data"].State != "missing" || scg["keep"].State != "ready" {
		t.Fatal("SCG action isolation")
	}
	public := r.Device("ecloud", map[string]any{"originCompanyCode": "CMSSZTE"}, "")
	if public["connect"].State != "conditional" || public["keep"].State != "ready" {
		t.Fatal("optional decoder blocked other actions")
	}
	checks["ca"] = config.ErrPlatformConfig
	for _, path := range []string{"", "raw", "tls"} {
		actions := evaluate(checks, false).Device("ydpc", z, path)
		if actions["boot"].State != "invalid" || actions["data"].State != "invalid" {
			t.Errorf("invalid CA did not block ZTE %q", path)
		}
	}
}
