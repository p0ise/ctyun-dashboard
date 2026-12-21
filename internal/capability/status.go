// Package capability describes local prerequisites only. The provider still
// validates fresh, authorized connection data at the time of each action.
package capability

import (
	"errors"
	"maps"
	"strings"

	"ctyun-dashboard/internal/config"
	"ctyun-dashboard/internal/ecloud"
	"ctyun-dashboard/internal/ydpc"
)

type Status struct {
	State  string `json:"state"`
	Reason string `json:"reason,omitempty"`
}

type Actions map[string]Status
type Report struct {
	Platforms map[string]Actions            `json:"platforms"`
	Devices   map[string]map[string]Actions `json:"devices,omitempty"`
	Inputs    map[string]Status             `json:"inputs,omitempty"`
	checks    map[string]Status
}

var labels = map[string]string{
	"soho":        "ydpc.json / soho · ydpc-soho.json",
	"cem":         "ydpc.json / cem · ydpc-cem.json",
	"scg":         "ydpc.json / scg · ydpc-scg.json",
	"zte":         "ydpc.json / zte · ydpc-zte.json",
	"homeINI":     "爱家 YDPC_INSTALLINFO",
	"terminal":    "爱家 terminal.uuid",
	"credentials": "ecloud.json / credentials · ecloud_credentials.json 或环境变量",
	"csap":        "ecloud.json / csap · ecloud-csap.json",
	"publicINI":   "公众 INSTALLINFO_PATH",
	"desktop":     "ecloud.json / desktop · ecloud-desktop.json（按需）",
	"ca":          "CTYUN_GATEWAY_CA_FILE",
}
var ready = Status{State: "ready"}

func pending(reason string) Status     { return Status{"conditional", reason} }
func unsupported(reason string) Status { return Status{"unsupported", reason} }

func Inspect(admin bool) *Report {
	checks := ydpc.CheckInputs()
	maps.Copy(checks, ecloud.CheckInputs())
	_, checks["ca"] = config.GatewayTLS("localhost")
	return evaluate(checks, admin)
}

func evaluate(checks map[string]error, admin bool) *Report {
	r := &Report{Platforms: make(map[string]Actions), Devices: make(map[string]map[string]Actions), checks: make(map[string]Status)}
	if admin {
		r.Inputs = make(map[string]Status)
	}
	for k, err := range checks {
		status := ready
		if err != nil {
			status = Status{"invalid", "配置无效，请联系管理员"}
			if errors.Is(err, config.ErrMissing) {
				status = Status{"missing", "尚未配置，请联系管理员"}
			}
			if admin {
				status.Reason = "请检查 " + labels[k]
				if status.State == "missing" {
					status.Reason = "缺少 " + labels[k]
				}
			}
		}
		r.checks[k] = status
		if admin {
			r.Inputs[labels[k]] = status
		}
	}
	r.Platforms["ctyun"] = Actions{"login": ready, "power": ready, "boot": ready, "connect": ready, "keep": ready, "data": ready}
	home := r.need("soho")
	r.Platforms["ydpc"] = Actions{"login": home, "power": home, "keep": home, "connect": unsupported("爱家暂不支持浏览器桌面"),
		"boot": requireThen(home, pending("按设备检查 ZTE 或 SCG 开机条件")),
		"data": requireThen(home, pending("按设备检查桌面通道"))}
	public := r.need("credentials")
	gateway := r.need("credentials", "csap", "publicINI", "ca")
	desktop := gateway
	if r.checks["desktop"].State != "ready" {
		desktop = requireThen(gateway, pending("登录字段需要解码时还需补齐配置。"+r.checks["desktop"].Reason))
	}
	r.Platforms["ecloud"] = Actions{"login": public, "power": public, "boot": public, "keep": public, "connect": desktop, "data": gateway}
	return r
}

func requireThen(first, second Status) Status {
	if first.State != "ready" {
		return first
	}
	return second
}
func (r *Report) need(keys ...string) Status {
	for _, key := range keys {
		status := r.checks[key]
		if status.State == "" {
			return Status{"invalid", "未完成检查"}
		}
		if status.State != "ready" {
			return status
		}
	}
	return ready
}

// Device combines a snapshot of an authorized device with local checks.
// Keep (control plane) can still work when a data channel is unavailable.
func (r *Report) Device(platform string, d map[string]any, path string) Actions {
	a := maps.Clone(r.Platforms[platform])
	switch platform {
	case "ydpc":
		route := ydpc.ResolveVmRoute(d, nil)
		if !route.Supported {
			vendor, _ := d["vendor"].(string)
			route = ydpc.RouteFromPersistedVendor(vendor)
		}
		switch route.Kind {
		case "ZTE":
			a["boot"] = r.need("soho", "zte", "homeINI", "ca")
			a["data"] = a["boot"]
			if path == "tls" {
				a["data"] = requireThen(a["boot"], r.need("terminal"))
			} else if path != "raw" {
				a["data"] = requireThen(a["boot"], pending("连接时确认 IPv6 TCP 或 IPv4 TLS"))
			}
		case "SCG":
			a["boot"] = r.need("soho", "cem")
			a["data"] = r.need("soho", "cem", "scg", "ca")
		default:
			a["boot"] = unsupported("设备底座尚未识别，请刷新设备")
			a["data"] = a["boot"]
		}
	case "ecloud":
		origin, _ := d["originCompanyCode"].(string)
		if !strings.EqualFold(strings.TrimSpace(origin), "CMSSZTE") {
			a["connect"] = unsupported("仅 CMSSZTE 支持浏览器桌面")
			a["data"] = unsupported("该设备不使用 Path B")
		} else if !ecloud.PathBEnabled() {
			a["data"] = unsupported("已关闭 Path B")
		}
	}
	return a
}
