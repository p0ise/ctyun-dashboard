package ydpc

import (
	"fmt"
	"net"
	"regexp"
	"strconv"
	"strings"
)

var (
	reSpuZte = regexp.MustCompile(`(?i)^zte[-_]`)
	reSpuScg = regexp.MustCompile(`(?i)^sc[-_]cloud[-_]pc`)

	reTokenRetry = []*regexp.Regexp{
		regexp.MustCompile(`1000100`),
		regexp.MustCompile(`\b4001\b`),
		regexp.MustCompile(`\b4003\b`),
		regexp.MustCompile(`未登录`),
		regexp.MustCompile(`未授权`),
		regexp.MustCompile(`鉴权失败`),
		regexp.MustCompile(`登录失效`),
		regexp.MustCompile(`已失效`),
		regexp.MustCompile(`会话`),
		regexp.MustCompile(`重新登录`),
		regexp.MustCompile(`(?i)unauthorized`),
		regexp.MustCompile(`\b401\b`),
		regexp.MustCompile(`(?i)token`),
		regexp.MustCompile(`(?i)accessToken`),
	}
	reHardErr = []*regexp.Regexp{
		regexp.MustCompile(`(?i)CERT_`),
		regexp.MustCompile(`(?i)UNABLE_TO_VERIFY`),
		regexp.MustCompile(`(?i)self[-_ ]?signed`),
		regexp.MustCompile(`证书`),
		regexp.MustCompile(`(?i)ENOTFOUND`),
		regexp.MustCompile(`(?i)EAI_AGAIN`),
		regexp.MustCompile(`(?i)\bDNS\b`),
		regexp.MustCompile(`(?i)getaddrinfo`),
		regexp.MustCompile(`(?i)ECONNREFUSED`),
		regexp.MustCompile(`(?i)ECONNRESET`),
		regexp.MustCompile(`(?i)EPIPE`),
		regexp.MustCompile(`(?i)ETIMEDOUT`),
		regexp.MustCompile(`(?i)EHOSTUNREACH`),
		regexp.MustCompile(`(?i)ENETUNREACH`),
		regexp.MustCompile(`(?i)socket hang up`),
		regexp.MustCompile(`超时`),
		regexp.MustCompile(`(?i)timeout`),
	}
	reSoftErr = []*regexp.Regexp{
		regexp.MustCompile(`用完`),
		regexp.MustCompile(`已用尽`),
		regexp.MustCompile(`计费周期`),
		regexp.MustCompile(`欠费`),
		regexp.MustCompile(`时长`),
		regexp.MustCompile(`到期`),
		regexp.MustCompile(`维护`),
		regexp.MustCompile(`升级`),
		regexp.MustCompile(`已关机`),
		regexp.MustCompile(`未开机`),
		regexp.MustCompile(`关机`),
		regexp.MustCompile(`启动中`),
		regexp.MustCompile(`正在启动`),
		regexp.MustCompile(`启动时间过长`),
		regexp.MustCompile(`(?i)\bbusy\b`),
		regexp.MustCompile(`(?i)too many`),
		regexp.MustCompile(`限流`),
		regexp.MustCompile(`频繁`),
		regexp.MustCompile(`稍后重试`),
		regexp.MustCompile(`请稍候`),
		regexp.MustCompile(`\b104\b`),
	}
)

type VmRoute struct {
	Kind      string `json:"kind"`      // ZTE | SCG | UNKNOWN
	Supported bool   `json:"supported"` // true for ZTE / SCG
	Source    string `json:"source"`    // spuCode | firmAuth | persisted | none
	Reason    string `json:"reason"`
}

func ResolveVmRoute(vm map[string]any, firmAuth map[string]any) VmRoute {
	spu := strings.TrimSpace(strOf(vm["spuCode"]))
	if spu != "" {
		if reSpuZte.MatchString(spu) {
			return VmRoute{Kind: "ZTE", Supported: true, Source: "spuCode", Reason: "spuCode=" + spu}
		}
		if reSpuScg.MatchString(spu) {
			return VmRoute{Kind: "SCG", Supported: true, Source: "spuCode", Reason: spu + "（SCG 通道）"}
		}
	}
	if firmAuth != nil {
		cagIP := strings.TrimSpace(strOf(firmAuth["cagIp"]))
		scAuth := strings.TrimSpace(strOf(firmAuth["scAuthCode"]))
		vmUser := strings.TrimSpace(strOf(firmAuth["vmUserName"]))
		vmcIP := strings.TrimSpace(strOf(firmAuth["vmcIp"]))
		if scAuth != "" && cagIP == "" {
			return VmRoute{Kind: "SCG", Supported: true, Source: "firmAuth", Reason: "firmAuth 携带 scAuthCode 且无 cagIp"}
		}
		if cagIP != "" || vmUser != "" || vmcIP != "" {
			return VmRoute{Kind: "ZTE", Supported: true, Source: "firmAuth", Reason: "firmAuth 携带 ZTE CAG/VMC 材料"}
		}
	}
	src := "none"
	if spu != "" {
		src = "spuCode"
	} else if firmAuth != nil {
		src = "firmAuth"
	}
	return VmRoute{
		Kind:      "UNKNOWN",
		Supported: false,
		Source:    src,
		Reason:    fmt.Sprintf("未识别底座（spuCode=%q），拒绝猜测底座", spu),
	}
}

func RouteVendorLabel(r VmRoute) (string, string) {
	switch r.Kind {
	case "ZTE":
		return "ZTE", "中兴 ZTE"
	case "SCG":
		return "SCG", "深信服 SCG"
	default:
		return "UNKNOWN", "底座未知"
	}
}

func RouteFromPersistedVendor(vendor string) VmRoute {
	switch strings.ToUpper(strings.TrimSpace(vendor)) {
	case "ZTE":
		return VmRoute{Kind: "ZTE", Supported: true, Source: "persisted", Reason: "历史探明 ZTE 底座"}
	case "SCG":
		return VmRoute{Kind: "SCG", Supported: true, Source: "persisted", Reason: "历史探明 SCG 底座"}
	default:
		return VmRoute{Kind: "UNKNOWN", Supported: false, Source: "persisted", Reason: "底座未探明，拒绝猜测"}
	}
}

func RouteGate(route *VmRoute) (bool, string) {
	if route == nil || route.Supported {
		return true, ""
	}
	return false, fmt.Sprintf("底座不支持：%s（%s）", route.Kind, route.Reason)
}

type InnerRoute struct {
	Path   string // raw | tls | reject
	Family string // ipv6 | ipv4 | unknown
	Reason string
}

func ResolveInnerRoute(innerHost string) InnerRoute {
	h := strings.TrimSpace(strings.SplitN(innerHost, "%", 2)[0])
	if h == "" {
		return InnerRoute{Path: "reject", Family: "unknown", Reason: "内层主机为空"}
	}
	if strings.Contains(h, ":") {
		if ip := net.ParseIP(h); ip != nil {
			return InnerRoute{Path: "raw", Family: "ipv6", Reason: "IPv6 内层地址"}
		}
		return InnerRoute{Path: "raw", Family: "ipv6", Reason: "IPv6 格式地址"}
	}
	if ip := net.ParseIP(h); ip != nil && ip.To4() != nil {
		return InnerRoute{Path: "tls", Family: "ipv4", Reason: "IPv4 内层地址"}
	}
	return InnerRoute{Path: "reject", Family: "unknown", Reason: "非法的内层主机地址: " + h}
}

// ClassifyZteError grades errors strictly in order: tokenRetry -> hard -> soft -> hard.
func ClassifyZteError(text string) string {
	s := strings.TrimSpace(text)
	if s == "" {
		return "hard"
	}
	for _, r := range reTokenRetry {
		if r.MatchString(s) {
			return "tokenRetry"
		}
	}
	for _, r := range reHardErr {
		if r.MatchString(s) {
			return "hard"
		}
	}
	for _, r := range reSoftErr {
		if r.MatchString(s) {
			return "soft"
		}
	}
	return "hard"
}

func ShouldTripBreaker(kind string) bool {
	return kind == "hard"
}

func strOf(v any) string {
	if v == nil {
		return ""
	}
	if s, ok := v.(string); ok {
		return s
	}
	if n, ok := v.(float64); ok && n == float64(int64(n)) {
		return strconv.FormatFloat(n, 'f', -1, 64)
	}
	return fmt.Sprint(v)
}

func intOf(v any, def int) int {
	switch n := v.(type) {
	case int:
		return n
	case int64:
		return int(n)
	case float64:
		return int(n)
	case string:
		var x int
		if _, err := fmt.Sscanf(strings.TrimSpace(n), "%d", &x); err == nil {
			return x
		}
	}
	return def
}

func int64Of(v any) int64 {
	switch n := v.(type) {
	case int64:
		return n
	case int:
		return int64(n)
	case float64:
		return int64(n)
	case string:
		var x int64
		if _, err := fmt.Sscanf(strings.TrimSpace(n), "%d", &x); err == nil {
			return x
		}
	}
	return 0
}
