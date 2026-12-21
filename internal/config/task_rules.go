package config

// Each task opts into one desktop switch. Account policy can veto a
// desktop, but enabling a desktop cannot override its account.
type taskRule struct {
	label        string
	feature      string
	deviceSwitch string
}

var taskRules = map[string]taskRule{
	"keepAlive":           {"设备保活", "keepAlive", "keepaliveEnabled"},
	"ecloudL1AccountKeep": {"移动公众账号保活", "ecloudL1AccountKeep", "keepaliveEnabled"},
	"ecloudL2DesktopReg":  {"移动公众桌面登记", "ecloudL2DesktopReg", "keepaliveEnabled"},
	"sign":                {"登录打卡", "autoSign", "taskEnabled"},
	"aiChat":              {"AI 对话", "aiChat", "taskEnabled"},
	"cloudHang":           {"云电脑挂机", "cloudHang", "taskEnabled"},
}

// ResolveTaskEnabled evaluates an account snapshot and an optional device.
// Existing settings only opt out via a boolean false. Missing switches do not veto.
func ResolveTaskEnabled(account, desktop map[string]any, task string) (bool, string) {
	if account == nil {
		return false, "账号不存在"
	}
	if account["enabled"] == false {
		return false, "账号已停用"
	}
	rule, ok := taskRules[task]
	if !ok {
		return false, "无法识别任务 " + task
	}
	features, _ := account["features"].(map[string]any)
	switch {
	case features[rule.feature] == false:
		return false, "账号已关闭" + rule.label
	case rule.deviceSwitch == "keepaliveEnabled" && features["keepAlive"] == false:
		return false, "账号已关闭保活总开关"
	case desktop[rule.deviceSwitch] == false:
		return false, "设备已停用" + rule.label
	}
	return true, ""
}
