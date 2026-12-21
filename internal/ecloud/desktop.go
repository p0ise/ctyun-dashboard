package ecloud

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"
)

var (
	powerOnTokens  = map[string]bool{"running": true, "active": true, "available": true, "on": true, "up": true, "1": true, "normal": true}
	powerOffTokens = map[string]bool{"shutdown": true, "shut": true, "stopped": true, "stop": true, "off": true, "down": true, "0": true, "closed": true, "close": true, "hibernat": true, "suspend": true, "deleted": true}
	powerOffSubstr = []string{"shutdown", "stopped", "stopping", "closed", "hibernat", "suspend", "关机", "未开机", "未运行", "停止"}
	powerOnSubstr  = []string{"running", "active", "available", "normal", "运行中", "已开机", "开机"}
)

// NormalizePowerState normalizes raw resourceStatus to "on" | "off" | "unknown".
// Never guesses "off" when status is empty or unrecognized.
func NormalizePowerState(resourceStatus string) string {
	s := strings.ToLower(strings.TrimSpace(resourceStatus))
	if s == "" {
		return "unknown"
	}
	if powerOnTokens[s] {
		return "on"
	}
	if powerOffTokens[s] {
		return "off"
	}
	for _, t := range powerOffSubstr {
		if strings.Contains(s, t) {
			return "off"
		}
	}
	for _, t := range powerOnSubstr {
		if strings.Contains(s, t) {
			return "on"
		}
	}
	return "unknown"
}

type Desktop struct {
	InstanceID        string         `json:"instanceId"`
	MachineID         string         `json:"machineId"`
	MachineName       string         `json:"machineName"`
	OriginCompanyCode string         `json:"originCompanyCode"`
	CompanyCode       string         `json:"companyCode"`
	ResourcePoolUID   string         `json:"resourcePoolUid"`
	ResourceStatus    string         `json:"resourceStatus"`
	PowerState        string         `json:"powerState"`
	PowerOnEnable     *bool          `json:"powerOnEnable,omitempty"`
	PowerOnHint       string         `json:"powerOnHint,omitempty"`
	CustomLoginParams any            `json:"-"`
	CustomParams      any            `json:"-"`
	ADUser            string         `json:"-"`
	ADPassword        string         `json:"-"`
	ADDomain          string         `json:"-"`
	OperateMap        map[string]any `json:"-"`
}

func GetDesktopList(httpCli *HTTPClient) ([]Desktop, error) {
	body, err := httpCli.Post(EpGetDeviceInfo, map[string]any{
		"companyCode": CompanyCode,
		"allCompany":  true,
		"version":     "1.0.0",
	})
	if err != nil {
		return nil, err
	}
	bm, _ := body.(map[string]any)
	rawList, _ := bm["machineList"].([]any)
	out := make([]Desktop, 0, len(rawList))
	for _, it := range rawList {
		m, ok := it.(map[string]any)
		if !ok {
			continue
		}
		iid, _ := m["instanceId"].(string)
		mid, _ := m["machineId"].(string)
		if iid == "" && mid == "" {
			continue
		}
		mname, _ := m["machineName"].(string)
		origin, _ := m["originCompanyCode"].(string)
		comp, _ := m["companyCode"].(string)
		if comp == "" {
			comp = CompanyCode
		}
		pool, _ := m["resourcePoolUid"].(string)
		clp := m["customLoginParams"]
		if clp == nil {
			clp = m["custom_login_params"]
		}
		adUser, _ := m["adUser"].(string)
		adPassword, _ := m["adPassword"].(string)
		adDomain, _ := m["adDomain"].(string)
		opMap, _ := m["machineOperateMap"].(map[string]any)
		d := Desktop{
			InstanceID:        iid,
			MachineID:         mid,
			MachineName:       mname,
			OriginCompanyCode: origin,
			CompanyCode:       comp,
			ResourcePoolUID:   pool,
			CustomLoginParams: clp,
			CustomParams:      m["customParams"],
			ADUser:            adUser,
			ADPassword:        adPassword,
			ADDomain:          adDomain,
			OperateMap:        opMap,
		}
		if opMap != nil {
			if po, ok := opMap["powerOn"].(map[string]any); ok {
				if en, ok := po["operateEnable"].(bool); ok {
					d.PowerOnEnable = &en
				}
				if hint, ok := po["hint"].(string); ok {
					d.PowerOnHint = hint
				}
			}
		}
		out = append(out, d)
	}
	return out, nil
}

func GetDesktopStatus(httpCli *HTTPClient, desktops []Desktop) (map[string]string, error) {
	ids := make([]string, 0, len(desktops))
	for _, d := range desktops {
		if d.InstanceID != "" {
			ids = append(ids, d.InstanceID)
		}
	}
	if len(ids) == 0 {
		return map[string]string{}, nil
	}
	body, err := httpCli.Post(EpGetDesktopStatus, map[string]any{
		"instanceIdList": ids,
	})
	if err != nil {
		return nil, err
	}
	bm, _ := body.(map[string]any)
	list, _ := bm["machineStatusList"].([]any)
	res := make(map[string]string, len(list))
	for _, it := range list {
		if m, ok := it.(map[string]any); ok {
			iid, _ := m["instanceId"].(string)
			st, _ := m["resourceStatus"].(string)
			if iid != "" {
				res[iid] = st
			}
		}
	}
	return res, nil
}

func OperateDesktop(httpCli *HTTPClient, machineID, machineName, operate, resourcePoolUID, sdkVersion, sessionID string) (any, error) {
	sdkType := 4
	if runtime.GOOS == "darwin" {
		sdkType = 5
	}
	if sdkVersion == "" {
		sdkVersion = SDKVersionCMSS
	}
	devUID, _ := httpCli.CommonParams["deviceUid"].(string)
	return httpCli.Post(EpResourceOperate, map[string]any{
		"machineId":       machineID,
		"machineName":     machineName,
		"operate":         operate,
		"deviceUid":       devUID,
		"resourcePoolUid": resourcePoolUID,
		"sdkType":         sdkType,
		"sdkVersion":      sdkVersion,
		"sessionId":       sessionID,
	})
}

// DesktopSession performs L2 control-plane enter + disconnect check-ins aligned with v3.8.5.
type DesktopSession struct {
	HTTP                  *HTTPClient
	InstanceID            string
	MachineID             string
	MachineName           string
	Ticket                string
	CompanyCode           string
	SDKVersion            string
	ClientLoginUID        string
	LoginUID              string
	SessionID             string
	ServerConnectID       string
	ConnectID             string
	Registered            bool
	StartTimeMS           int64
	LastUptime            string
	LastError             string
	LastErrorCode         string
	LastErrorTokenExpired bool
}

func NewDesktopSession(httpCli *HTTPClient, instanceID, machineID, machineName, ticket, clientLoginUID, serverLoginUID, sessionID, companyCode, sdkVersion string) *DesktopSession {
	if companyCode == "" {
		companyCode = CompanyCode
	}
	if sdkVersion == "" {
		sdkVersion = SDKVersionCMSS
	}
	if clientLoginUID == "" {
		clientLoginUID = newUUIDv4()
	}
	if serverLoginUID == "" {
		serverLoginUID = clientLoginUID
	}
	if sessionID == "" {
		sessionID = newUUIDv4()
	}
	return &DesktopSession{
		HTTP:           httpCli,
		InstanceID:     instanceID,
		MachineID:      machineID,
		MachineName:    machineName,
		Ticket:         ticket,
		CompanyCode:    companyCode,
		SDKVersion:     sdkVersion,
		ClientLoginUID: clientLoginUID,
		LoginUID:       serverLoginUID,
		SessionID:      sessionID,
		ConnectID:      sessionID,
		StartTimeMS:    time.Now().UnixMilli(),
	}
}

func (s *DesktopSession) ReportUptime() (string, error) {
	body, err := s.HTTP.Post(EpDesktopUptime, map[string]any{"instanceId": s.InstanceID})
	if err != nil {
		return "", err
	}
	if body == nil {
		return "", &APIError{Code: "NO_UPTIME", Message: "desktopUptime 未返回运行时长，桌面可能已关机"}
	}
	uptime := ""
	switch v := body.(type) {
	case map[string]any:
		for _, k := range []string{"uptime", "upTime", "runningTime", "duration"} {
			if str, ok := v[k].(string); ok && strings.TrimSpace(str) != "" {
				uptime = strings.TrimSpace(str)
				break
			}
		}
	case string:
		uptime = strings.TrimSpace(v)
	default:
		uptime = strings.TrimSpace(fmt.Sprint(v))
	}
	if uptime == "" || uptime == "None" || uptime == "<nil>" {
		return "", &APIError{Code: "NO_UPTIME", Message: "desktopUptime 未返回运行时长，桌面可能已关机"}
	}
	s.LastUptime = uptime
	s.LastError = ""
	s.LastErrorCode = ""
	s.LastErrorTokenExpired = false
	return uptime, nil
}

func (s *DesktopSession) RegisterSession() string {
	if s.Ticket == "" || s.MachineID == "" {
		return ""
	}
	body, err := s.HTTP.Post(EpSessionMachineConn, map[string]any{
		"ticket":          s.Ticket,
		"machineId":       s.MachineID,
		"machineName":     s.MachineName,
		"status":          "success",
		"flag":            true,
		"errorCode":       "",
		"errorMsg":        "",
		"clientConnectId": s.SessionID,
		"clientLoginUid":  s.ClientLoginUID,
		"sessionId":       s.SessionID,
	})
	if err != nil {
		return s.ConnectID
	}
	if bm, ok := body.(map[string]any); ok {
		if cid, ok := bm["connectId"].(string); ok && cid != "" {
			s.ServerConnectID = cid
			s.ConnectID = cid
			s.Registered = true
		}
	}
	return s.ConnectID
}

func (s *DesktopSession) RenewSessionStatus(loginStatus string, connectStatus bool) bool {
	if s.InstanceID == "" || s.MachineID == "" {
		return false
	}
	_, err := s.HTTP.Post(EpUpdateSessionStat, map[string]any{
		"loginUid":    s.LoginUID,
		"loginStatus": loginStatus,
		"connectList": []map[string]any{
			{
				"connectId":     s.ConnectID,
				"connectStatus": connectStatus,
				"machineId":     s.MachineID,
				"companyCode":   s.CompanyCode,
			},
		},
	})
	return err == nil
}

func (s *DesktopSession) ReportConnectEvent(eventType string, errorCode any) bool {
	if s.InstanceID == "" || s.MachineID == "" {
		return false
	}
	cp := s.HTTP.CommonParams
	strOf := func(k, def string) string {
		if v, ok := cp[k].(string); ok && v != "" {
			return v
		}
		return def
	}
	clientType := strOf("clientType", "pc_mac")
	_, err := s.HTTP.Post(EpPushConnectEvent, map[string]any{
		"id":              newUUIDv4(),
		"source":          "computer.client",
		"specversion":     "1.0",
		"type":            eventType,
		"datacontenttype": "application/json",
		"time":            time.Now().UnixMilli(),
		"data": map[string]any{
			"machineId":         s.MachineID,
			"sessionId":         s.SessionID,
			"loginId":           s.ClientLoginUID,
			"startTime":         s.StartTimeMS,
			"connectMethod":     "manual",
			"disconnectMethod":  "user",
			"errorCode":         errorCode,
			"errorMsg":          "success",
			"clientType":        clientType,
			"clientVersion":     strOf("clientVersion", ClientVersion),
			"clientIp":          strOf("ipAddress", "127.0.0.1"),
			"clientIpLocation":  "",
			"clientNetworkType": "",
			"deviceId":          strOf("deviceUid", ""),
			"deviceType":        strOf("deviceType", "pc"),
			"deviceSource":      "common",
			"deviceOSType":      clientType,
			"deviceOSVersion":   strOf("operatingVersion", "unknown"),
			"sdkVersion":        s.SDKVersion,
		},
	})
	return err == nil
}

// CheckinOnce runs the full 24h short-lived desktop enter -> hold -> graceful disconnect flow.
func (s *DesktopSession) CheckinOnce(holdSeconds float64) bool {
	ok := false
	if _, err := s.ReportUptime(); err != nil {
		var ae *APIError
		if errors.As(err, &ae) {
			s.LastError = ae.Error()
			s.LastErrorCode = ae.Code
		} else {
			s.LastError = err.Error()
		}
		s.LastErrorTokenExpired = IsTokenExpired(err)
	} else {
		ok = true
	}

	if s.MachineID != "" {
		s.ReportConnectEvent("com.cmss.cem.session.connect.auth", 0)
		s.ReportConnectEvent("com.cmss.cem.session.connect.channel", 0)
		if s.Ticket != "" {
			s.RegisterSession()
		}
		s.ReportConnectEvent("com.cmss.cem.session.connect", 0)
		s.RenewSessionStatus("0", true)

		if holdSeconds < 0 {
			holdSeconds = 1.0
			if v := strings.TrimSpace(os.Getenv("ECLOUD_CHECKIN_HOLD_SEC")); v != "" {
				if f, err := strconv.ParseFloat(v, 64); err == nil {
					holdSeconds = f
				}
			}
		}
		if holdSeconds > 10.0 {
			holdSeconds = 10.0
		}
		if holdSeconds > 0 {
			time.Sleep(time.Duration(holdSeconds * float64(time.Second)))
		}
		s.DisconnectSession()
	}
	return ok
}

func (s *DesktopSession) DisconnectSession() {
	s.ReportConnectEvent("com.cmss.cem.session.disconnect", "0")
	s.RenewSessionStatus("0", false)
}

// ---------- L1 Keepalive Three-State Probe ----------

// KeepaliveOutcome preserves exact 3-state semantics:
//
//	OK == &true  : healthy (at least 1 endpoint succeeded)
//	OK == &false : ALL endpoints failed AND at least one was token-expired (safe to relogin)
//	OK == nil    : ALL endpoints failed with non-token errors (DO NOT relogin!)
type KeepaliveOutcome struct {
	OK       *bool
	Error    string
	TCPOK    *bool
	TCPError string
}

func KeepaliveProbe(httpCli *HTTPClient, tcp *TCPHeartbeat, persistentTCP bool) KeepaliveOutcome {
	success := false
	tokenErr := ""
	lastErr := ""

	recordErr := func(err error) {
		detail := err.Error()
		if IsTokenExpired(err) {
			if tokenErr == "" {
				tokenErr = detail
			}
		} else if lastErr == "" {
			lastErr = detail
		}
	}

	if _, err := httpCli.Post(EpUserGetInfo, nil); err == nil {
		success = true
	} else {
		recordErr(err)
	}

	if _, err := httpCli.Post(EpUserGetDeviceInfo, nil); err == nil {
		success = true
	} else {
		recordErr(err)
	}

	probeEvent := map[string]any{
		"eventSeq":    strconv.FormatInt(time.Now().UnixMilli(), 10),
		"eventCode":   "0",
		"eventName":   "keepalive",
		"eventType":   "1",
		"eventValue":  "1",
		"eventStatus": "0",
		"apiTime":     strconv.FormatInt(time.Now().Unix(), 10),
		"appVersion":  ClientVersion,
	}
	if _, err := httpCli.Post(EpProbeQKKBatchPush, map[string]any{"list": []any{probeEvent}}); err == nil {
		success = true
	} else {
		recordErr(err)
	}

	var tcpOK *bool
	tcpErr := ""
	if tcp != nil {
		var r TCPHeartbeatResult
		if persistentTCP {
			r = tcp.ProbeOnce(false)
		} else {
			r = tcp.PulseOnce()
		}
		v := r.OK
		tcpOK = &v
		tcpErr = r.Error
	}

	if success {
		t := true
		return KeepaliveOutcome{OK: &t, TCPOK: tcpOK, TCPError: tcpErr}
	}
	if tokenErr != "" {
		f := false
		return KeepaliveOutcome{OK: &f, Error: tokenErr, TCPOK: tcpOK, TCPError: tcpErr}
	}
	return KeepaliveOutcome{OK: nil, Error: lastErr, TCPOK: tcpOK, TCPError: tcpErr}
}
