package ecloud

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"
)

const (
	LoginStatusSuccess         = "success"
	LoginStatusNeedDeviceTrust = "need_device_trust"
	LoginStatusNeedTwoFactor   = "need_two_factor"
	LoginStatusNeedEnhancedSMS = "need_enhanced_sms"
	LoginStatusNeed4A          = "need_4a"
	LoginStatusFailed          = "failed"
	LoginStatusLocked          = "locked"
)

func IsInteractiveBranch(status string) bool {
	switch status {
	case LoginStatusNeedDeviceTrust, LoginStatusNeedTwoFactor, LoginStatusNeedEnhancedSMS, LoginStatusNeed4A:
		return true
	default:
		return false
	}
}

// NormalizeSMSCode trims whitespace and converts fullwidth digits ０-９ to ASCII 0-9.
func NormalizeSMSCode(code string) string {
	var sb strings.Builder
	for _, r := range strings.TrimSpace(code) {
		if unicode.IsSpace(r) {
			continue
		}
		if r >= '０' && r <= '９' {
			r = '0' + (r - '０')
		}
		sb.WriteRune(r)
	}
	return sb.String()
}

type LoginOutcome struct {
	Status       string         `json:"status"`
	AccessTicket string         `json:"accessTicket,omitempty"`
	AccessToken  string         `json:"accessToken,omitempty"`
	Mobile       string         `json:"mobile,omitempty"`
	LoginCode    any            `json:"loginCode,omitempty"`
	UserID       string         `json:"userId,omitempty"`
	LoginType    any            `json:"loginType,omitempty"`
	ErrorCode    string         `json:"errorCode,omitempty"`
	Error        string         `json:"error,omitempty"`
	Raw          map[string]any `json:"raw,omitempty"`
}

func extractError(resp map[string]any) string {
	if resp == nil {
		return ""
	}
	for _, k := range []string{"errorMessage", "message", "msg", "resultMsg", "resultMessage", "returnMessage", "desc", "description"} {
		if v, ok := resp[k]; ok && v != nil {
			s := strings.TrimSpace(fmt.Sprint(v))
			if s != "" && s != "<nil>" {
				return s
			}
		}
	}
	if b, ok := resp["body"].(map[string]any); ok {
		if nested := extractError(b); nested != "" && nested != "{}" {
			return nested
		}
	}
	raw, _ := json.Marshal(resp)
	s := string(raw)
	if len(s) > 500 {
		s = s[:500]
	}
	return s
}

func classifyErrorMap(resp map[string]any, fallbackCode, fallbackMsg string) LoginOutcome {
	code := fallbackCode
	if c, ok := resp["errorCode"]; ok && c != nil && fmt.Sprint(c) != "" {
		code = fmt.Sprint(c)
	}
	var body map[string]any
	switch bv := resp["body"].(type) {
	case map[string]any:
		body = bv
	case string:
		_ = json.Unmarshal([]byte(bv), &body)
	}
	mobile := ""
	var loginCode any
	if body != nil {
		if m, ok := body["mobile"].(string); ok {
			mobile = m
		}
		loginCode = body["code"]
	}
	out := LoginOutcome{
		Mobile:    mobile,
		LoginCode: loginCode,
		ErrorCode: code,
		Error:     fallbackMsg,
		Raw:       resp,
	}
	if out.Error == "" {
		out.Error = extractError(resp)
	}
	switch code {
	case ErrCodeUntrustedDevice:
		out.Status = LoginStatusNeedDeviceTrust
	case ErrCodeTwoFactorAuth:
		out.Status = LoginStatusNeedTwoFactor
	case ErrCodeEnhancedStrategy:
		out.Status = LoginStatusNeedEnhancedSMS
	default:
		if uid, ok := resp["userId"]; ok && uid != nil && fmt.Sprint(uid) != "" {
			out.Status = LoginStatusNeed4A
			out.UserID = fmt.Sprint(uid)
			out.LoginType = resp["loginType"]
		} else {
			out.Status = LoginStatusFailed
		}
	}
	return out
}

func exchangeTicket(httpCli *HTTPClient, ticket string) (string, error) {
	body, err := httpCli.Post(EpLoginGetToken, map[string]any{"accessTicket": ticket})
	if err != nil {
		return "", err
	}
	if bm, ok := body.(map[string]any); ok {
		if tok, _ := bm["accessToken"].(string); tok != "" {
			return tok, nil
		}
	}
	return "", errors.New("换票响应缺少 accessToken")
}

// LoginWithPassword executes /login/verify and exchanges accessTicket for accessToken.
func LoginWithPassword(httpCli *HTTPClient, username, password string) LoginOutcome {
	body, err := httpCli.Post(EpLoginCheckUserPassword, map[string]any{
		"username":            username,
		"password":            password,
		"timestamp":           time.Now().UnixMilli(),
		"clientNeedTwoFactor": true,
	})
	if err != nil {
		var ae *APIError
		if errors.As(err, &ae) {
			return classifyErrorMap(ae.Resp, ae.Code, ae.Message)
		}
		return LoginOutcome{Status: LoginStatusFailed, Error: err.Error()}
	}
	bm, _ := body.(map[string]any)
	if ticket, _ := bm["accessTicket"].(string); ticket != "" {
		tok, exErr := exchangeTicket(httpCli, ticket)
		if exErr != nil {
			return LoginOutcome{Status: LoginStatusFailed, Error: exErr.Error()}
		}
		return LoginOutcome{
			Status:       LoginStatusSuccess,
			AccessTicket: ticket,
			AccessToken:  tok,
			Raw:          bm,
		}
	}
	if bm != nil && bm["errorCode"] != nil {
		return classifyErrorMap(bm, "", "")
	}
	return LoginOutcome{
		Status: LoginStatusFailed,
		Error:  "登录响应缺少 accessTicket/accessToken",
		Raw:    bm,
	}
}

func SendSMS(httpCli *HTTPClient, mobile, codeType string) (any, error) {
	if codeType == "" {
		codeType = "login"
	}
	return httpCli.Post(EpLoginSendSMS, map[string]any{
		"mobile":   mobile,
		"codeType": codeType,
	})
}

func SendTwoFactorSMS(httpCli *HTTPClient, mobile, username string) (any, error) {
	return httpCli.Post(EpLoginAuthTwoFactorGet, map[string]any{
		"mobile":   mobile,
		"userName": username,
	})
}

func finishAfterTicket(httpCli *HTTPClient, ticket string, isTemporary bool) LoginOutcome {
	isTempVal := 0
	if isTemporary {
		isTempVal = 1
	}
	if _, err := httpCli.Post(EpLoginTemporaryDevice, map[string]any{
		"accessTicket": ticket,
		"isTemporary":  isTempVal,
	}); err != nil {
		return LoginOutcome{Status: LoginStatusFailed, Error: err.Error()}
	}
	tok, err := exchangeTicket(httpCli, ticket)
	if err != nil {
		return LoginOutcome{Status: LoginStatusFailed, Error: err.Error()}
	}
	return LoginOutcome{
		Status:       LoginStatusSuccess,
		AccessTicket: ticket,
		AccessToken:  tok,
	}
}

func CompleteDeviceTrust(httpCli *HTTPClient, mobile, verificationCode, loginUsername string, isTemporary bool, code any) LoginOutcome {
	payload := map[string]any{
		"mobile":                         mobile,
		"verificationCode":               NormalizeSMSCode(verificationCode),
		"isNeedTemporaryDeviceSelection": true,
		"code":                           code,
	}
	if loginUsername != "" {
		payload["loginUserName"] = loginUsername
	}
	body, err := httpCli.Post(EpLoginTrustDevice, payload)
	if err != nil {
		return LoginOutcome{Status: LoginStatusFailed, Error: err.Error()}
	}
	bm, _ := body.(map[string]any)
	if ticket, _ := bm["accessTicket"].(string); ticket != "" {
		return finishAfterTicket(httpCli, ticket, isTemporary)
	}
	if uid, ok := bm["userId"]; ok && uid != nil && fmt.Sprint(uid) != "" {
		return LoginOutcome{Status: LoginStatusNeed4A, UserID: fmt.Sprint(uid), LoginType: bm["loginType"], Raw: bm}
	}
	msg := extractError(bm)
	if msg == "" {
		msg = "信任设备后未返回 accessTicket"
	}
	return LoginOutcome{Status: LoginStatusFailed, Error: msg, Raw: bm}
}

func CompleteTwoFactor(httpCli *HTTPClient, mobile, username, password, verificationCode string, code any) LoginOutcome {
	payload := map[string]any{
		"mobile":           mobile,
		"userName":         username,
		"verificationCode": NormalizeSMSCode(verificationCode),
		"password":         password,
	}
	if code != nil && fmt.Sprint(code) != "" {
		payload["code"] = code
	}
	body, err := httpCli.Post(EpLoginAuthTwoFactor, payload)
	if err != nil {
		return LoginOutcome{Status: LoginStatusFailed, Error: err.Error()}
	}
	bm, _ := body.(map[string]any)
	if ticket, _ := bm["accessTicket"].(string); ticket != "" {
		tok, exErr := exchangeTicket(httpCli, ticket)
		if exErr != nil {
			return LoginOutcome{Status: LoginStatusFailed, Error: exErr.Error()}
		}
		return LoginOutcome{Status: LoginStatusSuccess, AccessTicket: ticket, AccessToken: tok}
	}
	if uid, ok := bm["userId"]; ok && uid != nil && fmt.Sprint(uid) != "" {
		return LoginOutcome{Status: LoginStatusNeed4A, UserID: fmt.Sprint(uid), LoginType: bm["loginType"], Raw: bm}
	}
	return LoginOutcome{Status: LoginStatusFailed, Error: extractError(bm), Raw: bm}
}

func CompleteEnhancedSMS(httpCli *HTTPClient, mobile, username, verificationCode string, code any) LoginOutcome {
	payload := map[string]any{
		"mobile":           mobile,
		"verificationCode": NormalizeSMSCode(verificationCode),
		"userName":         username,
	}
	if code != nil && fmt.Sprint(code) != "" {
		payload["code"] = code
	}
	body, err := httpCli.Post(EpLoginEnhanceSMS, payload)
	if err != nil {
		return LoginOutcome{Status: LoginStatusFailed, Error: err.Error()}
	}
	bm, _ := body.(map[string]any)
	if ticket, _ := bm["accessTicket"].(string); ticket != "" {
		tok, exErr := exchangeTicket(httpCli, ticket)
		if exErr != nil {
			return LoginOutcome{Status: LoginStatusFailed, Error: exErr.Error()}
		}
		return LoginOutcome{Status: LoginStatusSuccess, AccessTicket: ticket, AccessToken: tok}
	}
	return LoginOutcome{Status: LoginStatusFailed, Error: extractError(bm), Raw: bm}
}

// DeviceRecordResult matches /login/recordDeviceInfo response.
type DeviceRecordResult struct {
	ClientLoginUID string
	LoginUID       string
	IntervalTime   int
}

func RecordDeviceInfo(httpCli *HTTPClient, clientLoginUID string) (*DeviceRecordResult, error) {
	cid := strings.TrimSpace(clientLoginUID)
	if cid == "" {
		cid = newUUIDv4()
	}
	body, err := httpCli.Post(EpLoginRecordDeviceInfo, map[string]any{
		"clientLoginUid": cid,
	})
	if err != nil {
		return nil, err
	}
	bm, _ := body.(map[string]any)
	serverUID := ""
	if bm != nil {
		if s, ok := bm["loginUid"].(string); ok {
			serverUID = strings.TrimSpace(s)
		}
	}
	if serverUID == "" {
		serverUID = cid
	}
	interval := 300
	if bm != nil {
		switch v := bm["intervalTime"].(type) {
		case float64:
			if int(v) > 0 {
				interval = int(v)
			}
		case int:
			if v > 0 {
				interval = v
			}
		}
	}
	return &DeviceRecordResult{
		ClientLoginUID: cid,
		LoginUID:       serverUID,
		IntervalTime:   interval,
	}, nil
}

func Logout(httpCli *HTTPClient) {
	_, _ = httpCli.Post(EpLogout, nil)
	httpCli.ClearToken()
}
