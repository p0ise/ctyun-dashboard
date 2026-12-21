package web

import (
	"bytes"
	"ctyun-dashboard/internal/ctyun"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	ctyundashboard "ctyun-dashboard"
	"ctyun-dashboard/internal/auth"
	"ctyun-dashboard/internal/config"
	"ctyun-dashboard/internal/logstore"
)

func newTestServer(t *testing.T) (*Server, string) {
	t.Helper()
	dir := t.TempDir()
	cfg := config.NewManager(dir)
	t.Setenv("CTYUN_ADMIN_PASSWORD_FILE", filepath.Join(dir, "admin-password"))
	if err := os.WriteFile(filepath.Join(dir, "admin-password"), []byte("local-test-only"), 0600); err != nil {
		t.Fatal(err)
	}
	authMgr, err := auth.NewManager(cfg)
	if err != nil {
		t.Fatal(err)
	}
	logs := logstore.New(filepath.Join(dir, "logs"), 7)
	return NewServer(cfg, authMgr, logs, ctyundashboard.StaticFS), dir
}

func TestHTTPAPIAndPersistence(t *testing.T) {
	srv, dir := newTestServer(t)

	// 1. Static index.html & app.js
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "html") {
		t.Fatalf("GET / failed: %d", rec.Code)
	}
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/static/app.js", nil))
	if rec.Code != http.StatusOK || rec.Body.Len() < 1000 {
		t.Fatalf("GET /static/app.js failed: %d len=%d", rec.Code, rec.Body.Len())
	}

	// 2. Guest /api/auth/me
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/auth/me", nil))
	var meGuest map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &meGuest)
	if meGuest["isLoggedIn"] != false {
		t.Fatalf("expected guest isLoggedIn=false: %+v", meGuest)
	}

	// 3. Login provisioned admin with remember=true
	loginBody, _ := json.Marshal(map[string]any{"username": "admin", "password": "local-test-only", "remember": true})
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/auth/login", bytes.NewReader(loginBody)))
	if rec.Code != http.StatusOK {
		t.Fatalf("login failed: %d %s", rec.Code, rec.Body.String())
	}
	var loginRes map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &loginRes)
	tok, _ := loginRes["token"].(string)
	if tok == "" {
		t.Fatalf("missing token: %+v", loginRes)
	}

	// 4. Authed /api/status, /api/settings, /api/config/export
	for _, ep := range []string{"/api/auth/me", "/api/status", "/api/accounts", "/api/settings", "/api/logs", "/api/config/export"} {
		req := httptest.NewRequest(http.MethodGet, ep, nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		rec = httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s failed: %d %s", ep, rec.Code, rec.Body.String())
		}
	}

	// 5. SSRF guard on /api/notify/test
	ssrfBody, _ := json.Marshal(map[string]any{"channel": "webhook", "webhookUrl": "http://127.0.0.1:8080/hook"})
	req := httptest.NewRequest(http.MethodPost, "/api/notify/test", bytes.NewReader(ssrfBody))
	req.Header.Set("Authorization", "Bearer "+tok)
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 SSRF block, got %d", rec.Code)
	}

	// 6. Verify remember=true session survives server restart
	cfg2 := config.NewManager(dir)
	auth2, err := auth.NewManager(cfg2)
	if err != nil {
		t.Fatal(err)
	}
	if s := auth2.VerifySession(tok); s == nil || s.Username != "admin" {
		t.Fatalf("remember=true session did not persist across restart")
	}

	// 7. Verify AES-256-GCM password encryption at rest
	enc := cfg2.EncryptPassword("SuperSecret!123")
	if !strings.HasPrefix(enc, "ENC:") || cfg2.DecryptPassword(enc) != "SuperSecret!123" {
		t.Fatalf("password encryption roundtrip failed: %q", enc)
	}
}

func TestConfigImportCommitsCompleteLegacyPayload(t *testing.T) {
	srv, dir := newTestServer(t)
	srv.Cfg.Lock()
	srv.Cfg.Data["accounts"] = []any{
		map[string]any{"id": "owned-old", "ownerId": "u_admin", "platform": "ctyun", "user": "old", "password": "old-password", "enabled": false},
		map[string]any{"id": "other-user", "ownerId": "u_other", "platform": "ecloud", "user": "other", "enabled": false},
	}
	srv.Cfg.SaveLocked()
	srv.Cfg.Unlock()

	loginBody, _ := json.Marshal(map[string]any{"username": "admin", "password": "local-test-only"})
	login := httptest.NewRecorder()
	srv.ServeHTTP(login, httptest.NewRequest(http.MethodPost, "/api/auth/login", bytes.NewReader(loginBody)))
	var loginResult map[string]any
	if err := json.Unmarshal(login.Body.Bytes(), &loginResult); err != nil {
		t.Fatal(err)
	}
	token := loginResult["token"].(string)

	payload, _ := json.Marshal(map[string]any{
		"mode": "merge", // The selected restore mode overrides a value embedded in the file.
		"accounts": []any{
			"malformed",
			map[string]any{"accountType": "sub", "name": "移动副号", "user": "yd-user", "password": "secret", "enabled": false, "keepaliveInterval": 900, "features": map[string]any{"mqttKeepAlive": false}, "vms": []any{map[string]any{"userServiceId": int64(9007199254740993), "keepaliveEnabled": false}}},
			map[string]any{"platform": "ecloud", "name": "公众号", "user": "ec-user", "password": "secret", "enabled": false, "ecloudDeviceUid": "uid-1", "desktops": []any{map[string]any{"instanceId": "ec-1"}}},
			map[string]any{"user": "yd-user", "platform": "ydpc", "name": "merged sub"},
			map[string]any{"authMode": "qrcode", "name": "扫码账号", "user": "qr-user", "password": "", "bound": false, "enabled": false},
		},
		"settings": map[string]any{"systemTitle": "Imported title"},
	})
	req := httptest.NewRequest(http.MethodPost, "/api/config/import?mode=overwrite", bytes.NewReader(payload))
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("import failed: %d %s", rec.Code, rec.Body.String())
	}
	accounts := srv.Cfg.Accounts()
	if len(accounts) != 4 {
		t.Fatalf("expected three imported accounts plus other owner's account, got %d", len(accounts))
	}
	byUser := make(map[string]map[string]any)
	for _, account := range accounts {
		byUser[strOf(account["user"])] = account
	}
	if byUser["other"]["id"] != "other-user" {
		t.Fatal("overwrite removed an account owned by another user")
	}
	yd := byUser["yd-user"]
	if yd["name"] != "merged sub" || yd["platform"] != "ydpc" || yd["accountType"] != "sub" || intOf(yd["keepaliveInterval"], 0) != 900 || yd["enabled"] != false {
		t.Fatalf("Ydpc export fields lost: %#v", yd)
	}
	vms := yd["vms"].([]any)
	if vms[0].(map[string]any)["keepaliveEnabled"] != false {
		t.Fatalf("per-device preference lost: %#v", vms[0])
	}
	if vms[0].(map[string]any)["userServiceId"] != int64(9007199254740993) {
		t.Fatal("import rounded the device ID")
	}
	for path, want := range map[string]string{"/api/accounts": `"userServiceId":"9007199254740993"`, "/api/config/export": `"userServiceId": 9007199254740993`} {
		req := httptest.NewRequest("GET", path, nil)
		req.Header.Set("Authorization", "Bearer "+token)
		out := httptest.NewRecorder()
		srv.ServeHTTP(out, req)
		if out.Code != 200 || !strings.Contains(out.Body.String(), want) {
			t.Fatalf("%s lost the exact device ID", path)
		}
	}
	ec := byUser["ec-user"]
	if ec["platform"] != "ecloud" || ec["ecloudDeviceUid"] != "uid-1" || intOf(ec["keepaliveInterval"], 0) != 43200 {
		t.Fatalf("ecloud fields/default lost: %#v", ec)
	}
	qr := byUser["qr-user"]
	if qr["sessionExpired"] != true || qr["bound"] != false {
		t.Fatalf("QR account import metadata lost: %#v", qr)
	}
	settings := srv.Cfg.Settings()
	if settings["systemTitle"] != "Imported title" {
		t.Fatalf("admin settings were not restored: %#v", settings)
	}

	primary, err := os.ReadFile(filepath.Join(dir, "app_config.json"))
	if err != nil {
		t.Fatal(err)
	}
	backup, err := os.ReadFile(filepath.Join(dir, "app_config.json.bak"))
	if err != nil {
		t.Fatal(err)
	}
	var primaryConfig, backupConfig map[string]any
	if json.Unmarshal(primary, &primaryConfig) != nil || json.Unmarshal(backup, &backupConfig) != nil {
		t.Fatal("committed config copy is invalid JSON")
	}
	if !reflect.DeepEqual(primaryConfig, backupConfig) {
		t.Fatal("primary and backup config diverged after import")
	}
}

func TestConfigImportMergePreservesOmittedAccountFields(t *testing.T) {
	srv, _ := newTestServer(t)
	admin := srv.Cfg.Users()[0]
	token := srv.Auth.CreateSession(admin, false)
	srv.Cfg.AddAccount(map[string]any{
		"id": "ydpc-existing", "ownerId": admin["id"], "platform": "ydpc", "user": "mobile-user", "password": "old-password",
		"accountType": "sub", "deviceCode": "device-old", "keepaliveInterval": 1200, "enabled": false,
	})
	payload, _ := json.Marshal(map[string]any{
		"mode":     "merge",
		"accounts": []any{map[string]any{"platform": "ydpc", "user": "mobile-user", "password": "new-password", "deviceCode": "", "accountType": ""}},
	})
	req := httptest.NewRequest(http.MethodPost, "/api/config/import", bytes.NewReader(payload))
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("merge import failed: %d %s", rec.Code, rec.Body.String())
	}
	accounts := srv.Cfg.Accounts()
	if len(accounts) != 1 {
		t.Fatalf("expected one merged account, got %d", len(accounts))
	}
	account := accounts[0]
	if account["accountType"] != "sub" || account["deviceCode"] != "device-old" || intOf(account["keepaliveInterval"], 0) != 1200 || account["password"] != "new-password" {
		t.Fatalf("omitted fields were not preserved during merge: %#v", account)
	}
}

func TestConfigImportWriteFailurePreservesMemoryAndBackup(t *testing.T) {
	srv, dir := newTestServer(t)
	admin := srv.Cfg.Users()[0]
	token := srv.Auth.CreateSession(admin, false)
	srv.Cfg.AddAccount(map[string]any{"id": "existing", "ownerId": admin["id"], "platform": "ctyun", "user": "old-user"})
	srv.Cfg.Save()
	backupPath := filepath.Join(dir, "app_config.json.bak")
	backupBefore, err := os.ReadFile(backupPath)
	if err != nil {
		t.Fatal(err)
	}
	dataBefore, err := json.Marshal(srv.Cfg.Data)
	if err != nil {
		t.Fatal(err)
	}
	blockedPrimary := filepath.Join(dir, "blocked-primary")
	if err := os.Mkdir(blockedPrimary, 0o755); err != nil {
		t.Fatal(err)
	}
	srv.Cfg.ConfigPath = blockedPrimary
	payload, _ := json.Marshal(map[string]any{
		"mode":     "overwrite",
		"accounts": []any{map[string]any{"platform": "ctyun", "user": "new-user", "password": "secret"}},
	})
	req := httptest.NewRequest(http.MethodPost, "/api/config/import", bytes.NewReader(payload))
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("expected failed import, got %d %s", rec.Code, rec.Body.String())
	}
	dataAfter, err := json.Marshal(srv.Cfg.Data)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(dataBefore, dataAfter) {
		t.Fatal("failed import changed in-memory configuration")
	}
	backupAfter, err := os.ReadFile(backupPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(backupBefore, backupAfter) {
		t.Fatal("failed import changed the backup configuration")
	}
}

func TestAccountPanelCompatibility(t *testing.T) {
	srv, _ := newTestServer(t)
	token := srv.Auth.CreateSession(srv.Cfg.Users()[0], false)
	admin := srv.Auth.VerifySession(token)
	acc := map[string]any{"user": "13800000000", "id": "one", "ownerId": admin.UserID, "platform": "ctyun", "enabled": false, "features": map[string]any{"autoSign": false}, "password": "fixture"}
	srv.Cfg.AddAccount(acc)
	srv.Cfg.AddAccount(map[string]any{"user": "mobile", "id": "yd", "platform": "ydpc", "ownerId": admin.UserID, "enabled": false, "vms": []any{map[string]any{"userServiceId": "101"}}})
	srv.Cfg.AddAccount(map[string]any{"user": "public", "id": "ec", "platform": "ecloud", "ownerId": admin.UserID, "enabled": false, "desktops": []any{map[string]any{"instanceId": "instance"}}})
	request := func(method, path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		return rec
	}
	cli := srv.GetCtyunClient(acc)
	cli.Metrics.OfficialTasks = []ctyun.OfficialTask{{Name: "登录AI云电脑", Total: 1, Current: 1, Points: 100}, {Name: "使用1小时", Total: 3600, Current: 100, Points: 100}}
	status := request("GET", "/api/status", "")
	var data struct {
		TotalEarnedPoints int
		PointsDetails     []struct {
			Tasks []struct {
				Points    int
				Completed bool
				Progress  string
			}
		}
	}
	if err := json.Unmarshal(status.Body.Bytes(), &data); err != nil || data.TotalEarnedPoints != 100 || len(data.PointsDetails) != 1 || len(data.PointsDetails[0].Tasks) != 2 {
		t.Fatalf("bad points detail %s", status.Body.String())
	}
	tasks := data.PointsDetails[0].Tasks
	if !tasks[0].Completed || tasks[1].Completed || tasks[1].Points != 0 || tasks[1].Progress != "100/3600" {
		t.Fatalf("incorrect progress %+v", tasks)
	}
	var wg sync.WaitGroup
	for _, method := range []string{"GET", "PUT"} {
		wg.Go(func() {
			for i := 0; i < 15; i++ {
				path := "/api/accounts"
				if method == "PUT" {
					path += "/one"
				}
				r := request(method, path, "{\"name\":\"test\",\"features\":{\"aiChat\":false}}")
				if r.Code != 200 {
					t.Errorf("%s: %d", method, r.Code)
					return
				}
				if method == "GET" && (!strings.Contains(r.Body.String(), "\"hasPassword\":true") || strings.Contains(r.Body.String(), "fixture")) {
					t.Error("missing password indicator or password in list")
					return
				}
			}
		})
	}
	wg.Wait()
	if acc["features"].(map[string]any)["autoSign"] != false {
		t.Fatal("partial updates lost task preference")
	}
	for _, path := range []string{"/api/accounts/yd/power/unknown", "/api/accounts/ec/power/unknown", "/api/accounts/one/order", "/api/accounts/one/vm-feature"} {
		method := "POST"
		if strings.HasSuffix(path, "vm-feature") {
			method = "PUT"
		}
		if result := request(method, path, "{}"); result.Code != 400 {
			t.Fatalf("%s: %d", path, result.Code)
		}
	}
	srv.pendingEcloud["expired"] = &pendingEcloudLogin{OwnerID: admin.UserID, CreatedAt: time.Now().Add(-16 * time.Minute)}
	if srv.takePending("expired", admin) != nil || len(srv.pendingEcloud) != 0 {
		t.Fatal("expired draft still available")
	}
	srv.finishQRCodeLogin(httptest.NewRecorder(), admin, "", "new name", "13800000000", "new-device", map[string]any{"mobilephone": "13800000000"})
	if len(srv.Cfg.Accounts()) != 3 || acc["deviceCode"] != "new-device" || srv.GetCtyunClient(acc).WorkerRunning() {
		t.Fatal("QR reauthorization must update the existing disabled account")
	}
}

func TestRestartKeepAliveRequiresAdministrator(t *testing.T) {
	srv, _ := newTestServer(t)
	admin := srv.Auth.CreateSession(srv.Cfg.Users()[0], false)
	user := map[string]any{"id": "member", "username": "member", "role": "user"}
	srv.Cfg.Lock()
	srv.Cfg.Data["users"] = append(srv.Cfg.Data["users"].([]any), user)
	srv.Cfg.Unlock()
	member := srv.Auth.CreateSession(user, false)
	for _, tc := range []struct {
		token string
		want  int
	}{{"", 403}, {member, 403}, {admin, 200}} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/api/keeper/restart", nil)
		if tc.token != "" {
			req.Header.Set("Authorization", "Bearer "+tc.token)
		}
		srv.ServeHTTP(rec, req)
		if rec.Code != tc.want {
			t.Fatalf("restart status %d want %d", rec.Code, tc.want)
		}
	}
}

func TestDesktopProxyRequiresTrustedHTTPS(t *testing.T) {
	for target, want := range map[string]bool{"https://pc.ctyun.cn/": true, "http://pc.ctyun.cn/": false, "https://example.invalid/": false} {
		req := httptest.NewRequest("GET", target, nil)
		if trustedDesktopURL(req.URL) != want || (proxyHTTPClient.CheckRedirect(req, nil) == nil) != want {
			t.Fatalf("unexpected target policy for %s", target)
		}
	}
}

func TestCapabilitiesVisibility(t *testing.T) {
	srv, dir := newTestServer(t)
	t.Setenv("CTYUN_DATA_DIR", dir)
	t.Setenv("CTYUN_PLATFORM_DIR", dir)
	admin := srv.Auth.CreateSession(srv.Cfg.Users()[0], false)
	user := map[string]any{"id": "member", "username": "member", "role": "user"}
	srv.Cfg.Lock()
	srv.Cfg.Data["users"] = append(srv.Cfg.Data["users"].([]any), user)
	srv.Cfg.Data["accounts"] = []any{
		map[string]any{"id": "private-account", "ownerId": "u_admin", "platform": "ctyun", "desktops": []any{map[string]any{"desktopId": "private-device"}}},
		map[string]any{"id": "member-account", "ownerId": "member", "platform": "ydpc", "password": "secret-marker", "vms": []any{map[string]any{"userServiceId": "example-vm", "vendor": "SCG"}}},
	}
	srv.Cfg.Unlock()
	member := srv.Auth.CreateSession(user, false)
	for _, token := range []string{"", member, admin} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest("GET", "/api/capabilities", nil)
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		srv.ServeHTTP(rec, req)
		if token == "" {
			if rec.Code != 401 {
				t.Fatal("guest access", rec.Code)
			}
			continue
		}
		body := rec.Body.String()
		if rec.Code != 200 || !strings.Contains(body, "example-vm") || strings.Contains(body, "secret-marker") || strings.Contains(body, dir) {
			t.Fatal("invalid response")
		}
		for _, marker := range []string{"private-account", "private-device", "ydpc-soho.json", "inputs", "INSTALLINFO"} {
			if strings.Contains(body, marker) != (token == admin) {
				t.Errorf("unexpected visibility: %s", marker)
			}
		}
	}
}
