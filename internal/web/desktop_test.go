package web

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestCtyunDesktopSession(t *testing.T) {
	srv, _ := newTestServer(t)
	owner := srv.Cfg.Users()[0]
	other := map[string]any{"id": "member", "username": "member", "role": "user"}
	srv.Cfg.Data["users"] = append(srv.Cfg.Data["users"].([]any), other)
	token := srv.Auth.CreateSession(owner, false)
	outsider := srv.Auth.CreateSession(other, false)
	acc := map[string]any{"id": "demo", "ownerId": owner["id"], "platform": "ctyun", "enabled": false}
	srv.Cfg.AddAccount(acc)
	cli := srv.GetCtyunClient(acc)
	cli.LoginInfo = map[string]any{"userEid": "example"}
	srv.pcHTMLCache = "<html><head></head><body>Mock desktop</body></html>"
	srv.pcHTMLCacheAt = time.Now()
	request := func(method, path, bearer string, want int) string {
		t.Helper()
		r := httptest.NewRequest(method, path, nil)
		if bearer != "" {
			r.Header.Set("Authorization", "Bearer "+bearer)
		}
		w := httptest.NewRecorder()
		srv.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("%s %s: status %d, want %d", method, r.URL.Path, w.Code, want)
		}
		if strings.Contains(w.Body.String(), token) {
			t.Fatal("console session exposed in desktop response")
		}
		if want == 200 && method == "GET" && (w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Referrer-Policy") != "no-referrer") {
			t.Fatal("sensitive response must not be cached or send a referrer")
		}
		return w.Body.String()
	}
	const launch = "/api/accounts/demo/web-launch?desktopId=d%26x"
	const view = "/desktop-view?accId=demo&desktopId=d%26x"
	const active = "/api/accounts/demo/web-active"
	const closePath = "/api/accounts/demo/web-close"
	for _, ep := range []struct{ method, path string }{{"GET", launch}, {"GET", view}, {"POST", active}, {"POST", closePath}} {
		sep := "?"
		if strings.Contains(ep.path, "?") {
			sep = "&"
		}
		request(ep.method, ep.path+sep+"token="+token, "", http.StatusUnauthorized)
		request(ep.method, ep.path+sep+"token=stale", token, http.StatusUnauthorized)
		request(ep.method, ep.path, outsider, http.StatusForbidden)
	}
	if cli.WebUserActive() {
		t.Fatal("unauthorized request suspended keepalive")
	}
	var links struct {
		DirectViewURL string
		DesktopURL    string
	}
	if err := json.Unmarshal([]byte(request("GET", launch, token, 200)), &links); err != nil || links.DirectViewURL != view || links.DesktopURL != view {
		t.Fatal("launch must return encoded, credential-free URLs")
	}
	html := request("GET", view, token, 200)
	if !strings.Contains(html, "Mock desktop") || !strings.Contains(html, "authData") || !cli.WebUserActive() {
		t.Fatal("desktop did not start")
	}
	request("POST", active, token, 200)
	if !cli.WebUserActive() || cli.WebUserActiveUntil > time.Now().Add(16*time.Second).UnixMilli() {
		t.Fatal("heartbeat did not renew the short lease")
	}
	request("POST", closePath, token, 200)
	if cli.WebUserActive() {
		t.Fatal("close did not release keepalive")
	}
	srv.Auth.DestroySession(token)
	request("GET", view, token, 401)
	request("POST", active, token, 401)
	if cli.WebUserActive() {
		t.Fatal("revoked session renewed the desktop lease")
	}
}

type desktopTestTransport func(*http.Request) (*http.Response, error)

func (f desktopTestTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestDesktopProxySeparatesBrowserAndPlatform(t *testing.T) {
	srv, _ := newTestServer(t)
	previous := proxyHTTPClient.Transport
	t.Cleanup(func() { proxyHTTPClient.Transport = previous })
	proxyHTTPClient.Transport = desktopTestTransport(func(r *http.Request) (*http.Response, error) {
		if r.Header.Get("Cookie") != "" || r.Header.Get("Proxy-Authorization") != "" {
			t.Fatal("browser credentials reached platform")
		}
		if r.URL.Host == "test.ctyun.cn" && r.Header.Get("Authorization") != "Bearer platform" {
			t.Fatal("platform authorization lost")
		}
		h := http.Header{}
		h.Set("Content-Type", "text/html")
		h.Set("Set-Cookie", "token=untrusted")
		h.Set("Clear-Site-Data", `"storage"`)
		h.Set("Content-Security-Policy", "default-src *")
		return &http.Response{StatusCode: 200, Header: h, Body: io.NopCloser(strings.NewReader("<html></html>"))}, nil
	})
	for _, target := range []string{"/api/ctyun-proxy?target=https://test.ctyun.cn/", "/ctyun-static/entry.html", "/ctyun-static/entry.html"} {
		r := httptest.NewRequest(http.MethodGet, target, nil)
		r.Header.Set("Cookie", "token=console")
		r.Header.Set("Proxy-Authorization", "Basic local")
		r.Header.Set("Authorization", "Bearer platform")
		w := httptest.NewRecorder()
		srv.ServeHTTP(w, r)
		if w.Code != http.StatusOK || w.Header().Get("Content-Security-Policy") != "sandbox" ||
			w.Header().Get("Set-Cookie") != "" || w.Header().Get("Clear-Site-Data") != "" {
			t.Fatalf("unsafe proxy response for %s: %d %v", target, w.Code, w.Header())
		}
	}
}

func TestDesktopProxyPreflight(t *testing.T) {
	srv, _ := newTestServer(t)
	for _, tc := range []struct {
		path, origin string
		allowed      bool
	}{
		{"/api/ctyun-proxy", "null", true},
		{"/api/ctyun-proxy", "https://example.invalid", false},
		{"/api/accounts", "null", false},
	} {
		r := httptest.NewRequest(http.MethodOptions, tc.path, nil)
		r.Header.Set("Origin", tc.origin)
		r.Header.Set("Access-Control-Request-Method", "POST")
		r.Header.Set("Access-Control-Request-Headers", "ctg-devicecode,ctg-signaturestr")
		w := httptest.NewRecorder()
		srv.ServeHTTP(w, r)
		headers := strings.ToLower(w.Header().Get("Access-Control-Allow-Headers"))
		if w.Code != http.StatusNoContent || strings.Contains(headers, "*") ||
			strings.Contains(headers, "ctg-devicecode") != tc.allowed || strings.Contains(headers, "ctg-signaturestr") != tc.allowed {
			t.Fatalf("unexpected preflight for %s from %s: %d %s", tc.path, tc.origin, w.Code, headers)
		}
	}
}
