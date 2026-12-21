package web

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"strings"
	"time"
)

const maxProxyStaticCacheBytes = 20 << 20 // 20 MiB

func trustedDesktopURL(u *url.URL) bool {
	return u.Scheme == "https" && u.User == nil && strings.HasSuffix(strings.ToLower(u.Hostname()), ".ctyun.cn")
}

var proxyHTTPClient = &http.Client{
	CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) >= 10 || !trustedDesktopURL(req.URL) {
			return fmt.Errorf("desktop proxy rejected redirect")
		}
		return nil
	},
	Transport: &http.Transport{
		MaxIdleConns:    32,
		IdleConnTimeout: 60 * time.Second,
	},
	Timeout: 30 * time.Second,
}

// Proxied files may also be opened directly. They must never become
// executable documents with the console's origin, even on a cache hit.
func protectDesktopContent(w http.ResponseWriter) {
	w.Header().Set("Content-Security-Policy", "sandbox")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
}

func (s *Server) proxyCachedAsset(w http.ResponseWriter, targetURL string) {
	protectDesktopContent(w)
	s.proxyMu.Lock()
	if hit, ok := s.staticCache[targetURL]; ok {
		s.proxyMu.Unlock()
		w.Header().Set("Content-Type", hit.ContentType)
		w.Header().Set("Cache-Control", "public, max-age=86400")
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(hit.Data)
		return
	}
	s.proxyMu.Unlock()

	req, err := http.NewRequest(http.MethodGet, targetURL, nil)
	if err != nil {
		http.Error(w, "bad proxy url", http.StatusBadRequest)
		return
	}
	req.Header.Set("Referer", "https://pc.ctyun.cn/")
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/137.0.0.0")
	resp, err := proxyHTTPClient.Do(req)
	if err != nil {
		http.Error(w, "upstream error", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	ct := resp.Header.Get("Content-Type")
	if ct == "" {
		ct = "application/octet-stream"
	}

	if resp.StatusCode == http.StatusOK && len(data) > 0 && len(data) < 5<<20 {
		s.proxyMu.Lock()
		if s.staticBytes+len(data) > maxProxyStaticCacheBytes {
			s.staticCache = make(map[string]cachedAsset)
			s.staticBytes = 0
		}
		s.staticCache[targetURL] = cachedAsset{Data: data, ContentType: ct}
		s.staticBytes += len(data)
		s.proxyMu.Unlock()
	}

	w.Header().Set("Content-Type", ct)
	w.Header().Set("Cache-Control", "public, max-age=86400")
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.WriteHeader(resp.StatusCode)
	_, _ = w.Write(data)
}

func (s *Server) handleProxyWorker(w http.ResponseWriter, r *http.Request) {
	fname := path.Base(r.URL.Path)
	s.proxyCachedAsset(w, "https://pc.ctyun.cn/workers/"+fname)
}

func (s *Server) handleProxyWasm(w http.ResponseWriter, r *http.Request) {
	fname := path.Base(r.URL.Path)
	s.proxyCachedAsset(w, "https://pc.ctyun.cn/static/common/"+fname)
}

func (s *Server) handleProxyCtyunStatic(w http.ResponseWriter, r *http.Request) {
	rel := strings.TrimPrefix(r.URL.Path, "/ctyun-static/")
	s.proxyCachedAsset(w, "https://pc.ctyun.cn/"+rel)
}

func (s *Server) handleCtyunProxy(w http.ResponseWriter, r *http.Request) {
	target := strings.TrimSpace(r.URL.Query().Get("target"))
	if target == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "missing target"})
		return
	}
	u, err := url.Parse(target)
	if err != nil || !trustedDesktopURL(u) {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "forbidden target host"})
		return
	}

	bodyBytes, _ := io.ReadAll(io.LimitReader(r.Body, 8<<20))
	upReq, err := http.NewRequest(r.Method, target, strings.NewReader(string(bodyBytes)))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "桌面代理请求失败，请确认目标地址和服务器证书"})
		return
	}
	for k, vals := range r.Header {
		lk := strings.ToLower(k)
		switch lk {
		case "host", "cookie", "proxy-authorization", "origin", "referer", "accept-encoding":
			continue
		}
		for _, v := range vals {
			upReq.Header.Add(k, v)
		}
	}
	upReq.Host = u.Host
	upReq.Header.Set("Origin", "https://pc.ctyun.cn")
	upReq.Header.Set("Referer", "https://pc.ctyun.cn/")

	resp, err := proxyHTTPClient.Do(upReq)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{"error": "桌面代理请求失败，请确认目标地址和服务器证书"})
		return
	}
	defer resp.Body.Close()

	for k, vals := range resp.Header {
		lk := strings.ToLower(k)
		switch lk {
		case "set-cookie", "clear-site-data", "service-worker-allowed", "access-control-allow-origin", "access-control-allow-credentials", "content-length":
			continue
		}
		for _, v := range vals {
			w.Header().Add(k, v)
		}
	}
	protectDesktopContent(w)
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("Access-Control-Allow-Headers", "*")
	w.Header().Set("Access-Control-Allow-Methods", "*")
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}

func (s *Server) handleDesktopView(w http.ResponseWriter, r *http.Request) {
	sess := s.desktopSession(w, r)
	if sess == nil {
		http.Error(w, "请先登录控制台", http.StatusUnauthorized)
		return
	}
	accID := r.URL.Query().Get("accId")
	acc := s.Cfg.FindLiveAccount(accID)
	if !s.canManageAccount(sess, acc) || s.accountPlatform(acc) != "ctyun" {
		http.Error(w, "无权访问该云电脑", http.StatusForbidden)
		return
	}
	cli := s.GetCtyunClient(acc)
	if cli.LoginSnapshot() == nil {
		http.Error(w, "该账号尚未登录，请先完成登录", http.StatusBadRequest)
		return
	}

	s.proxyMu.Lock()
	html := s.pcHTMLCache
	fresh := time.Since(s.pcHTMLCacheAt) < time.Hour && html != ""
	s.proxyMu.Unlock()
	if !fresh {
		req, _ := http.NewRequest(http.MethodGet, "https://pc.ctyun.cn/", nil)
		req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/137.0.0.0")
		resp, err := proxyHTTPClient.Do(req)
		if err != nil {
			http.Error(w, "拉取天翼云桌面入口失败", http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()
		raw, err := io.ReadAll(io.LimitReader(resp.Body, (4<<20)+1))
		if resp.StatusCode != http.StatusOK || err != nil || len(raw) > 4<<20 || !strings.Contains(string(raw), "<head>") {
			http.Error(w, "天翼云桌面入口无效", http.StatusBadGateway)
			return
		}
		html = string(raw)
		s.proxyMu.Lock()
		s.pcHTMLCache = html
		s.pcHTMLCacheAt = time.Now()
		s.proxyMu.Unlock()
	}

	// Loading the upstream page can take up to 30 seconds. Recheck the
	// session and account after that wait, before disclosing platform data.
	sess = s.desktopSession(w, r)
	if sess == nil {
		http.Error(w, "登录已失效", http.StatusUnauthorized)
		return
	}
	s.Cfg.Lock()
	acc = s.accountForUpdateLocked(accID, sess)
	if acc == nil || platformOf(acc) != "ctyun" {
		s.Cfg.Unlock()
		http.Error(w, "无权访问该云电脑", http.StatusForbidden)
		return
	}
	cli = s.ctyunClientLocked(acc)
	deskID := r.URL.Query().Get("desktopId")
	if deskID == "" {
		deskID = cli.Metrics.DesktopID
	}
	dcJSON, _ := json.Marshal(strOf(acc["deviceCode"]))
	s.Cfg.Unlock()
	login := cli.LoginSnapshot()
	if login == nil {
		http.Error(w, "该账号尚未登录，请先完成登录", http.StatusBadRequest)
		return
	}
	authJSON, err := json.Marshal(login)
	if err != nil {
		http.Error(w, "桌面登录信息无效", http.StatusInternalServerError)
		return
	}
	b64Desk := base64.StdEncoding.EncodeToString([]byte(deskID))
	expAt := time.Now().Add(72 * time.Hour).UnixMilli()

	inject := fmt.Sprintf(`<script>
(function(){
  // The sandbox has an opaque origin and no native Web Storage. Expose
  // only per-frame desktop values, discarded with the frame.
  function storage() {
    return Object.create({
      getItem(k) { return Object.hasOwn(this, k) ? this[k] : null; },
      setItem(k, v) { this[k] = String(v); },
      removeItem(k) { delete this[k]; },
      clear() { for (const k of Object.keys(this)) delete this[k]; },
      key(i) { return Object.keys(this)[i] ?? null; },
      get length() { return Object.keys(this).length; }
    });
  }
  Object.defineProperties(window, {
    localStorage: {value: storage()},
    sessionStorage: {value: storage()}
  });
  var authData = %s;
  var dc = %s;
  localStorage.setItem('web_device_code', dc);
  localStorage.setItem('authExpiredAt', String(%d));
  localStorage.setItem('authData', JSON.stringify(authData));
  sessionStorage.setItem('authData', JSON.stringify(authData));
  if (authData && authData.userEid) localStorage.setItem('judgeUserEId', authData.userEid);
  localStorage.setItem('loginAt', String(Date.now()));
  var origFetch = window.fetch;
  function rewrite(u){
    if (typeof u === 'string' && (u.indexOf('.ctyun.cn:8810')>=0 || u.indexOf('.ctyun.cn:8816')>=0 || u.indexOf('-deskmgr.ctyun.cn')>=0)) {
      return '/api/ctyun-proxy?target=' + encodeURIComponent(u);
    }
    return u;
  }
  window.fetch = function(input, init){
    if (typeof input === 'string') input = rewrite(input);
    return origFetch.call(this, input, init);
  };
  var origOpen = XMLHttpRequest.prototype.open;
  XMLHttpRequest.prototype.open = function(m, u){
    arguments[1] = rewrite(u);
    return origOpen.apply(this, arguments);
  };
  var OrigWorker = window.Worker;
  window.Worker = function(u, o){
    if (typeof u !== 'string' || u.indexOf('bbenc.worker.js') < 0) return new OrigWorker(u, o);
    // A sandboxed page can start a local Blob worker, but cannot directly
    // start a worker from the console origin. Preserve relative decoder URLs.
    var entry = new URL('/workers/bbenc.worker.js', document.baseURI).href;
    function startWorker(entry) {
      var load = self.importScripts.bind(self);
      var get = self.fetch.bind(self);
      self.importScripts = function(...paths){ load(...paths.map(p => new URL(p, entry).href)); };
      self.fetch = function(input, init){ return get(typeof input === 'string' ? new URL(input, entry) : input, init); };
      load(entry);
    }
    var code = '(' + startWorker.toString() + ')(' + JSON.stringify(entry) + ')';
    var blob = URL.createObjectURL(new Blob([code], {type: 'text/javascript'}));
    try { return new OrigWorker(blob, o); } finally { URL.revokeObjectURL(blob); }
  };
  var desktop = %q;
  if (desktop) location.hash = '#/desktop?id=' + encodeURIComponent(desktop);
})();
</script>`, string(authJSON), string(dcJSON), expAt, b64Desk)

	html = strings.Replace(html, "<head>", "<head>"+inject, 1)
	html = strings.ReplaceAll(html, `"static/`, `"/ctyun-static/static/`)
	html = strings.ReplaceAll(html, `"./static/`, `"/ctyun-static/static/`)
	html = strings.ReplaceAll(html, `"./manifest.json"`, `"/ctyun-static/manifest.json"`)

	cli.YieldToWebUser(60)
	protectDesktopContent(w)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(html))
}
