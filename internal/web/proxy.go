package web

import (
	"crypto/tls"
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

var proxyHTTPClient = &http.Client{
	Transport: &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		MaxIdleConns:    32,
		IdleConnTimeout: 60 * time.Second,
	},
	Timeout: 30 * time.Second,
}

func (s *Server) proxyCachedAsset(w http.ResponseWriter, targetURL string) {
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
	if err != nil || !strings.HasSuffix(strings.ToLower(u.Hostname()), ".ctyun.cn") {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "forbidden target host"})
		return
	}

	bodyBytes, _ := io.ReadAll(io.LimitReader(r.Body, 8<<20))
	upReq, err := http.NewRequest(r.Method, target, strings.NewReader(string(bodyBytes)))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	for k, vals := range r.Header {
		lk := strings.ToLower(k)
		if lk == "host" || lk == "origin" || lk == "referer" || lk == "accept-encoding" {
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
		writeJSON(w, http.StatusBadGateway, map[string]any{"error": err.Error()})
		return
	}
	defer resp.Body.Close()

	for k, vals := range resp.Header {
		lk := strings.ToLower(k)
		if lk == "set-cookie" || lk == "access-control-allow-origin" || lk == "content-length" {
			continue
		}
		for _, v := range vals {
			w.Header().Add(k, v)
		}
	}
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("Access-Control-Allow-Headers", "*")
	w.Header().Set("Access-Control-Allow-Methods", "*")
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}

func (s *Server) handleDesktopView(w http.ResponseWriter, r *http.Request) {
	sess, tok := s.sessionFromReq(r, true)
	if sess == nil {
		http.Error(w, "<h3>401 未授权：请先登录控制台</h3>", http.StatusUnauthorized)
		return
	}
	accID := r.URL.Query().Get("accId")
	acc := s.Cfg.FindLiveAccount(accID)
	if !s.canManageAccount(sess, acc) {
		http.Error(w, "<h3>403 无权访问该云电脑</h3>", http.StatusForbidden)
		return
	}
	cli := s.GetCtyunClient(acc)
	login := cli.LoginSnapshot()
	if login == nil {
		http.Error(w, "<h3>400 该账号尚未登录，请先完成登录</h3>", http.StatusBadRequest)
		return
	}
	cli.YieldToWebUser(60)

	s.proxyMu.Lock()
	html := s.pcHTMLCache
	fresh := time.Since(s.pcHTMLCacheAt) < time.Hour && html != ""
	s.proxyMu.Unlock()
	if !fresh {
		req, _ := http.NewRequest(http.MethodGet, "https://pc.ctyun.cn/", nil)
		req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/137.0.0.0")
		resp, err := proxyHTTPClient.Do(req)
		if err != nil {
			http.Error(w, "拉取天翼云桌面入口失败: "+err.Error(), http.StatusBadGateway)
			return
		}
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
		resp.Body.Close()
		html = string(raw)
		s.proxyMu.Lock()
		s.pcHTMLCache = html
		s.pcHTMLCacheAt = time.Now()
		s.proxyMu.Unlock()
	}

	s.Cfg.RLock()
	deskID := r.URL.Query().Get("desktopId")
	if deskID == "" {
		deskID = cli.Metrics.DesktopID
	}
	authJSON, _ := json.Marshal(login)
	dcJSON, _ := json.Marshal(strOf(acc["deviceCode"]))
	s.Cfg.RUnlock()
	b64Desk := base64.StdEncoding.EncodeToString([]byte(deskID))
	expAt := time.Now().Add(72 * time.Hour).UnixMilli()

	inject := fmt.Sprintf(`<script>
(function(){
  try {
    var authData = %s;
    var dc = %s;
    localStorage.setItem('web_device_code', dc);
    localStorage.setItem('authExpiredAt', String(%d));
    localStorage.setItem('authData', JSON.stringify(authData));
    sessionStorage.setItem('authData', JSON.stringify(authData));
    if (authData && authData.userEid) localStorage.setItem('judgeUserEId', authData.userEid);
    localStorage.setItem('loginAt', String(Date.now()));
  } catch(e) {}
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
    if (typeof u === 'string' && u.indexOf('bbenc.worker.js')>=0) u = '/workers/bbenc.worker.js';
    return new OrigWorker(u, o);
  };
  if (%q) location.hash = '#/desktop?id=' + encodeURIComponent(%q);
  var accId = %q, tok = %q;
  setInterval(function(){ origFetch('/api/accounts/'+encodeURIComponent(accId)+'/web-active?token='+encodeURIComponent(tok), {method:'POST'}).catch(function(){}); }, 5000);
  window.addEventListener('beforeunload', function(){
    try { navigator.sendBeacon('/api/accounts/'+encodeURIComponent(accId)+'/web-close?token='+encodeURIComponent(tok)); } catch(e){}
  });
})();
</script>`, string(authJSON), string(dcJSON), expAt, deskID, b64Desk, accID, tok)

	html = strings.Replace(html, "<head>", "<head>"+inject, 1)
	html = strings.ReplaceAll(html, `"static/`, `"/ctyun-static/static/`)
	html = strings.ReplaceAll(html, `"./static/`, `"/ctyun-static/static/`)
	html = strings.ReplaceAll(html, `"./manifest.json"`, `"/ctyun-static/manifest.json"`)

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(html))
}
