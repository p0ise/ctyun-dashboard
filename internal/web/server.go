package web

import (
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"mime"
	"net/http"
	"path"
	"strings"
	"sync"
	"time"

	"ctyun-dashboard/internal/auth"
	"ctyun-dashboard/internal/config"
	"ctyun-dashboard/internal/ctyun"
	"ctyun-dashboard/internal/ecloud"
	"ctyun-dashboard/internal/logstore"
	"ctyun-dashboard/internal/notify"
	"ctyun-dashboard/internal/tasks"
	"ctyun-dashboard/internal/ydpc"
)

type pendingEcloudLogin struct {
	busy      bool
	ID        string
	OwnerID   string
	Client    *ecloud.Client
	Account   map[string]any
	Branch    string
	Mobile    string
	CreatedAt time.Time
}

type Server struct {
	mu            sync.RWMutex
	Cfg           *config.Manager
	Auth          *auth.Manager
	Logs          *logstore.Store
	Scheduler     *tasks.TaskScheduler
	StaticFS      fs.FS
	EcloudStore   *ecloud.SessionStore
	EcloudLimiter *ecloud.LoginRateLimiter

	ctyunClients  map[string]*ctyun.Client
	ydpcClients   map[string]*ydpc.Client
	ecloudClients map[string]*ecloud.Client

	pendingEcloud map[string]*pendingEcloudLogin
	remotes       map[*remoteConnection]struct{}

	proxyMu       sync.Mutex
	pcHTMLCache   string
	pcHTMLCacheAt time.Time
	staticCache   map[string]cachedAsset
	staticBytes   int
}

type cachedAsset struct {
	Data        []byte
	ContentType string
}

func NewServer(cfg *config.Manager, authMgr *auth.Manager, logs *logstore.Store, staticFS fs.FS) *Server {
	s := &Server{
		Cfg:           cfg,
		Auth:          authMgr,
		Logs:          logs,
		StaticFS:      staticFS,
		EcloudStore:   ecloud.NewSessionStore(""),
		EcloudLimiter: ecloud.NewLoginRateLimiter(""),
		ctyunClients:  make(map[string]*ctyun.Client),
		ydpcClients:   make(map[string]*ydpc.Client),
		ecloudClients: make(map[string]*ecloud.Client),
		pendingEcloud: make(map[string]*pendingEcloudLogin),
		remotes:       make(map[*remoteConnection]struct{}),
		staticCache:   make(map[string]cachedAsset),
	}

	s.Scheduler = tasks.NewTaskScheduler(tasks.SchedulerDeps{
		State:       s.Cfg.StateMu(),
		GetAccounts: func() []map[string]any { return s.Cfg.Accounts() },
		GetSettings: func() map[string]any { return s.Cfg.Settings() },
		GetCtyunClient: func(id string) *ctyun.Client {
			acc := s.Cfg.FindLiveAccount(id)
			if acc == nil {
				return nil
			}
			return s.GetCtyunClient(acc)
		},
		GetYdpcClient: func(id string) *ydpc.Client {
			acc := s.Cfg.FindLiveAccount(id)
			if acc == nil {
				return nil
			}
			return s.GetYdpcClient(acc)
		},
		GetEcloudClient: func(id string) *ecloud.Client {
			acc := s.Cfg.FindLiveAccount(id)
			if acc == nil {
				return nil
			}
			return s.GetEcloudClient(acc)
		},
		AppendLog: s.AppendLog,
		SendNotification: func(target map[string]any, title, content string) {
			if _, hasOwner := target["ownerId"]; hasOwner {
				notify.SendForAccount(s.Cfg, target, title, content, nil)
			} else {
				notify.Send(target, title, content, nil)
			}
		},
		SaveConfig: func() { s.Cfg.Save() },
	})

	return s
}

func (s *Server) AppendLog(source, msg, level, accountName, platform string) {
	s.Logs.Append(source, msg, level, accountName, platform)
}

func (s *Server) GetCtyunClient(acc map[string]any) *ctyun.Client {
	s.Cfg.Lock()
	defer s.Cfg.Unlock()
	return s.ctyunClientLocked(acc)
}

func (s *Server) ctyunClientLocked(acc map[string]any) *ctyun.Client {
	id := strOf(acc["id"])
	s.mu.Lock()
	defer s.mu.Unlock()
	if c, ok := s.ctyunClients[id]; ok {
		return c
	}
	c := ctyun.NewClient(acc, ctyun.Deps{
		State:              s.Cfg.StateMu(),
		AppendLog:          s.AppendLog,
		SendNotification:   func(a map[string]any, t, c string) { notify.SendForAccount(s.Cfg, a, t, c, nil) },
		SaveConfig:         func() { s.Cfg.Save() },
		GetSettings:        func() map[string]any { return s.Cfg.Settings() },
		ResolveTaskEnabled: config.ResolveTaskEnabled,
	})
	s.ctyunClients[id] = c
	return c
}

func (s *Server) GetYdpcClient(acc map[string]any) *ydpc.Client {
	s.Cfg.Lock()
	defer s.Cfg.Unlock()
	return s.ydpcClientLocked(acc)
}

func (s *Server) ydpcClientLocked(acc map[string]any) *ydpc.Client {
	id := strOf(acc["id"])
	s.mu.Lock()
	defer s.mu.Unlock()
	if c, ok := s.ydpcClients[id]; ok {
		return c
	}
	c := ydpc.NewClient(acc, ydpc.Deps{
		State:            s.Cfg.StateMu(),
		AppendLog:        s.AppendLog,
		SendNotification: func(a map[string]any, t, c string) { notify.SendForAccount(s.Cfg, a, t, c, nil) },
		SaveConfig:       func() { s.Cfg.Save() },
	})
	s.ydpcClients[id] = c
	return c
}

func (s *Server) GetEcloudClient(acc map[string]any) *ecloud.Client {
	s.Cfg.Lock()
	defer s.Cfg.Unlock()
	return s.ecloudClientLocked(acc)
}

func (s *Server) ecloudClientLocked(acc map[string]any) *ecloud.Client {
	id := strOf(acc["id"])
	s.mu.Lock()
	defer s.mu.Unlock()
	if c, ok := s.ecloudClients[id]; ok {
		return c
	}
	c := ecloud.NewClient(acc, ecloud.Deps{
		State:              s.Cfg.StateMu(),
		AppendLog:          s.AppendLog,
		SendNotification:   func(a map[string]any, t, c string) { notify.SendForAccount(s.Cfg, a, t, c, nil) },
		SaveConfig:         func() { s.Cfg.Save() },
		ResolveTaskEnabled: config.ResolveTaskEnabled,
		SessionStore:       s.EcloudStore,
		RateLimiter:        s.EcloudLimiter,
	})
	s.ecloudClients[id] = c
	return c
}

func (s *Server) StopAndDeleteClient(id string) {
	s.mu.Lock()
	ct := s.ctyunClients[id]
	yd := s.ydpcClients[id]
	ec := s.ecloudClients[id]
	delete(s.ctyunClients, id)
	delete(s.ydpcClients, id)
	delete(s.ecloudClients, id)
	for remote := range s.remotes {
		if remote.accountID == id {
			remote.cancel()
		}
	}
	s.mu.Unlock()

	if ct != nil {
		ct.StopKeepAliveWorker()
	}
	if yd != nil {
		yd.StopKeepAliveWorker()
	}
	if ec != nil {
		ec.Stop()
	}
}

func (s *Server) InitAllKeepAlive() {
	for _, acc := range s.Cfg.LiveAccounts() {
		s.syncKeepAlive(acc)
	}
}

func (s *Server) syncKeepAlive(acc map[string]any) {
	s.Cfg.RLock()
	enabled, _ := config.ResolveTaskEnabled(acc, nil, "keepAlive")
	manualOff := acc["manualShutdown"] == true
	id, platform := strOf(acc["id"]), platformOf(acc)
	s.Cfg.RUnlock()
	if !enabled || manualOff {
		s.StopAndDeleteClient(id)
		return
	}
	switch platform {
	case "ydpc":
		s.GetYdpcClient(acc).StartKeepAliveWorker()
	case "ecloud":
		s.GetEcloudClient(acc).StartKeepAliveWorker()
	default:
		cli := s.GetCtyunClient(acc)
		if cli.LoginSnapshot() != nil {
			cli.StartKeepAliveWorker()
		}
	}
}

func (s *Server) restartKeepAlive() {
	s.stopKeepAlive()
	s.InitAllKeepAlive()
}

func (s *Server) Shutdown() {
	s.mu.Lock()
	for remote := range s.remotes {
		remote.cancel()
	}
	s.remotes = nil
	s.mu.Unlock()
	s.Scheduler.Stop()
	s.stopKeepAlive()
}

func (s *Server) stopKeepAlive() {
	s.mu.Lock()
	cts := make([]*ctyun.Client, 0, len(s.ctyunClients))
	for _, c := range s.ctyunClients {
		cts = append(cts, c)
	}
	yds := make([]*ydpc.Client, 0, len(s.ydpcClients))
	for _, c := range s.ydpcClients {
		yds = append(yds, c)
	}
	ecs := make([]*ecloud.Client, 0, len(s.ecloudClients))
	for _, c := range s.ecloudClients {
		ecs = append(ecs, c)
	}
	s.mu.Unlock()
	for _, c := range cts {
		c.StopKeepAliveWorker()
	}
	for _, c := range yds {
		c.StopKeepAliveWorker()
	}
	for _, c := range ecs {
		c.Stop()
	}
}

// ---------- Auth & Permission Helpers ----------

func (s *Server) sessionFromReq(r *http.Request, allowQuery bool) (*auth.Session, string) {
	tok := ""
	if ah := r.Header.Get("Authorization"); strings.HasPrefix(ah, "Bearer ") {
		tok = strings.TrimSpace(strings.TrimPrefix(ah, "Bearer "))
	}
	if tok == "" && allowQuery {
		tok = strings.TrimSpace(r.URL.Query().Get("token"))
	}
	if tok == "" {
		if ck, err := r.Cookie("token"); err == nil {
			tok = strings.TrimSpace(ck.Value)
		}
	}
	if tok == "" {
		return nil, ""
	}
	return s.Auth.VerifySession(tok), tok
}

// Desktop navigation and its lifecycle requests use explicit credentials only.
// A shared link or ambient cookie must never start or interrupt a desktop.
func (s *Server) desktopSession(w http.ResponseWriter, r *http.Request) *auth.Session {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	if r.URL.Query().Has("token") || !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") {
		return nil
	}
	return s.Auth.VerifySession(strings.TrimSpace(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")))
}

func (s *Server) canManageAccount(sess *auth.Session, acc map[string]any) bool {
	s.Cfg.RLock()
	defer s.Cfg.RUnlock()
	if sess == nil || acc == nil {
		return false
	}
	if sess.Role == "admin" {
		return true
	}
	return strOf(acc["ownerId"]) == sess.UserID
}

func (s *Server) canSeeLog(sess *auth.Session, e logstore.Entry) bool {
	if sess == nil {
		return false
	}
	if sess.Role == "admin" {
		return true
	}
	if e.Source == "Auth" && strings.Contains(e.Message, "["+sess.Username+"]") {
		return true
	}
	s.Cfg.RLock()
	defer s.Cfg.RUnlock()
	accounts, _ := s.Cfg.Data["accounts"].([]any)
	for _, raw := range accounts {
		acc, _ := raw.(map[string]any)
		if strOf(acc["ownerId"]) != sess.UserID {
			continue
		}
		name := strOf(acc["name"])
		user := strOf(acc["user"])
		if (name != "" && (e.AccountName == name || strings.Contains(e.Message, "["+name+"]"))) ||
			(user != "" && (e.AccountName == user || strings.Contains(e.Message, "["+user+"]"))) {
			return true
		}
	}
	return false
}

// ---------- HTTP Helpers ----------

func writeJSON(w http.ResponseWriter, status int, data any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(data)
}

func readJSONBody(r *http.Request) map[string]any {
	raw, err := io.ReadAll(io.LimitReader(r.Body, 4<<20))
	if err != nil || len(raw) == 0 {
		return map[string]any{}
	}
	var m map[string]any
	if err := config.DecodeObject(raw, &m); err != nil || m == nil {
		return map[string]any{}
	}
	return m
}

// ---------- Main Router ----------

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// CORS preflight
	if r.Method == http.MethodOptions {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
		allowedHeaders := "Content-Type, Authorization"
		if r.URL.Path == "/api/ctyun-proxy" {
			// The sandbox sends Origin: null. It is not proof of identity.
			// Only advertise the platform headers used by GetSignedHeaders.
			w.Header().Add("Vary", "Origin")
			if r.Header.Get("Origin") == "null" {
				allowedHeaders += ", ctg-devicetype, ctg-version, ctg-devicecode, ctg-userid, ctg-tenantid, ctg-timestamp, ctg-requestid, ctg-signaturestr"
			}
		}
		w.Header().Set("Access-Control-Allow-Headers", allowedHeaders)
		w.WriteHeader(http.StatusNoContent)
		return
	}

	p := r.URL.Path

	// Proxy & desktop-view routes
	if (p == "/desktop" || p == "/static/desktop.html") && r.Method == http.MethodGet {
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("X-Frame-Options", "DENY")
		s.serveHTML(w, "desktop.html")
		return
	}
	if p == "/desktop-view" && r.Method == http.MethodGet {
		s.handleDesktopView(w, r)
		return
	}
	if strings.HasPrefix(p, "/workers/") || strings.Contains(p, "bbenc.worker.js") {
		s.handleProxyWorker(w, r)
		return
	}
	if strings.Contains(p, "bbEncDecoder") || strings.HasSuffix(p, ".wasm") {
		s.handleProxyWasm(w, r)
		return
	}
	if strings.HasPrefix(p, "/ctyun-static/") {
		s.handleProxyCtyunStatic(w, r)
		return
	}
	if p == "/api/ctyun-proxy" {
		s.handleCtyunProxy(w, r)
		return
	}

	// Static Web UI
	if r.Method == http.MethodGet && (p == "/" || p == "/index.html") {
		s.serveHTML(w, "index.html")
		return
	}
	if r.Method == http.MethodGet && strings.HasPrefix(p, "/static/") {
		s.serveStatic(w, r)
		return
	}

	// Logs & SSE
	if p == "/api/logs" && r.Method == http.MethodGet {
		s.handleGetLogs(w, r)
		return
	}
	if p == "/api/logs/clear" && r.Method == http.MethodPost {
		s.handleClearLogs(w, r)
		return
	}
	if p == "/api/logs/stream" && r.Method == http.MethodGet {
		s.handleLogStream(w, r)
		return
	}

	// Auth / Admin / Settings / Notify / Config Export-Import / Keeper
	if s.dispatchAuthAndSystem(w, r) {
		return
	}

	// Status / Accounts / YDPC / Ecloud / CTYun
	if s.dispatchAccountsAndPlatforms(w, r) {
		return
	}

	writeJSON(w, http.StatusNotFound, map[string]any{"error": "Not Found"})
}

func (s *Server) serveHTML(w http.ResponseWriter, name string) {
	b, err := fs.ReadFile(s.StaticFS, "app/static/"+name)
	if err != nil {
		http.Error(w, "page missing", http.StatusInternalServerError)
		return
	}
	// Branding is rendered as text from /api/auth/me by the client.
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(b)
}

func (s *Server) serveStatic(w http.ResponseWriter, r *http.Request) {
	rel := strings.TrimPrefix(r.URL.Path, "/static/")
	clean := path.Clean("/" + rel)
	filePath := "app/static" + clean
	if b, err := fs.ReadFile(s.StaticFS, filePath); err == nil {
		ct := mime.TypeByExtension(path.Ext(clean))
		if ct == "" {
			ct = "application/octet-stream"
		}
		w.Header().Set("Content-Type", ct)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(b)
		return
	}
	// Fallback proxy to pc.ctyun.cn/static/*
	s.proxyCachedAsset(w, "https://pc.ctyun.cn/static"+clean)
}

func (s *Server) handleGetLogs(w http.ResponseWriter, r *http.Request) {
	sess, _ := s.sessionFromReq(r, true)
	if sess == nil {
		writeJSON(w, http.StatusOK, []any{})
		return
	}
	writeJSON(w, http.StatusOK, s.visibleLogs(sess, 200))
}

func (s *Server) visibleLogs(sess *auth.Session, limit int) []logstore.Entry {
	all := s.Logs.Snapshot(0)
	visible := make([]logstore.Entry, 0, len(all))
	for _, e := range all {
		if s.canSeeLog(sess, e) {
			visible = append(visible, e)
		}
	}
	if limit > 0 && len(visible) > limit {
		visible = visible[len(visible)-limit:]
	}
	return visible
}

func (s *Server) handleClearLogs(w http.ResponseWriter, r *http.Request) {
	sess, _ := s.sessionFromReq(r, true)
	if sess == nil {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "未授权"})
		return
	}
	s.Logs.ClearWhere(func(e logstore.Entry) bool { return s.canSeeLog(sess, e) })
	s.AppendLog("System", fmt.Sprintf("用户 [%s] 执行了一键清空历史日志", sess.Username), "info", "", "system")
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "message": "日志已清空"})
}

func (s *Server) handleLogStream(w http.ResponseWriter, r *http.Request) {
	sess, _ := s.sessionFromReq(r, true)
	if sess == nil {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "未授权"})
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache, no-transform")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.WriteHeader(http.StatusOK)

	_, _ = fmt.Fprint(w, ": connected\n\n")
	for _, e := range s.visibleLogs(sess, 80) {
		if b, err := json.Marshal(e); err == nil {
			_, _ = fmt.Fprintf(w, "data: %s\n\n", b)
		}
	}
	flusher.Flush()

	ch := s.Logs.Subscribe()
	defer s.Logs.Unsubscribe(ch)

	pingTicker := time.NewTicker(15 * time.Second)
	defer pingTicker.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case <-pingTicker.C:
			_, _ = fmt.Fprint(w, ": ping\n\n")
			flusher.Flush()
		case ev, ok := <-ch:
			if !ok {
				return
			}
			if !s.canSeeLog(sess, ev) {
				continue
			}
			if b, err := json.Marshal(ev); err == nil {
				_, _ = fmt.Fprintf(w, "data: %s\n\n", b)
				flusher.Flush()
			}
		}
	}
}

func strOf(v any) string {
	if v == nil {
		return ""
	}
	if s, ok := v.(string); ok {
		return s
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

func platformOf(acc map[string]any) string {
	p := strOf(acc["platform"])
	if p == "" {
		return "ctyun"
	}
	return p
}
