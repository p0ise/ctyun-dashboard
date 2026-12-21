package web

import (
	"net/http"

	"ctyun-dashboard/internal/capability"
)

func (s *Server) handleCapabilities(w http.ResponseWriter, r *http.Request) {
	sess, _ := s.sessionFromReq(r, false)
	if sess == nil {
		writeJSON(w, 401, map[string]string{"error": "未授权"})
		return
	}
	admin := sess.Role == "admin"
	// All file access precedes the state lock. Only copy status and identifiers,
	// never account records, provider responses, paths or raw error messages.
	report := capability.Inspect(admin)
	s.Cfg.RLock()
	accounts, _ := s.Cfg.Data["accounts"].([]any)
	for _, v := range accounts {
		acc, ok := v.(map[string]any)
		if !ok || (!admin && strOf(acc["ownerId"]) != sess.UserID) {
			continue
		}
		id, platform := strOf(acc["id"]), platformOf(acc)
		if report.Platforms[platform] == nil {
			continue
		}
		items := map[string]capability.Actions{}
		for _, d := range accountDevices(acc) {
			did := deviceID(acc, d)
			if did == "" {
				continue
			}
			path := ""
			if platform == "ydpc" {
				s.mu.RLock()
				c := s.ydpcClients[id]
				s.mu.RUnlock()
				if c != nil {
					path = c.DataPlanePath(did)
				}
			}
			items[did] = report.Device(platform, d, path)
		}
		report.Devices[id] = items
	}
	s.Cfg.RUnlock()
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, 200, report)
}
