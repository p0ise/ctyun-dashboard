package logstore

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	filePrefix        = "dashboard-"
	fileSuffix        = ".jsonl"
	defaultRetention  = 7
	defaultBootLines  = 400
	defaultMaxMemLogs = 1000
	tailReadMaxBytes  = 2 * 1024 * 1024
)

var beijingLoc = time.FixedZone("Asia/Shanghai", 8*3600)

// Entry matches the exact JSON schema expected by app/static/app.js and dashboard-YYYY-MM-DD.jsonl.
type Entry struct {
	ID          string `json:"id"`
	Timestamp   string `json:"timestamp"`
	Source      string `json:"source"`
	Message     string `json:"message"`
	Level       string `json:"level"`
	AccountName string `json:"accountName"`
	Platform    string `json:"platform,omitempty"`
	RepeatCount int    `json:"repeatCount"`
	IsUpdate    bool   `json:"isUpdate,omitempty"`
}

var nextLogID atomic.Uint64

// UnmarshalJSON accepts the time/count fields written by early Go builds.
func (e *Entry) UnmarshalJSON(data []byte) error {
	type entryAlias Entry
	var raw struct {
		entryAlias
		Time  string `json:"time"`
		Count int    `json:"count"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	*e = Entry(raw.entryAlias)
	if e.Timestamp == "" {
		e.Timestamp = raw.Time
	}
	if e.RepeatCount == 0 {
		e.RepeatCount = raw.Count
	}
	if e.RepeatCount <= 0 {
		e.RepeatCount = 1
	}
	if e.ID == "" {
		e.ID = newLogID()
	}
	e.Platform = InferPlatform(e.Source, e.Message, e.Platform)
	return nil
}

func newLogID() string {
	return fmt.Sprintf("log_%d_%d", time.Now().UnixNano(), nextLogID.Add(1))
}

func BeijingNow() time.Time {
	return time.Now().In(beijingLoc)
}

func BeijingDateString(t time.Time) string {
	return t.In(beijingLoc).Format("2006-01-02")
}

func BeijingTimeString(t time.Time) string {
	return t.In(beijingLoc).Format("2006-01-02 15:04:05")
}

// InferPlatform mirrors server.js inferLogPlatform for clean three-platform log separation.
func InferPlatform(source, message, explicit string) string {
	src := strings.ToUpper(strings.TrimSpace(source))
	if src == "ECLOUD" {
		return "ecloud"
	}
	if src == "YDPC" || src == "SOHO" || src == "CSAP" || src == "CAG" || src == "SCG" || src == "MQTT" || strings.HasPrefix(src, "YDPC") {
		return "ydpc"
	}
	if src == "SIGN" || src == "AICHAT" || src == "HANG" || src == "REDEEM" {
		return "ctyun"
	}
	if explicit == "ctyun" || explicit == "ydpc" || explicit == "ecloud" || explicit == "system" {
		return explicit
	}
	if strings.Contains(message, "移动公众") {
		return "ecloud"
	}
	if strings.Contains(message, "移动爱家") || strings.Contains(message, "SOHO") || strings.Contains(message, "SCG") || strings.Contains(message, "CAG") {
		return "ydpc"
	}
	return "ctyun"
}

// Store provides daily JSONL persistence, bounded in-memory log history with duplicate folding,
// and thread-safe SSE fan-out.
type Store struct {
	mu            sync.RWMutex
	dir           string
	retentionDays int
	persistOK     bool
	currentDate   string
	written       int64
	entries       []Entry
	maxMem        int
	routineIndex  map[string]string
	bootRawLines  int

	subMu       sync.RWMutex
	subscribers map[chan Entry]struct{}
}

func New(dir string, retentionDays int) *Store {
	return NewWithHistory(dir, retentionDays, defaultBootLines)
}

func NewWithHistory(dir string, retentionDays, bootLines int) *Store {
	if retentionDays <= 0 {
		retentionDays = defaultRetention
	}
	s := &Store{
		dir:           dir,
		retentionDays: retentionDays,
		maxMem:        defaultMaxMemLogs,
		entries:       make([]Entry, 0, 256),
		subscribers:   make(map[chan Entry]struct{}),
		routineIndex:  make(map[string]string),
	}
	s.init(bootLines)
	return s
}

func (s *Store) init(bootLines int) {
	if s.dir == "" {
		return
	}
	if err := os.MkdirAll(s.dir, 0o755); err != nil {
		fmt.Fprintf(os.Stderr, "[LogStore] persist init failed (%v), fallback to memory-only\n", err)
		s.persistOK = false
		return
	}
	s.persistOK = true
	s.currentDate = BeijingDateString(time.Now())
	s.pruneLocked()
	recent := s.loadRecentLocked(bootLines)
	if len(recent) > 0 {
		s.entries = append(s.entries, recent...)
		if len(s.entries) > s.maxMem {
			s.entries = s.entries[len(s.entries)-s.maxMem:]
		}
	}
}

func (s *Store) filePath(dateStr string) string {
	return filepath.Join(s.dir, filePrefix+dateStr+fileSuffix)
}

func (s *Store) pruneLocked() {
	if !s.persistOK {
		return
	}
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return
	}
	cutoff := time.Now().Add(-time.Duration(s.retentionDays) * 24 * time.Hour)
	for _, de := range entries {
		name := de.Name()
		if !strings.HasPrefix(name, filePrefix) || !strings.HasSuffix(name, fileSuffix) {
			continue
		}
		dateStr := strings.TrimSuffix(strings.TrimPrefix(name, filePrefix), fileSuffix)
		t, err := time.ParseInLocation("2006-01-02", dateStr, beijingLoc)
		if err != nil {
			continue
		}
		if t.Before(cutoff) {
			_ = os.Remove(filepath.Join(s.dir, name))
		}
	}
}

func (s *Store) loadRecentLocked(maxLines int) []Entry {
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return nil
	}
	var files []string
	for _, de := range entries {
		name := de.Name()
		if strings.HasPrefix(name, filePrefix) && strings.HasSuffix(name, fileSuffix) {
			files = append(files, filepath.Join(s.dir, name))
		}
	}
	sort.Sort(sort.Reverse(sort.StringSlice(files)))

	var chunks [][]string
	got := 0
	for _, f := range files {
		if got >= maxLines {
			break
		}
		lines := tailLines(f, maxLines-got)
		if len(lines) > 0 {
			chunks = append([][]string{lines}, chunks...)
			got += len(lines)
		}
	}
	seenIDs := make(map[string]bool)
	var out []Entry
	for _, ch := range chunks {
		for _, ln := range ch {
			var e Entry
			if err := json.Unmarshal([]byte(ln), &e); err == nil && e.Message != "" {
				// The Node process restarted its numeric ID counter on every boot.
				if seenIDs[e.ID] {
					e.ID = newLogID()
				}
				seenIDs[e.ID] = true
				s.bootRawLines++
				out = foldEntry(out, s.routineIndex, e)
			}
		}
	}
	if len(out) > maxLines {
		out = out[len(out)-maxLines:]
	}
	return out
}

func tailLines(path string, n int) []string {
	if n <= 0 {
		return nil
	}
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || fi.Size() <= 0 {
		return nil
	}
	size := fi.Size()
	limit := size
	if limit > tailReadMaxBytes {
		limit = tailReadMaxBytes
	}
	start := size - limit
	if _, err := f.Seek(start, 0); err != nil {
		return nil
	}
	buf := make([]byte, limit)
	readN, err := f.Read(buf)
	if err != nil && readN == 0 {
		return nil
	}
	text := string(buf[:readN])
	if start > 0 {
		if idx := strings.IndexByte(text, '\n'); idx >= 0 {
			text = text[idx+1:]
		} else {
			return nil
		}
	}
	var lines []string
	sc := bufio.NewScanner(strings.NewReader(text))
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		ln := strings.TrimSpace(sc.Text())
		if ln != "" {
			lines = append(lines, ln)
		}
	}
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return lines
}

// Append writes the raw entry to disk first, folds consecutive duplicates in memory,
// and broadcasts to SSE subscribers.
func (s *Store) Append(source, message, level, accountName, platform string) Entry {
	if level == "" {
		level = "info"
	}
	plat := InferPlatform(source, message, platform)
	now := time.Now()
	e := Entry{
		ID:          newLogID(),
		Timestamp:   BeijingTimeString(now),
		Source:      source,
		Message:     message,
		Level:       level,
		AccountName: accountName,
		Platform:    plat,
		RepeatCount: 1,
	}

	s.mu.Lock()
	if s.persistOK {
		dateStr := BeijingDateString(now)
		if dateStr != s.currentDate {
			s.currentDate = dateStr
			s.pruneLocked()
		}
		if b, err := json.Marshal(e); err == nil {
			f, err := os.OpenFile(s.filePath(dateStr), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
			if err == nil {
				_, _ = f.Write(append(b, '\n'))
				_ = f.Close()
				s.written++
			} else {
				s.persistOK = false
			}
		}
	}

	s.entries = foldEntry(s.entries, s.routineIndex, e)
	if len(s.entries) > 0 {
		e = s.entries[len(s.entries)-1]
	}
	if len(s.entries) > s.maxMem {
		s.entries = s.entries[len(s.entries)-s.maxMem:]
	}
	s.mu.Unlock()

	s.broadcast(e)
	return e
}

func canFoldEqual(a, b Entry) bool {
	return a.Source == b.Source && a.Message == b.Message && a.Level == b.Level &&
		a.AccountName == b.AccountName && a.Platform == b.Platform
}

func foldEntry(entries []Entry, index map[string]string, e Entry) []Entry {
	foldKey := routineFoldKey(e.Source, e.Message)
	indexKey := ""
	if foldKey != "" {
		indexKey = e.Platform + "\x00" + foldKey + "\x00" + e.Level + "\x00" + e.AccountName
	}
	if indexKey != "" {
		if id := index[indexKey]; id != "" {
			for i := range entries {
				if entries[i].ID != id {
					continue
				}
				entries[i].Message = e.Message
				entries[i].Platform = e.Platform
				if len(e.Timestamp) >= 10 && len(entries[i].Timestamp) >= 10 && entries[i].Timestamp[:10] != e.Timestamp[:10] {
					entries[i].RepeatCount = 0
				}
				entries[i].Timestamp = e.Timestamp
				entries[i].RepeatCount += e.RepeatCount
				entries[i].IsUpdate = true
				updated := entries[i]
				entries = append(entries[:i], entries[i+1:]...)
				return append(entries, updated)
			}
			delete(index, indexKey)
		}
	} else if len(entries) > 0 && canFoldEqual(entries[len(entries)-1], e) {
		last := &entries[len(entries)-1]
		last.Timestamp = e.Timestamp
		last.RepeatCount += e.RepeatCount
		last.IsUpdate = true
		return entries
	}
	e.IsUpdate = false
	entries = append(entries, e)
	if indexKey != "" {
		index[indexKey] = e.ID
	}
	return entries
}

func routineFoldKey(source, message string) string {
	patterns := []string{
		"progress hb_sent=", "progress slow=", "SCG 材料探测", "账号态探针通过",
		"桌面登记成功", "分层巡检结果", "已同步桌面列表", "心跳", "保活周期",
		"保持长连接", "长连接保活", "发送保活", "REDQ", "103 认证", "118 用户身份", "118 身份",
	}
	if message == "" {
		return ""
	}
	for _, pattern := range patterns {
		if source == "Heartbeat" || strings.Contains(message, pattern) {
			var normalized strings.Builder
			inDigits := false
			for _, r := range message {
				if r >= '0' && r <= '9' {
					if !inDigits {
						normalized.WriteByte('N')
					}
					inDigits = true
				} else {
					normalized.WriteRune(r)
					inDigits = false
				}
			}
			return source + "|" + normalized.String()
		}
	}
	return ""
}

func (s *Store) broadcast(e Entry) {
	s.subMu.RLock()
	defer s.subMu.RUnlock()
	for ch := range s.subscribers {
		select {
		case ch <- e:
		default:
		}
	}
}

func (s *Store) Subscribe() chan Entry {
	ch := make(chan Entry, 64)
	s.subMu.Lock()
	s.subscribers[ch] = struct{}{}
	s.subMu.Unlock()
	return ch
}

func (s *Store) Unsubscribe(ch chan Entry) {
	s.subMu.Lock()
	delete(s.subscribers, ch)
	s.subMu.Unlock()
	close(ch)
}

func (s *Store) List(platform string, allowedAccounts map[string]bool, isAdmin bool) []Entry {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]Entry, 0, len(s.entries))
	for _, e := range s.entries {
		if platform != "" && platform != "all" && e.Platform != platform {
			continue
		}
		if !isAdmin {
			if e.AccountName == "" {
				continue
			}
			if !allowedAccounts[e.AccountName] {
				continue
			}
		}
		out = append(out, e)
	}
	return out
}

func (s *Store) RestoredCount() int { return s.bootRawLines }

func (s *Store) Snapshot(limit int) []Entry {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if limit <= 0 || limit >= len(s.entries) {
		out := make([]Entry, len(s.entries))
		copy(out, s.entries)
		for i := range out {
			out[i].IsUpdate = false
		}
		return out
	}
	start := len(s.entries) - limit
	out := make([]Entry, limit)
	copy(out, s.entries[start:])
	for i := range out {
		out[i].IsUpdate = false
	}
	return out
}

func (s *Store) Clear(platform string) {
	s.ClearWhere(func(e Entry) bool { return platform == "" || platform == "all" || e.Platform == platform })
}

func (s *Store) ClearWhere(shouldClear func(Entry) bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	kept := s.entries[:0]
	for _, e := range s.entries {
		if !shouldClear(e) {
			kept = append(kept, e)
		}
	}
	s.entries = kept
}
