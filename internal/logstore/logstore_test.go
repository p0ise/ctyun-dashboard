package logstore

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAppendPersistsRawEntriesAndFoldsRoutineAcrossRestart(t *testing.T) {
	dir := t.TempDir()
	store := New(dir, 7)
	store.Append("SOHO", "progress hb_sent=1 hb_recv=2", "info", "ydpc-user", "ctyun")
	store.Append("SOHO", "login succeeded", "success", "ydpc-user", "ctyun")
	updated := store.Append("SOHO", "progress hb_sent=3 hb_recv=4", "info", "ydpc-user", "ctyun")

	if updated.Platform != "ydpc" || !updated.IsUpdate || updated.RepeatCount != 2 {
		t.Fatalf("routine update mismatch: %+v", updated)
	}
	entries := store.Snapshot(0)
	if len(entries) != 2 || entries[1].ID == entries[0].ID || entries[1].RepeatCount != 2 {
		t.Fatalf("routine entry did not retain stable identity and move to end: %+v", entries)
	}

	date := BeijingDateString(BeijingNow())
	file, err := os.Open(filepath.Join(dir, filePrefix+date+fileSuffix))
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	rows := 0
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		var entry map[string]any
		if err := json.Unmarshal(scanner.Bytes(), &entry); err != nil {
			t.Fatal(err)
		}
		if entry["id"] == nil || entry["timestamp"] == nil || entry["repeatCount"] != float64(1) {
			t.Fatalf("disk row should retain the raw entry schema: %v", entry)
		}
		rows++
	}
	if err := scanner.Err(); err != nil {
		t.Fatal(err)
	}
	if rows != 3 {
		t.Fatalf("expected three uncollapsed disk rows, got %d", rows)
	}

	restarted := New(dir, 7)
	restored := restarted.Snapshot(0)
	if len(restored) != 2 || restored[len(restored)-1].RepeatCount != 2 || !strings.Contains(restored[len(restored)-1].Message, "hb_sent=3") {
		t.Fatalf("restart did not restore folded routine state: %+v", restored)
	}
}

func TestLegacyGoDiskFieldsAndPlatformInference(t *testing.T) {
	var old Entry
	if err := json.Unmarshal([]byte("{\"time\":\"12:34:56\",\"count\":4,\"source\":\"SOHO\",\"message\":\"旧日志\",\"platform\":\"ctyun\"}"), &old); err != nil {
		t.Fatal(err)
	}
	if old.Timestamp != "12:34:56" || old.RepeatCount != 4 || old.Platform != "ydpc" || old.ID == "" {
		t.Fatalf("legacy row was not normalized: %+v", old)
	}
	if got := InferPlatform("ECLOUD", "message", "ctyun"); got != "ecloud" {
		t.Fatalf("ECLOUD source was assigned to %q", got)
	}
}

func TestClearWherePreservesUnmatchedEntries(t *testing.T) {
	store := New("", 7)
	store.Append("SOHO", "ydpc", "info", "alice", "")
	store.Append("ECLOUD", "ecloud", "info", "bob", "")
	store.ClearWhere(func(e Entry) bool { return e.AccountName == "alice" })
	entries := store.Snapshot(0)
	if len(entries) != 1 || entries[0].AccountName != "bob" {
		t.Fatalf("clear removed entries outside the predicate: %+v", entries)
	}
}
