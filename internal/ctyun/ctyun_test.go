package ctyun

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"ctyun-dashboard/internal/config"
	"encoding/binary"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDesktopTicket(t *testing.T) {
	priv, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	nBytes := priv.PublicKey.N.Bytes()
	// Build synthetic handshake packet: 16B hdr + 32B pad + 129B N + 2B pad + 3B E
	pkt := make([]byte, 16+166)
	copy(pkt, "REDQ")
	copy(pkt[16+32+(129-len(nBytes)):16+32+129], nBytes)
	e := priv.PublicKey.E
	pkt[16+163] = byte((e >> 16) & 0xff)
	pkt[16+164] = byte((e >> 8) & 0xff)
	pkt[16+165] = byte(e & 0xff)

	out, err := desktopTicket(pkt)
	if err != nil {
		t.Fatalf("desktopTicket: %v", err)
	}
	if len(out) != 132 {
		t.Fatalf("expected 132 bytes, got %d", len(out))
	}
	if binary.LittleEndian.Uint32(out[0:4]) != 1 {
		t.Fatalf("expected authMechanism=1, got %d", binary.LittleEndian.Uint32(out[0:4]))
	}
	// The established ticket payload is one NUL byte.
	ticket, err := rsa.DecryptOAEP(sha1.New(), rand.Reader, priv, out[4:], nil)
	if err != nil || len(ticket) != 1 || ticket[0] != 0 {
		t.Fatalf("unexpected plaintext length %d, err=%v", len(ticket), err)
	}
	if _, err := desktopTicket(pkt[:len(pkt)-1]); err == nil {
		t.Fatal("truncated challenge accepted")
	}
	clear(pkt[16+32 : 16+32+129])
	if _, err := desktopTicket(pkt); err == nil {
		t.Fatal("invalid public key accepted")
	}
}

func TestExtractDesktopSpecs(t *testing.T) {
	cpu, mem, spec := ExtractDesktopSpecs(map[string]any{"flavorName": "云电脑 8C16G 尊享版"})
	if cpu != "8核" || mem != "16GB" || spec != "8C16G" {
		t.Fatalf("unexpected specs: %s %s %s", cpu, mem, spec)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestDesktopCacheAndOfficialTaskRefresh(t *testing.T) {
	old := map[string]any{"desktopId": "17", "keepaliveEnabled": false}
	stats := map[string]any{"lastSignTime": "2000-01-01 09:30:00"}
	cli := NewClient(map[string]any{"desktops": []any{old}, "stats": stats, "savedLoginInfo": map[string]any{"userId": "1"}}, Deps{})
	offline := true
	cli.httpCli.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		body := "{}"
		switch r.URL.Path {
		case "/api/desktop/client/pageDesktop":
			if !offline {
				body = `{"code":0,"data":{"desktopPoolList":[{"objId":"17","poolName":"pool"}]}}`
			}
		case "/api/desktop/client/list":
			body = `{"code":0,"data":{}}`
		case "/selforder/api/marketing/userPoints/getTaskList":
			body = `{"code":0,"data":[{"taskDefName":"登录AI云电脑","currentProgress":1}]}`
		case "/selforder/api/marketing/userPoints/getUserPoints":
			body = `{"code":0,"data":[{"pointType":1,"points":100}]}`
		case "/api/desktop/client/status":
			body = `{"code":0,"data":{}}`
		case "/api/desktop/client/connect":
			body = `{"code":1,"msg":"其他设备正在使用"}`
		default:
			t.Fatalf("unexpected request %s", r.URL.Path)
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, nil
	})
	ds, _ := cli.GetDesktops()
	if len(ds) != 1 || ds[0]["desktopId"] != "17" {
		t.Fatalf("lost cached desktop: %+v", ds)
	}
	offline = false
	ds, _ = cli.GetDesktops()
	if len(ds) != 1 || ds[0]["desktopName"] != "pool" || ds[0]["keepaliveEnabled"] != false {
		t.Fatalf("lost pool settings: %+v", ds)
	}
	cli.recordPulse(ds[0], 12345)
	ds[0]["keepaliveEnabled"] = true
	cached := cli.desktopSnapshot()
	if cached[0]["keepaliveEnabled"] != false || cached[0]["lastPulseAt"] != int64(12345) || cli.Metrics.Desktops[0]["lastPulseAt"] != int64(12345) {
		t.Fatal("pulse must reach the account and its metrics without sharing desktop snapshots")
	}
	dir := t.TempDir()
	t.Setenv("CTYUN_PLATFORM_DIR", dir)
	if _, err := LoadDesktopProbe(); err == nil {
		t.Fatal("missing probe accepted")
	}
	data, err := json.Marshal(map[string][]byte{"probe": make([]byte, 42)})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "ctyun.json"), data, 0600); err != nil {
		t.Fatal(err)
	}
	probe, err := LoadDesktopProbe()
	if err != nil {
		t.Fatal(err)
	}
	if result := cli.RunDesktopKeepAliveSession(probe, ds[0], false, 1, ""); result.Reason != "occupied" {
		t.Fatalf("expected client yield, got %+v", result)
	}
	if !cli.RefreshOfficialTasks().OK || !cli.IsSignTaskDone() || !strings.HasPrefix(stats["lastSignTime"].(string), config.BeijingDateStr()) {
		t.Fatalf("stale stats %+v", stats)
	}
}

func TestDesktopTasksRequireProbeBeforePower(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("CTYUN_PLATFORM_DIR", dir)
	cli := NewClient(map[string]any{"savedLoginInfo": map[string]any{"userId": "1"}}, Deps{})
	requests := 0
	cli.httpCli.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		requests++
		if !strings.HasPrefix(r.URL.Path, "/selforder/api/marketing/userPoints/") {
			t.Fatalf("unexpected action %s", r.URL.Path)
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"code":0,"data":[]}`))}, nil
	})
	cli.cycleTick()
	if requests != 0 {
		t.Fatal("keepalive started without probe")
	}
	if done, _, err := cli.RunHangTask(nil); done || err == nil || !strings.Contains(err.Error(), "ctyun.json") {
		t.Fatal("missing probe should block hang task")
	}
	if err := os.WriteFile(filepath.Join(dir, "ctyun.json"), []byte(`{"probe":"`+strings.Repeat("A", 56)+`"}`), 0600); err != nil {
		t.Fatal(err)
	}
	cli.IsTaskHanging = true
	if done, msg, err := cli.RunHangTask(nil); done || err != nil || msg != "挂机任务已在执行中" {
		t.Fatalf("busy check: %s %v", msg, err)
	}
}
