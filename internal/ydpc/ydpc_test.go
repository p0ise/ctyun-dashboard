package ydpc

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"ctyun-dashboard/internal/config"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestScgDisplayDecoderSupportsSpiceHeadersAndTokenPrefix(t *testing.T) {
	mini := make([]byte, 6+1)
	binary.LittleEndian.PutUint16(mini[:2], 0x0066)
	binary.LittleEndian.PutUint32(mini[2:6], 1)
	mini[6] = 9
	data := make([]byte, 18+1)
	data[0] = 0x34 // serial low bytes must not be mistaken for the message type.
	binary.LittleEndian.PutUint16(data[8:10], 0x013a)
	binary.LittleEndian.PutUint32(data[10:14], 1)
	data[18] = 7
	payload := append(append([]byte{}, mini...), data...)
	messages := decodeScgDisplayPayload(payload)
	if len(messages) != 2 || messages[0].typ != 0x0066 || messages[1].typ != 0x013a {
		t.Fatalf("decoded display messages = %#v", messages)
	}
	if !bytes.Equal(messages[0].body, []byte{9}) || !bytes.Equal(messages[1].body, []byte{7}) {
		t.Fatalf("decoded display bodies = %#v, %#v", messages[0].body, messages[1].body)
	}
	prefixed := append([]byte{0, 1, 0, 0, 0, 0}, data...)
	prefixedMessages := decodeScgDisplayPayload(prefixed)
	if len(prefixedMessages) != 1 || prefixedMessages[0].typ != 0x013a {
		t.Fatalf("token-prefixed 18-byte header decoded as %#v", prefixedMessages)
	}
	markReceived, surfaceReceived := false, false
	observeScgDisplayMessage(messages[0], &markReceived, &surfaceReceived)
	observeScgDisplayMessage(messages[1], &markReceived, &surfaceReceived)
	if !markReceived || !surfaceReceived {
		t.Fatalf("display proof flags = mark:%t surface:%t", markReceived, surfaceReceived)
	}
}

func TestCagAssignRelationPreservesDefaultTuple(t *testing.T) {
	if got := cagAssignRelation("", "", ""); got != "0,-1,0" {
		t.Fatalf("default assign relation = %q", got)
	}
	if got := cagAssignRelation("12", "-1", "34"); got != "12,-1,34" {
		t.Fatalf("assigned relation = %q", got)
	}
}

func TestControlPowerRejectsMissingIDAndUnknownActionWithoutNetwork(t *testing.T) {
	client := NewClient(map[string]any{}, Deps{})
	if result := client.ControlPower(0, "poweron"); result["success"] != false {
		t.Fatalf("missing id result = %#v", result)
	}
	if result := client.ControlPower(123, "wake-up"); result["success"] != false {
		t.Fatalf("unknown action result = %#v", result)
	}
}

func TestSharedStateLockSerializesMetricsAndVmViews(t *testing.T) {
	state := new(sync.RWMutex)
	vm := map[string]any{
		"userServiceId":    int64(123),
		"vmName":           "test-vm",
		"vmStatus":         "运行中",
		"keepaliveEnabled": true,
	}
	account := map[string]any{
		"id":                "test",
		"keepaliveInterval": 600,
		"features":          map[string]any{"keepAlive": true},
		"vms":               []map[string]any{vm},
	}
	client := NewClient(account, Deps{State: state})

	var workers sync.WaitGroup
	workers.Add(2)
	go func() {
		defer workers.Done()
		for i := 0; i < 500; i++ {
			client.recordVmAction(123, "heartbeat", "info")
			client.updateMetrics(func(metrics *Metrics) { metrics.SuccessCount++ })
			client.updateVm(123, func(vm map[string]any) { vm["lastKeepAliveAt"] = int64(i) })
		}
	}()
	go func() {
		defer workers.Done()
		for i := 0; i < 500; i++ {
			state.RLock()
			client.DescribeVmKeepAlive(vm)
			state.RUnlock()
			client.currentVms()
		}
	}()
	workers.Wait()
}

func TestRoutingAndErrorGrading(t *testing.T) {
	r1 := ResolveVmRoute(map[string]any{"spuCode": "zte-cloud-pc-01"}, nil)
	if r1.Kind != "ZTE" || !r1.Supported {
		t.Fatalf("expected ZTE: %+v", r1)
	}
	r2 := ResolveVmRoute(map[string]any{"spuCode": "sc-cloud-pc-02"}, nil)
	if r2.Kind != "SCG" || !r2.Supported {
		t.Fatalf("expected SCG: %+v", r2)
	}
	r3 := ResolveVmRoute(map[string]any{"spuCode": "mystery"}, nil)
	if r3.Kind != "UNKNOWN" || r3.Supported {
		t.Fatalf("expected UNKNOWN unsupported: %+v", r3)
	}
	if allow, _ := RouteGate(&r3); allow {
		t.Fatal("UNKNOWN route must be rejected by RouteGate")
	}

	if ClassifyZteError("CERT_HAS_EXPIRED 到期") != "hard" {
		t.Fatal("hard cert error must take precedence over soft 到期")
	}
	if ClassifyZteError("code=4001 未登录") != "tokenRetry" {
		t.Fatal("4001 must be tokenRetry")
	}
	if ClassifyZteError("当前计费周期时长已用完") != "soft" {
		t.Fatal("billing exhausted must be soft")
	}

	if ResolveInnerRoute("2409:8c00::1").Path != "raw" {
		t.Fatal("IPv6 must route to raw")
	}
	if ResolveInnerRoute("10.1.2.3").Path != "tls" {
		t.Fatal("IPv4 must route to tls")
	}
	if ResolveInnerRoute("not-an-ip.local").Path != "reject" {
		t.Fatal("hostname must be rejected")
	}
}

func TestCagCryptoAndBlobs(t *testing.T) {
	key, iv := DeriveCagAesKeyIv(0x11223344, 0x55667788)
	if len(key) != 32 || len(iv) != 16 {
		t.Fatalf("unexpected key/iv lens: %d/%d", len(key), len(iv))
	}
	if !bytes.HasPrefix(iv, []byte("02x")) {
		t.Fatalf("expected literal 02x prefix in iv, got %q", string(iv))
	}

	dir := t.TempDir()
	t.Setenv("CTYUN_PLATFORM_DIR", dir)
	writePlatformTest(t, dir, "ydpc-zte.json", map[string][]byte{"key": bytes.Repeat([]byte{1}, 32), "iv": bytes.Repeat([]byte{2}, 16)})
	uas, err := config.ReadUAS("ydpc-zte.json")
	if err != nil {
		t.Fatal(err)
	}
	u := cagUAS{uas}
	enc := u.encryptBody(map[string]any{"b": 2, "a": 1})
	for _, bad := range []struct {
		status int
		body   string
	}{{502, "<html>Bad Gateway</html>"}, {200, ""}, {502, `{"ZTE_Security_Params":"invalid"}`}} {
		if _, err := u.decodeResponse(bad.status, bad.body); err == nil || cagResponseFailure(err).ConfigErr != nil {
			t.Fatal("transient gateway failure classified as configuration")
		}
	}
	if _, err := u.decodeResponse(200, `{"ZTE_Security_Params":"invalid","accessToken":"untrusted"}`); err == nil || cagResponseFailure(err).ConfigErr == nil {
		t.Fatal("invalid encrypted response accepted")
	}
	dec, err := u.decodeResponse(200, `{"ZTE_Security_Params":"`+enc+`"}`)
	if err != nil || intOf(dec["a"], 0) != 1 || intOf(dec["b"], 0) != 2 {
		t.Fatalf("ZteEncryptBody/Decrypt failed: %+v %v", dec, err)
	}

	blobV6, err := BuildCagAuthBlob("2409:8c00::1", 5100, "c0d88cfc-9135-4e24-8fe9-8a3e2af49172", true)
	if err != nil || len(blobV6) != 220 || blobV6[188] != 0x51 {
		t.Fatalf("unexpected IPv6 blob: len=%d err=%v", len(blobV6), err)
	}
	blobV4, err := BuildCagAuthBlob("10.20.30.40", 60063, "c0d88cfc-9135-4e24-8fe9-8a3e2af49172", false)
	if err != nil || len(blobV4) != 220 || blobV4[188] != 0x50 {
		t.Fatalf("unexpected IPv4 blob: len=%d err=%v", len(blobV4), err)
	}

	// SCG custom AES-128-CTR is self-inverse
	plain := []byte("sc-auth-code|vm-1234567890-abcdef")
	writePlatformTest(t, dir, "ydpc-scg.json", map[string][]byte{"key": bytes.Repeat([]byte{3}, 16), "counter": make([]byte, 8), "client": make([]byte, 26), "ext": make([]byte, 22), "attach": make([]byte, 6), "mouse": make([]byte, 10)})
	scg, err := readSCG()
	if err != nil {
		t.Fatal(err)
	}
	ct := scg.scgAesCtrStream(plain)
	if bytes.Equal(ct, plain) {
		t.Fatal("ctr output equals plaintext")
	}
	if !bytes.Equal(scg.scgAesCtrStream(ct), plain) {
		t.Fatalf("ctr roundtrip failed: %s", hex.EncodeToString(ct))
	}
}

func TestCAGRequiresProviderInstallationFile(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("CTYUN_DATA_DIR", dir)
	t.Setenv("YDPC_INSTALLINFO", "")
	file := filepath.Join(dir, "mock.ini")
	if err := os.WriteFile(file, []byte("[PublicKey]\ncsap_id=example-only-key\n"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("INSTALLINFO_PATH", file)
	if _, err := operatorCAGCipher(); err == nil {
		t.Fatal("must not use another provider's file")
	}
	t.Setenv("YDPC_INSTALLINFO", file)
	t.Setenv("CTYUN_PLATFORM_DIR", dir)
	cfg := map[string][]byte{"key": make([]byte, 32), "iv": make([]byte, 16)}
	writePlatformTest(t, dir, "ecloud-desktop.json", cfg)
	if _, err := operatorCAGCipher(); !errors.Is(err, config.ErrPlatformConfig) {
		t.Fatal("unexpected cross-provider key reuse")
	}
	writePlatformTest(t, dir, "ydpc-zte.json", cfg)
	if _, err := operatorCAGCipher(); err != nil {
		t.Fatal(err)
	}
}

func writePlatformTest(t *testing.T, dir, name string, data any) {
	t.Helper()
	raw, err := json.Marshal(data)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, name), raw, 0600); err != nil {
		t.Fatal(err)
	}
}

func TestOperatorResources(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("CTYUN_PLATFORM_DIR", dir)
	cli := NewClient(map[string]any{}, Deps{})
	if _, _, err := cli.Soho.GetVerificationCode(); !errors.Is(err, config.ErrPlatformConfig) {
		t.Fatalf("captcha: %v", err)
	}
	if _, err := readCEM(); !errors.Is(err, config.ErrPlatformConfig) || !strings.Contains(err.Error(), "ydpc-cem.json") {
		t.Fatal("missing CEM configuration hidden")
	}
	if _, err := RunScgSession(ScgSessionOptions{}); !errors.Is(err, config.ErrPlatformConfig) {
		t.Fatalf("SCG: %v", err)
	}
	writePlatformTest(t, dir, "ydpc-soho.json", map[string]any{"app_key": strings.Repeat("a", 64), "secret": make([]byte, 32)})
	if hdr, err := cli.Soho.buildHeadersAndSign("POST", "/test", "", false); err != nil || hdr.Get("X-SOHO-AppKey") != strings.Repeat("a", 64) || hdr.Get("X-SOHO-Signature") == "" {
		t.Fatal("SOHO headers", err)
	}
	key, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	writePlatformTest(t, dir, "ydpc-cem.json", map[string]any{"client_id": "example-only-key", "public_key": der})
	if cem, err := readCEM(); err != nil || cem.headers("").Get("gzs-client-id") != "example-only-key" {
		t.Fatal("CEM client", err)
	}
	t.Setenv("CTYUN_DATA_DIR", dir)
	if err := os.WriteFile(filepath.Join(dir, "terminal.uuid"), []byte("00112233-4455-6677-8899-aabbccddeeff"), 0600); err != nil {
		t.Fatal(err)
	}
	desktop, err := readZTEDesktop()
	if err != nil || hex.EncodeToString(desktop.guidBytes) != "33221100554477668899aabbccddeeff" {
		t.Fatal("GUID encoding", err)
	}
}

func TestMissingConfigPausesOnlyDataPlane(t *testing.T) {
	t.Setenv("CTYUN_PLATFORM_DIR", t.TempDir())
	paused := make(chan struct{}, 1)
	vm := map[string]any{"userServiceId": int64(1), "vmStatus": "运行中", "vendor": "SCG"}
	features := map[string]any{"autoBoot": false, "controlPlaneKeepalive": false, "mqttKeepAlive": false}
	cli := NewClient(map[string]any{"features": features, "vms": []map[string]any{vm}}, Deps{AppendLog: func(_, msg, _, _, _ string) {
		if strings.Contains(msg, "ydpc-soho.json") {
			paused <- struct{}{}
		}
	}})
	cli.lastVmsRefAt = time.Now()
	cli.runTick()
	select {
	case <-paused:
	case <-time.After(2 * time.Second):
		t.Fatal("missing platform configuration not reported")
	}
	if cli.IsDataPlaneActive(1) {
		t.Fatal("paused task suppresses control plane")
	}
	cli.mu.Lock()
	first := cli.dataPlaneTasks["1"]
	cli.mu.Unlock()
	vm["vmStatus"] = "关机"
	cli.runTick()
	vm["vmStatus"] = "运行中"
	cli.runTick()
	cli.mu.Lock()
	current := cli.dataPlaneTasks["1"]
	cli.mu.Unlock()
	if first == nil || first != current {
		t.Fatal("automatic retry should be paused")
	}
	vm["vmStatus"] = "关机"
	features["autoBoot"] = true
	cli.autoBoot(1)
	if desc := cli.DescribeVmKeepAlive(vm); desc["tone"] != "warn" || !strings.Contains(strOf(desc["hintText"]), "ydpc-soho.json") {
		t.Fatal("auto boot error hidden")
	}
	cli.StopDataPlaneTask(1)
	cli.mu.Lock()
	defer cli.mu.Unlock()
	if cli.dataPlaneTasks["1"] != nil {
		t.Fatal("explicit stop must remove paused state")
	}
}

func TestUnknownRouteReleasesControlPlane(t *testing.T) {
	cli := NewClient(map[string]any{}, Deps{})
	task := &dataPlaneTask{running: true}
	cli.dataPlaneTasks["1"] = task
	for i := 0; i < DataPlaneFailLimit; i++ {
		cli.startDataPlaneTask(nil, 1)
		if cli.acceptDataPlaneRoute(task, 1, ResolveVmRoute(nil, nil)) {
			t.Fatal("unknown route allowed")
		}
	}
	if cli.IsDataPlaneActive(1) {
		t.Fatal("control heartbeat still suppressed")
	}
	if !cli.acceptDataPlaneRoute(task, 1, ResolveVmRoute(nil, map[string]any{"cagIp": "127.0.0.1"})) {
		t.Fatal("route recovery rejected")
	}
	cli.noteDataPlaneProgress(task, 1)
	if !cli.IsDataPlaneActive(1) {
		t.Fatal("recovered route should suppress duplicate heartbeats")
	}
}

func TestTerminalIdentityAndGeneratedFrames(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("CTYUN_DATA_DIR", dir)
	t.Setenv("CTYUN_PLATFORM_DIR", dir)
	if id, err := terminalID(false); err != nil || id != "" {
		t.Fatal("expected uninitialized identity")
	}
	if _, e := os.Stat(filepath.Join(dir, "terminal.uuid")); !os.IsNotExist(e) {
		t.Fatal("diagnostics wrote identity")
	}
	var group sync.WaitGroup
	ids := make(chan string, 12)
	for range cap(ids) {
		group.Go(func() {
			id, err := terminalID(true)
			if err != nil {
				t.Error(err)
			}
			ids <- id
		})
	}
	group.Wait()
	close(ids)
	z, err := readZTEDesktop()
	if err != nil {
		t.Fatal(err)
	}
	if z.GUID != strings.ToUpper(z.GUID) || string(z.buildTerminalInfoMessage()[11:47]) != z.GUID {
		t.Fatal("expected uppercase terminal identifier on wire")
	}
	for id := range ids {
		if id != z.GUID {
			t.Fatal("terminal identity changed")
		}
	}
	writePlatformTest(t, dir, "ydpc.json", map[string]any{"scg": map[string]any{"key": make([]byte, 16), "counter": make([]byte, 8)}})
	s, err := readSCG()
	if err != nil {
		t.Fatal(err)
	}
	wire := bytes.Join([][]byte{z.Display, z.Input, z.Client, s.Ext, s.Client, s.Attach, s.Mouse}, nil)
	sum := sha256.Sum256(wire)
	if hex.EncodeToString(sum[:]) != "ff74cab2fd870d706a7b0b432a88bb5e50305b6b3651ea72dcb345ca63d1e2b2" {
		t.Fatal("control frame layout changed")
	}
}
