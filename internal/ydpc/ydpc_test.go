package ydpc

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"sync"
	"testing"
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

	enc := ZteEncryptBody(map[string]any{"b": 2, "a": 1})
	dec, err := ZteDecryptSecurityParams(enc)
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
	ct := scgAesCtrStream(plain)
	if bytes.Equal(ct, plain) {
		t.Fatal("ctr output equals plaintext")
	}
	if !bytes.Equal(scgAesCtrStream(ct), plain) {
		t.Fatalf("ctr roundtrip failed: %s", hex.EncodeToString(ct))
	}
}
