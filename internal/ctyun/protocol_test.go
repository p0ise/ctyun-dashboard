package ctyun

import (
	"encoding/binary"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestDesktopTunnelUsesWebSocketAuthority(t *testing.T) {
	for _, tc := range []struct{ gateway, port string }{{"edge.example.invalid:8443", "8443"}, {"edge.example.invalid", "443"}} {
		u, payload, err := desktopTunnel(tc.gateway, "17", map[string]any{"clinkHost": "other.example.invalid", "clinkPort": "9443", "host": "inner", "port": 5100})
		if err != nil {
			t.Fatal(err)
		}
		var msg map[string]any
		if err = json.Unmarshal(payload, &msg); err != nil {
			t.Fatal(err)
		}
		if u != "wss://"+tc.gateway+"/clinkProxy/17/MAIN" || msg["host"] != "edge.example.invalid" || msg["port"] != tc.port || msg["servername"] != "inner:5100" {
			t.Fatalf("%s %s", u, payload)
		}
	}
}

func TestDesktopWireIDs(t *testing.T) {
	cli := NewClient(map[string]any{}, Deps{})
	cli.httpCli.Transport = roundTripFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"userId":9007199254740993,"tenantId":12345678,"desktopId":123456789,"userName":"用户A"}`))}, nil
	})
	data, _, err := cli.doJSON(http.MethodGet, "https://example.invalid", http.Header{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	cli.LoginInfo = data
	headers := cli.GetSignedHeaders(nil)
	if headers.Get("ctg-userid") != "9007199254740993" || headers.Get("ctg-tenantid") != "12345678" {
		t.Fatal("signed header IDs changed")
	}
	ts := headers.Get("ctg-timestamp")
	if headers.Get("ctg-signaturestr") != md5Hex(DeviceType+ts+"12345678"+ts+"9007199254740993"+Version) {
		t.Fatal("signature did not use decimal IDs")
	}
	for _, expected := range []string{"9007199254740993", `"000042"`} {
		packet, err := desktopIdentity(cli.LoginSnapshot())
		if err != nil {
			t.Fatal(err)
		}
		var body map[string]json.RawMessage
		if err = json.Unmarshal(packet[14:], &body); err != nil {
			t.Fatal(err)
		}
		if string(body["userId"]) != expected || int(binary.LittleEndian.Uint32(packet[6:])) != len(packet)-14 {
			t.Fatalf("Type 118: %s", packet[14:])
		}
		data["userId"] = "000042"
	}
	pkt, err := desktopClaim(strAny(data["desktopId"]), "token", "device", "用户A")
	if err != nil || binary.LittleEndian.Uint32(pkt[6:]) != 123456789 {
		t.Fatal("Type 112 lost desktop ID", err)
	}
	if _, err = desktopClaim("4294967296", "", "", ""); err == nil {
		t.Fatal("overflowing Type 112 ID accepted")
	}
	if strAny(float64(12345678)) != "12345678" {
		t.Fatal("legacy numeric ID in scientific notation")
	}
}
