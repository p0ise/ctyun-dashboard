package ydpc

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	"ctyun-dashboard/internal/config"
)

func TestGatewayTLSChecksTrustAndName(t *testing.T) {
	var received atomic.Int32
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { received.Add(1); w.WriteHeader(http.StatusOK) }))
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.StartTLS()
	defer srv.Close()
	addr := srv.Listener.Addr().(*net.TCPAddr)
	request := func() error {
		_, _, err := cagHTTPSRequest(addr.IP.String(), addr.Port, "/probe", "", "", map[string]string{})
		return err
	}
	t.Setenv("CTYUN_GATEWAY_CA_FILE", "")
	var untrusted x509.UnknownAuthorityError
	if err := request(); !errors.As(err, &untrusted) || received.Load() != 0 {
		t.Fatalf("untrusted gateway received HTTP request or unexpected rejection: %v", err)
	}
	path := filepath.Join(t.TempDir(), "ca.pem")
	t.Setenv("CTYUN_GATEWAY_CA_FILE", path)
	if err := request(); err == nil {
		t.Fatal("missing CA file ignored")
	}
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	if err := request(); err != nil || received.Load() != 1 {
		t.Fatalf("trusted test endpoint failed: %v", err)
	}
	cfg, err := config.GatewayTLS("wrong-name.invalid")
	if err != nil {
		t.Fatal(err)
	}
	c, err := tls.Dial("tcp", addr.String(), cfg)
	if c != nil {
		c.Close()
	}
	var mismatch x509.HostnameError
	if !errors.As(err, &mismatch) {
		t.Fatalf("expected name mismatch, got %v", err)
	}
}
