package config

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"os"
	"strings"
)

// GatewayTLS adds operator-provided roots only to the mobile desktop gateways.
// Go verifies both the trust chain and the DNS name or IP SAN.
func GatewayTLS(host string) (*tls.Config, error) {
	if strings.TrimSpace(host) == "" {
		return nil, errors.New("网关 TLS 缺少主机名或 IP")
	}
	cfg := &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}
	path := strings.TrimSpace(os.Getenv("CTYUN_GATEWAY_CA_FILE"))
	if path == "" {
		return cfg, nil
	}
	pem, err := os.ReadFile(path)
	if err != nil {
		return nil, errors.New("无法读取 CTYUN_GATEWAY_CA_FILE 指定的网关证书")
	}
	roots, err := x509.SystemCertPool()
	if err != nil {
		return nil, err
	}
	if !roots.AppendCertsFromPEM(pem) {
		return nil, errors.New("CTYUN_GATEWAY_CA_FILE 未包含有效的 PEM 证书")
	}
	cfg.RootCAs = roots
	return cfg, nil
}
