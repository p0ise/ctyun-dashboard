package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strings"
)

// DecodeObject preserves integer platform IDs across API responses, account
// snapshots and persistence. Settings, durations and other metrics retain
// encoding/json's float64 representation.
func DecodeObject(raw []byte, dst *map[string]any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var obj map[string]any
	if err := dec.Decode(&obj); err != nil {
		return err
	}
	if dec.Decode(new(any)) != io.EOF {
		return errors.New("unexpected trailing JSON data")
	}
	if _, err := normalizeNumbers("", obj); err != nil {
		return err
	}
	*dst = obj
	return nil
}

func normalizeNumbers(key string, value any) (any, error) {
	switch v := value.(type) {
	case json.Number:
		switch key {
		case "userId", "tenantId", "desktopId", "objId", "poolId", "prodInstId", "groupId", "userServiceId", "vmId", "vmID", "vmid", "traceId", "challengeId", "qrCodeId":
			if !strings.ContainsAny(v.String(), ".eE") {
				if n, err := v.Int64(); err == nil {
					return n, nil
				}
				// Opaque IDs wider than int64 must never round through float64.
				return v, nil
			}
		}
		return v.Float64()
	case map[string]any:
		for k, x := range v {
			n, err := normalizeNumbers(k, x)
			if err != nil {
				return nil, err
			}
			v[k] = n
		}
	case []any:
		for i, x := range v {
			n, err := normalizeNumbers("", x)
			if err != nil {
				return nil, err
			}
			v[i] = n
		}
	}
	return value, nil
}
