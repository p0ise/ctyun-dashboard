package ydpc

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"
)

var ztecRawHB = []byte{0x0A, 0x00, 0x00, 0x00}

// BuildCagAuthHeadShort builds the 50B short ZTEC pre-auth head for IPv6 raw data plane.
func BuildCagAuthHeadShort() []byte {
	b := make([]byte, 50)
	copy(b[0:4], "ZTEC")
	binary.LittleEndian.PutUint16(b[4:6], 0x002c)
	binary.LittleEndian.PutUint32(b[6:10], 101)
	_, _ = rand.Read(b[10:14])
	binary.LittleEndian.PutUint32(b[14:18], 0x000000dc)
	copy(b[34:38], []byte{0x03, 0x00, 0x8c, 0x0c})
	return b
}

// BuildCagAuthBlob builds the 220B ZTEC auth blob shared by IPv6 raw (tag 0x51) and IPv4 TLS (tag 0x50).
func BuildCagAuthBlob(innerHost string, port uint32, vmID string, isIPv6 bool) ([]byte, error) {
	if len(vmID) != 36 {
		return nil, fmt.Errorf("vmId must be 36 ASCII chars, got %d", len(vmID))
	}
	h := strings.TrimSpace(strings.SplitN(innerHost, "%", 2)[0])
	ip := net.ParseIP(h)
	if ip == nil {
		return nil, fmt.Errorf("invalid innerHost: %s", innerHost)
	}
	b := make([]byte, 220)
	binary.LittleEndian.PutUint32(b[0:4], port)
	if isIPv6 {
		ip16 := ip.To16()
		if len(ip16) != 16 {
			return nil, errors.New("invalid IPv6 address")
		}
		copy(b[4:20], ip16)
		b[188] = 0x51
	} else {
		ip4 := ip.To4()
		if len(ip4) != 4 {
			return nil, errors.New("invalid IPv4 address")
		}
		copy(b[4:8], ip4)
		b[188] = 0x50
	}
	copy(b[20:56], []byte(vmID))
	_, _ = rand.Read(b[60:188])
	return b, nil
}

type RawDialResult struct {
	Conn net.Conn
	Conv uint32
}

func DialCagTcpRaw(host string, port int, innerHost string, innerPort int, vmID string, timeout time.Duration) (*RawDialResult, error) {
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(host, strconv.Itoa(port)), timeout)
	if err != nil {
		return nil, err
	}
	_ = conn.SetDeadline(time.Now().Add(timeout))
	if _, err := conn.Write(BuildCagAuthHeadShort()); err != nil {
		_ = conn.Close()
		return nil, err
	}
	ack50 := make([]byte, 50)
	if _, err := io.ReadFull(conn, ack50); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("ztec50 ack failed: %w", err)
	}
	if !bytes.Equal(ack50[0:4], []byte("ZTEC")) {
		_ = conn.Close()
		return nil, errors.New("ztec50 bad magic")
	}
	conv := binary.LittleEndian.Uint32(ack50[14:18])

	blob, err := BuildCagAuthBlob(innerHost, uint32(innerPort), vmID, true)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	if _, err := conn.Write(blob); err != nil {
		_ = conn.Close()
		return nil, err
	}
	ack36 := make([]byte, 36)
	if _, err := io.ReadFull(conn, ack36); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("ztec36 ack failed: %w", err)
	}
	if ack36[4] != 0x01 {
		_ = conn.Close()
		return nil, fmt.Errorf("ztec36 auth rejected (byte4=0x%02x)", ack36[4])
	}
	_ = conn.SetDeadline(time.Time{})
	return &RawDialResult{Conn: conn, Conv: conv}, nil
}

func buildRawAddLink(linkID byte) []byte {
	b := make([]byte, 158)
	b[0] = 0x1A
	b[1] = linkID
	binary.LittleEndian.PutUint16(b[2:4], 154)
	pay := b[4:]
	binary.LittleEndian.PutUint16(pay[0:2], 3246)
	pay[2] = 0x09
	copy(pay[4:8], []byte{0x01, 0x00, 0x00, 0x7f})
	pay[0x54] = 0x0c
	return b
}

func buildRawPrimeData(linkID byte) []byte {
	b := make([]byte, 1692)
	b[0] = 0x0A
	b[1] = linkID
	binary.LittleEndian.PutUint16(b[2:4], 1688)
	body := b[4:]
	body[8] = 0x12
	body[528] = 0x01
	body[537] = 0x01
	return b
}

type RawZtecCounters struct {
	HBSent    int
	HBRecv    int
	OK        int
	LinksSent int
	DataSent  int
	Error     string
}

func KeepaliveRawZtecLoop(conn net.Conn, holdSeconds int, shouldStop func() bool) RawZtecCounters {
	if holdSeconds <= 0 {
		holdSeconds = 900
	}
	var out RawZtecCounters
	done := make(chan struct{})
	var rxErr string
	go func() {
		defer close(done)
		buf := make([]byte, 4096)
		for {
			_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
			n, err := conn.Read(buf)
			if n > 0 {
				add := n / 4
				if add < 1 {
					add = 1
				}
				out.HBRecv += add
			}
			if err != nil {
				var ne net.Error
				if errors.As(err, &ne) && ne.Timeout() {
					if shouldStop != nil && shouldStop() {
						return
					}
					continue
				}
				rxErr = err.Error()
				return
			}
		}
	}()

	// Prime links 7, 8 + DATA on link 7
	for _, lid := range []byte{7, 8} {
		if _, err := conn.Write(buildRawAddLink(lid)); err != nil {
			out.Error = err.Error()
			_ = conn.Close()
			<-done
			return out
		}
		out.LinksSent++
	}
	if _, err := conn.Write(buildRawPrimeData(7)); err != nil {
		out.Error = err.Error()
		_ = conn.Close()
		<-done
		return out
	}
	out.DataSent++

	deadline := time.Now().Add(time.Duration(holdSeconds) * time.Second)
	lastDataAt := time.Now()
	hbTicker := time.NewTicker(time.Second)
	defer hbTicker.Stop()

	for time.Now().Before(deadline) {
		if shouldStop != nil && shouldStop() {
			break
		}
		select {
		case <-done:
			out.Error = rxErr
			if out.HBRecv > 0 {
				out.OK = 1
			}
			return out
		case <-hbTicker.C:
			if time.Since(lastDataAt) >= 60*time.Second {
				if _, err := conn.Write(buildRawPrimeData(7)); err != nil {
					out.Error = err.Error()
					_ = conn.Close()
					<-done
					return out
				}
				out.DataSent++
				lastDataAt = time.Now()
			}
			if _, err := conn.Write(ztecRawHB); err != nil {
				out.Error = err.Error()
				_ = conn.Close()
				<-done
				return out
			}
			out.HBSent++
		}
	}
	_ = conn.Close()
	<-done
	if out.HBRecv > 0 {
		out.OK = 1
	}
	return out
}
