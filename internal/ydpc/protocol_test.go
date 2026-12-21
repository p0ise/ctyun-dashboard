package ydpc

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"net"
	"os"
	"slices"
	"testing"
	"testing/synctest"
	"time"
)

// Feed complete synthetic server frames and retain individual client writes.
type protocolConn struct {
	net.Conn
	input bytes.Buffer
	sent  [][]byte
}

func (c *protocolConn) SetReadDeadline(time.Time) error { return nil }
func (c *protocolConn) Read(b []byte) (int, error)      { return c.input.Read(b) }
func (c *protocolConn) Write(b []byte) (int, error) {
	c.sent = append(c.sent, bytes.Clone(b))
	return len(b), nil
}

func TestScgHandshake(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	spki, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	t.Setenv("CTYUN_PLATFORM_DIR", dir)
	writePlatformTest(t, dir, "ydpc-scg.json", map[string][]byte{"key": make([]byte, 16), "counter": make([]byte, 8)})
	resources, err := readSCG()
	if err != nil {
		t.Fatal(err)
	}
	const sid = 76543
	for _, tc := range []struct {
		name                 string
		session, displayCode uint32
		wantChannels         []string
	}{
		{"zero session", 0, 0, []string{"MAIN"}},
		{"display refused", 123, 1, []string{"MAIN"}},
		{"complete", 123, 0, []string{"MAIN", "DISPLAY", "INPUTS", "CURSOR"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := new(protocolConn)
			push := func(ch uint64, p []byte) { c.input.Write(packScgFrame(scgDataType, sid, ch, p)) }
			auth := func(ch uint64, code uint32) {
				push(ch, append([]byte("REDQ"), spki...))
				push(ch, binary.LittleEndian.AppendUint32(nil, code))
			}
			push(1, scgControl(4, 11))
			push(1, append([]byte("REDQ"), spki...))
			push(1, scgControl(3, 12, 32))
			c.input.Write(packScgFrame(scgControlType, sid, 1, []byte{1, 0, 0, 0}))
			push(1, make([]byte, 4))
			push(1, scgControl(4, 13))
			push(1, scgControl(0x67, tc.session))
			push(1, scgControl(3, 14, 32))
			push(1, scgControl(0x68))
			auth(2, tc.displayCode)
			push(1, scgControl(4, 15))
			push(2, scgControl(0x66))
			auth(3, 0)
			auth(4, 0)
			s := scgSession{conn: c, sid: sid, resources: resources}
			err := s.handshake(345678)
			if (err == nil) != (tc.name == "complete") || !slices.Equal(s.result.Channels, tc.wantChannels) {
				t.Fatalf("channels %v, err %v", s.result.Channels, err)
			}
			var ext []byte
			for _, w := range c.sent {
				if len(w) == 46 {
					ch := byte(binary.LittleEndian.Uint64(w[16:24]))
					if !bytes.Equal(w[42:], []byte{0xf2, 0, 1, ch}) || binary.BigEndian.Uint32(w[34:38]) != 345678 {
						t.Fatalf("channel %d malformed extension %x", ch, w[24:])
					}
					ext = append(ext, ch)
				}
			}
			want := []byte{1, 2, 3, 4}
			if tc.session == 0 {
				want = want[:1]
				if len(c.sent) != 7 {
					t.Fatalf("sent client info or attach after zero session: %d writes", len(c.sent))
				}
			} else if tc.displayCode != 0 {
				want = want[:2]
			}
			if !bytes.Equal(ext, want) {
				t.Fatalf("attempted channels %v, want %v", ext, want)
			}
			if err == nil {
				for _, msg := range [][]byte{scgControl(3, 11), scgControl(1, 12), scgControl(3, 13), scgControl(1, 14), scgControl(3, 15)} {
					want := packScgFrame(scgDataType, sid, 1, msg)
					if !slices.ContainsFunc(c.sent, func(w []byte) bool { return bytes.Equal(w, want) }) {
						t.Fatalf("missing handshake reply %x", msg)
					}
				}
			}
		})
	}
}

func TestZteReadMessageBoundaries(t *testing.T) {
	msg := []byte{4, 0, 1, 0, 0, 0, 42}
	prefix := rawMessageWithPrefix(1, msg)
	suffix := []byte{10, 11, 12, 13, 14}
	for _, mixed := range []bool{true, false} {
		link := &cagMuxLink{}
		link.push(prefix)
		link.push(suffix)
		if mixed {
			link.push(msg)
			link.push(msg)
		} else {
			link.push(prefix)
		}
		s := newRawSpiceState()
		for i := 0; i < 2; i++ {
			typ, b, err := s.readMessage(link, time.Second)
			if err != nil || typ != 4 || !bytes.Equal(b, []byte{42}) {
				t.Fatal("message", i, typ, b, err)
			}
		}
		if mixed && !bytes.Equal(link.buf, msg) {
			t.Fatalf("third frame damaged: %x", link.buf)
		}
		if !mixed && len(s.lastSuffix) != 0 {
			t.Fatalf("stale suffix %x", s.lastSuffix)
		}
	}
}

func TestZteMainConfirmation(t *testing.T) {
	for _, tc := range []struct {
		name    string
		session uint32
		confirm uint16
		ok      bool
	}{
		{"zero session", 0, 0x73, false}, {"missing confirmation", 123, 0, false}, {"channels list", 123, 0x68, true}, {"info", 123, 0x73, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				c := new(protocolConn)
				link := &cagMuxLink{id: 1, mux: &cagMux{conn: c}, notify: make(chan struct{}, 1)}
				desktop := &zteDesktop{Client: zteControl(114, make([]byte, 8))}
				init := scgControl(0x67, tc.session, 2, 1)
				link.push(init)
				if tc.session != 0 {
					time.AfterFunc(time.Millisecond, func() {
						link.push(rawMessageWithPrefix(3, scgControl(4, 42)))
						link.push(make([]byte, 5))
						if tc.confirm != 0 {
							link.push(scgControl(tc.confirm, 1))
						}
					})
				}
				id, err := desktop.initializeMain(link)
				if (err == nil) != tc.ok || (tc.ok && id != tc.session) {
					t.Fatalf("id %d err %v", id, err)
				}
				if tc.session == 0 && len(c.sent) > 0 {
					t.Fatal("attach after invalid session")
				}
			})
		})
	}
}

func TestZteFirstKeepaliveTick(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := new(protocolConn)
		link := &cagMuxLink{id: 1, mux: &cagMux{conn: c}, notify: make(chan struct{}, 1)}
		d := &zteDesktop{Display: zteControl(101, []byte{1}), Input: zteControl(103, []byte{2})}
		started := time.Now()
		result, err := d.hold(link, []*cagMuxLink{link}, TlsSpiceOptions{HoldSeconds: 1, ShouldStop: func() bool { return len(c.sent) > 0 }})
		if err != nil || len(c.sent) != 3 || result.Heartbeats != 1 || time.Since(started) > time.Second/21 {
			t.Fatal("first tick", len(c.sent), result, err)
		}
		if !bytes.Equal(c.sent[0][4:], rawMessageWithPrefix(4, d.Display)) || !bytes.Equal(c.sent[1][4:], rawMessageWithPrefix(5, d.Input)) {
			t.Fatal("wrong initialization order or serial")
		}
	})
}
func TestYdpcNumericIDs(t *testing.T) {
	result, err := (cagUAS{}).decodeResponse(200, `{"vmId":12345678,"userId":9007199254740993}`)
	if err != nil || strOf(result["vmId"]) != "12345678" || strOf(result["userId"]) != "9007199254740993" || strOf(float64(12345678)) != "12345678" {
		t.Fatal(result, err)
	}
}

func TestPartialFramesSurviveReadDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, b := net.Pipe()
		defer a.Close()
		defer b.Close()
		session := scgSession{conn: a}
		first := packScgFrame(scgDataType, 1, 1, scgControl(4, 12))
		second := packScgFrame(scgDataType, 1, 1, scgControl(3, 24))
		go func() {
			b.Write(first[:13])
			time.Sleep(150 * time.Millisecond)
			b.Write(first[13:26])
			time.Sleep(100 * time.Millisecond)
			b.Write(append(first[26:], second...))
		}()
		for i := 0; i < 2; i++ {
			if _, err := session.readFrame(100 * time.Millisecond); !errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatalf("expected partial SCG frame, got %v", err)
			}
		}
		for _, want := range [][]byte{first[24:], second[24:]} {
			f, err := session.readFrame(time.Second)
			if err != nil || !bytes.Equal(f.Payload, want) {
				t.Fatal("lost SCG framing", f, err)
			}
		}
		state := newRawSpiceState()
		link := &cagMuxLink{notify: make(chan struct{}, 1)}
		wire := rawMessageWithPrefix(3, scgControl(4, 12))
		link.push(wire[:15])
		if _, _, err := state.readMessage(link, time.Millisecond); !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatal(err)
		}
		link.push(wire[15:])
		link.push([]byte{1, 2, 3, 4, 5})
		link.push(scgControl(3, 24))
		for i, kind := range []uint16{4, 3} {
			typ, b, err := state.readMessage(link, time.Second)
			if err != nil || typ != kind || binary.LittleEndian.Uint32(b) != uint32(12*(i+1)) {
				t.Fatal("lost ZTE framing", typ, b, err)
			}
		}
	})
}

func TestZteSubchannelSessionIdentity(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := new(protocolConn)
		m := &cagMux{conn: c, links: make(map[byte]*cagMuxLink)}
		opts := TlsSpiceOptions{InnerHost: "192.0.2.1", InnerPort: 5100}
		main, err := m.openLink(opts.InnerHost, opts.InnerPort, "", "")
		if err != nil {
			t.Fatal(err)
		}
		d := new(zteDesktop)
		base := d.buildRawMainREDQ("", "", main.linkUUID, main.traceID, main.redqSpanID)
		// No replies are needed. Each sublink emits its REDQ before timing out.
		d.setupSubChannels(main, opts, 123)
		var ids []byte
		for _, wire := range c.sent {
			if wire[0] != 0x0a {
				continue
			}
			ids = append(ids, wire[1])
			redq := wire[4:]
			if !bytes.Equal(redq[95:111], base[95:111]) || !bytes.Equal(redq[159:209], base[159:209]) {
				t.Fatalf("link %d does not share MAIN identity", wire[1])
			}
		}
		if !bytes.Equal(ids, []byte{3, 2, 4, 6, 7, 8, 5}) {
			t.Fatalf("wrong sublink order %v", ids)
		}
	})
}
