package ecloud

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"sync"
	"testing"
	"time"
)

func TestBuildCagAddLinkMatchesTemplateAndIPv4(t *testing.T) {
	// Verify IPv6 matches real block_00_C2S_108.bin byte-for-byte
	tpl, err := readTemplateFile("post/block_00_C2S_108.bin")
	if err != nil {
		t.Fatalf("readTemplateFile: %v", err)
	}
	port := uint16(5900)
	ip6 := net.ParseIP("2001:db8::1234")
	binary.LittleEndian.PutUint16(tpl[4:6], port)
	copy(tpl[12:28], ip6.To16())
	got := BuildCagAddLink(1, SpiceChannelMain, ip6, port)
	if !bytes.Equal(got, tpl) {
		t.Fatalf("IPv6 ADD_LINK mismatch:\ngot:  %x\nwant: %x", got[:32], tpl[:32])
	}

	// Verify Display priority=3 and IPv4 host-order layout at [8..11]
	got4 := BuildCagAddLink(2, SpiceChannelDisplay, net.ParseIP("10.20.30.40"), 5901)
	if len(got4) != 108 || got4[0] != CagCmdAddLink || got4[1] != 2 {
		t.Fatalf("bad IPv4 ADD_LINK header: %x", got4[:8])
	}
	if got4[6] != 3 {
		t.Fatalf("expected Display priority=3, got %d", got4[6])
	}
	if binary.LittleEndian.Uint16(got4[4:6]) != 5901 {
		t.Fatalf("bad port: %d", binary.LittleEndian.Uint16(got4[4:6]))
	}
	// 10.20.30.40 -> 0x0A141E28 in host-order uint32 LE -> 28 1e 14 0a
	if want := uint32(0x0A141E28); binary.LittleEndian.Uint32(got4[8:12]) != want {
		t.Fatalf("bad IPv4 host-order dword: got 0x%08x, want 0x%08x", binary.LittleEndian.Uint32(got4[8:12]), want)
	}
	for i := 12; i < 28; i++ {
		if got4[i] != 0 {
			t.Fatalf("expected zero IPv6 field for IPv4 packet at offset %d", i)
		}
	}
}

func TestBuildRedqLinkMessMatchesTemplate(t *testing.T) {
	tpl, err := readTemplateFile("post/block_02_C2S_163.bin")
	if err != nil {
		t.Fatalf("readTemplateFile: %v", err)
	}
	k := "12345678"
	vmid := "abcdef01-2345-6789-abcd-ef0123456789"
	copy(tpl[0x32:0x5E], k+vmid)
	got := BuildRedqLinkMess(0, SpiceChannelMain, 0, nil, []uint32{SpiceMainCapsDefault}, k, vmid, 1)
	if !bytes.Equal(got, tpl) {
		for i := 0; i < len(got) && i < len(tpl); i++ {
			if got[i] != tpl[i] {
				t.Fatalf("REDQ LinkMess mismatch at offset 0x%x: got 0x%02x, want 0x%02x", i, got[i], tpl[i])
			}
		}
		t.Fatalf("REDQ LinkMess length mismatch: got %d, want %d", len(got), len(tpl))
	}
}

func TestSpiceSessionLoopbackEndToEnd(t *testing.T) {
	clientConn, serverConn := net.Pipe()
	defer clientConn.Close()
	defer serverConn.Close()

	var serverErr error
	var mu sync.Mutex
	gotMainHeartAck := make(chan struct{}, 1)
	gotDisplayInit := make(chan []byte, 1)
	gotInputPos := make(chan []byte, 1)
	gotInputKey := make(chan []byte, 1)

	// Helper to write a CagMux 0x0A DATA frame from mock server
	var srvWriteMu sync.Mutex
	sendMux := func(linkID byte, payload []byte) {
		srvWriteMu.Lock()
		defer srvWriteMu.Unlock()
		var hdr [4]byte
		hdr[0] = CagCmdData
		hdr[1] = linkID
		binary.LittleEndian.PutUint16(hdr[2:4], uint16(len(payload)))
		_, _ = serverConn.Write(hdr[:])
		_, _ = serverConn.Write(payload)
	}

	buildLinkReply := func() []byte {
		body := make([]byte, 314+8)
		// error = 0, num_comm=1, num_chan=1, caps_off=314
		binary.LittleEndian.PutUint32(body[0x12E:0x132], 1)
		binary.LittleEndian.PutUint32(body[0x132:0x136], 1)
		binary.LittleEndian.PutUint32(body[0x136:0x13A], 314)
		hdr := make([]byte, 16)
		copy(hdr[0:4], "REDQ")
		binary.LittleEndian.PutUint32(hdr[4:8], 2)
		binary.LittleEndian.PutUint32(hdr[8:12], 3)
		binary.LittleEndian.PutUint32(hdr[12:16], uint32(len(body)))
		return append(hdr, body...)
	}

	// Mock CagMux + SPICE server goroutine
	go func() {
		linkBufs := map[byte]*bytes.Buffer{
			1: {}, 2: {}, 3: {},
		}
		linkStage := map[byte]int{
			1: 0, 2: 0, 3: 0, // 0=expect REDQ, 1=expect 128B ticket, 2=SPICE msgs
		}
		var serials [4]uint64
		sendSpice := func(linkID byte, mtype uint16, body []byte) {
			serials[linkID]++
			sendMux(linkID, PackSpiceFullMsg(serials[linkID], mtype, body))
		}

		var hdr [4]byte
		for {
			if _, err := io.ReadFull(serverConn, hdr[:]); err != nil {
				return
			}
			cmd, linkID := hdr[0], hdr[1]
			plen := int(binary.LittleEndian.Uint16(hdr[2:4]))
			pay := make([]byte, plen)
			if plen > 0 {
				if _, err := io.ReadFull(serverConn, pay); err != nil {
					return
				}
			}
			if cmd == CagCmdAddLink {
				if plen != 104 {
					mu.Lock()
					serverErr = io.ErrUnexpectedEOF
					mu.Unlock()
					return
				}
				continue
			}
			if cmd == CagCmdDeleteLink {
				continue
			}
			if cmd != CagCmdData {
				continue
			}
			buf := linkBufs[linkID]
			if buf == nil {
				continue
			}
			buf.Write(pay)

			for {
				st := linkStage[linkID]
				if st == 0 {
					if buf.Len() < 16 {
						break
					}
					raw := buf.Bytes()
					sz := int(binary.LittleEndian.Uint32(raw[12:16]))
					if buf.Len() < 16+sz {
						break
					}
					pkt := make([]byte, 16+sz)
					_, _ = buf.Read(pkt)
					// Verify subchannels carry session_id 0x12345678
					connID := binary.LittleEndian.Uint32(pkt[16:20])
					if linkID > 1 && connID != 0x12345678 {
						mu.Lock()
						serverErr = io.ErrShortWrite
						mu.Unlock()
						return
					}
					sendMux(linkID, buildLinkReply())
					linkStage[linkID] = 1
				} else if st == 1 {
					if buf.Len() < 128 {
						break
					}
					ticket := make([]byte, 128)
					_, _ = buf.Read(ticket)
					// Send link_res = 0
					sendMux(linkID, []byte{0, 0, 0, 0})
					linkStage[linkID] = 2

					if linkID == CagLinkMain {
						// Send MAIN_INIT (32B) with session_id=0x12345678
						initBody := make([]byte, 32)
						binary.LittleEndian.PutUint32(initBody[0:4], 0x12345678)
						binary.LittleEndian.PutUint32(initBody[8:12], 3)
						binary.LittleEndian.PutUint32(initBody[12:16], uint32(SpiceMouseModeClient))
						sendSpice(CagLinkMain, SpiceMsgMainInit, initBody)
						// Send vendor heartbeat req
						sendSpice(CagLinkMain, SpiceMsgMainHeartbeatReq, []byte{0x00})
					}
				} else {
					if buf.Len() < SpiceFullHeaderSize {
						break
					}
					raw := buf.Bytes()
					mtype := binary.LittleEndian.Uint16(raw[8:10])
					msize := int(binary.LittleEndian.Uint32(raw[10:14]))
					if buf.Len() < SpiceFullHeaderSize+msize {
						break
					}
					full := make([]byte, SpiceFullHeaderSize+msize)
					_, _ = buf.Read(full)
					body := full[SpiceFullHeaderSize:]

					switch linkID {
					case CagLinkMain:
						if mtype == SpiceMsgcMainHeartbeatAck {
							select {
							case gotMainHeartAck <- struct{}{}:
							default:
							}
						}
					case CagLinkDisplay:
						if mtype == SpiceMsgcDisplayInit {
							select {
							case gotDisplayInit <- append([]byte(nil), body...):
							default:
							}
							// Push SURFACE_CREATE (1920x1080), STREAM_CREATE (H.264), STREAM_DATA_EX (with 12B FRAME_EX + SPS/IDR), STREAM_DATA (delta)
							surf := make([]byte, 20)
							binary.LittleEndian.PutUint32(surf[4:8], 1920)
							binary.LittleEndian.PutUint32(surf[8:12], 1080)
							binary.LittleEndian.PutUint32(surf[16:20], 1)
							sendSpice(CagLinkDisplay, SpiceMsgDisplaySurfaceCreate, surf)

							sc := make([]byte, 51)
							binary.LittleEndian.PutUint32(sc[4:8], 7) // stream id=7
							sc[8] = 0x04                              // desktop stream flag
							sc[9] = SpiceCodecH264                    // CMSSZTE H.264 = 2!
							binary.LittleEndian.PutUint32(sc[18:22], 1920)
							binary.LittleEndian.PutUint32(sc[22:26], 1080)
							binary.LittleEndian.PutUint32(sc[42:46], 1080) // bottom
							binary.LittleEndian.PutUint32(sc[46:50], 1920) // right
							sendSpice(CagLinkDisplay, SpiceMsgDisplayStreamCreate, sc)

							// STREAM_DATA_EX with 1 clip rect + 12B FRAME_EX prefix + Annex-B SPS(0x67)/IDR(0x65)
							annexBKey := []byte{0x00, 0x00, 0x00, 0x01, 0x67, 0x42, 0xE0, 0x28, 0x00, 0x00, 0x00, 0x01, 0x65, 0x88}
							withFrameEx := append(make([]byte, 12), annexBKey...)
							ex := make([]byte, 8+1+4+16+4+len(withFrameEx))
							binary.LittleEndian.PutUint32(ex[0:4], 7)
							binary.LittleEndian.PutUint32(ex[4:8], 100)
							ex[8] = 1 // RECTS
							binary.LittleEndian.PutUint32(ex[9:13], 1)
							binary.LittleEndian.PutUint32(ex[29:33], uint32(len(withFrameEx)))
							copy(ex[33:], withFrameEx)
							sendSpice(CagLinkDisplay, SpiceMsgDisplayStreamDataEx, ex)

							// Standard STREAM_DATA delta frame (NAL type 1)
							annexBDelta := []byte{0x00, 0x00, 0x00, 0x01, 0x41, 0x9A, 0x11}
							sd := make([]byte, 12+len(annexBDelta))
							binary.LittleEndian.PutUint32(sd[0:4], 7)
							binary.LittleEndian.PutUint32(sd[4:8], 133)
							binary.LittleEndian.PutUint32(sd[8:12], uint32(len(annexBDelta)))
							copy(sd[12:], annexBDelta)
							sendSpice(CagLinkDisplay, SpiceMsgDisplayStreamData, sd)
						}
					case CagLinkInputs:
						if mtype == SpiceMsgcInputsMousePosition {
							select {
							case gotInputPos <- append([]byte(nil), body...):
							default:
							}
						}
						if mtype == SpiceMsgcInputsKeyDown {
							select {
							case gotInputKey <- append([]byte(nil), body...):
							default:
							}
						}
					}
				}
			}
		}
	}()

	gotSurface := make(chan [2]uint32, 1)
	gotFrames := make(chan []byte, 4)

	ep := &SpiceEndpoint{
		VMIP:       net.ParseIP("2001:db8::1234"),
		VMPort:     60063,
		SessionKey: "12345678",
		VMID:       "abcdef01-2345-6789-abcd-ef0123456789",
	}
	readOnly := make(chan struct{}, 1)
	mux := NewCagMuxConn(clientConn)
	sess, err := StartSpiceSession(mux, ep, RemoteEvents{
		OnStatus: func(stage, message string) {
			if stage == "readonly" {
				readOnly <- struct{}{}
			}
		},
		OnSurface: func(w, h uint32) {
			select {
			case gotSurface <- [2]uint32{w, h}:
			default:
			}
		},
		OnVideoFrame: func(binPacket []byte) {
			gotFrames <- binPacket
		},
	})
	if err != nil {
		t.Fatalf("StartSpiceSession failed: %v", err)
	}
	defer sess.Close()

	// Verify 19B DISPLAY_INIT
	select {
	case b := <-gotDisplayInit:
		if len(b) != 19 || b[0] != 1 || b[9] != 1 || b[18] != 3 {
			t.Fatalf("unexpected DISPLAY_INIT payload (%dB): %x", len(b), b)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timeout waiting for DISPLAY_INIT")
	}

	// Verify Main heartbeat ACK
	select {
	case <-gotMainHeartAck:
	case <-time.After(3 * time.Second):
		t.Fatal("timeout waiting for Main heartbeat ACK")
	}

	// Verify Surface event
	select {
	case wh := <-gotSurface:
		if wh[0] != 1920 || wh[1] != 1080 {
			t.Fatalf("unexpected surface: %v", wh)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timeout waiting for surface event")
	}

	// Verify H.264 keyframe (with 12B FRAME_EX stripped) and delta frame
	f1 := <-gotFrames
	if f1[0] != RemoteFrameH264 || f1[1] != 1 {
		t.Fatalf("expected H.264 keyframe, got kind=%d flags=%d", f1[0], f1[1])
	}
	if !bytes.HasPrefix(f1[24:], []byte{0x00, 0x00, 0x00, 0x01, 0x67}) {
		t.Fatalf("expected stripped Annex-B SPS prefix, got %x", f1[24:])
	}
	f2 := <-gotFrames
	if f2[0] != RemoteFrameH264 || f2[1] != 0 {
		t.Fatalf("expected H.264 delta frame, got kind=%d flags=%d", f2[0], f2[1])
	}

	// Verify Inputs C2S mouse position (11B) & key down (4B)
	if err := sess.SendMousePosition(640, 360, 1, 0); err != nil {
		t.Fatalf("SendMousePosition: %v", err)
	}
	if err := sess.SendKeyDown(0x1E); err != nil {
		t.Fatalf("SendKeyDown: %v", err)
	}
	select {
	case p := <-gotInputPos:
		if len(p) != 11 || binary.LittleEndian.Uint32(p[0:4]) != 640 || binary.LittleEndian.Uint32(p[4:8]) != 360 || binary.LittleEndian.Uint16(p[8:10]) != 1 {
			t.Fatalf("bad mouse position bytes: %x", p)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timeout waiting for mouse position")
	}
	select {
	case k := <-gotInputKey:
		if len(k) != 4 || binary.LittleEndian.Uint32(k) != 0x1E {
			t.Fatalf("bad key down bytes: %x", k)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timeout waiting for key down")
	}

	if _, err := serverConn.Write(BuildCagDeleteLink(CagLinkInputs)); err != nil {
		t.Fatal(err)
	}
	select {
	case <-readOnly:
		if sess.InputsAvailable() || sess.SendKeyDown(0x1e) == nil {
			t.Fatal("disconnected input channel still accepted keys")
		}
	case <-time.After(time.Second):
		t.Fatal("no view-only status after Inputs disconnect")
	}
	mu.Lock()
	if serverErr != nil {
		t.Fatalf("mock server error: %v", serverErr)
	}
	mu.Unlock()
}

func TestConcurrentRemoteSessionRestore(t *testing.T) {
	dir := t.TempDir()
	store := NewSessionStore(dir + "/sessions.json")
	store.Put("account", PersistedSession{Username: "demo", AccessToken: "fixture", ServerLoginUID: "recorded"})
	c := NewClient(map[string]any{"id": "account", "user": "demo", "ecloudDeviceUid": "device"}, Deps{SessionStore: store, RateLimiter: NewLoginRateLimiter(dir + "/limits.json")})
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			if err := c.EnsureSession(); err != nil {
				t.Error(err)
			}
			if c.ensureHTTP().AccessToken() != "fixture" {
				t.Error("session not restored")
			}
		})
	}
	wg.Wait()
}
