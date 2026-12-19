package ecloud

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/md5"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"math/big"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestVDAgentAutoLogonCryptoAndWireFormat(t *testing.T) {
	if got := zteUrlEncode("user@123!#%"); got != "user%40123%21%23%25" {
		t.Fatalf("zteUrlEncode mismatch: got %q", got)
	}

	md5Hex, xorKey := calcCMSSSessionXorKey("12345678")
	sum := md5.Sum([]byte("12345678"))
	wantMD5 := hex.EncodeToString(sum[:])
	if len(md5Hex) != 32 || md5Hex != wantMD5 {
		t.Fatalf("unexpected md5Hex: got %q want %q", md5Hex, wantMD5)
	}
	var wantKey byte
	for i := 0; i < len(wantMD5); i++ {
		wantKey ^= wantMD5[i]
	}
	wantKey ^= 0x05
	if wantKey == 0 {
		wantKey ^= 0x0a
	}
	if xorKey != wantKey {
		t.Fatalf("xorKey mismatch: got 0x%02x want 0x%02x", xorKey, wantKey)
	}

	// Verify AES-256-CBC hex decryption and plaintext passthrough.
	plainSecret := "P@ssw0rd!2026"
	block, err := aes.NewCipher([]byte(cmssUasAESKey))
	if err != nil {
		t.Fatalf("NewCipher: %v", err)
	}
	padLen := aes.BlockSize - (len(plainSecret) % aes.BlockSize)
	padded := append([]byte(plainSecret), bytes.Repeat([]byte{byte(padLen)}, padLen)...)
	ct := make([]byte, len(padded))
	cipher.NewCBCEncrypter(block, []byte(cmssUasAESIV)).CryptBlocks(ct, padded)
	if got := decodeCMSSAesCbcField(hex.EncodeToString(ct)); got != plainSecret {
		t.Fatalf("decodeCMSSAesCbcField ciphertext mismatch: got %q want %q", got, plainSecret)
	}
	if got, mode := decodeCMSSAesCbcFieldWithMode(hex.EncodeToString(ct)); got != plainSecret || mode != "aes" {
		t.Fatalf("decodeCMSSAesCbcFieldWithMode ciphertext mismatch: got=%q mode=%q", got, mode)
	}
	if got := decodeCMSSAesCbcField("plainUser"); got != "plainUser" {
		t.Fatalf("decodeCMSSAesCbcField plaintext mismatch: got %q", got)
	}
	if got, mode := decodeCMSSAesCbcFieldWithMode("plainUser"); got != "plainUser" || mode != "plain" {
		t.Fatalf("decodeCMSSAesCbcFieldWithMode plaintext mismatch: got=%q mode=%q", got, mode)
	}
	if got, mode := decodeCMSSAesCbcFieldWithMode("   "); got != "" || mode != "empty" {
		t.Fatalf("decodeCMSSAesCbcFieldWithMode empty mismatch: got=%q mode=%q", got, mode)
	}
	if lt, noAD, skipAES := extractCustomLogonFlags(map[string]any{"logonType": 1, "logonNoAD": "1", "encry": 1}); lt != 1 || noAD != "1" || !skipAES {
		t.Fatalf("extractCustomLogonFlags encry=1 mismatch: lt=%d noAD=%q skipAES=%v", lt, noAD, skipAES)
	}
	if lt, noAD, skipAES := extractCustomLogonFlags(map[string]any{"logonType": 1, "encry": 0}); lt != 1 || noAD != "" || skipAES {
		t.Fatalf("extractCustomLogonFlags encry=0 mismatch: lt=%d noAD=%q skipAES=%v", lt, noAD, skipAES)
	}
	if lt, noAD, skipAES := extractCustomLogonFlags(map[string]any{"--logon-noAD": "1"}); lt != 0 || noAD != "1" || skipAES {
		t.Fatalf("extractCustomLogonFlags --logon-noAD mismatch: lt=%d noAD=%q skipAES=%v", lt, noAD, skipAES)
	}
	if lt, noAD, skipAES := extractCustomLogonFlags(map[string]any{"logon_noAD": "1"}); lt != 0 || noAD != "1" || skipAES {
		t.Fatalf("extractCustomLogonFlags logon_noAD mismatch: lt=%d noAD=%q skipAES=%v", lt, noAD, skipAES)
	}
	if lt, noAD, skipAES := extractCustomLogonFlags("--logon-noAD 1 --logon-type 1"); lt != 1 || noAD != "1" || skipAES {
		t.Fatalf("extractCustomLogonFlags CLI string mismatch: lt=%d noAD=%q skipAES=%v", lt, noAD, skipAES)
	}
	if got := strings.Join(extractSourceKeys(map[string]any{"b": 1, "a": 2}), ","); got != "a,b" {
		t.Fatalf("extractSourceKeys map mismatch: got %q", got)
	}
	if got := strings.Join(extractSourceKeys(`{"z":"1","x":"2"}`), ","); got != "x,z" {
		t.Fatalf("extractSourceKeys json mismatch: got %q", got)
	}
	if got := strings.Join(extractSourceKeys("--logon-noAD 1 --foo bar"), ","); got != "foo,logon-noAD" {
		t.Fatalf("extractSourceKeys cli mismatch: got %q", got)
	}
	if !isPrintableASCII("abc!~ ") || isPrintableASCII("abc\x00") || isPrintableASCII("中文") {
		t.Fatal("isPrintableASCII mismatch")
	}

	// Verify --key=value parsing and hex+XOR guest credential decoding.
	encHex := func(s string) string {
		b := []byte(s)
		for i := range b {
			b[i] ^= xorKey
		}
		return hex.EncodeToString(b)
	}
	ep, err := ParseSpiceEndpoint("-h 10.20.30.40 -p 5100 -s 60088 -k 12345678 --vmid=c0d88cfc-9135-4e24-8fe9-8a3e2af49172 --guest-usr=" + encHex(zteUrlEncode("bob!")) + " --guest-passwd=" + encHex(zteUrlEncode("p@ss")) + " --logon-type=1")
	if err != nil {
		t.Fatalf("ParseSpiceEndpoint: %v", err)
	}
	if ep.GuestUser != "bob%21" || !ep.GuestUserPreEncoded || ep.GuestPassword != "p%40ss" || !ep.GuestPassPreEncoded || ep.LogonType != 1 {
		t.Fatalf("unexpected parsed logon fields: user=%q preU=%v pass=%q preP=%v type=%d", ep.GuestUser, ep.GuestUserPreEncoded, ep.GuestPassword, ep.GuestPassPreEncoded, ep.LogonType)
	}
	epAL, err := ParseSpiceEndpoint("-h 10.20.30.40 -p 5100 -s 60088 -k 12345678 --vmid=c0d88cfc-9135-4e24-8fe9-8a3e2af49172 --al 1 --logon_type 2")
	if err != nil {
		t.Fatalf("ParseSpiceEndpoint --al: %v", err)
	}
	if epAL.LogonNoAD != "1" || epAL.LogonType != 2 {
		t.Fatalf("unexpected --al/--logon_type parse: noAD=%q type=%d", epAL.LogonNoAD, epAL.LogonType)
	}

	// Verify RSA-2048 DER (294 bytes = 0x126) OAEP-SHA1 round-trip.
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}
	der, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatalf("MarshalPKIXPublicKey: %v", err)
	}
	if len(der) != 0x126 {
		t.Fatalf("expected 294-byte (0x126) RSA-2048 PKIX DER, got %d", len(der))
	}
	wire, usedRSA, err := BuildVDAgentUserLogonInfo(zteUrlEncode("alice"), zteUrlEncode("p@ss!"), "", "12345678", der)
	if err != nil {
		t.Fatalf("BuildVDAgentUserLogonInfo: %v", err)
	}
	if !usedRSA {
		t.Fatal("expected usedRSA=true")
	}
	dec, err := rsa.DecryptOAEP(sha1.New(), rand.Reader, priv, wire, nil)
	if err != nil {
		t.Fatalf("DecryptOAEP: %v", err)
	}
	for i := range dec {
		dec[i] ^= xorKey
	}
	nameLen := binary.BigEndian.Uint32(dec[0:4])
	passLen := binary.BigEndian.Uint32(dec[4:8])
	domLen := binary.BigEndian.Uint32(dec[8:12])
	keyLen := binary.BigEndian.Uint32(dec[12:16])
	if nameLen != 6 || passLen != 10 || domLen != 2 || keyLen != 33 {
		t.Fatalf("unexpected lengths: name=%d pass=%d dom=%d key=%d", nameLen, passLen, domLen, keyLen)
	}
	wantBody := "alice\x00p%40ss%21\x00.\x00" + wantMD5 + "\x00"
	if string(dec[16:]) != wantBody {
		t.Fatalf("unexpected decrypted body: got %q want %q", string(dec[16:]), wantBody)
	}
}

func TestVDAgentAutoLogonLoopback(t *testing.T) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}
	der, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatalf("MarshalPKIXPublicKey: %v", err)
	}
	_, xorKey := calcCMSSSessionXorKey("12345678")

	clientConn, serverConn := net.Pipe()
	defer clientConn.Close()
	defer serverConn.Close()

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
		copy(body[4:4+len(der)], der)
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

	gotAgentStart := make(chan uint32, 1)
	gotCaps := make(chan uint32, 1)
	gotLogonNoAD := make(chan []byte, 1)
	gotLogonType := make(chan []byte, 1)
	gotLogonInfo := make(chan []byte, 1)
	gotLogonState := make(chan uint32, 1)
	var agentOrderMu sync.Mutex
	var agentOrder []uint32

	go func() {
		linkBufs := map[byte]*bytes.Buffer{1: {}, 2: {}, 3: {}}
		linkStage := map[byte]int{1: 0, 2: 0, 3: 0}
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
					sz := int(binary.LittleEndian.Uint32(buf.Bytes()[12:16]))
					if buf.Len() < 16+sz {
						break
					}
					pkt := make([]byte, 16+sz)
					_, _ = buf.Read(pkt)
					sendMux(linkID, buildLinkReply())
					linkStage[linkID] = 1
				} else if st == 1 {
					if buf.Len() < 128 {
						break
					}
					_, _ = buf.Read(make([]byte, 128))
					sendMux(linkID, []byte{0, 0, 0, 0})
					linkStage[linkID] = 2
					if linkID == CagLinkMain {
						initBody := make([]byte, 32)
						binary.LittleEndian.PutUint32(initBody[0:4], 0x22334455)
						binary.LittleEndian.PutUint32(initBody[8:12], 3)
						binary.LittleEndian.PutUint32(initBody[12:16], uint32(SpiceMouseModeClient))
						binary.LittleEndian.PutUint32(initBody[16:20], 1) // agent_connected = 1
						sendSpice(CagLinkMain, SpiceMsgMainInit, initBody)
					}
				} else {
					if buf.Len() < SpiceFullHeaderSize {
						break
					}
					raw := buf.Bytes()
					mtype := binary.LittleEndian.Uint16(raw[8:10])
					msz := int(binary.LittleEndian.Uint32(raw[10:14]))
					if buf.Len() < SpiceFullHeaderSize+msz {
						break
					}
					msg := make([]byte, SpiceFullHeaderSize+msz)
					_, _ = buf.Read(msg)
					body := msg[SpiceFullHeaderSize:]
					if linkID == CagLinkMain {
						switch mtype {
						case SpiceMsgcMainAgentStart:
							if len(body) >= 4 {
								select {
								case gotAgentStart <- binary.LittleEndian.Uint32(body[0:4]):
								default:
								}
							}
						case SpiceMsgcMainAgentData:
							if len(body) >= 20 {
								vtype := binary.LittleEndian.Uint32(body[4:8])
								vbody := body[20:]
								agentOrderMu.Lock()
								agentOrder = append(agentOrder, vtype)
								agentOrderMu.Unlock()
								switch vtype {
								case VDAgentAnnounceCaps:
									if len(vbody) >= 8 {
										select {
										case gotCaps <- binary.LittleEndian.Uint32(vbody[4:8]):
										default:
										}
									}
								case VDAgentUserLogonNoAD:
									cp := make([]byte, len(vbody))
									copy(cp, vbody)
									select {
									case gotLogonNoAD <- cp:
									default:
									}
								case VDAgentUserLogonType:
									cp := make([]byte, len(vbody))
									copy(cp, vbody)
									select {
									case gotLogonType <- cp:
									default:
									}
								case VDAgentUserLogonInfo:
									cp := make([]byte, len(vbody))
									copy(cp, vbody)
									select {
									case gotLogonInfo <- cp:
									default:
									}
								case VDAgentAnnounceUserLogonState:
									if len(vbody) >= 4 {
										select {
										case gotLogonState <- binary.LittleEndian.Uint32(vbody[0:4]):
										default:
										}
									}
								}
							}
						}
					}
				}
			}
		}
	}()

	mux := NewCagMuxConn(clientConn)
	defer mux.Close()
	ep := &SpiceEndpoint{
		VMIP:       net.ParseIP("10.0.0.1"),
		VMPort:     5900,
		AuthPort:   5100,
		SessionKey: "12345678",
		VMID:       "11111111-2222-3333-4444-555555555555",
		LogonNoAD:  "1",
	}
	ApplyTargetCredentials(ep, &RemoteDesktopTarget{
		ADUser:     "winuser",
		ADPassword: "secret!",
		ADDomain:   "",
		LogonType:  1,
	})
	sess, err := StartSpiceSession(mux, ep, RemoteEvents{})
	if err != nil {
		t.Fatalf("StartSpiceSession: %v", err)
	}
	defer sess.Close()

	wait := time.After(2 * time.Second)
	select {
	case tok := <-gotAgentStart:
		if tok != 0xFFFFFFFF {
			t.Fatalf("unexpected AGENT_START tokens: 0x%x", tok)
		}
	case <-wait:
		t.Fatal("timeout waiting for AGENT_START")
	}
	select {
	case cap0 := <-gotCaps:
		if cap0 != VDAgentClientCapsWord0 {
			t.Fatalf("unexpected caps word0: 0x%x", cap0)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timeout waiting for VD_AGENT_ANNOUNCE_CAPABILITIES")
	}
	select {
	case noAD := <-gotLogonNoAD:
		if len(noAD) != 1 || noAD[0] != 1 {
			t.Fatalf("expected 1-byte VD_AGENT_USER_LOGON_NOAD [0x01], got len=%d data=%x", len(noAD), noAD)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timeout waiting for VD_AGENT_USER_LOGON_NOAD")
	}
	select {
	case lt := <-gotLogonType:
		if len(lt) != 1 || lt[0] != 0 {
			t.Fatalf("expected 1-byte logon type [0x00] when password is non-empty (even with cfg LogonType=1), got len=%d data=%x", len(lt), lt)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timeout waiting for VD_AGENT_USER_LOGON_TYPE")
	}
	select {
	case ct := <-gotLogonInfo:
		dec, err := rsa.DecryptOAEP(sha1.New(), rand.Reader, priv, ct, nil)
		if err != nil {
			t.Fatalf("DecryptOAEP: %v", err)
		}
		for i := range dec {
			dec[i] ^= xorKey
		}
		if !bytes.Contains(dec[16:], []byte("winuser\x00secret%21\x00.\x00")) {
			t.Fatalf("unexpected logon payload: %q", string(dec[16:]))
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timeout waiting for VD_AGENT_USER_LOGON_INFO")
	}
	agentOrderMu.Lock()
	orderCopy := append([]uint32(nil), agentOrder...)
	agentOrderMu.Unlock()
	idxOf := func(want uint32) int {
		for i, v := range orderCopy {
			if v == want {
				return i
			}
		}
		return -1
	}
	iNoAD, iType, iInfo := idxOf(VDAgentUserLogonNoAD), idxOf(VDAgentUserLogonType), idxOf(VDAgentUserLogonInfo)
	if iNoAD < 0 || iType < 0 || iInfo < 0 || !(iNoAD < iType && iType < iInfo) {
		t.Fatalf("unexpected VDAgent logon order: %v (noAD=%d type=%d info=%d)", orderCopy, iNoAD, iType, iInfo)
	}
	select {
	case st := <-gotLogonState:
		if st != 0 {
			t.Fatalf("unexpected logon state announcement: %d", st)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timeout waiting for VD_AGENT_ANNOUNCE_USER_LOGON_STATE")
	}
}

func TestCAGTLSStrictFirstThenCertFallbackOnIPLiteral(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "internal-cag"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: priv}},
	})
	if err != nil {
		t.Fatalf("tls.Listen: %v", err)
	}
	defer ln.Close()

	srvDone := make(chan struct{})
	go func() {
		defer close(srvDone)
		for i := 0; i < 2; i++ {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.(*tls.Conn).Handshake()
			_ = c.Close()
		}
	}()

	addr := ln.Addr().String()
	// Attempt 1: strict TLS with IP literal ServerName must hit cert-chain error (not config error).
	c1, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial 1: %v", err)
	}
	defer c1.Close()
	t1 := tls.Client(c1, &tls.Config{
		MinVersion:         tls.VersionTLS12,
		ServerName:         "127.0.0.1",
		InsecureSkipVerify: false,
	})
	err = t1.Handshake()
	if err == nil {
		t.Fatal("expected strict TLS handshake to fail on self-signed cert without IP SAN")
	}
	if !isCAGCertChainError(err) {
		t.Fatalf("expected cert-chain error for IP literal ServerName, got: %v", err)
	}

	// Attempt 2: controlled fallback succeeds and summarizes peer certificate fingerprint.
	c2, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial 2: %v", err)
	}
	defer c2.Close()
	t2 := tls.Client(c2, &tls.Config{
		MinVersion:         tls.VersionTLS12,
		ServerName:         "127.0.0.1",
		InsecureSkipVerify: true,
	})
	if err := t2.Handshake(); err != nil {
		t.Fatalf("fallback TLS handshake failed: %v", err)
	}
	if summary := summarizePeerCert(t2.ConnectionState()); !strings.Contains(summary, "sha256=") {
		t.Fatalf("unexpected peer cert summary: %s", summary)
	}
	_ = t2.Close()
	<-srvDone
}

func TestIsCAGCertChainErrorAndEndpointPorts(t *testing.T) {
	if !isCAGCertChainError(errors.New("x509: certificate signed by unknown authority")) {
		t.Fatal("expected x509 unknown authority to match cert-chain error")
	}
	if !isCAGCertChainError(errors.New("Trust evaluate failure: [leaf MissingIntermediate OtherTrustValidityPeriod SSLHostname ServerAuthEKU]")) {
		t.Fatal("expected macOS trust failure to match cert-chain error")
	}
	if isCAGCertChainError(errors.New("dial tcp 198.51.100.10:8899: i/o timeout")) {
		t.Fatal("timeout must NOT be classified as cert-chain error")
	}

	ep, err := ParseSpiceEndpoint("-h 10.20.30.40 -p 5100 -s 60088 -k 12345678 --vmid c0d88cfc-9135-4e24-8fe9-8a3e2af49172")
	if err != nil {
		t.Fatalf("ParseSpiceEndpoint: %v", err)
	}
	if ep.VMIP.To4() == nil || ep.AuthPort != 5100 || ep.VMPort != 60088 {
		t.Fatalf("unexpected endpoint: %+v", ep)
	}
}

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

type mockInputsMsg struct {
	linkID byte
	mtype  uint16
	body   []byte
}

func startMockInputsSpiceServer(t *testing.T, rejectReconnect bool) (net.Conn, <-chan mockInputsMsg, func(linkID byte, mtype uint16, body []byte), func(linkID byte)) {
	t.Helper()
	clientConn, serverConn := net.Pipe()
	t.Cleanup(func() {
		_ = clientConn.Close()
		_ = serverConn.Close()
	})

	msgs := make(chan mockInputsMsg, 128)
	var writeMu sync.Mutex
	var serial uint64

	sendMux := func(linkID byte, pay []byte) {
		var hdr [4]byte
		hdr[0] = CagCmdData
		hdr[1] = linkID
		binary.LittleEndian.PutUint16(hdr[2:4], uint16(len(pay)))
		writeMu.Lock()
		_, _ = serverConn.Write(hdr[:])
		if len(pay) > 0 {
			_, _ = serverConn.Write(pay)
		}
		writeMu.Unlock()
	}
	sendSpice := func(linkID byte, mtype uint16, body []byte) {
		writeMu.Lock()
		serial++
		ser := serial
		writeMu.Unlock()
		sendMux(linkID, PackSpiceFullMsg(ser, mtype, body))
	}
	sendDelete := func(linkID byte) {
		writeMu.Lock()
		_, _ = serverConn.Write(BuildCagDeleteLink(linkID))
		writeMu.Unlock()
	}
	buildReply := func(errCode uint32) []byte {
		body := make([]byte, 0xB6)
		binary.LittleEndian.PutUint32(body[0:4], errCode)
		binary.LittleEndian.PutUint32(body[0xB2:0xB6], 0xB6)
		pkt := make([]byte, 16+len(body))
		copy(pkt[0:4], "REDQ")
		binary.LittleEndian.PutUint32(pkt[4:8], 2)
		binary.LittleEndian.PutUint32(pkt[8:12], 2)
		binary.LittleEndian.PutUint32(pkt[12:16], uint32(len(body)))
		copy(pkt[16:], body)
		return pkt
	}

	go func() {
		linkBufs := make(map[byte]*bytes.Buffer)
		linkStage := make(map[byte]int)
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
			switch cmd {
			case CagCmdAddLink:
				linkBufs[linkID] = &bytes.Buffer{}
				linkStage[linkID] = 0
			case CagCmdDeleteLink:
				delete(linkBufs, linkID)
				delete(linkStage, linkID)
			case CagCmdData:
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
						if rejectReconnect && linkID >= 5 {
							sendMux(linkID, buildReply(1))
							linkStage[linkID] = -1
							break
						}
						sendMux(linkID, buildReply(0))
						linkStage[linkID] = 1
					} else if st == 1 {
						if buf.Len() < 128 {
							break
						}
						_, _ = buf.Read(make([]byte, 128))
						sendMux(linkID, []byte{0, 0, 0, 0})
						linkStage[linkID] = 2
						if linkID == CagLinkMain {
							initBody := make([]byte, 32)
							binary.LittleEndian.PutUint32(initBody[0:4], 0x22334455)
							binary.LittleEndian.PutUint32(initBody[8:12], 3)
							binary.LittleEndian.PutUint32(initBody[12:16], uint32(SpiceMouseModeServer))
							sendSpice(CagLinkMain, SpiceMsgMainInit, initBody)
						}
					} else if st == 2 {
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
						body := append([]byte(nil), full[SpiceFullHeaderSize:]...)
						select {
						case msgs <- mockInputsMsg{linkID: linkID, mtype: mtype, body: body}:
						default:
						}
					} else {
						break
					}
				}
			}
		}
	}()

	return clientConn, msgs, sendSpice, sendDelete
}

func testMockEndpoint() *SpiceEndpoint {
	return &SpiceEndpoint{
		VMIP:       net.ParseIP("2001:db8::1234"),
		VMPort:     60063,
		SessionKey: "12345678",
		VMID:       "abcdef01-2345-6789-abcd-ef0123456789",
	}
}

func TestSpiceMsgcMainMouseModeReqOpcode(t *testing.T) {
	if SpiceMsgcMainMouseModeReq != 105 {
		t.Fatalf("expected SpiceMsgcMainMouseModeReq=105 (0x69), got %d (0x%x)", SpiceMsgcMainMouseModeReq, SpiceMsgcMainMouseModeReq)
	}
	clientConn, msgs, _, _ := startMockInputsSpiceServer(t, false)
	mux := NewCagMuxConn(clientConn)
	sess, err := StartSpiceSession(mux, testMockEndpoint(), RemoteEvents{})
	if err != nil {
		t.Fatalf("StartSpiceSession: %v", err)
	}
	defer sess.Close()

	deadline := time.After(2 * time.Second)
	for {
		select {
		case m := <-msgs:
			if m.linkID == CagLinkMain && m.mtype == 103 {
				t.Fatalf("unexpected legacy opcode 103 (0x67) sent on Main channel")
			}
			if m.linkID == CagLinkMain && m.mtype == SpiceMsgcMainMouseModeReq {
				if len(m.body) != 2 || binary.LittleEndian.Uint16(m.body) != SpiceMouseModeClient {
					t.Fatalf("unexpected mouse mode request body: %x", m.body)
				}
				return
			}
		case <-deadline:
			t.Fatal("timeout waiting for SPICE_MSGC_MAIN_MOUSE_MODE_REQUEST (0x69)")
		}
	}
}

func TestSpiceInputsMotionAckFlowControlAndCoalescing(t *testing.T) {
	clientConn, msgs, sendSpice, _ := startMockInputsSpiceServer(t, false)
	mux := NewCagMuxConn(clientConn)
	sess, err := StartSpiceSession(mux, testMockEndpoint(), RemoteEvents{})
	if err != nil {
		t.Fatalf("StartSpiceSession: %v", err)
	}
	defer sess.Close()

	// Send 20 rapid absolute mouse positions.
	for i := 0; i < 20; i++ {
		if err := sess.SendMousePosition(uint32(i*10), uint32(i*5), 0, 0); err != nil {
			t.Fatalf("SendMousePosition(%d): %v", i, err)
		}
	}

	var received []uint32
	collect := time.NewTimer(20 * time.Millisecond)
drainLoop:
	for {
		select {
		case m := <-msgs:
			if m.linkID == CagLinkInputs && m.mtype == SpiceMsgcInputsMousePosition {
				received = append(received, binary.LittleEndian.Uint32(m.body[0:4]))
			}
		case <-collect.C:
			break drainLoop
		}
	}
	if len(received) != SpiceInputsMotionMaxInFlight {
		t.Fatalf("expected %d motion packets in flight before ACK, got %d (%v)", SpiceInputsMotionMaxInFlight, len(received), received)
	}

	// Send S2C SPICE_MSG_INPUTS_MOUSE_MOTION_ACK (0x6F) and expect coalesced final position (190, 95).
	sendSpice(CagLinkInputs, SpiceMsgInputsMouseMotionAck, nil)
	deadline := time.After(2 * time.Second)
	gotFinal := false
	for !gotFinal {
		select {
		case m := <-msgs:
			if m.linkID == CagLinkInputs && m.mtype == SpiceMsgcInputsMousePosition {
				x := binary.LittleEndian.Uint32(m.body[0:4])
				y := binary.LittleEndian.Uint32(m.body[4:8])
				if x == 190 && y == 95 {
					gotFinal = true
				}
			}
		case <-deadline:
			t.Fatal("timeout waiting for coalesced final mouse position (190,95) after 0x6F ACK")
		}
	}

	// Verify 50ms fallback timer prevents stalling when server omits 0x6F.
	for i := 0; i < 12; i++ {
		if err := sess.SendMousePosition(uint32(500+i), uint32(300+i), 0, 0); err != nil {
			t.Fatalf("SendMousePosition fallback(%d): %v", i, err)
		}
	}
	fbDeadline := time.After(1 * time.Second)
	for {
		select {
		case m := <-msgs:
			if m.linkID == CagLinkInputs && m.mtype == SpiceMsgcInputsMousePosition {
				x := binary.LittleEndian.Uint32(m.body[0:4])
				y := binary.LittleEndian.Uint32(m.body[4:8])
				if x == 511 && y == 311 {
					return
				}
			}
		case <-fbDeadline:
			t.Fatal("timeout waiting for fallback-flushed mouse position (511,311)")
		}
	}
}

func TestSpiceInputsAutoReconnectAfterDeleteLink(t *testing.T) {
	clientConn, msgs, _, sendDelete := startMockInputsSpiceServer(t, false)
	var mu sync.Mutex
	var statuses []string
	reconnectedCh := make(chan struct{}, 1)
	readOnlyCh := make(chan struct{}, 1)

	mux := NewCagMuxConn(clientConn)
	sess, err := StartSpiceSession(mux, testMockEndpoint(), RemoteEvents{
		OnStatus: func(stage, message string) {
			mu.Lock()
			statuses = append(statuses, stage+":"+message)
			mu.Unlock()
			if stage == "readonly" {
				select {
				case readOnlyCh <- struct{}{}:
				default:
				}
			}
			if stage == "connected" && strings.Contains(message, "恢复") {
				select {
				case reconnectedCh <- struct{}{}:
				default:
				}
			}
		},
	})
	if err != nil {
		t.Fatalf("StartSpiceSession: %v", err)
	}
	defer sess.Close()
	if !sess.InputsAvailable() {
		t.Fatal("expected InputsAvailable() == true initially")
	}

	sendDelete(CagLinkInputs)

	select {
	case <-readOnlyCh:
	case <-time.After(1 * time.Second):
		t.Fatal("expected immediate transient readonly status on DELETE_LINK")
	}

	select {
	case <-reconnectedCh:
	case <-time.After(3 * time.Second):
		mu.Lock()
		defer mu.Unlock()
		t.Fatalf("timeout waiting for Inputs auto-reconnect; statuses=%v", statuses)
	}

	if !sess.InputsAvailable() {
		t.Fatal("expected InputsAvailable() == true after reconnect")
	}
	if err := sess.SendKeyDown(0x20); err != nil {
		t.Fatalf("SendKeyDown after reconnect: %v", err)
	}
	deadline := time.After(2 * time.Second)
	for {
		select {
		case m := <-msgs:
			if m.linkID == 5 && m.mtype == SpiceMsgcInputsKeyDown && len(m.body) == 4 && binary.LittleEndian.Uint32(m.body) == 0x20 {
				return
			}
		case <-deadline:
			t.Fatal("timeout waiting for SendKeyDown(0x20) on reconnected linkID=5")
		}
	}
}

func TestSpiceInputsReconnectExhaustedFallbackReadonly(t *testing.T) {
	clientConn, _, _, sendDelete := startMockInputsSpiceServer(t, true)
	finalReadOnly := make(chan string, 1)
	failLog := make(chan string, 1)

	mux := NewCagMuxConn(clientConn)
	sess, err := StartSpiceSession(mux, testMockEndpoint(), RemoteEvents{
		OnStatus: func(stage, message string) {
			if stage == "readonly" && message == "键鼠通道已断开，当前为只读模式" {
				select {
				case finalReadOnly <- message:
				default:
				}
			}
		},
		OnLog: func(msg string) {
			if strings.Contains(msg, "[stage=inputs]") && strings.Contains(msg, "自动重连失败") {
				select {
				case failLog <- msg:
				default:
				}
			}
		},
	})
	if err != nil {
		t.Fatalf("StartSpiceSession: %v", err)
	}
	defer sess.Close()

	sendDelete(CagLinkInputs)

	select {
	case <-finalReadOnly:
	case <-time.After(5 * time.Second):
		t.Fatal("timeout waiting for final readonly status after reconnect exhaustion")
	}
	select {
	case <-failLog:
	case <-time.After(1 * time.Second):
		t.Fatal("timeout waiting for [stage=inputs] reconnect failure log")
	}
	if sess.InputsAvailable() {
		t.Fatal("expected InputsAvailable() == false after reconnect exhaustion")
	}
}
