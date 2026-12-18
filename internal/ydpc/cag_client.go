package ydpc

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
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

// DeriveCagAesKeyIv replicates cag_client.js key/IV derivation verbatim (including literal "02x" and uppercase b0/b1).
func DeriveCagAesKeyIv(clientKey, serverKey uint32) ([]byte, []byte) {
	mixedClient := clientKey & 0xABACACAB
	mixedServer := serverKey | 0x98979798

	var mc [4]byte
	var ms [4]byte
	binary.LittleEndian.PutUint32(mc[:], mixedClient)
	binary.LittleEndian.PutUint32(ms[:], mixedServer)

	keyStr := fmt.Sprintf("%08x%08x%02x%02x%02x%02x%02x%02x%02x%02x",
		clientKey, serverKey,
		ms[0], ms[3], ms[2], ms[1],
		mc[3], mc[1], mc[0], mc[2],
	)
	ivStr := fmt.Sprintf("02x%02X%02X%02x02x%02x%02x",
		mc[0], mc[1], mc[3], ms[2], ms[3],
	)
	return []byte(keyStr), []byte(ivStr)
}

func cagAesEncrypt(plain []byte, clientKey, serverKey, aesFlag uint32) ([]byte, error) {
	keyFull, iv := DeriveCagAesKeyIv(clientKey, serverKey)
	keyLen := 16
	if (aesFlag & 1) != 0 {
		keyLen = 32
	}
	block, err := aes.NewCipher(keyFull[:keyLen])
	if err != nil {
		return nil, err
	}
	// Zero-pad to 16B multiple
	padded := plain
	if rem := len(padded) % aes.BlockSize; rem != 0 {
		padded = append(append([]byte{}, plain...), make([]byte, aes.BlockSize-rem)...)
	}
	out := make([]byte, len(padded))
	if (aesFlag & 0x100) != 0 {
		cipher.NewCBCEncrypter(block, iv[:16]).CryptBlocks(out, padded)
	} else {
		for i := 0; i < len(padded); i += aes.BlockSize {
			block.Encrypt(out[i:i+aes.BlockSize], padded[i:i+aes.BlockSize])
		}
	}
	return out, nil
}

type CagAuthResult struct {
	Success bool   `json:"success"`
	CagCode int    `json:"cagCode"`
	Message string `json:"message"`
}

// PerformCagAuthHold runs the 3-stage ZTE CAG control-plane raw TCP RADIUS auth-hold.
func PerformCagAuthHold(firmAuth map[string]any, holdSeconds int) (CagAuthResult, error) {
	cagHost := strings.TrimSpace(strOf(firmAuth["cagIp"]))
	if cagHost == "" {
		cagHost = strings.TrimSpace(strOf(firmAuth["cagHost"]))
	}
	if cagHost == "" {
		return CagAuthResult{}, errors.New("CAG_MATERIAL_MISSING: cagIp 缺失")
	}
	cagPort := intOf(firmAuth["cagPort"], 8899)
	if cagPort <= 0 {
		cagPort = 8899
	}
	vmcHost := strings.TrimSpace(strOf(firmAuth["vmcIp"]))
	if vmcHost == "" {
		vmcHost = strings.TrimSpace(strOf(firmAuth["vmcHost"]))
	}
	vmcPort := intOf(firmAuth["vmcPort"], cagPort)
	vmID := strOf(firmAuth["vmId"])
	if vmID == "" {
		vmID = strOf(firmAuth["vmID"])
	}
	vmUser := strOf(firmAuth["vmUserName"])
	vmPwd := strOf(firmAuth["vmPassword"])

	conn, err := net.DialTimeout("tcp", net.JoinHostPort(cagHost, strconv.Itoa(cagPort)), 15*time.Second)
	if err != nil {
		return CagAuthResult{}, err
	}
	defer conn.Close()

	var ckBytes [4]byte
	_, _ = rand.Read(ckBytes[:])
	clientKey := binary.LittleEndian.Uint32(ckBytes[:])

	// Stage 1: 50B ZTEC RADIUS head
	head := make([]byte, 50)
	copy(head[0:6], []byte{'Z', 'T', 'E', 'C', ',', 0x00})
	binary.LittleEndian.PutUint32(head[6:10], 101)
	binary.LittleEndian.PutUint32(head[10:14], clientKey)
	binary.LittleEndian.PutUint32(head[14:18], 220)
	vmidBytes := []byte(vmID)
	if len(vmidBytes) > 16 {
		vmidBytes = vmidBytes[:16]
	}
	copy(head[18:34], vmidBytes)
	binary.LittleEndian.PutUint32(head[46:50], 3)

	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
	if _, err := conn.Write(head); err != nil {
		return CagAuthResult{}, err
	}

	// Stage 2: 50B ack
	ack50 := make([]byte, 50)
	if _, err := io.ReadFull(conn, ack50); err != nil {
		return CagAuthResult{}, err
	}
	serverKey := binary.LittleEndian.Uint32(ack50[10:14])
	flags := binary.LittleEndian.Uint32(ack50[46:50])
	var aesFlag uint32 = 1
	if (flags & 1) != 0 {
		aesFlag = 2
	}
	if (flags & 2) != 0 {
		aesFlag |= 0x100
	}

	// Stage 3: 220B auth body
	body := make([]byte, 220)
	binary.LittleEndian.PutUint16(body[0:2], uint16(vmcPort))
	if ip := net.ParseIP(vmcHost); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			copy(body[4:8], ip4)
		}
	}
	userBuf := make([]byte, 64)
	ub := []byte(vmUser)
	if len(ub) > 63 {
		ub = ub[:63]
	}
	copy(userBuf, ub)
	encUser, err := cagAesEncrypt(userBuf, clientKey, serverKey, aesFlag)
	if err != nil {
		return CagAuthResult{}, err
	}
	copy(body[60:124], encUser[:64])

	pwdBuf := make([]byte, 64)
	pb := []byte(vmPwd)
	if len(pb) > 63 {
		pb = pb[:63]
	}
	copy(pwdBuf, pb)
	for i := range pwdBuf {
		pwdBuf[i] ^= 99
	}
	encPwd, err := cagAesEncrypt(pwdBuf, clientKey, serverKey, aesFlag)
	if err != nil {
		return CagAuthResult{}, err
	}
	copy(body[124:188], encPwd[:64])

	if _, err := conn.Write(body); err != nil {
		return CagAuthResult{}, err
	}

	// Stage 4: Read reply & hold
	reply := make([]byte, 256)
	n, err := conn.Read(reply)
	if err != nil && n == 0 {
		return CagAuthResult{}, err
	}
	if !bytes.Contains(reply[:n], []byte("200")) && n < 4 {
		return CagAuthResult{Success: false, Message: "CAG 应答异常"}, errors.New("CAG 应答异常")
	}
	if holdSeconds > 0 {
		time.Sleep(time.Duration(holdSeconds) * time.Second)
	}
	return CagAuthResult{Success: true, CagCode: 200, Message: "CAG 握手成功"}, nil
}
