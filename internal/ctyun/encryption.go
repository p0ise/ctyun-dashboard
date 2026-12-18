package ctyun

import (
	"crypto/rand"
	"crypto/sha1"
	"encoding/binary"
	"errors"
	"math/big"
)

// Encryption ports app/ctyun_encryption.js verbatim:
// extracts 129-byte modulus N and 3-byte exponent E from the server handshake payload,
// performs RSA-OAEP (SHA-1, MGF1, empty label) encryption of empty message,
// and prepends 4-byte little-endian authMechanism = 1.
type Encryption struct {
	AuthMechanism uint32
}

func NewEncryption() *Encryption {
	return &Encryption{AuthMechanism: 1}
}

// Execute parses the inbound handshake packet and returns authMechanism(4B LE) || OAEP(128B).
func (c *Encryption) Execute(data []byte) ([]byte, error) {
	if len(data) < 16+166 {
		return nil, errors.New("ctyun encryption: handshake payload too short")
	}
	inbound := data[16:]
	nBuf := inbound[32 : 32+129]
	eBuf := inbound[163 : 163+3]

	eVal := (int64(eBuf[0]) << 16) | (int64(eBuf[1]) << 8) | int64(eBuf[2])
	n := new(big.Int).SetBytes(nBuf)
	e := big.NewInt(eVal)

	encrypted, err := c.oaepEncrypt(128, "", n, e)
	if err != nil {
		return nil, err
	}

	out := make([]byte, 4+len(encrypted))
	binary.LittleEndian.PutUint32(out[0:4], c.AuthMechanism)
	copy(out[4:], encrypted)
	return out, nil
}

func (c *Encryption) oaepEncrypt(keyLen int, label string, n, e *big.Int) ([]byte, error) {
	const hLen = 20 // SHA-1
	seed := make([]byte, hLen)
	if _, err := rand.Read(seed); err != nil {
		return nil, err
	}

	dbLen := keyLen - hLen - 1
	db := make([]byte, dbLen)

	lHash := sha1.Sum([]byte(label))
	copy(db[0:hLen], lHash[:])
	db[len(db)-1-len(label)-1] = 1

	dbMask := mgf1SHA1(seed, dbLen)
	for i := 0; i < dbLen; i++ {
		db[i] ^= dbMask[i]
	}

	seedMask := mgf1SHA1(db, hLen)
	for i := 0; i < hLen; i++ {
		seed[i] ^= seedMask[i]
	}

	em := make([]byte, keyLen)
	copy(em[1:1+hLen], seed)
	copy(em[1+hLen:], db)

	m := new(big.Int).SetBytes(em)
	cipherInt := new(big.Int).Exp(m, e, n)
	cipherBytes := cipherInt.Bytes()

	if len(cipherBytes) == keyLen {
		return cipherBytes, nil
	}
	if len(cipherBytes) > keyLen {
		return cipherBytes[len(cipherBytes)-keyLen:], nil
	}
	out := make([]byte, keyLen)
	copy(out[keyLen-len(cipherBytes):], cipherBytes)
	return out, nil
}

func mgf1SHA1(seed []byte, maskLen int) []byte {
	mask := make([]byte, maskLen)
	var counter [4]byte
	offset := 0
	var n uint32
	h := sha1.New()
	for offset < maskLen {
		binary.BigEndian.PutUint32(counter[:], n)
		h.Reset()
		h.Write(seed)
		h.Write(counter[:])
		sum := h.Sum(nil)
		copyLen := len(sum)
		if maskLen-offset < copyLen {
			copyLen = maskLen - offset
		}
		copy(mask[offset:offset+copyLen], sum[:copyLen])
		offset += len(sum)
		n++
	}
	return mask
}
