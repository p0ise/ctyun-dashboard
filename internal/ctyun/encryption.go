package ctyun

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"encoding/binary"
	"errors"
	"math/big"
)

// desktopTicket reads the fixed public-key fields of the REDQ link reply.
// The existing peer format uses a 128-byte RSA ciphertext and OAEP-SHA1.
// Those parameters are specific to this protocol.
func desktopTicket(reply []byte) ([]byte, error) {
	const (
		modulusAt  = 16 + 32
		exponentAt = modulusAt + 129 + 2
	)
	if len(reply) < exponentAt+3 || string(reply[:4]) != "REDQ" {
		return nil, errors.New("无效的天翼桌面握手报文")
	}
	key := rsa.PublicKey{
		N: new(big.Int).SetBytes(reply[modulusAt : modulusAt+129]),
		E: int(new(big.Int).SetBytes(reply[exponentAt : exponentAt+3]).Int64()),
	}
	if key.N.BitLen() != 1024 || key.N.Bit(0) == 0 || key.E < 3 || key.E%2 == 0 {
		return nil, errors.New("天翼桌面握手公钥格式不正确")
	}
	ticket, err := rsa.EncryptOAEP(sha1.New(), rand.Reader, &key, []byte{0}, nil)
	if err != nil {
		return nil, err
	}
	const ticketAuth uint32 = 1
	return append(binary.LittleEndian.AppendUint32(nil, ticketAuth), ticket...), nil
}
