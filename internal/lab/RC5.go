package lab

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"errors"
)

type RC5 struct {
	r int
	w int
	b int
	u int
	t int
	P uint32
	Q uint32
}

func NewRC5() *RC5 {
	return &RC5{
		r: 12,
		w: 32,
		b: 16,
		u: 4,
		t: 2 * (12 + 1),
		P: 0xB7E15163,
		Q: 0x9E3779B9,
	}
}

func rotl(x uint32, y uint32) uint32 {
	y %= 32
	return (x << y) | (x >> (32 - y))
}

func rotr(x uint32, y uint32) uint32 {
	y %= 32
	return (x >> y) | (x << (32 - y))
}

func (rc *RC5) expandKey(key []byte) []uint32 {
	L := make([]uint32, (rc.b+rc.u-1)/rc.u)
	for i := 0; i < rc.b && i < len(key); i++ {
		L[i/rc.u] |= uint32(key[i]) << (8 * (i % rc.u))
	}

	S := make([]uint32, rc.t)
	S[0] = rc.P
	for i := 1; i < rc.t; i++ {
		S[i] = S[i-1] + rc.Q
	}

	var A, B uint32
	i, j := 0, 0
	v := 3 * max(len(S), len(L))

	for k := 0; k < v; k++ {
		A = rotl(S[i]+A+B, 3)
		S[i] = A
		B = rotl(L[j]+A+B, A+B)
		L[j] = B
		i = (i + 1) % len(S)
		j = (j + 1) % len(L)
	}

	return S
}

func (rc *RC5) encryptBlock(A, B uint32, S []uint32) (uint32, uint32) {
	A += S[0]
	B += S[1]
	for i := 1; i <= rc.r; i++ {
		A = rotl(A^B, B) + S[2*i]
		B = rotl(B^A, A) + S[2*i+1]
	}
	return A, B
}

func (rc *RC5) decryptBlock(A, B uint32, S []uint32) (uint32, uint32) {
	for i := rc.r; i >= 1; i-- {
		B = rotr(B-S[2*i+1], A) ^ A
		A = rotr(A-S[2*i], B) ^ B
	}
	B -= S[1]
	A -= S[0]
	return A, B
}

func pad(data []byte) []byte {
	p := 8 - len(data)%8
	return append(data, bytes.Repeat([]byte{byte(p)}, p)...)
}

func unpad(data []byte) ([]byte, error) {
	p := int(data[len(data)-1])
	if p < 1 || p > 8 {
		return nil, errors.New("bad padding")
	}
	return data[:len(data)-p], nil
}

func EncryptRC5(text, key string) (string, error) {
	rc := NewRC5()
	S := rc.expandKey([]byte(key))

	data := pad([]byte(text))
	buf := new(bytes.Buffer)

	for i := 0; i < len(data); i += 8 {
		A := binary.LittleEndian.Uint32(data[i:])
		B := binary.LittleEndian.Uint32(data[i+4:])
		A, B = rc.encryptBlock(A, B, S)
		binary.Write(buf, binary.LittleEndian, A)
		binary.Write(buf, binary.LittleEndian, B)
	}

	return base64.StdEncoding.EncodeToString(buf.Bytes()), nil
}

func DecryptRC5(cipher string, key string) (string, error) {
	rc := NewRC5()
	S := rc.expandKey([]byte(key))

	data, err := base64.StdEncoding.DecodeString(cipher)
	if err != nil {
		return "", err
	}

	buf := new(bytes.Buffer)
	for i := 0; i < len(data); i += 8 {
		A := binary.LittleEndian.Uint32(data[i:])
		B := binary.LittleEndian.Uint32(data[i+4:])
		A, B = rc.decryptBlock(A, B, S)
		binary.Write(buf, binary.LittleEndian, A)
		binary.Write(buf, binary.LittleEndian, B)
	}

	out, err := unpad(buf.Bytes())
	if err != nil {
		return "", err
	}

	return string(out), nil
}

func (r *RC5) EncryptBlockBytes(block, key []byte) ([]byte, error) {
	if len(block) != 8 || len(key) != 16 {
		return nil, errors.New("invalid block or key size")
	}

	S := r.expandKey(key)

	A := binary.LittleEndian.Uint32(block[0:4])
	B := binary.LittleEndian.Uint32(block[4:8])

	A, B = r.encryptBlock(A, B, S)

	out := make([]byte, 8)
	binary.LittleEndian.PutUint32(out[0:4], A)
	binary.LittleEndian.PutUint32(out[4:8], B)

	return out, nil
}
