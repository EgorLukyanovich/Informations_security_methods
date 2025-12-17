package lab

import (
	"encoding/base64"
	"encoding/binary"
	"errors"
)

func generateKeystream(key string, length int) ([]byte, error) {
	if len(key) == 0 {
		return nil, errors.New("key is empty")
	}

	rc := NewRC5()
	S := rc.expandKey([]byte(key))

	stream := make([]byte, length)
	pos := 0
	var counter uint64 = 0

	for pos < length {
		var ctrBlock [8]byte
		binary.LittleEndian.PutUint64(ctrBlock[:], counter)

		A := binary.LittleEndian.Uint32(ctrBlock[0:4])
		B := binary.LittleEndian.Uint32(ctrBlock[4:8])

		A, B = rc.encryptBlock(A, B, S)

		var gamma [8]byte
		binary.LittleEndian.PutUint32(gamma[0:4], A)
		binary.LittleEndian.PutUint32(gamma[4:8], B)

		take := min(8, length-pos)
		copy(stream[pos:], gamma[:take])

		pos += take
		counter++
	}

	return stream, nil
}

func EncryptRC5Stream(text, key string) (string, error) {
	pt := []byte(text)

	gamma, err := generateKeystream(key, len(pt))
	if err != nil {
		return "", err
	}

	ct := make([]byte, len(pt))
	for i := range pt {
		ct[i] = pt[i] ^ gamma[i]
	}

	return base64.StdEncoding.EncodeToString(ct), nil
}

func DecryptRC5Stream(cipher, key string) (string, error) {
	ct, err := base64.StdEncoding.DecodeString(cipher)
	if err != nil {
		return "", err
	}

	gamma, err := generateKeystream(key, len(ct))
	if err != nil {
		return "", err
	}

	pt := make([]byte, len(ct))
	for i := range ct {
		pt[i] = ct[i] ^ gamma[i]
	}

	return string(pt), nil
}
