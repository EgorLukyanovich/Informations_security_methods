package lab

import (
	"encoding/hex"
)

func HashRC5(text string) (string, error) {
	data := []byte(text)

	pad := 8 - (len(data) % 8)
	if pad != 8 {
		for i := 0; i < pad; i++ {
			data = append(data, 0)
		}
	}

	H := make([]byte, 8)

	rc5 := NewRC5()

	for i := 0; i < len(data); i += 8 {
		M := data[i : i+8]

		key := make([]byte, 16)
		copy(key[0:8], H)
		copy(key[8:16], H)

		encoded, err := rc5.EncryptBlockBytes(M, key)

		if err != nil {
			return "", err
		}

		newH := make([]byte, 8)
		for j := 0; j < 8; j++ {
			newH[j] = encoded[j] ^ M[j] ^ H[j]
		}

		H = newH
	}

	return hex.EncodeToString(H), nil
}
