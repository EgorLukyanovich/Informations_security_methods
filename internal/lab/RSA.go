package lab

import (
	"errors"
	"fmt"
	"math/big"
	"math/rand"
	"strings"
	"time"
)

type RSACipher struct {
	PublicE  *big.Int
	PrivateD *big.Int
	N        *big.Int
}

func gcd(a, b *big.Int) *big.Int {
	x := new(big.Int).Set(a)
	y := new(big.Int).Set(b)
	for y.Sign() != 0 {
		x, y = y, new(big.Int).Mod(x, y)
	}
	return x
}

func modInverse(e, phi *big.Int) *big.Int {
	return new(big.Int).ModInverse(e, phi)
}

func isPrime(n *big.Int, k int) bool {
	if n.Cmp(big.NewInt(2)) < 0 {
		return false
	}
	if n.Cmp(big.NewInt(2)) == 0 {
		return true
	}
	if new(big.Int).Mod(n, big.NewInt(2)).Sign() == 0 {
		return false
	}

	d := new(big.Int).Sub(n, big.NewInt(1))
	r := 0
	for d.Bit(0) == 0 {
		d.Rsh(d, 1)
		r++
	}

	for i := 0; i < k; i++ {
		a := big.NewInt(rand.Int63n(n.Int64()-2) + 2)
		x := new(big.Int).Exp(a, d, n)

		if x.Cmp(big.NewInt(1)) == 0 || x.Cmp(new(big.Int).Sub(n, big.NewInt(1))) == 0 {
			continue
		}

		composite := true
		for j := 0; j < r-1; j++ {
			x.Exp(x, big.NewInt(2), n)
			if x.Cmp(new(big.Int).Sub(n, big.NewInt(1))) == 0 {
				composite = false
				break
			}
		}
		if composite {
			return false
		}
	}
	return true
}

func generatePrime(bits int) *big.Int {
	for {
		n := new(big.Int).Rand(rand.New(rand.NewSource(time.Now().UnixNano())), new(big.Int).Lsh(big.NewInt(1), uint(bits)))
		n.SetBit(n, bits-1, 1)
		n.SetBit(n, 0, 1)
		if isPrime(n, 10) {
			return n
		}
	}
}

func (r *RSACipher) GenerateKeys(bits int) {
	p := generatePrime(bits / 2)
	q := generatePrime(bits / 2)
	for p.Cmp(q) == 0 {
		q = generatePrime(bits / 2)
	}

	r.N = new(big.Int).Mul(p, q)
	phi := new(big.Int).Mul(
		new(big.Int).Sub(p, big.NewInt(1)),
		new(big.Int).Sub(q, big.NewInt(1)),
	)

	e := big.NewInt(65537)
	for gcd(e, phi).Cmp(big.NewInt(1)) != 0 {
		e.Add(e, big.NewInt(2))
	}

	d := modInverse(e, phi)

	r.PublicE = e
	r.PrivateD = d
}

func EncryptRSA(text string, rsa *RSACipher) (string, error) {
	if rsa.PublicE == nil {
		rsa.GenerateKeys(64)
	}

	data := []byte(text)
	var encrypted []string

	for _, b := range data {
		c := new(big.Int).Exp(big.NewInt(int64(b)), rsa.PublicE, rsa.N)
		encrypted = append(encrypted, c.String())
	}

	return fmt.Sprintf("%s|%s|%s",
		strings.Join(encrypted, ","),
		rsa.PublicE.String(),
		rsa.N.String(),
	), nil
}

func DecryptRSA(ciphertext string, rsa *RSACipher) (string, error) {
	parts := strings.Split(ciphertext, "|")
	if len(parts) != 3 {
		return "", errors.New("неверный формат")
	}

	if rsa == nil || rsa.N.String() != parts[2] {
		return "", errors.New("нет закрытого ключа")
	}

	nums := strings.Split(parts[0], ",")
	out := make([]byte, 0, len(nums))

	for _, s := range nums {
		c, _ := new(big.Int).SetString(s, 10)
		m := new(big.Int).Exp(c, rsa.PrivateD, rsa.N)
		out = append(out, byte(m.Int64()))
	}

	return string(out), nil
}

func (r *RSACipher) PublicKey() (*big.Int, *big.Int) {
	return r.PublicE, r.N
}

func (r *RSACipher) PrivateKey() (*big.Int, *big.Int) {
	return r.PrivateD, r.N
}

func (r *RSACipher) KeysInfo() string {
	e, n := r.PublicKey()
	d, _ := r.PrivateKey()

	return fmt.Sprintf(
		"=== RSA КЛЮЧИ ===\n"+
			"Публичный ключ:\n"+
			"  e = %s\n"+
			"  n = %s\n"+
			"  |n| = %d бит\n\n"+
			"Закрытый ключ:\n"+
			"  d = %s\n",
		e.String(),
		n.String(),
		n.BitLen(),
		d.String(),
	)
}
