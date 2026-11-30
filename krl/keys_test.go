package krl

import (
	"math/big"
)

// rsaBlobE is the wire blob of an RSA public key with a modulus of bits
// bits (not a product of two primes) and exponent e, encoded as given.
func rsaBlobE(bits int, e []byte) []byte {
	n := new(big.Int).Lsh(big.NewInt(1), uint(bits-1))
	n.Or(n, big.NewInt(12345))
	return cat(str([]byte("ssh-rsa")), str(e), mpint(n))
}
