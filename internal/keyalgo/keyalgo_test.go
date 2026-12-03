package keyalgo

import (
	"crypto/ed25519"
	"crypto/rand"
	"math/big"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"

	"github.com/hiddeco/sshsig/internal/composite"
)

func TestAllowed(t *testing.T) {
	for _, name := range []string{
		ssh.KeyAlgoRSA, ssh.KeyAlgoECDSA256, ssh.KeyAlgoECDSA384, ssh.KeyAlgoECDSA521,
		ssh.KeyAlgoSKECDSA256, ssh.KeyAlgoED25519, ssh.KeyAlgoSKED25519,
	} {
		assert.True(t, Allowed(name), name)
	}
	for _, name := range []string{
		"", "ssh-foo", ssh.InsecureKeyAlgoDSA,
		ssh.KeyAlgoMLDSA44, ssh.KeyAlgoMLDSA65, ssh.KeyAlgoMLDSA87,
		// Signature algorithms and certificate types are not key types.
		ssh.KeyAlgoRSASHA256, ssh.KeyAlgoRSASHA512,
		ssh.CertAlgoED25519v01, ssh.CertAlgoRSAv01,
	} {
		assert.False(t, Allowed(name), name)
	}
	// Composite keys need ML-DSA, from Go 1.27.
	assert.Equal(t, composite.Supported(), Allowed(composite.KeyAlgoMLDSA44Ed25519))
}

func TestAllowedCert(t *testing.T) {
	for _, name := range []string{
		ssh.CertAlgoRSAv01, ssh.CertAlgoECDSA256v01, ssh.CertAlgoECDSA384v01, ssh.CertAlgoECDSA521v01,
		ssh.CertAlgoSKECDSA256v01, ssh.CertAlgoED25519v01, ssh.CertAlgoSKED25519v01,
	} {
		assert.True(t, AllowedCert(name), name)
	}
	for _, name := range []string{
		"", ssh.KeyAlgoED25519, ssh.InsecureCertAlgoDSAv01, ssh.CertAlgoMLDSA44v01Go,
		ssh.CertAlgoRSASHA256v01,
	} {
		assert.False(t, AllowedCert(name), name)
	}
	// Composite keys need ML-DSA, from Go 1.27.
	assert.Equal(t, composite.Supported(), AllowedCert(composite.CertAlgoMLDSA44Ed25519))
}

// rsaKey parses an RSA public key with modulus n and exponent 65537.
func rsaKey(t *testing.T, n *big.Int) ssh.PublicKey {
	t.Helper()
	k, err := ssh.ParsePublicKey(ssh.Marshal(struct {
		Name string
		E, N *big.Int
	}{ssh.KeyAlgoRSA, big.NewInt(65537), n}))
	require.NoError(t, err)
	return k
}

func TestCheckKey(t *testing.T) {
	bits := func(n int) *big.Int {
		return new(big.Int).Add(new(big.Int).Lsh(big.NewInt(1), uint(n-1)), big.NewInt(1))
	}
	_, ed, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	edKey, err := ssh.NewPublicKey(ed.Public())
	require.NoError(t, err)

	assert.NoError(t, CheckKey(edKey, RSAMinBits))
	assert.NoError(t, CheckKey(rsaKey(t, bits(1024)), RSAMinBits))
	assert.NoError(t, CheckKey(rsaKey(t, bits(16384)), RSAMinBits))
	assert.NoError(t, CheckKey(rsaKey(t, bits(512)), 0))
	err = CheckKey(rsaKey(t, bits(1023)), RSAMinBits)
	assert.Error(t, err)
	assert.NotErrorIs(t, err, ErrMalformed)

	// A modulus encoded with its high bit set and no leading zero byte is
	// negative; its BitLen is that of its absolute value.
	neg := rsaKey(t, new(big.Int).Neg(bits(2048)))
	assert.ErrorIs(t, CheckKey(neg, RSAMinBits), ErrMalformed)
	assert.ErrorIs(t, CheckKey(neg, 0), ErrMalformed)

	// A zero modulus is a key of 0 bits, not a malformed one.
	err = CheckKey(rsaKey(t, new(big.Int)), RSAMinBits)
	assert.Error(t, err)
	assert.NotErrorIs(t, err, ErrMalformed)
	assert.NoError(t, CheckKey(rsaKey(t, new(big.Int)), 0))

	err = CheckKey(typeOnlyKey(ssh.KeyAlgoMLDSA44), 0)
	assert.Error(t, err)
	assert.NotErrorIs(t, err, ErrMalformed)
}

// typeOnlyKey is a public key that has only a type.
type typeOnlyKey string

func (k typeOnlyKey) Type() string                      { return string(k) }
func (typeOnlyKey) Marshal() []byte                     { return nil }
func (typeOnlyKey) Verify([]byte, *ssh.Signature) error { return nil }
