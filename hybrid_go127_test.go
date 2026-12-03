//go:build go1.27

package sshsig

import (
	"bytes"
	"crypto/rand"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"

	"github.com/hiddeco/sshsig/internal/composite"
	"github.com/hiddeco/sshsig/internal/compositetest"
)

// hybridTestKey returns a hybrid ML-DSA-44 and Ed25519 key that signs.
func hybridTestKey(t *testing.T) *testKey {
	t.Helper()
	k := compositetest.Generate(t)
	return &testKey{typ: composite.KeyAlgoMLDSA44Ed25519, blob: k.PublicKey().Marshal(),
		sign: func(data []byte) *ssh.Signature {
			sig, err := k.Sign(rand.Reader, data)
			require.NoError(t, err)
			return sig
		}}
}

// TestSignHybridCertificateEncoding checks that Sign keeps the encoding a
// signer gives for a certificate of or from a hybrid key, such as an SSH
// agent serving one a CA signed in a form x/crypto does not write, so that
// the signature verifies and survives a round trip.
func TestSignHybridCertificateEncoding(t *testing.T) {
	hybridCA := compositetest.Generate(t)
	edCA := newEd25519Key(t)
	tests := []struct {
		name string
		key  *testKey
		ca   ssh.Signer
	}{
		{
			name: "certificate of a hybrid key",
			key:  hybridTestKey(t),
			ca:   edCA,
		},
		{
			name: "certificate from a hybrid CA",
			key:  newEd25519Key(t),
			ca:   hybridCA,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			wrapped := wrappedEmptyExtension(t)
			signer := certKey(t, tt.key, tt.ca, wrapped, wrapped)
			sig, err := Sign(bytes.NewReader(parityMessage), signer, HashSHA512, parityNamespace)
			require.NoError(t, err)
			assert.NoError(t, Verify(bytes.NewReader(parityMessage), sig, sig.PublicKey, HashSHA512, parityNamespace))
			assert.NoError(t, verifyBlob(sig.Marshal(), parityNamespace, parityMessage))
		})
	}
}
