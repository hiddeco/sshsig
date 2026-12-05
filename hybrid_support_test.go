package sshsig

import (
	"crypto/rand"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
)

// hybridSupported reports whether x/crypto supports hybrid ML-DSA-44 and
// Ed25519 keys in this build.
func hybridSupported() bool {
	_, err := ssh.GenerateCompositeKey(ssh.KeyAlgoMLDSA44Ed25519)
	return err == nil
}

// hybridSigner returns a signer with a new hybrid key, and skips t where
// x/crypto does not support these keys.
func hybridSigner(t testing.TB) ssh.Signer {
	t.Helper()
	k, err := ssh.GenerateCompositeKey(ssh.KeyAlgoMLDSA44Ed25519)
	if errors.Is(err, errors.ErrUnsupported) {
		t.Skip("hybrid ML-DSA keys are not supported in this build")
	}
	require.NoError(t, err)
	s, err := ssh.NewSignerFromSigner(k)
	require.NoError(t, err)
	return s
}

// hybridTestKey returns a hybrid ML-DSA-44 and Ed25519 key that signs, and
// skips t where x/crypto does not support these keys.
func hybridTestKey(t testing.TB) *testKey {
	t.Helper()
	k := hybridSigner(t)
	return &testKey{typ: ssh.KeyAlgoMLDSA44Ed25519, blob: k.PublicKey().Marshal(),
		sign: func(data []byte) *ssh.Signature {
			sig, err := k.Sign(rand.Reader, data)
			require.NoError(t, err)
			return sig
		}}
}
