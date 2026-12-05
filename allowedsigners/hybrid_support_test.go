package allowedsigners

import (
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

// compositeSigner returns a signer with a new hybrid key, and skips t where
// x/crypto does not support these keys.
func compositeSigner(t testing.TB) ssh.Signer {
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
