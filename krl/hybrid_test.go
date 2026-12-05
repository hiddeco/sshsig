package krl

import (
	"crypto/ed25519"
	"crypto/rand"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
)

// hybridBlob is the wire blob of a hybrid ML-DSA-44 and Ed25519 public
// key with random key bytes, which are a valid encoding.
func hybridBlob(t testing.TB) []byte {
	t.Helper()
	key := make([]byte, mldsa44Size+ed25519.PublicKeySize)
	_, err := rand.Read(key)
	require.NoError(t, err)
	return cat(str([]byte(ssh.KeyAlgoMLDSA44Ed25519)), str(key))
}

// TestHybridMLDSA checks the revocation of a hybrid ML-DSA-44 and Ed25519
// key listed in a key list and in a binary KRL, a binary KRL section for a
// hybrid CA. Where these keys are not supported, a key list holding one
// is refused, and IsRevoked reports every such key, and certificate of or
// from one, as revoked, as it cannot parse it.
func TestHybridMLDSA(t *testing.T) {
	revoked, other := hybridBlob(t), hybridBlob(t)
	tests := []struct {
		name string
		in   func() (*KRL, error)
		// errUnsupported is the error where hybrid keys are not
		// supported, if the list is refused.
		errUnsupported error
	}{
		{
			name: "key list",
			in: func() (*KRL, error) {
				return ParseKeyList([]byte(keyLine(ssh.KeyAlgoMLDSA44Ed25519, revoked) + "\n"))
			},
			errUnsupported: ErrUnsupported,
		},
		{
			name: "explicit key section",
			in: func() (*KRL, error) {
				return ParseBinary(cat(hdr, sec(sectionExplicitKey, str(revoked))))
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			k, err := tt.in()
			if !hybridSupported() && tt.errUnsupported != nil {
				require.ErrorIs(t, err, tt.errUnsupported)
				return
			}
			require.NoError(t, err)
			assert.True(t, k.IsRevoked(rawKey{ssh.KeyAlgoMLDSA44Ed25519, revoked}))
			assert.Equal(t, !hybridSupported(), k.IsRevoked(rawKey{ssh.KeyAlgoMLDSA44Ed25519, other}))
		})
	}

	// A section for a hybrid CA is loaded where these keys are supported,
	// as ssh-keygen does, and refused elsewhere.
	_, err := ParseBinary(cat(hdr, certSec(revoked, sec(certSerialList, u64(5)))))
	if hybridSupported() {
		assert.NoError(t, err)
	} else {
		assert.ErrorIs(t, err, ErrUnsupported)
	}

	// Where hybrid keys are not supported, certificates of and from them
	// that a caller builds are revoked. x/crypto cannot parse them back.
	// TestHybridMLDSACertificates checks
	// them where they are supported.
	if hybridSupported() {
		return
	}
	edPub, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	ed, err := ssh.NewPublicKey(edPub)
	require.NoError(t, err)
	hybrid := rawKey{ssh.KeyAlgoMLDSA44Ed25519, other}
	empty, err := ParseKeyList(nil)
	require.NoError(t, err)
	for _, cert := range []*ssh.Certificate{
		{Key: hybrid, SignatureKey: ed, Signature: &ssh.Signature{}},
		{Key: ed, SignatureKey: hybrid, Signature: &ssh.Signature{}},
		// A key that reports the hybrid type but does not encode it.
		{Key: typedKey{ed, ssh.KeyAlgoMLDSA44Ed25519}, SignatureKey: ed, Signature: &ssh.Signature{}},
	} {
		assert.True(t, empty.IsRevoked(cert), "certificate of %s from %s", cert.Key.Type(), cert.SignatureKey.Type())
	}
}

// typedKey is a key that reports another type than the one it encodes.
type typedKey struct {
	ssh.PublicKey
	typ string
}

func (k typedKey) Type() string { return k.typ }
