//go:build go1.27

package sshsig

import (
	"crypto/mldsa"
	"encoding/base64"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"

	"github.com/hiddeco/sshsig/allowedsigners"
	"github.com/hiddeco/sshsig/krl"
)

// TestPlainMLDSARefused checks that keys and certificates of plain ML-DSA,
// which ssh-keygen does not accept although x/crypto parses it, are refused
// by every function that decides on a key: as the key of a signature, as
// the CA of a certificate (also of a hybrid key), in allowed signers
// and in a revocation key list.
func TestPlainMLDSARefused(t *testing.T) {
	sk, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Skipf("ML-DSA is not available: %v", err)
	}
	plain, err := ssh.NewSignerFromSigner(sk)
	require.NoError(t, err)
	signer := newEd25519Key(t)

	// certOf returns the key blob of a certificate of key, signed by ca.
	certOf := func(key ssh.PublicKey, ca ssh.Signer) *testKey {
		blob := certBlob(t, certTemplate(key), ca, nil, nil)
		name, _, _ := cutString(blob)
		return &testKey{typ: name, blob: blob, sign: signer.sign}
	}
	tests := []struct {
		name string
		key  *testKey
	}{
		{"key", &testKey{typ: plain.PublicKey().Type(), blob: plain.PublicKey().Marshal(), sign: signer.sign}},
		{"certificate of a key", certOf(plain.PublicKey(), newEd25519Key(t))},
		{"certificate from a CA", certOf(signer.PublicKey(), plain)},
	}
	if hybridSupported() {
		tests = append(tests, struct {
			name string
			key  *testKey
		}{"certificate of a hybrid key from a CA", certOf(compositeSigner(t).PublicKey(), plain)})
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := ParseSignature(signatureBlob(tt.key, "file", []byte("hi\n")))
			assert.ErrorIs(t, err, ErrUnsupportedKeyType)

			line := tt.key.typ + " " + base64.StdEncoding.EncodeToString(tt.key.blob)
			_, err = allowedsigners.ParseAll(strings.NewReader("a@x "+line+"\n"), nil)
			assert.ErrorIs(t, err, allowedsigners.ErrMalformedEntry, "allowed signers")
			_, err = krl.ParseKeyList([]byte(line + "\n"))
			assert.ErrorIs(t, err, krl.ErrUnsupported, "key list")
		})
	}
}
