package sshsig

import (
	"math/big"
	"testing"

	"github.com/stretchr/testify/assert"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

func TestUnsupportedKeyType(t *testing.T) {
	testNamespace := "file"

	// golang.org/x/crypto/ssh no longer supports DSA, so the keys are made
	// by hand in their wire format. Their values do not matter, as they are
	// rejected on their type.
	dsaKey := ssh.Marshal(struct {
		Name       string
		P, Q, G, Y *big.Int
	}{ssh.InsecureKeyAlgoDSA, big.NewInt(23), big.NewInt(11), big.NewInt(4), big.NewInt(8)})
	dsaCert := ssh.Marshal(struct {
		Name  string
		Nonce []byte
		Rest  []byte `ssh:"rest"`
	}{ssh.InsecureCertAlgoDSAv01, []byte("nonce"), dsaKey[4+len(ssh.InsecureKeyAlgoDSA):]})
	dsaSig := &ssh.Signature{Format: ssh.InsecureKeyAlgoDSA, Blob: make([]byte, 40)}

	keys := []struct {
		name string
		pub  ssh.PublicKey
	}{
		{"dsa", wireKey{ssh.InsecureKeyAlgoDSA, dsaKey}},
		{"dsa certificate", wireKey{ssh.InsecureCertAlgoDSAv01, dsaCert}},
		{"dsa from agent", &agent.Key{Format: ssh.InsecureKeyAlgoDSA, Blob: dsaKey}},
		// A key that reports another type is rejected on its contents.
		{"dsa reporting another type", wireKey{ssh.KeyAlgoED25519, dsaKey}},
	}
	for _, k := range keys {
		t.Run(k.name, func(t *testing.T) {
			sig := &Signature{
				Version:       sigVersion,
				PublicKey:     k.pub,
				Namespace:     testNamespace,
				HashAlgorithm: HashSHA512,
				Signature:     dsaSig,
			}

			t.Run("Sign", func(t *testing.T) {
				got, err := Sign(unreadable{t}, keySigner{t, k.pub}, HashSHA512, testNamespace)
				assert.ErrorIs(t, err, ErrUnsupportedKeyType)
				assert.Nil(t, got)
			})

			t.Run("ParseSignature", func(t *testing.T) {
				got, err := ParseSignature(sig.Marshal())
				assert.ErrorIs(t, err, ErrUnsupportedKeyType)
				assert.NotErrorIs(t, err, ErrMalformedSignature)
				assert.Nil(t, got)
			})

			t.Run("Verify", func(t *testing.T) {
				err := Verify(unreadable{t}, sig, k.pub, HashSHA512, testNamespace)
				assert.ErrorIs(t, err, ErrUnsupportedKeyType)
				assert.NotErrorIs(t, err, ErrMalformedSignature)
			})
		})
	}
}

// wireKey is a public key given in its wire format, which must not be used
// to verify.
type wireKey struct {
	typ  string
	blob []byte
}

func (k wireKey) Type() string {
	return k.typ
}

func (k wireKey) Marshal() []byte {
	return k.blob
}

func (k wireKey) Verify([]byte, *ssh.Signature) error {
	panic("unexpected call to Verify")
}
