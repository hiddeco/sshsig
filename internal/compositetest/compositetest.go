//go:build go1.27

// Package compositetest signs with hybrid ML-DSA-44 and Ed25519 keys
// ("ssh-mldsa44-ed25519"), for tests: package composite only verifies.
// It follows draft-ietf-sshm-composite-sigs independently of package
// composite, so that a mistake in one is not repeated in the other; the
// parity tests check both against ssh-keygen.
package compositetest

import (
	"crypto"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha512"
	"io"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/hiddeco/sshsig/internal/composite"
)

// label is the composite label of ML-DSA-44 with Ed25519, and the context
// of its ML-DSA signature.
const label = "COMPSIG-MLDSA44-Ed25519-SHA512"

// Signer is a hybrid ML-DSA-44 and Ed25519 private key. It implements
// [ssh.Signer].
type Signer struct {
	pub     ssh.PublicKey
	mldsa   *mldsa.PrivateKey
	ed25519 ed25519.PrivateKey
}

// Generate returns a new key. It skips t where [composite.Supported]
// reports false, as with the FIPS 140-3 Go Cryptographic Module v1.0.0.
func Generate(t testing.TB) *Signer {
	t.Helper()
	if !composite.Supported() {
		t.Skip("hybrid ML-DSA keys are not supported")
	}
	mk, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	_, ek, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	raw := append(mk.PublicKey().Bytes(), ek.Public().(ed25519.PublicKey)...)
	pub, err := composite.ParsePublicKey(ssh.Marshal(struct {
		Name string
		Key  []byte
	}{composite.KeyAlgoMLDSA44Ed25519, raw}))
	if err != nil {
		t.Fatal(err)
	}
	return &Signer{pub: pub, mldsa: mk, ed25519: ek}
}

// PublicKey returns the public key, as parsed by package composite.
func (s *Signer) PublicKey() ssh.PublicKey { return s.pub }

// Sign signs data: the ML-DSA-44 signature, with the label as context,
// followed by the Ed25519 signature, both over
// prefix || label || 0 || SHA-512(data).
func (s *Signer) Sign(rand io.Reader, data []byte) (*ssh.Signature, error) {
	h := sha512.Sum512(data)
	m := []byte("CompositeAlgorithmSignatures2025" + label + "\x00")
	m = append(m, h[:]...)
	ms, err := s.mldsa.Sign(rand, m, &mldsa.Options{Context: label})
	if err != nil {
		return nil, err
	}
	es, err := s.ed25519.Sign(nil, m, crypto.Hash(0))
	if err != nil {
		return nil, err
	}
	return &ssh.Signature{Format: composite.KeyAlgoMLDSA44Ed25519, Blob: append(ms, es...)}, nil
}
