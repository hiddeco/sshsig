//go:build go1.27

package composite

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha512"
	"errors"
	"fmt"
	"sync"

	"golang.org/x/crypto/ssh"
)

// Supported reports whether composite keys are supported: they need
// crypto/mldsa, from Go 1.27, outside the FIPS 140-3 Go Cryptographic
// Module v1.0.0.
func Supported() bool { return supported() }

// supported reports whether crypto/mldsa is available. It is not with
// the FIPS 140-3 Go Cryptographic Module v1.0.0, which only reports so
// when a key is made. Every byte string of the right size encodes an
// ML-DSA-44 public key.
var supported = sync.OnceValue(func() bool {
	_, err := mldsa.NewPublicKey(mldsa.MLDSA44(), make([]byte, mldsa.MLDSA44PublicKeySize))
	return err == nil
})

const (
	// publicKeySize is the size of the ML-DSA-44 public key followed by
	// the Ed25519 public key.
	publicKeySize = mldsa.MLDSA44PublicKeySize + ed25519.PublicKeySize
	// signatureSize is the size of the ML-DSA-44 signature followed by the
	// Ed25519 signature.
	signatureSize = mldsa.MLDSA44SignatureSize + ed25519.SignatureSize

	// prefix starts the message representative of every composite
	// signature.
	prefix = "CompositeAlgorithmSignatures2025"
	// labelMLDSA44Ed25519 follows prefix in the message representative of
	// KeyAlgoMLDSA44Ed25519, and is the context of its ML-DSA signature.
	labelMLDSA44Ed25519 = "COMPSIG-MLDSA44-Ed25519-SHA512"
)

// publicKey is a [KeyAlgoMLDSA44Ed25519] public key.
type publicKey struct {
	mldsa   *mldsa.PublicKey
	ed25519 ed25519.PublicKey
	// raw is the ML-DSA-44 public key followed by the Ed25519 public key.
	raw []byte
}

// ParsePublicKey parses a [KeyAlgoMLDSA44Ed25519] public key in SSH wire
// format. It returns an error for a key of another type, and for one
// whose key field is not exactly the two public keys or that has trailing
// data.
func ParsePublicKey(b []byte) (ssh.PublicKey, error) {
	var w struct {
		Name string
		Key  []byte
		Rest []byte `ssh:"rest"`
	}
	if err := ssh.Unmarshal(b, &w); err != nil {
		return nil, err
	}
	switch {
	// keyalgo.ParsePublicKey passes only this type; the check keeps
	// ParsePublicKey correct for any other caller.
	case w.Name != KeyAlgoMLDSA44Ed25519:
		return nil, fmt.Errorf("key type %q: expected %q", w.Name, KeyAlgoMLDSA44Ed25519)
	case len(w.Key) != publicKeySize:
		return nil, fmt.Errorf("%q public key of %d bytes: expected %d", w.Name, len(w.Key), publicKeySize)
	case len(w.Rest) > 0:
		return nil, fmt.Errorf("%d trailing bytes after %q public key", len(w.Rest), w.Name)
	}
	// ssh.Unmarshal aliases b: copy, so a caller reusing b cannot change
	// the key.
	raw := bytes.Clone(w.Key)
	mk, err := mldsa.NewPublicKey(mldsa.MLDSA44(), raw[:mldsa.MLDSA44PublicKeySize])
	if err != nil {
		return nil, fmt.Errorf("%q public key: %w", w.Name, err)
	}
	return &publicKey{
		mldsa:   mk,
		ed25519: ed25519.PublicKey(raw[mldsa.MLDSA44PublicKeySize:]),
		raw:     raw,
	}, nil
}

func (k *publicKey) Type() string { return KeyAlgoMLDSA44Ed25519 }

func (k *publicKey) Marshal() []byte {
	return ssh.Marshal(struct {
		Name string
		Key  []byte
	}{KeyAlgoMLDSA44Ed25519, k.raw})
}

// Verify verifies sig over data. Both the ML-DSA-44 signature and the
// Ed25519 signature must verify over the message representative of data.
func (k *publicKey) Verify(data []byte, sig *ssh.Signature) error {
	if sig.Format != KeyAlgoMLDSA44Ed25519 {
		return fmt.Errorf("signature type %q for key type %q", sig.Format, KeyAlgoMLDSA44Ed25519)
	}
	if len(sig.Rest) > 0 {
		// Only security keys append fields to the signature.
		return fmt.Errorf("%d trailing bytes after %q signature", len(sig.Rest), sig.Format)
	}
	if len(sig.Blob) != signatureSize {
		return fmt.Errorf("%q signature of %d bytes: expected %d", sig.Format, len(sig.Blob), signatureSize)
	}
	m := messageRepresentative(labelMLDSA44Ed25519, data)
	mldsaSig, edSig := sig.Blob[:mldsa.MLDSA44SignatureSize], sig.Blob[mldsa.MLDSA44SignatureSize:]
	if err := mldsa.Verify(k.mldsa, m, mldsaSig, &mldsa.Options{Context: labelMLDSA44Ed25519}); err != nil {
		return fmt.Errorf("invalid ML-DSA-44 signature: %w", err)
	}
	if !ed25519.Verify(k.ed25519, m, edSig) {
		return errors.New("invalid Ed25519 signature")
	}
	return nil
}

// messageRepresentative returns M' of the composite signature of data
// under label, with the empty context that SSH uses:
//
//	prefix || label || len(ctx) || ctx || SHA-512(data)
func messageRepresentative(label string, data []byte) []byte {
	h := sha512.Sum512(data)
	m := make([]byte, 0, len(prefix)+len(label)+1+len(h))
	m = append(m, prefix...)
	m = append(m, label...)
	m = append(m, 0) // the length of the empty context
	return append(m, h[:]...)
}
