package sshsig

import (
	"errors"
	"fmt"
	"io"

	"golang.org/x/crypto/ssh"
)

var (
	// ErrPublicKeyMismatch is returned by Verify if the public key used to
	// verify the signature is nil, or does not match the public key in the
	// signature.
	ErrPublicKeyMismatch = errors.New("public key does not match")

	// ErrNamespaceMismatch is returned by Verify if the namespace in the signature
	// does not match the namespace used to verify the signature.
	ErrNamespaceMismatch = errors.New("namespace does not match")

	// ErrHashAlgorithmMismatch is returned by Verify if the hash algorithm in
	// the signature does not match the hash algorithm used to verify the
	// signature.
	ErrHashAlgorithmMismatch = errors.New("hash algorithm does not match")

	// ErrSignatureMismatch is returned by Verify if the signature is not a
	// valid signature of the message.
	ErrSignatureMismatch = errors.New("signature does not match")
)

// Verify verifies that sig is a valid signature of the message read from m,
// made with the key pub, the hash algorithm h and the namespace.
//
// Verify returns an error wrapping:
//   - ErrMalformedSignature if sig, sig.PublicKey or sig.Signature is nil,
//     or the encoding of sig.PublicKey or sig.Signature is invalid.
//   - ErrUnsupportedSignatureVersion if sig.Version is not supported.
//   - ErrInvalidNamespace, together with ErrMalformedSignature, if
//     sig.Namespace contains a NUL byte.
//   - ErrPublicKeyMismatch if pub is nil or does not equal sig.PublicKey.
//   - ErrNamespaceMismatch if namespace does not equal sig.Namespace.
//   - ErrUnsupportedHashAlgorithm or ErrUnavailableHashAlgorithm if h cannot
//     be used.
//   - ErrHashAlgorithmMismatch if h does not equal sig.HashAlgorithm.
//   - ErrUnsupportedSignatureFormat if the signature algorithm is not
//     allowed for the key, e.g. "ssh-rsa" (SHA-1) for an RSA key, or does
//     not match the key type.
//   - [ErrUnsupportedKeyType] if the key, or the key or certificate
//     authority of a certificate, is of a type or size ssh-keygen does not
//     accept, such as DSA, ML-DSA or RSA under 1024 bits.
//   - ErrSignatureMismatch if the signature does not match the message.
//
// Any other error is returned while reading m.
//
// The namespace specifies an unambiguous interpretation domain for the
// signature, e.g. file signing. This prevents cross-protocol attacks caused by
// signatures intended for one domain being accepted in another. Unlike Sign,
// Verify accepts an empty namespace to allow verification of signatures
// created by looser implementations. An empty namespace is not a wildcard: it
// only matches signatures with an empty namespace.
func Verify(m io.Reader, sig *Signature, pub ssh.PublicKey, h HashAlgorithm, namespace string) error {
	switch {
	case sig == nil:
		return fmt.Errorf("%w: nil signature", ErrMalformedSignature)
	case sig.PublicKey == nil:
		return fmt.Errorf("%w: nil public key", ErrMalformedSignature)
	case sig.Signature == nil:
		return fmt.Errorf("%w: nil signature data", ErrMalformedSignature)
	case pub == nil:
		return fmt.Errorf("%w: nil public key", ErrPublicKeyMismatch)
	}

	if sig.Version != sigVersion {
		return fmt.Errorf("%w %d: expected %d", ErrUnsupportedSignatureVersion, sig.Version, sigVersion)
	}
	if err := checkNamespace(sig.Namespace); err != nil {
		return fmt.Errorf("%w: %w", ErrMalformedSignature, err)
	}

	// Check that the public key in the signature matches the public key used to
	// verify the signature. If this is e.g. tricked into a hash collision, it
	// will still be caught by the verification.
	if ssh.FingerprintSHA256(pub) != ssh.FingerprintSHA256(sig.PublicKey) {
		return ErrPublicKeyMismatch
	}

	// Check that namespace matches the namespace in the Signature.
	// If this is malformed, it will still be caught by the verification.
	if sig.Namespace != namespace {
		return ErrNamespaceMismatch
	}

	hf, err := h.New()
	if err != nil {
		return err
	}
	if h != sig.HashAlgorithm {
		return fmt.Errorf("%w: signature uses %q: expected %q", ErrHashAlgorithmMismatch, sig.HashAlgorithm, h)
	}

	if err := checkSignature(sig.PublicKey, sig.Signature); err != nil {
		return err
	}

	if _, err := io.Copy(hf, m); err != nil {
		return err
	}
	mh := hf.Sum(nil)

	if err := pub.Verify(signedData{
		Namespace:     namespace,
		HashAlgorithm: h.String(),
		Hash:          string(mh),
	}.Marshal(), sig.Signature); err != nil {
		return fmt.Errorf("%w: %w", ErrSignatureMismatch, err)
	}
	return nil
}
