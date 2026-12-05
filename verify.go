package sshsig

import (
	"bytes"
	"errors"
	"fmt"
	"io"

	"golang.org/x/crypto/ssh"

	"github.com/hiddeco/sshsig/internal/keyalgo"
	"github.com/hiddeco/sshsig/internal/sshcert"
)

var (
	// ErrPublicKeyMismatch is returned by [Verify] if the public key used to
	// verify the signature is nil, or does not match the public key in the
	// signature.
	ErrPublicKeyMismatch = errors.New("public key does not match")

	// ErrNamespaceMismatch is returned by [Verify] if the namespace in the
	// signature does not match the namespace used to verify the signature.
	ErrNamespaceMismatch = errors.New("namespace does not match")

	// ErrHashAlgorithmMismatch is returned by [Verify] if the hash algorithm in
	// the signature does not match the hash algorithm used to verify the
	// signature.
	ErrHashAlgorithmMismatch = errors.New("hash algorithm does not match")

	// ErrSignatureMismatch is returned by [Verify] if the signature is not a
	// valid signature of the message.
	ErrSignatureMismatch = errors.New("signature does not match")

	// ErrInvalidCertificate is returned by [Verify] if the public key of the
	// signature is a certificate whose signature by its certificate
	// authority does not verify, or whose type is neither a user nor a host
	// certificate.
	ErrInvalidCertificate = errors.New("invalid certificate")
)

// Verify verifies that sig is a valid signature of the message read from m,
// made with the key pub, the hash algorithm h and the namespace.
//
// Pass the public key you trust and the namespace you expect. Both values
// in sig are chosen by the signer. h may be sig.HashAlgorithm to accept
// either supported hash algorithm. Use [VerifyAllowed] to check the signer
// against an allowed signers list.
//
// Verify returns an error wrapping:
//   - [ErrMalformedSignature] if sig, sig.PublicKey or sig.Signature is nil,
//     or the encoding of sig.PublicKey or sig.Signature is invalid.
//   - [ErrUnsupportedSignatureVersion] if sig.Version is not supported.
//   - [ErrInvalidNamespace], together with [ErrMalformedSignature], if
//     sig.Namespace contains a NUL byte.
//   - [ErrPublicKeyMismatch] if pub is nil or is not the key of sig.PublicKey,
//     whichever encoding either holds.
//   - [ErrNamespaceMismatch] if namespace does not equal sig.Namespace.
//   - [ErrUnsupportedHashAlgorithm] or [ErrUnavailableHashAlgorithm] if h
//     cannot be used.
//   - [ErrHashAlgorithmMismatch] if h does not equal sig.HashAlgorithm.
//   - [ErrUnsupportedSignatureFormat] if the signature algorithm is not
//     allowed for the key, e.g. "ssh-rsa" (SHA-1) for an RSA key, or does
//     not match the key type, or if sig.PublicKey is a certificate whose
//     RSA certificate authority signed with "ssh-rsa" and the program is
//     in FIPS 140-3 mode, where that signature cannot be checked: the
//     error then says nothing about whether the certificate is authentic
//     (see the package documentation).
//   - [ErrUnsupportedKeyType] if the key, or the key or certificate
//     authority of a certificate, is of a type or size ssh-keygen does not
//     accept, such as DSA, ML-DSA or RSA under 1024 bits, or is a hybrid
//     ML-DSA-44 and Ed25519 key where these keys are not supported (see
//     the package documentation).
//   - [ErrInvalidCertificate] if sig.PublicKey is a certificate whose
//     signature by its certificate authority does not verify, or whose type
//     is neither [ssh.UserCert] nor [ssh.HostCert].
//   - [ErrSignatureMismatch] if the signature does not match the message.
//
// Any other error is returned while reading m.
//
// Verify accepts both user and host certificates and checks the CA signature.
// It uses the certificate encoding preserved in sig when available (see
// [Signature]). Verify does not establish trust in the CA or check the
// certificate's principals or validity period.
//
// See the package documentation for differences from ssh-keygen.
//
// The namespace specifies an unambiguous interpretation domain for the
// signature, e.g. file signing. This prevents cross-protocol attacks caused by
// signatures intended for one domain being accepted in another. Unlike [Sign],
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

	// Either key may be a certificate a caller built, which
	// Certificate.Marshal cannot encode if it certifies a hybrid key.
	for _, k := range []ssh.PublicKey{sig.PublicKey, pub} {
		if cert, ok := k.(*ssh.Certificate); ok && cert != nil {
			if err := keyalgo.CheckCertificate(cert); err != nil {
				return fmt.Errorf("%w: %w", ErrUnsupportedKeyType, err)
			}
		}
	}
	sigKey, err := sshcert.MarshalKey(sig.PublicKey)
	if err != nil {
		return fmt.Errorf("%w: public key: %w", ErrMalformedSignature, err)
	}
	pubKey, err := sshcert.MarshalKey(pub)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrPublicKeyMismatch, err)
	}

	// Check that the public key in the signature matches the public key used to
	// verify the signature: the same key, whichever encoding either holds.
	if !bytes.Equal(canonicalKey(pubKey), canonicalKey(sigKey)) {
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
	if err := checkCertificate(sig); err != nil {
		return err
	}

	if _, err := io.Copy(hf, m); err != nil {
		return err
	}
	mh := hf.Sum(nil)

	// x/crypto does not parse hybrid ML-DSA keys or certificates of or
	// from them, so one it made, such as an SSH agent's, cannot verify.
	// Verify with the key as parsed here: the key comparison ties its
	// encoding to pub.
	verifier := pub
	if keyalgo.IsComposite(pub) || sshcert.IsHybrid(pubKey) {
		if verifier, err = keyalgo.ParsePublicKey(pubKey); err != nil {
			return fmt.Errorf("%w: public key: %w", ErrMalformedSignature, err)
		}
	}
	if err := verifier.Verify(signedData{
		Namespace:     namespace,
		HashAlgorithm: h.String(),
		Hash:          string(mh),
	}.Marshal(), sig.Signature); err != nil {
		return fmt.Errorf("%w: %w", ErrSignatureMismatch, err)
	}
	return nil
}

// checkCertificate returns an error wrapping [ErrInvalidCertificate] if
// the public key of sig is a certificate of an unknown type, or one whose
// signature by its certificate authority does not verify over the
// certificate's encoding as described on [Signature]. It returns one
// wrapping [ErrUnsupportedSignatureFormat] if that signature cannot be
// verified in FIPS 140-3 mode.
func checkCertificate(sig *Signature) error {
	b := sig.publicKeyBytes()
	p, err := keyalgo.ParsePublicKey(b)
	if err != nil {
		return fmt.Errorf("%w: public key: %w", ErrMalformedSignature, err)
	}
	cert, ok := sshcert.Of(p)
	if !ok {
		return nil
	}
	if cert.CertType != ssh.UserCert && cert.CertType != ssh.HostCert {
		return fmt.Errorf("%w: certificate type %d", ErrInvalidCertificate, cert.CertType)
	}
	if err := sshcert.VerifySignature(cert, b); err != nil {
		if errors.Is(err, sshcert.ErrFIPSAlgorithm) {
			return fmt.Errorf("%w: %v", ErrUnsupportedSignatureFormat, err)
		}
		return fmt.Errorf("%w: %w", ErrInvalidCertificate, err)
	}
	return nil
}

// canonicalKey returns the encoding of the public key b encodes as
// [golang.org/x/crypto/ssh] writes it, or b if it cannot be parsed. A
// certificate or key that is not canonically encoded, as an SSH agent keeps
// it, then equals the same key encoded canonically.
func canonicalKey(b []byte) []byte {
	if p, err := ssh.ParsePublicKey(b); err == nil {
		return p.Marshal()
	}
	return b
}
