package sshsig

import (
	"bytes"
	crand "crypto/rand"
	"errors"
	"fmt"
	"io"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/hiddeco/sshsig/internal/sshcert"
)

var (
	// ErrMissingNamespace is returned by [Sign] and [VerifyAllowed] if the
	// namespace value is missing.
	ErrMissingNamespace = errors.New("missing namespace")

	// ErrInvalidNamespace is returned when a namespace contains a NUL byte.
	// It is returned by [Sign], and together with [ErrMalformedSignature]
	// by [ParseSignature] and [Verify].
	//
	// ssh-keygen refuses such a signature as malformed, with one exception
	// this package does not share: it ignores a single NUL byte at the end
	// of the namespace, and so accepts e.g. a signature made in namespace
	// "file" whose encoding names "file\x00".
	ErrInvalidNamespace = errors.New("invalid namespace")
)

// checkNamespace returns an error wrapping [ErrInvalidNamespace] if namespace
// contains a NUL byte. Code that handles the namespace as a C string would
// read only the part before it.
func checkNamespace(namespace string) error {
	if strings.IndexByte(namespace, 0) >= 0 {
		return fmt.Errorf("%w %q: contains a NUL byte", ErrInvalidNamespace, namespace)
	}
	return nil
}

// Signature represents the SSH signature of a message. It can be marshaled
// into an SSH wire format using [Signature.Marshal], or into an armored (PEM)
// format using [Armor].
//
// Manual construction of this type is not recommended. Use [ParseSignature]
// or [Unarmor] instead to retrieve a Signature from a wire or armored (PEM)
// format.
//
// A Signature returned by [ParseSignature] or [Unarmor] keeps the public
// key exactly as it was encoded, which may differ from PublicKey.Marshal: a
// certificate can be signed by its certificate authority over an encoding
// that [golang.org/x/crypto/ssh] does not write. [Signature.Marshal], and
// the check of a certificate's signature in [Verify], use those bytes while
// they still encode PublicKey. A Signature built by hand, or whose
// PublicKey was replaced or changed since, uses PublicKey.Marshal instead.
//
// In a Signature returned by [ParseSignature] or [Unarmor], PublicKey is
// an [*ssh.Certificate] for a certificate, except for a certificate of a
// hybrid ML-DSA-44 and Ed25519 key ("ssh-mldsa44-ed25519-cert"), which
// golang.org/x/crypto/ssh cannot represent: that is a value of an
// unexported type whose Type method returns the certificate type. [Sign]
// returns the key parsed from the signer's wire encoding, as it encoded it,
// so a signer holding only a wire encoding, such as an SSH agent's, gets
// the same types. Use [CertificateOf] to read the fields of any
// certificate.
//
// The encoding of a signature is not unique: the same signature can be
// encoded in more than one way that [Verify] and ssh-keygen accept, e.g. an
// RSA signature with or without its leading zero bytes. Identify a
// verified signature by the message, key and namespace it verified for,
// not by its encoding, when deduplicating, caching or blocking signatures.
type Signature struct {
	// Version is the version of the signature format.
	// It currently supports version 1, any other value will be rejected with
	// [ErrUnsupportedSignatureVersion].
	Version uint32
	// PublicKey is the public key used to create the Signature.
	PublicKey ssh.PublicKey
	// Namespace is the domain of the signature, and is used to prevent signature
	// reuse across different applications.
	Namespace string
	// HashAlgorithm is the hash algorithm used to hash the Signature message.
	HashAlgorithm HashAlgorithm
	// Signature is the SSH signature of the hash of the message.
	Signature *ssh.Signature

	// publicKey is the wire encoding of PublicKey in the signature it was
	// parsed from or made with, if any. It is a string rather than a byte
	// slice so that Signature remains a comparable type.
	publicKey string
}

// publicKeyBytes returns the wire encoding of s.PublicKey: the bytes it was
// parsed from if they still encode it, and otherwise PublicKey.Marshal.
func (s Signature) publicKeyBytes() []byte {
	b, err := sshcert.MarshalKey(s.PublicKey)
	if err != nil {
		// A certificate built by hand that cannot be encoded: fail as
		// Certificate.Marshal does. Verify refuses it before.
		b = s.PublicKey.Marshal()
	}
	if s.publicKey == "" || s.publicKey == string(b) {
		return b
	}
	// The encodings differ, because the parsed one is not canonical, or
	// because PublicKey was replaced or changed since.
	raw := []byte(s.publicKey)
	if p, err := ssh.ParsePublicKey(raw); err == nil && bytes.Equal(p.Marshal(), b) {
		return raw
	}
	return b
}

// Marshal returns the Signature in SSH wire format. The public key is
// encoded as described on [Signature]. Like [ssh.Certificate.Marshal], it
// panics for a certificate built by hand that cannot be encoded, such as
// one without a CA key; [Verify] refuses such a certificate.
func (s Signature) Marshal() []byte {
	return blob{
		Version:       s.Version,
		PublicKey:     string(s.publicKeyBytes()),
		Namespace:     s.Namespace,
		HashAlgorithm: s.HashAlgorithm.String(),
		Signature:     string(ssh.Marshal(s.Signature)),
	}.Marshal()
}

// ParseSignature parses a signature in SSH wire format into a [Signature].
// It checks the signature against the requirements of the protocol, but does
// not verify it: use [Verify] for that.
//
// ParseSignature returns an error wrapping:
//   - [ErrMalformedSignature] if b cannot be decoded, or has trailing data.
//   - [ErrInvalidMagicPreamble], together with [ErrMalformedSignature], if b
//     does not start with the magic preamble "SSHSIG".
//   - [ErrUnsupportedSignatureVersion] if the version is not supported.
//   - [ErrUnsupportedHashAlgorithm] if the hash algorithm is not supported.
//   - [ErrInvalidNamespace], together with [ErrMalformedSignature], if the
//     namespace contains a NUL byte.
//   - [ErrUnsupportedKeyType] if the key, or the key or certificate
//     authority of a certificate, is of a type or size ssh-keygen does not
//     accept, such as DSA, ML-DSA or RSA under 1024 bits, or is a hybrid
//     ML-DSA-44 and Ed25519 key where these keys are not supported (see
//     the package documentation). A certificate that
//     [golang.org/x/crypto/ssh] cannot parse, such as one from a DSA
//     certificate authority or from an ML-DSA one before Go 1.27, is
//     reported as [ErrMalformedSignature] instead.
//   - [ErrUnsupportedSignatureFormat] if the signature algorithm is not
//     allowed for the key, e.g. "ssh-rsa" (SHA-1) for an RSA key, or does
//     not match the key type.
//
// ParseSignature does not limit the size of b. Callers that read
// signatures from untrusted sources should limit how much they read, e.g.
// with [io.LimitReader]. RSA keys are accepted up to 16384 bits, and a
// signature by such a key takes many times longer to verify than one by a
// 2048-bit or Ed25519 key.
func ParseSignature(b []byte) (*Signature, error) {
	// Like OpenSSH, check the magic preamble before decoding anything else, so
	// any input that does not start with it is reported as such.
	if !bytes.HasPrefix(b, magicPreamble[:]) {
		return nil, fmt.Errorf("%w: %w", ErrMalformedSignature, ErrInvalidMagicPreamble)
	}

	var sig blob
	if err := ssh.Unmarshal(b, &sig); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMalformedSignature, err)
	}
	if err := sig.Validate(); err != nil {
		return nil, err
	}

	sshSig := ssh.Signature{}
	if err := ssh.Unmarshal([]byte(sig.Signature), &sshSig); err != nil {
		return nil, fmt.Errorf("%w: signature: %w", ErrMalformedSignature, err)
	}

	if err := checkKeyType([]byte(sig.PublicKey)); err != nil {
		return nil, err
	}
	pub, err := ssh.ParsePublicKey([]byte(sig.PublicKey))
	if err != nil {
		return nil, parseError("public key", err)
	}

	if err := checkSignature(pub, &sshSig); err != nil {
		return nil, err
	}

	return &Signature{
		Version:       sig.Version,
		PublicKey:     pub,
		Namespace:     sig.Namespace,
		HashAlgorithm: HashAlgorithm(sig.HashAlgorithm),
		Signature:     &sshSig,
		publicKey:     sig.PublicKey,
	}, nil
}

// Sign generates a signature of the message from the [io.Reader] using the
// given [ssh.Signer] private key. The signature hash is computed using the
// provided [HashAlgorithm].
//
// The purpose of the namespace value is to specify an unambiguous interpretation
// domain for the signature, e.g. file signing. This prevents cross-protocol
// attacks caused by signatures intended for one domain being accepted
// in another. The namespace must not be empty or contain a NUL byte.
//
// When the signer is an RSA key or an RSA certificate, the signature algorithm
// is "rsa-sha2-256" for [HashSHA256] and "rsa-sha2-512" for [HashSHA512],
// as OpenSSH does. The signer must then implement [ssh.AlgorithmSigner], or
// an error is returned.
//
// Sign returns an error wrapping:
//   - [ErrMissingNamespace] if namespace is empty.
//   - [ErrInvalidNamespace] if namespace contains a NUL byte.
//   - [ErrUnsupportedHashAlgorithm] or [ErrUnavailableHashAlgorithm] if h
//     cannot be used.
//   - [ErrUnsupportedKeyType] if the signer's key, or the key or
//     certificate authority of a certificate, is of a type or size [Verify]
//     refuses, such as DSA, ML-DSA or RSA under 1024 bits, or is a hybrid
//     ML-DSA-44 and Ed25519 key where these keys are not supported (see the
//     package documentation). A certificate that [golang.org/x/crypto/ssh]
//     cannot parse, such as one from a DSA certificate authority or from
//     an ML-DSA one before Go 1.27, is reported as [ErrMalformedSignature]
//     instead.
//   - [ErrMalformedSignature] if the signer has no key, if its key cannot
//     be encoded or parsed, such as an [*ssh.Certificate] without a CA key
//     or an RSA key over 16384 bits, or is an RSA key with a negative
//     modulus, or if the signer returns a signature with trailing data or
//     a security key signature without exactly its flags and counter.
//   - [ErrUnsupportedSignatureFormat] if the signer returns a signature with
//     an algorithm the protocol does not allow for the key, e.g. an SSH
//     agent signing with "ssh-rsa".
//
// Any other error is returned by the signer or while reading m, or reports
// a signer that returns no signature or, for an RSA key, does not
// implement ssh.AlgorithmSigner.
//
// The returned [Signature] holds the signature over the hash of the message and
// the metadata needed to verify it, but not the message itself.
func Sign(m io.Reader, signer ssh.Signer, h HashAlgorithm, namespace string) (*Signature, error) {
	return SignWithRand(m, crand.Reader, signer, h, namespace)
}

// SignWithRand is like [Sign], but uses the provided rand [io.Reader] to
// create any necessary random values. Most callers likely want to use Sign
// instead.
func SignWithRand(m, rand io.Reader, signer ssh.Signer, h HashAlgorithm, namespace string) (*Signature, error) {
	if namespace == "" {
		// xref: https://github.com/openssh/openssh-portable/blob/V_9_2_P1/PROTOCOL.sshsig#L57
		return nil, ErrMissingNamespace
	}
	if err := checkNamespace(namespace); err != nil {
		return nil, err
	}

	hf, err := h.New()
	if err != nil {
		return nil, err
	}
	pub := signer.PublicKey()
	pk, err := parsePlainKey(pub)
	if err != nil {
		return nil, err
	}
	if _, err := io.Copy(hf, m); err != nil {
		return nil, err
	}
	mh := hf.Sum(nil)

	var (
		sd = signedData{
			Namespace:     namespace,
			HashAlgorithm: h.String(),
			Hash:          string(mh),
		}
		sig *ssh.Signature
	)

	switch pk.keyType {
	case ssh.KeyAlgoRSA:
		// For RSA signatures, the signature algorithm must be "rsa-sha2-512" or
		// "rsa-sha2-256". Like OpenSSH, we match it to the hash algorithm.
		// xref: https://github.com/openssh/openssh-portable/blob/V_9_2_P1/PROTOCOL.sshsig#L69-L72
		algo := ssh.KeyAlgoRSASHA512
		if h == HashSHA256 {
			algo = ssh.KeyAlgoRSASHA256
		}

		// ssh.Signer does not require ssh.AlgorithmSigner, but the signers
		// returned by golang.org/x/crypto/ssh for RSA keys implement it.
		as, ok := signer.(ssh.AlgorithmSigner)
		if !ok {
			return nil, fmt.Errorf("signer does not support non-default signature algorithm %q", algo)
		}

		if sig, err = as.SignWithAlgorithm(rand, sd.Marshal(), algo); err != nil {
			return nil, err
		}
	default:
		if sig, err = signer.Sign(rand, sd.Marshal()); err != nil {
			return nil, err
		}
	}

	// The signer may not honor the requested signature algorithm, e.g. an
	// SSH agent that does not support it.
	if sig == nil {
		return nil, errors.New("signer returned no signature")
	}
	if err := checkSignatureForType(pk.keyType, sig); err != nil {
		return nil, err
	}

	return &Signature{
		Version:       sigVersion,
		PublicKey:     pk.parsed,
		Namespace:     namespace,
		HashAlgorithm: h,
		Signature:     sig,
		publicKey:     string(pk.wire),
	}, nil
}
