package sshsig

import (
	"errors"
	"fmt"
	"io"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/hiddeco/sshsig/allowedsigners"
)

var (
	// ErrMissingPrincipal is returned by [VerifyAllowed] if the principal
	// value is missing. “ssh-keygen -Y verify -I ""” may match the empty
	// principal, with "*" or an empty element that is not last in a
	// line's principals; VerifyAllowed refuses it instead.
	ErrMissingPrincipal = errors.New("missing principal")

	// ErrInvalidSignature is returned by [VerifyAllowed] if the signature
	// itself does not verify. The error also wraps the reason [Verify]
	// gave, such as [ErrSignatureMismatch] or [ErrInvalidCertificate].
	ErrInvalidSignature = errors.New("invalid signature")

	// ErrRevoked is returned by [VerifyAllowed] if the signing key is
	// revoked.
	ErrRevoked = errors.New("key is revoked")
)

// signatureErrors are the errors of [Verify] that [VerifyAllowed] wraps in
// [ErrInvalidSignature]: those about the signature, not about reading the
// message or the hash implementations linked into the binary.
var signatureErrors = []error{
	ErrMalformedSignature,
	ErrUnsupportedSignatureVersion,
	ErrPublicKeyMismatch,
	ErrNamespaceMismatch,
	ErrUnsupportedHashAlgorithm,
	ErrHashAlgorithmMismatch,
	ErrUnsupportedSignatureFormat,
	ErrUnsupportedKeyType,
	ErrInvalidCertificate,
	ErrSignatureMismatch,
}

// VerifyOptions configures [VerifyAllowed].
type VerifyOptions struct {
	// AllowedSigners are the entries that must authorize the signer.
	AllowedSigners allowedsigners.List

	// IsRevoked, if not nil, reports whether the signing key is revoked.
	// It is passed the public key of the signature, which may be a
	// certificate that is not an [*ssh.Certificate] (see [Signature]): a
	// function that revokes certificates by serial or key ID must read
	// them with [CertificateOf], not a type assertion.
	// [github.com/hiddeco/sshsig/krl.KRL.IsRevoked] fits. If nil, no key
	// is revoked.
	IsRevoked func(ssh.PublicKey) bool

	// Principal is the identity the signing key must be authorized to sign as.
	// It must be non-empty. [allowedsigners.List.FindPrincipals] returns
	// candidates for a key.
	Principal string

	// Namespace is the namespace the signature must be made for, such as
	// "git" or "file". It is required.
	Namespace string

	// Time is the instant at which the validity periods of the allowed
	// signers entries and certificates are evaluated, as given to
	// “ssh-keygen -Y verify” with “-O verify-time” and a "Z" suffix.
	// The zero Time means now.
	Time time.Time
}

// VerifyResult describes a signature [VerifyAllowed] accepted.
type VerifyResult struct {
	// Principal is the identity the signature was verified for.
	Principal string

	// Entry is the allowed signers entry that authorized it.
	Entry *allowedsigners.Entry
}

// VerifyAllowed verifies the signature of the message read from m and
// checks that the signing key is authorized for the principal, namespace,
// and time in opts. It verifies the signature before checking revocation
// and authorization.
//
// VerifyAllowed returns [ErrMissingNamespace] or [ErrMissingPrincipal] if
// the corresponding option is empty, and [ErrRevoked] if opts.IsRevoked
// reports the key as revoked. Signature errors wrap [ErrInvalidSignature]
// and the underlying error from [Verify], such as [ErrSignatureMismatch].
// Read errors and [ErrUnavailableHashAlgorithm] are returned unchanged.
//
// Authorization errors come from [allowedsigners.List.Authorize] and may
// wrap [allowedsigners.ErrStricter]. See the package documentation for
// differences from ssh-keygen.
func VerifyAllowed(m io.Reader, sig *Signature, opts VerifyOptions) (*VerifyResult, error) {
	switch {
	case opts.Namespace == "":
		return nil, ErrMissingNamespace
	case opts.Principal == "":
		return nil, ErrMissingPrincipal
	}

	var (
		pub ssh.PublicKey
		h   HashAlgorithm
	)
	if sig != nil {
		pub, h = sig.PublicKey, sig.HashAlgorithm
	}
	if err := Verify(m, sig, pub, h, opts.Namespace); err != nil {
		for _, target := range signatureErrors {
			if errors.Is(err, target) {
				return nil, fmt.Errorf("%w: %w", ErrInvalidSignature, err)
			}
		}
		return nil, err
	}

	if opts.IsRevoked != nil && opts.IsRevoked(sig.PublicKey) {
		return nil, ErrRevoked
	}

	// Authorize takes the zero Time as now.
	e, err := opts.AllowedSigners.Authorize(sig.PublicKey, opts.Principal, opts.Namespace, opts.Time)
	if err != nil {
		return nil, err
	}
	return &VerifyResult{Principal: opts.Principal, Entry: e}, nil
}
