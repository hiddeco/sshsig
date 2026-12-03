package allowedsigners

import (
	"errors"
	"fmt"
	"time"

	"golang.org/x/crypto/ssh"
)

// Entry is one line of an allowed_signers file.
//
// The validity bounds of a parsed Entry are fixed. To use different
// bounds, construct a new Entry.
type Entry struct {
	// Principals are the principal patterns, as written: the principals
	// field split at every comma, with empty elements kept.
	Principals []string
	// CertAuthority reports whether Key is trusted as a certificate authority.
	CertAuthority bool
	// Namespaces are the namespace patterns, without empty elements. Nil
	// means any namespace. A non-nil empty slice, which [Parse] returns for
	// namespaces="" or namespaces=",", allows no namespace.
	Namespaces []string
	// ValidAfter and ValidBefore are inclusive. A zero time leaves that
	// end of the validity period unbounded. For parsed timestamps
	// without a "Z" suffix, these fields bound the period valid under
	// every applicable UTC offset. See [ParseOptions.Location].
	ValidAfter, ValidBefore time.Time
	// Key is the public key, or the CA key when CertAuthority is set. A
	// certificate of a hybrid ML-DSA-44 and Ed25519 key is not an
	// [*ssh.Certificate]: read its fields with
	// [github.com/hiddeco/sshsig.CertificateOf].
	Key ssh.PublicKey
	// Comment is the text after the key, if any, without surrounding
	// blanks.
	Comment string
	// Line is the 1-based line number set by [ParseAll], or 0.
	Line int

	// lenientAfter and lenientBefore are the widest reading of bounds
	// written without "Z", from the location's offsets around that year:
	// a window containing every one ssh-keygen could use. Zero means the
	// same as the strict bound.
	lenientAfter, lenientBefore time.Time
	// mayBeRefused reports a bound that ssh-keygen may refuse as at or
	// before the epoch, while another reading of it is after.
	mayBeRefused bool
}

// validity reports whether t is inside e's validity window for certain,
// whatever offset ssh-keygen applies to bounds written without "Z"
// (definitelyValid), and whether it is inside it under some offset
// (possiblyValid). When only possiblyValid holds, ssh-keygen's result
// cannot be determined and callers fail closed.
func (e *Entry) validity(t time.Time) (definitelyValid, possiblyValid bool) {
	la, lb := e.lenientAfter, e.lenientBefore
	if la.IsZero() {
		la = e.ValidAfter
	}
	if lb.IsZero() {
		lb = e.ValidBefore
	}
	within := func(after, before time.Time) bool {
		return (after.IsZero() || !t.Before(after)) && (before.IsZero() || !t.After(before))
	}
	possiblyValid = within(la, lb)
	definitelyValid = possiblyValid && !e.mayBeRefused && within(e.ValidAfter, e.ValidBefore)
	return definitelyValid, possiblyValid
}

// ParseOptions configures [Parse] and [ParseAll]. A nil *ParseOptions uses
// the defaults.
type ParseOptions struct {
	// Location is the time zone used for timestamps without a "Z"
	// suffix. Nil means [time.Local]. Use [time.UTC] or timestamps ending
	// in "Z" for unambiguous bounds. Lookups reject a match if its
	// validity depends on which UTC offset applies.
	Location *time.Location
}

var (
	// ErrMalformedEntry is returned for a line that cannot be parsed.
	ErrMalformedEntry = errors.New("allowedsigners: malformed entry")
	// ErrUnknownOption is returned for a line with an option other than
	// "cert-authority", "namespaces", "valid-after" and
	// "valid-before". It wraps [ErrMalformedEntry].
	ErrUnknownOption = fmt.Errorf("%w: unknown option", ErrMalformedEntry)
	// ErrKeyTypeMismatch is returned for a line whose key type field does
	// not name the type of its key. It wraps [ErrMalformedEntry].
	ErrKeyTypeMismatch = fmt.Errorf("%w: key type does not match key", ErrMalformedEntry)
)
