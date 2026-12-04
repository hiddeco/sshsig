package allowedsigners

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/hiddeco/sshsig/internal/keyalgo"
	"github.com/hiddeco/sshsig/internal/pattern"
	"github.com/hiddeco/sshsig/internal/sshcert"
)

var (
	// ErrPrincipalNotFound is returned when no entry matches the key and
	// principal, or no principal is found for a key.
	ErrPrincipalNotFound = errors.New("allowedsigners: no matching principal")
	// ErrNamespaceNotAllowed is returned when an entry matches the key
	// and principal but does not allow the namespace.
	ErrNamespaceNotAllowed = errors.New("allowedsigners: namespace not allowed")
	// ErrOutsideValidity is returned when an entry matches the key and
	// principal but the time is outside the entry's or the
	// certificate's validity period.
	ErrOutsideValidity = errors.New("allowedsigners: outside validity period")
	// ErrCertificateRejected is returned when a certificate fails a
	// check of its own: its type, critical options or CA signature.
	ErrCertificateRejected = errors.New("allowedsigners: certificate rejected")
	// ErrValidityAmbiguous is returned by [List.FindPrincipals] when which
	// entry “ssh-keygen -Y find-principals” selects cannot be determined:
	// the first entry matching the key has a bound written without "Z",
	// and whether the time is inside it depends on the UTC offset
	// ssh-keygen applies, so ssh-keygen may print its principals or skip
	// it. See [ParseOptions.Location].
	ErrValidityAmbiguous = errors.New("allowedsigners: validity depends on the time zone offset")
	// ErrStricter is wrapped by an error of [List.Authorize], in addition
	// to the reason, when Authorize refused for a reason
	// “ssh-keygen -Y verify” may not share: an entry that ssh-keygen may
	// accept for the key, principal and namespace was refused only by one
	// of the edge cases that Authorize refuses and ssh-keygen accepts.
	ErrStricter = errors.New("allowedsigners: refused where ssh-keygen may accept")
)

// maxPattern is the length, without a leading "!", from which
// ssh-keygen lets a principal or namespace pattern match nothing, and
// with it its whole list.
const maxPattern = 1023

// knownCriticalOptions are the certificate critical options Authorize
// accepts. ssh-keygen accepts any.
var knownCriticalOptions = map[string]bool{
	"force-command":   true,
	"source-address":  true,
	"verify-required": true,
}

// Authorize returns the first entry that allows key to sign as principal in
// namespace at t. A zero t means the current time. [Entry] validity bounds
// are inclusive.
//
// A certificate can match an entry that lists the certificate itself or
// trusts its CA. For a CA entry, the certificate must be a user certificate,
// contain principal literally, and be valid at t. The certificate's end time
// is exclusive. Authorize checks the CA signature over the canonical
// certificate encoding and rejects unrecognized critical options. In FIPS
// 140-3 mode it rejects a certificate whose RSA CA signed with "ssh-rsa",
// and where hybrid ML-DSA-44 and Ed25519 keys are not supported (see
// [github.com/hiddeco/sshsig]) a certificate of or from one, with
// [ErrCertificateRejected], also wrapping [ErrStricter] if ssh-keygen may
// accept it: a valid user certificate for principal from a CA an entry
// trusts for principal and namespace.
//
// Use [github.com/hiddeco/sshsig.Verify] to check a message signature, or
// [github.com/hiddeco/sshsig.VerifyAllowed] to verify and authorize it.
//
// If no entry authorizes key, the error is the first applicable one in
// this order: [ErrNamespaceNotAllowed], [ErrOutsideValidity],
// [ErrCertificateRejected], or [ErrPrincipalNotFound]. The error also wraps
// [ErrStricter] if ssh-keygen may authorize the key. See the package
// documentation for differences from ssh-keygen.
func (l List) Authorize(key ssh.PublicKey, principal, namespace string, t time.Time) (*Entry, error) {
	if key == nil {
		return nil, fmt.Errorf("%w: no key", ErrPrincipalNotFound)
	}
	if t.IsZero() {
		t = time.Now()
	}
	// Authorize matches none of these names, but ssh-keygen may.
	var refusedName string
	switch {
	case principal == "":
		refusedName = "empty principal"
	case strings.HasPrefix(principal, "!") || strings.Contains(principal, ","):
		refusedName = fmt.Sprintf("%q is a pattern, not a name", principal)
	}
	cert, isCert := sshcert.Of(key)
	blob, err := sshcert.MarshalKey(key)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrCertificateRejected, err)
	}
	if isCert {
		if err := keyalgo.CheckCertificate(cert); err != nil {
			err = fmt.Errorf("%w: %v", ErrCertificateRejected, err)
			// ssh-keygen accepts such a certificate from OpenSSH 10.6, if
			// an entry trusts its CA.
			if l.trustsCA(cert, principal, namespace, t) {
				return nil, stricterError{err}
			}
			return nil, err
		}
	}

	// failures holds the first failure per error, in order of preference.
	var failures [3]error
	// stricter is set when ssh-keygen may accept an entry that was
	// refused.
	stricter := false
	for _, e := range l {
		if e == nil || e.Key == nil {
			continue
		}
		if e.CertAuthority {
			if cert == nil || !checkedEntryKey(e) || !sameKey(e.Key, cert.SignatureKey) {
				continue
			}
		} else if !checkedEntryKey(e) || !sameBlob(e.Key, blob) {
			continue
		}
		if refusedName != "" {
			// Whether ssh-keygen would match the name, literally.
			if !keygenMatchList(e.Principals, principal) ||
				(e.CertAuthority && cert.CertType == ssh.UserCert && !slices.Contains(cert.ValidPrincipals, principal)) {
				continue
			}
			if s, err := checkEntry(e, cert, namespace, t); err == nil || s {
				stricter = true
			}
			continue
		}
		if !matchList(e.Principals, principal) {
			continue
		}
		if e.CertAuthority && cert.CertType == ssh.UserCert && !slices.Contains(cert.ValidPrincipals, principal) {
			// An empty list does not mean "any principal" here.
			continue
		}

		s, err := checkEntry(e, cert, namespace, t)
		if err == nil {
			return e, nil
		}
		stricter = stricter || s
		for i, sentinel := range []error{ErrNamespaceNotAllowed, ErrOutsideValidity, ErrCertificateRejected} {
			if failures[i] == nil && errors.Is(err, sentinel) {
				failures[i] = err
			}
		}
	}
	err = ErrPrincipalNotFound
	if refusedName != "" {
		err = fmt.Errorf("%w: %s", ErrPrincipalNotFound, refusedName)
	} else {
		for _, f := range failures {
			if f != nil {
				err = f
				break
			}
		}
	}
	if stricter {
		return nil, stricterError{err}
	}
	return nil, err
}

// stricterError wraps the reason [List.Authorize] refused and
// [ErrStricter], and names ErrStricter without repeating the package
// prefix.
type stricterError struct{ err error }

func (e stricterError) Error() string {
	return e.err.Error() + " (" + strings.TrimPrefix(ErrStricter.Error(), "allowedsigners: ") + ")"
}

func (e stricterError) Unwrap() []error { return []error{e.err, ErrStricter} }

// checkEntry checks an entry that matched key and principal: its
// namespaces, its validity at t and, for a cert-authority entry, the
// certificate. stricter reports that only a rule stricter than
// ssh-keygen's refused the entry, so that ssh-keygen may accept it.
func checkEntry(e *Entry, cert *ssh.Certificate, namespace string, t time.Time) (stricter bool, err error) {
	if !allowsNamespace(e.Namespaces, namespace) {
		return false, fmt.Errorf("%w: line %d does not allow %q", ErrNamespaceNotAllowed, e.Line, namespace)
	}
	var certErr error
	certStricter := false
	if e.CertAuthority {
		if cert.CertType != ssh.UserCert {
			certErr = fmt.Errorf("%w: line %d: not a user certificate", ErrCertificateRejected, e.Line)
		} else {
			certStricter, certErr = checkCert(cert, t)
		}
	}
	if definitely, possibly := e.validity(t); !definitely {
		err := fmt.Errorf("%w: line %d at %s", ErrOutsideValidity, e.Line, t.UTC().Format(time.RFC3339))
		return possibly && (certErr == nil || certStricter), err
	}
	return certStricter, certErr
}

// checkCert checks a user certificate with the principal already
// matched: its validity at t, critical options and CA signature.
// stricter reports a refusal ssh-keygen may not make: an unknown
// critical option, or a CA signature that does not verify over
// the canonical encoding, which the CA may have signed in another
// encoding.
func checkCert(cert *ssh.Certificate, t time.Time) (stricter bool, err error) {
	if err := certWindow(cert, t); err != nil {
		return false, err
	}
	blob, err := sshcert.Marshal(cert)
	if err == nil {
		err = sshcert.VerifySignature(cert, blob)
	}
	if err != nil {
		return true, fmt.Errorf("%w: %v", ErrCertificateRejected, err)
	}
	for name := range cert.CriticalOptions {
		if !knownCriticalOptions[name] {
			return true, fmt.Errorf("%w: unknown critical option %q", ErrCertificateRejected, name)
		}
	}
	return false, nil
}

// certWindow checks that t is inside the certificate's validity period,
// whose start is inclusive and end exclusive.
func certWindow(cert *ssh.Certificate, t time.Time) error {
	ts := t.Unix()
	if ts < 0 || uint64(ts) < cert.ValidAfter {
		return fmt.Errorf("%w: certificate is not yet valid", ErrOutsideValidity)
	}
	if uint64(ts) >= cert.ValidBefore {
		return fmt.Errorf("%w: certificate has expired", ErrOutsideValidity)
	}
	return nil
}

// FindPrincipals returns candidate principals for key at t, ignoring
// namespaces. A zero t means the current time. It returns the lines that
// “ssh-keygen -Y find-principals” would print for the first applicable entry.
// The results can include wildcard or negated patterns and empty strings.
// Pass a candidate to [List.Authorize] to check whether key may sign as it.
//
// FindPrincipals returns [ErrPrincipalNotFound] if no entry applies or
// the first applicable entry produces no output. It returns
// [ErrValidityAmbiguous] if that entry's validity depends on the UTC offset
// used to interpret a bound. It returns [ErrCertificateRejected] if the
// certificate's CA signature fails verification over the canonical encoding,
// if its RSA CA signed with "ssh-rsa" in FIPS 140-3 mode, or if it is a
// certificate of or from a hybrid ML-DSA-44 and Ed25519 key where these
// keys are not supported.
func (l List) FindPrincipals(key ssh.PublicKey, t time.Time) ([]string, error) {
	if key == nil {
		return nil, fmt.Errorf("%w: no key", ErrPrincipalNotFound)
	}
	if t.IsZero() {
		t = time.Now()
	}
	cert, isCert := sshcert.Of(key)
	blob, err := sshcert.MarshalKey(key)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrCertificateRejected, err)
	}
	if isCert {
		if err := keyalgo.CheckCertificate(cert); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrCertificateRejected, err)
		}
		certBlob, err := sshcert.Marshal(cert)
		if err == nil {
			err = sshcert.VerifySignature(cert, certBlob)
		}
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrCertificateRejected, err)
		}
	}
	for _, e := range l {
		if e == nil || e.Key == nil {
			continue
		}
		var out string
		switch {
		case e.CertAuthority:
			if cert == nil || !checkedEntryKey(e) || !sameKey(e.Key, cert.SignatureKey) {
				continue
			}
			matched, ok := certPrincipals(e.Principals, cert, t)
			if !ok {
				continue
			}
			out = matched
		case checkedEntryKey(e) && sameBlob(e.Key, blob):
			out = strings.Join(e.Principals, ",")
		default:
			continue
		}
		definitely, possibly := e.validity(t)
		if !possibly {
			continue
		}
		if !definitely {
			return nil, fmt.Errorf("%w: line %d", ErrValidityAmbiguous, e.Line)
		}
		names := printed(out)
		if len(names) == 0 {
			return nil, fmt.Errorf("%w: line %d starts with an empty principal", ErrPrincipalNotFound, e.Line)
		}
		return names, nil
	}
	return nil, ErrPrincipalNotFound
}

// certPrincipals returns the certificate principals the patterns match,
// joined with commas as ssh-keygen joins them, and whether the
// certificate passes the checks find-principals makes and the result
// is non-empty.
func certPrincipals(patterns []string, cert *ssh.Certificate, t time.Time) (string, bool) {
	if cert.CertType != ssh.UserCert || len(cert.ValidPrincipals) == 0 || certWindow(cert, t) != nil {
		return "", false
	}
	// Like ssh-keygen, add a comma only once the result is non-empty: a
	// matched empty principal adds nothing while it is still empty.
	var out string
	for _, p := range patterns {
		if p == "" {
			break
		}
		for _, name := range cert.ValidPrincipals {
			if !pattern.Match(p, name) {
				continue
			}
			if out == "" {
				out = name
			} else {
				out += "," + name
			}
		}
	}
	return out, out != ""
}

// printed splits s, a comma-separated list, into the lines ssh-keygen
// prints for it: one per element, up to the first empty one, with any
// newline inside an element starting a line of its own. Empty lines from
// newlines are kept.
func printed(s string) []string {
	var out []string
	for _, name := range strings.Split(s, ",") {
		if name == "" {
			break
		}
		out = append(out, strings.Split(name, "\n")...)
	}
	return out
}

// MatchPrincipals is the equivalent of “ssh-keygen -Y match-principals”:
// it returns the principals field, as written, of every entry whose
// principal patterns match name. Options, keys and validity are not
// looked at. Unlike ssh-keygen, which stops at the first line it
// refuses, it sees only the entries of l: lines refused by [ParseAll] are
// not in it.
func (l List) MatchPrincipals(name string) []string {
	var out []string
	for _, e := range l {
		if e != nil && matchList(e.Principals, name) {
			out = append(out, strings.Join(e.Principals, ","))
		}
	}
	return out
}

// allowsNamespace reports whether the namespace patterns of an entry
// allow namespace. Nil allows every namespace.
func allowsNamespace(patterns []string, namespace string) bool {
	return patterns == nil || matchList(patterns, namespace)
}

// matchList is [pattern.MatchList] as “ssh-keygen -Y verify” applies it
// to a list read from a file: empty elements are skipped, and a list with
// a pattern of maxPattern bytes or more, not counting a leading "!",
// matches nothing.
func matchList(list []string, s string) bool {
	hasEmpty := false
	for _, p := range list {
		if len(strings.TrimPrefix(p, "!")) >= maxPattern {
			return false
		}
		hasEmpty = hasEmpty || p == ""
	}
	if hasEmpty {
		list = slices.DeleteFunc(slices.Clone(list), func(p string) bool { return p == "" })
	}
	return pattern.MatchList(list, s)
}

// keygenMatchList reports whether “ssh-keygen -Y verify” matches the
// requested principal name against list, taking the name literally,
// also for names Authorize refuses. Besides what matchList matches, it
// matches the empty name with an empty element that is not the last.
func keygenMatchList(list []string, name string) bool {
	if matchList(list, name) {
		return true
	}
	return name == "" && len(list) > 1 && slices.Contains(list[:len(list)-1], "")
}

// checkedEntryKey reports whether the key of e, which a caller may have
// built, is not a certificate [keyalgo.CheckCertificate] refuses, which
// [golang.org/x/crypto/ssh] may not marshal.
func checkedEntryKey(e *Entry) bool {
	cert, ok := e.Key.(*ssh.Certificate)
	return !ok || keyalgo.CheckCertificate(cert) == nil
}

// trustsCA reports whether ssh-keygen may accept cert, one
// [keyalgo.CheckCertificate] refuses, for principal in namespace at t: cert
// is a user certificate valid at t that lists principal, and an entry of l
// trusts its CA for principal and namespace and may be valid at t. Only the
// CA key, a plain key, is marshalled.
func (l List) trustsCA(cert *ssh.Certificate, principal, namespace string, t time.Time) bool {
	if _, nested := cert.SignatureKey.(*ssh.Certificate); nested ||
		cert.CertType != ssh.UserCert || certWindow(cert, t) != nil ||
		!slices.Contains(cert.ValidPrincipals, principal) {
		return false
	}
	for _, e := range l {
		if e == nil || e.Key == nil || !e.CertAuthority || !checkedEntryKey(e) {
			continue
		}
		if _, possibly := e.validity(t); possibly && sameKey(e.Key, cert.SignatureKey) &&
			keygenMatchList(e.Principals, principal) && allowsNamespace(e.Namespaces, namespace) {
			return true
		}
	}
	return false
}

// sameKey reports whether a and b, a CA key, encode the same key. A
// certificate a caller built that cannot be encoded matches nothing.
func sameKey(a, b ssh.PublicKey) bool {
	if b == nil {
		return false
	}
	bb, err := sshcert.MarshalKey(b)
	return err == nil && sameBlob(a, bb)
}

// sameBlob reports whether k encodes as blob. A certificate a caller
// built that cannot be encoded matches nothing.
func sameBlob(k ssh.PublicKey, blob []byte) bool {
	b, err := sshcert.MarshalKey(k)
	return err == nil && bytes.Equal(b, blob)
}
