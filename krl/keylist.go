package krl

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"strings"

	"golang.org/x/crypto/cryptobyte"
	"golang.org/x/crypto/ssh"

	"github.com/hiddeco/sshsig/internal/keyalgo"
	"github.com/hiddeco/sshsig/internal/sshcert"
)

var keyListBase64 = base64.StdEncoding.Strict()

// ParseKeyList parses a plain OpenSSH revocation file with one public key
// or certificate per line. It ignores blank lines and comments.
// A listed certificate revokes its key. A listed CA revokes its certificates.
//
// An invalid or unsupported entry rejects the whole list with an error
// wrapping [ErrMalformed] or [ErrUnsupported] and identifying the line.
// A line holding an RSA key with an exponent [golang.org/x/crypto/ssh]
// cannot parse (under 3, even, or over 24 bits) is skipped instead, as
// ssh-keygen loads it: [KRL.IsRevoked] reports such a key, and any
// certificate of it, as revoked.
func ParseKeyList(b []byte) (*KRL, error) {
	k := &KRL{}
	for n := 1; len(b) > 0; n++ {
		var line []byte
		line, b, _ = bytes.Cut(b, []byte{'\n'})
		// OpenSSH ends a line at NUL and uses only space and tab as field separators.
		if i := bytes.IndexByte(line, 0); i >= 0 {
			line = line[:i]
		}
		line = bytes.TrimLeft(line, " \t")
		if len(line) == 0 || line[0] == '#' {
			continue
		}
		typ, rest := cutBlank(line)
		b64, _ := cutBlank(bytes.TrimLeft(rest, " \t"))
		// The base64 decoder skips CR itself. OpenSSH also skips VT and
		// FF inside the token. Spaces and tabs delimit the comment.
		if bytes.ContainsAny(b64, "\v\f") {
			b64 = slices.DeleteFunc(bytes.Clone(b64), func(c byte) bool { return c == '\v' || c == '\f' })
		}
		blob, err := keyListBase64.AppendDecode(nil, b64)
		if err != nil {
			return nil, fmt.Errorf("%w: key list line %d: %v", ErrMalformed, n, err)
		}
		key, err := parseListedKey(string(typ), blob)
		if err != nil {
			return nil, fmt.Errorf("%w (key list line %d)", err, n)
		}
		if key != nil {
			k.addKey(key.Marshal())
		}
	}
	return k, nil
}

// parseListedKey checks the announced type against the wire type before
// parsing, so unsupported algorithms can be reported even if ssh cannot
// decode them. RSA signature algorithm names are valid text-file aliases.
// For a listed certificate, it returns the certified key to revoke. It
// returns a nil key and no error for an RSA key ssh-keygen loads but
// x/crypto cannot parse.
func parseListedKey(declared string, blob []byte) (ssh.PublicKey, error) {
	switch declared {
	case ssh.KeyAlgoRSASHA256, ssh.KeyAlgoRSASHA512:
		declared = ssh.KeyAlgoRSA
	case ssh.CertAlgoRSASHA256v01, ssh.CertAlgoRSASHA512v01:
		declared = ssh.CertAlgoRSAv01
	}
	r := cryptobyte.String(blob)
	typ, err := readString(&r, "key type")
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrMalformed, err)
	}
	if declared != string(typ) {
		return nil, fmt.Errorf("%w: key type %q does not match %q", ErrMalformed, declared, typ)
	}
	if !keyalgo.Allowed(declared) && !keyalgo.AllowedCert(declared) {
		return nil, fmt.Errorf("%w: key type %q", ErrUnsupported, declared)
	}
	key, err := keyalgo.ParsePublicKey(blob)
	if err != nil {
		if modulus, ok := unparsedRSA(blob); ok {
			return nil, checkRSAModulus(modulus, 0, "key")
		}
		return nil, fmt.Errorf("%w: %v", ErrMalformed, err)
	}
	if cert, ok := sshcert.Of(key); ok {
		if err := keyalgo.CheckCertificate(cert); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrUnsupported, err)
		}
		if err := checkKey(cert.Key, 0, "certified key"); err != nil {
			return nil, err
		}
		if err := checkKey(cert.SignatureKey, keyalgo.RSAMinBits, "CA key"); err != nil {
			return nil, err
		}
		if err := checkCertificate(cert); err != nil {
			return nil, err
		}
		// The CA signed the original encoding, which may be non-canonical.
		if err := sshcert.VerifySignature(cert, blob); err != nil {
			if errors.Is(err, sshcert.ErrFIPSAlgorithm) {
				return nil, fmt.Errorf("%w: %v", ErrUnsupported, err)
			}
			return nil, fmt.Errorf("%w: %v", ErrMalformed, err)
		}
		return cert.Key, nil
	}
	if err := checkKey(key, 0, "key"); err != nil {
		return nil, err
	}
	return key, nil
}

func checkCertificate(cert *ssh.Certificate) error {
	if cert.CertType != ssh.UserCert && cert.CertType != ssh.HostCert {
		return fmt.Errorf("%w: invalid certificate type %d", ErrMalformed, cert.CertType)
	}
	if _, valid := normalizeCertificateText(cert.KeyId); !valid {
		return fmt.Errorf("%w: certificate key ID contains NUL", ErrMalformed)
	}
	const maxCertPrincipals = 256
	if len(cert.ValidPrincipals) > maxCertPrincipals {
		return fmt.Errorf("%w: too many certificate principals", ErrMalformed)
	}
	for _, principal := range cert.ValidPrincipals {
		if _, valid := normalizeCertificateText(principal); !valid {
			return fmt.Errorf("%w: certificate principal contains NUL", ErrMalformed)
		}
	}
	return nil
}

// normalizeCertificateText drops a single terminating NUL from s, as
// OpenSSH does when it loads a certificate, and reports whether the rest
// is free of NUL bytes.
func normalizeCertificateText(s string) (string, bool) {
	s = strings.TrimSuffix(s, "\x00")
	return s, !strings.ContainsRune(s, 0)
}

// cutBlank splits b at its first space or tab.
func cutBlank(b []byte) (before, after []byte) {
	if i := bytes.IndexAny(b, " \t"); i >= 0 {
		return b[:i], b[i+1:]
	}
	return b, nil
}
