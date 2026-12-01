package allowedsigners

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/hiddeco/sshsig/internal/keyalgo"
	"github.com/hiddeco/sshsig/internal/sshcert"
)

// errMissingKey reports a line with no key after the principals or
// options.
var errMissingKey = fmt.Errorf("%w: missing key", ErrMalformedEntry)

// Parse parses the first entry in in, skipping blank and comment lines,
// and returns it with the input after its line. On a refused line it
// returns a nil [Entry], the input after that line and an error wrapping
// [ErrMalformedEntry]. It returns [io.EOF] when no entry remains.
//
// Lines end in LF; a CR before it, and any blanks, are ignored, and the
// final newline is optional. A NUL byte ends its line. Fields are
// separated by spaces and tabs. A line whose first non-blank character
// is “#” is a comment; after the key, the rest of the line is the
// comment, “#” or not.
//
// Parse refuses every line ssh-keygen refuses. It also refuses a line
// whose key, or the key or CA key of whose certificate,
// [golang.org/x/crypto/ssh] refuses to parse or verify: an RSA exponent
// under 3, even, or over 24 bits, and a certificate from a security-key
// CA whose CA signature lacks the user-presence flag. ssh-keygen accepts
// such a line, but [github.com/hiddeco/sshsig.Verify] refuses every
// signature by such a key.
func Parse(in []byte, opts *ParseOptions) (e *Entry, rest []byte, err error) {
	loc := time.Local
	if opts != nil && opts.Location != nil {
		loc = opts.Location
	}
	for len(in) > 0 {
		var line []byte
		line, in, _ = bytes.Cut(in, []byte{'\n'})
		if i := bytes.IndexByte(line, 0); i >= 0 {
			line = line[:i]
		}
		line = bytes.TrimLeft(line, " \t\r")
		if len(line) == 0 || line[0] == '#' {
			continue
		}
		e, err := parseLine(string(line), loc)
		if err != nil {
			return nil, in, err
		}
		return e, in, nil
	}
	return nil, in, io.EOF
}

// maxErrorText is the longest line text a ParseError keeps.
const maxErrorText = 256

// List is the entries of an allowed_signers file, in file order.
type List []*Entry

// ParseError reports a line [ParseAll] refused.
type ParseError struct {
	// Line is the 1-based line number.
	Line int
	// Text is the line, without its line ending, truncated to 256 bytes.
	Text string
	// Err is the reason the line was refused. It wraps ErrMalformedEntry.
	Err error
}

// Error returns “allowedsigners: line N: ” followed by the reason.
func (e *ParseError) Error() string {
	if e.Err == nil {
		return fmt.Sprintf("allowedsigners: line %d", e.Line)
	}
	return fmt.Sprintf("allowedsigners: line %d: %s", e.Line, strings.TrimPrefix(e.Err.Error(), "allowedsigners: "))
}

// Unwrap returns Err.
func (e *ParseError) Unwrap() error { return e.Err }

// ParseAll returns every valid entry of the allowed_signers file read
// from r, with Line set, in file order. Lines are read as [Parse] reads
// them.
//
// A refused line does not stop the parse, as in ssh-keygen. If any line
// was refused, the error is an [errors.Join] of one [*ParseError] per
// refused line, in order: use [errors.As] for the first, or
// Unwrap() []error for all, and [errors.Is] with [ErrMalformedEntry] and
// the other errors Parse returns. The returned [List] is usable either way.
//
// Like ssh-keygen, ParseAll has no limit on the length of a line or the
// number of lines, and reports every refused line, so its memory use
// grows with the input: a whole line is held at once, and each refused
// line costs a ParseError. Callers reading untrusted input should bound
// it, for example with [io.LimitReader].
//
// If reading r fails, ParseAll returns a nil List and that error.
func ParseAll(r io.Reader, opts *ParseOptions) (List, error) {
	br := bufio.NewReader(r)
	var (
		l    List
		errs []error
		buf  []byte
	)
	for n := 1; ; n++ {
		line, err := readLine(br, buf[:0])
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		buf = line
		e, _, err := Parse(line, opts)
		switch {
		case err == io.EOF:
			// A blank or comment line.
		case err != nil:
			text := bytes.TrimSuffix(line, []byte{'\r'})
			text = text[:min(len(text), maxErrorText)]
			errs = append(errs, &ParseError{Line: n, Text: string(text), Err: err})
		default:
			e.Line = n
			l = append(l, e)
		}
	}
	return l, errors.Join(errs...)
}

// readLine appends the next line of br to buf and returns it, without
// its LF. It returns io.EOF when no line is left; the last line need not
// end in LF.
func readLine(br *bufio.Reader, buf []byte) ([]byte, error) {
	for {
		chunk, err := br.ReadSlice('\n')
		buf = append(buf, chunk...)
		switch err {
		case bufio.ErrBufferFull:
			continue
		case nil:
			return buf[:len(buf)-1], nil
		case io.EOF:
			if len(buf) == 0 {
				return nil, io.EOF
			}
			return buf, nil
		default:
			return nil, err
		}
	}
}

// parseLine parses a line that is neither blank nor a comment, with its
// leading blanks removed.
//
// As in ssh-keygen, the field after the principals is taken as the key
// type when the key parses from there, and as the options otherwise.
// A CR separates the principals from the next field, but not the options
// from the key: there it is part of the options field.
func parseLine(s string, loc *time.Location) (*Entry, error) {
	principals, s, err := cutPrincipals(s)
	if err != nil {
		return nil, err
	}
	s = strings.TrimLeft(s, " \t\r")
	if s == "" {
		return nil, errMissingKey
	}

	var options string
	key, comment, keyErr := parseKey(s)
	if keyErr != nil {
		// A key type field never parses as base64 (every type name holds
		// a '-' or '@'), so a field followed by a key blob of another
		// type is a key type, not options, and the line is refused.
		if errors.Is(keyErr, ErrKeyTypeMismatch) {
			return nil, keyErr
		}
		options, s, err = cutOptions(s)
		if err != nil {
			return nil, err
		}
		key, comment, err = parseKey(strings.TrimLeft(s, " \t"))
		if errors.Is(err, errMissingKey) {
			// Nothing after the options looks like a key, so the first
			// field was not options: report why it is not a key.
			return nil, keyErr
		}
		if err != nil {
			return nil, err
		}
	}

	e := &Entry{
		Principals: strings.Split(principals, ","),
		Key:        key,
		Comment:    comment,
	}
	if options != "" {
		if err := parseOptions(e, options, loc); err != nil {
			return nil, err
		}
	}
	return e, nil
}

// cutPrincipals returns the principals field at the start of s, with
// double quotes removed, and the rest of s. The field ends at a blank or
// CR, or right after a closing quote; there are no escapes inside quotes.
func cutPrincipals(s string) (principals, rest string, err error) {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		switch c := s[i]; c {
		case ' ', '\t', '\r':
			return b.String(), s[i:], nil
		case '"':
			j := strings.IndexByte(s[i+1:], '"')
			if j < 0 {
				return "", "", fmt.Errorf("%w: unterminated quote in principals", ErrMalformedEntry)
			}
			b.WriteString(s[i+1 : i+1+j])
			return b.String(), s[i+2+j:], nil
		default:
			b.WriteByte(c)
		}
	}
	return b.String(), "", nil
}

// cutOptions returns the options field at the start of s and the rest of
// s. The field ends at a blank outside double quotes; inside quotes, \"
// does not end the quote.
func cutOptions(s string) (options, rest string, err error) {
	quoted := false
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\':
			if quoted && i+1 < len(s) && s[i+1] == '"' {
				i++
			}
		case '"':
			quoted = !quoted
		case ' ', '\t':
			if !quoted {
				return s[:i], s[i:], nil
			}
		}
	}
	if quoted {
		return "", "", fmt.Errorf("%w: unterminated quote in options", ErrMalformedEntry)
	}
	return s, "", nil
}

// parseKey parses the key type and base64 fields at the start of s and
// returns the key and the comment after them.
func parseKey(s string) (ssh.PublicKey, string, error) {
	typ, rest, ok := cutBlank(s)
	if !ok {
		return nil, "", errMissingKey
	}
	b64, comment, _ := cutBlank(strings.TrimLeft(rest, " \t"))
	// Like ssh-keygen, the decoder skips CRs in the base64 field.
	blob, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return nil, "", fmt.Errorf("%w: invalid key: %v", ErrMalformedEntry, err)
	}
	key, err := ssh.ParsePublicKey(blob)
	if err != nil {
		return nil, "", fmt.Errorf("%w: invalid key: %v", ErrMalformedEntry, err)
	}
	if key.Type() != typ {
		return nil, "", fmt.Errorf("%w: %q holds a %s key", ErrKeyTypeMismatch, typ, key.Type())
	}
	if err := checkKey(key, blob); err != nil {
		return nil, "", fmt.Errorf("%w: invalid key: %v", ErrMalformedEntry, err)
	}
	return key, strings.Trim(comment, " \t\r"), nil
}

// cutBlank splits s at its first space or tab.
func cutBlank(s string) (before, after string, found bool) {
	if i := strings.IndexAny(s, " \t"); i >= 0 {
		return s[:i], s[i+1:], true
	}
	return s, "", false
}

// checkKey refuses a key ssh-keygen refuses on a line: a key type other
// than those of [keyalgo.Allowed], an RSA key outside
// [keyalgo.RSAMinBits] to [keyalgo.RSAMaxBits] bits or with a negative
// modulus, and a certificate whose key or CA key is either, or whose CA
// signature over blob, its encoding on the line, does not verify.
func checkKey(key ssh.PublicKey, blob []byte) error {
	cert, ok := key.(*ssh.Certificate)
	if !ok {
		return checkPlainKey(key)
	}
	if cert.CertType != ssh.UserCert && cert.CertType != ssh.HostCert {
		return fmt.Errorf("certificate type %d", cert.CertType)
	}
	if err := checkPlainKey(cert.Key); err != nil {
		return err
	}
	if err := checkPlainKey(cert.SignatureKey); err != nil {
		return fmt.Errorf("CA %w", err)
	}
	return sshcert.VerifySignature(cert, blob)
}

func checkPlainKey(key ssh.PublicKey) error {
	return keyalgo.CheckKey(key, keyalgo.RSAMinBits)
}

// parseOptions parses the comma-separated options field into e. Option
// names are case-insensitive; values must be double-quoted, with \" as
// an escaped quote. Empty elements are skipped, but a trailing comma is
// an error.
func parseOptions(e *Entry, options string, loc *time.Location) error {
	if strings.HasSuffix(options, ",") {
		return fmt.Errorf("%w: unexpected end of options", ErrMalformedEntry)
	}
	seen := make(map[string]bool)
	var after, before *timestamp
	for _, opt := range splitOptions(options) {
		if opt == "" {
			continue
		}
		name, value, hasValue := strings.Cut(opt, "=")
		lname := strings.ToLower(name)
		switch lname {
		case "cert-authority":
			if hasValue {
				return fmt.Errorf("%w %q", ErrUnknownOption, name)
			}
			e.CertAuthority = true
			continue
		case "namespaces", "valid-after", "valid-before":
			if !hasValue {
				return fmt.Errorf("%w %q", ErrUnknownOption, name)
			}
		default:
			return fmt.Errorf("%w %q", ErrUnknownOption, name)
		}
		if seen[lname] {
			return fmt.Errorf("%w: multiple %q options", ErrMalformedEntry, lname)
		}
		seen[lname] = true
		v, err := unquote(name, value)
		if err != nil {
			return err
		}
		switch lname {
		case "namespaces":
			// An empty list ("" or ",") is kept, as ssh-keygen keeps it:
			// the line then allows no namespace.
			e.Namespaces = []string{}
			for _, ns := range strings.Split(v, ",") {
				if ns != "" {
					e.Namespaces = append(e.Namespaces, ns)
				}
			}
		case "valid-after", "valid-before":
			ts, err := parseTimestamp(v, loc)
			if err != nil {
				return fmt.Errorf("%w: invalid %q time: %v", ErrMalformedEntry, lname, err)
			}
			if lname == "valid-after" {
				after, e.ValidAfter, e.lenientAfter = &ts, ts.bound(false), ts.lenientBound(false)
			} else {
				before, e.ValidBefore, e.lenientBefore = &ts, ts.bound(true), ts.lenientBound(true)
			}
			// ssh-keygen may read the value as at or before the epoch
			// and refuse the line, while another reading is after it.
			if ts.earliest.Unix() <= 0 {
				e.mayBeRefused = true
			}
		}
	}
	if after != nil && before != nil && notAfter(*before, *after) {
		return fmt.Errorf("%w: \"valid-before\" is not after \"valid-after\"", ErrMalformedEntry)
	}
	return nil
}

// splitOptions splits s at commas outside double quotes.
func splitOptions(s string) []string {
	var out []string
	quoted, start := false, 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\':
			if quoted && i+1 < len(s) && s[i+1] == '"' {
				i++
			}
		case '"':
			quoted = !quoted
		case ',':
			if !quoted {
				out = append(out, s[start:i])
				start = i + 1
			}
		}
	}
	return append(out, s[start:])
}

// unquote returns the double-quoted value of option name, with \"
// unescaped. Anything after the closing quote makes the option unknown,
// as in ssh-keygen.
func unquote(name, value string) (string, error) {
	if !strings.HasPrefix(value, `"`) {
		return "", fmt.Errorf("%w: missing start quote in %q option", ErrMalformedEntry, name)
	}
	var b strings.Builder
	for i := 1; i < len(value); i++ {
		switch c := value[i]; {
		case c == '\\' && i+1 < len(value) && value[i+1] == '"':
			b.WriteByte('"')
			i++
		case c == '"':
			if i != len(value)-1 {
				return "", fmt.Errorf("%w %q", ErrUnknownOption, name)
			}
			return b.String(), nil
		default:
			b.WriteByte(c)
		}
	}
	return "", fmt.Errorf("%w: unterminated quote in %q option", ErrMalformedEntry, name)
}
