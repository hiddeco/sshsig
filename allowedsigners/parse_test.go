// A certificate from an RSA CA under 1024 bits is test input; the test
// binary must be able to create it.
//go:debug rsa1024min=0

package allowedsigners

import (
	"crypto/ed25519"
	"crypto/fips140"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"errors"
	"io"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
)

// testKey returns a fresh ed25519 public key and its "type base64" form.
func testKey(t testing.TB) (ssh.PublicKey, string) {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	k, err := ssh.NewPublicKey(pub)
	require.NoError(t, err)
	return k, keyLine(k.Type(), k.Marshal())
}

func testSigner(t testing.TB) ssh.Signer {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	s, err := ssh.NewSignerFromKey(priv)
	require.NoError(t, err)
	return s
}

func keyLine(typ string, blob []byte) string {
	return typ + " " + base64.StdEncoding.EncodeToString(blob)
}

// rsaBlob encodes an RSA public key with a made-up modulus of bits bits.
func rsaBlob(bits int) []byte {
	n := new(big.Int).Lsh(big.NewInt(1), uint(bits-1))
	n.Add(n, big.NewInt(1))
	return ssh.Marshal(struct {
		Name string
		E    *big.Int
		N    *big.Int
	}{ssh.KeyAlgoRSA, big.NewInt(65537), n})
}

// negativeRSABlob encodes an RSA public key whose made-up modulus of bits
// bits is negated: an mpint with its high bit set, which x/crypto parses
// as a negative number.
func negativeRSABlob(bits int) []byte {
	n := new(big.Int).Lsh(big.NewInt(1), uint(bits-1))
	n.Add(n, big.NewInt(1))
	return ssh.Marshal(struct {
		Name string
		E    *big.Int
		N    *big.Int
	}{ssh.KeyAlgoRSA, big.NewInt(65537), n.Neg(n)})
}

// certLine returns a user certificate of key for a@x, signed by ca. With
// flip, its CA signature does not verify.
func certLine(t testing.TB, key ssh.PublicKey, ca ssh.Signer, flip bool) string {
	t.Helper()
	c := &ssh.Certificate{
		Key:             key,
		CertType:        ssh.UserCert,
		ValidPrincipals: []string{"a@x"},
		ValidBefore:     ssh.CertTimeInfinity,
	}
	require.NoError(t, c.SignCert(rand.Reader, ca))
	b := c.Marshal()
	if flip {
		b[len(b)-1] ^= 1
	}
	return keyLine(c.Type(), b)
}

func certTypeLine(t testing.TB, key ssh.PublicKey, typ uint32) string {
	t.Helper()
	c := &ssh.Certificate{
		Key:             key,
		CertType:        typ,
		ValidPrincipals: []string{"a@x"},
		ValidBefore:     ssh.CertTimeInfinity,
	}
	require.NoError(t, c.SignCert(rand.Reader, testSigner(t)))
	return keyLine(c.Type(), c.Marshal())
}

// parseCase is a TestParse case. TestParity_Parse and FuzzParse share
// the table, with keys of their own.
type parseCase struct {
	name string
	in   string // one line, without its newline
	opts *ParseOptions
	want *Entry // want.Key nil means any key
	err  error
}

// parseCases returns the TestParse table for key, an ed25519 key, which
// plain lines list as the signer and cert-authority lines as the CA.
func parseCases(t testing.TB, key ssh.PublicKey) []parseCase {
	t.Helper()
	k := keyLine(key.Type(), key.Marshal())
	edBase64 := strings.Fields(k)[1]
	utc := &ParseOptions{Location: time.UTC}
	rsa512, err := ssh.ParsePublicKey(rsaBlob(512))
	require.NoError(t, err)
	ca := testSigner(t)
	rsa1023, err := rsa.GenerateKey(rand.Reader, 1023)
	require.NoError(t, err)
	rsa1023CA, err := ssh.NewSignerFromKey(rsa1023)
	require.NoError(t, err)
	long := strings.Repeat("a", 1023)

	return []parseCase{
		{
			name: "principals and comment",
			in:   "a@x,b@x " + k + " my comment",
			want: &Entry{Principals: []string{"a@x", "b@x"}, Comment: "my comment"},
		},
		{
			name: "cert-authority and namespaces",
			in:   `*@x cert-authority,namespaces="git,file" ` + k,
			want: &Entry{
				Principals:    []string{"*@x"},
				CertAuthority: true,
				Namespaces:    []string{"git", "file"},
			},
		},
		// The blank is part of the pattern.
		{
			name: "namespace blank kept",
			in:   `a@x namespaces="git, file" ` + k,
			want: &Entry{Principals: []string{"a@x"}, Namespaces: []string{"git", " file"}},
		},
		{
			name: "namespace empty element skipped",
			in:   `a@x namespaces="git,,file" ` + k,
			want: &Entry{Principals: []string{"a@x"}, Namespaces: []string{"git", "file"}},
		},
		{
			name: "namespace escaped quote",
			in:   `a@x namespaces="fi\"le,a\b" ` + k,
			want: &Entry{Principals: []string{"a@x"}, Namespaces: []string{`fi"le`, `a\b`}},
		},
		{
			name: "namespace with blank inside quotes",
			in:   "a@x namespaces=\"fi le\tx\" " + k,
			want: &Entry{Principals: []string{"a@x"}, Namespaces: []string{"fi le\tx"}},
		},
		{
			name: "validity",
			in:   `a@x valid-after="20240101",valid-before="20241231235959Z" ` + k,
			opts: utc,
			want: &Entry{
				Principals:  []string{"a@x"},
				ValidAfter:  time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC),
				ValidBefore: time.Date(2024, 12, 31, 23, 59, 59, 0, time.UTC),
			},
		},
		{
			name: "option names are case-insensitive",
			in:   `a@x VALID-AFTER="20240101",Cert-Authority,NAMESPACES="file" ` + k,
			opts: utc,
			want: &Entry{
				Principals:    []string{"a@x"},
				CertAuthority: true,
				Namespaces:    []string{"file"},
				ValidAfter:    time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC),
			},
		},
		{
			name: "leading comma skipped",
			in:   `a@x ,namespaces="file" ` + k,
			want: &Entry{Principals: []string{"a@x"}, Namespaces: []string{"file"}},
		},
		{
			name: "empty option element skipped",
			in:   `a@x namespaces="file",,cert-authority ` + k,
			want: &Entry{
				Principals:    []string{"a@x"},
				CertAuthority: true,
				Namespaces:    []string{"file"},
			},
		},
		// An empty list is kept and allows no namespace.
		{
			name: "empty namespaces",
			in:   `a@x namespaces="" ` + k,
			want: &Entry{Principals: []string{"a@x"}, Namespaces: []string{}},
		},
		{
			name: "comma namespaces",
			in:   `a@x namespaces="," ` + k,
			want: &Entry{Principals: []string{"a@x"}, Namespaces: []string{}},
		},
		{
			name: "repeated cert-authority",
			in:   "a@x cert-authority,cert-authority " + k,
			want: &Entry{Principals: []string{"a@x"}, CertAuthority: true},
		},
		// Principals as written, empty elements included.
		{
			name: "principals as written",
			in:   "al*,!alice,,bob, " + k,
			want: &Entry{Principals: []string{"al*", "!alice", "", "bob", ""}},
		},
		{
			name: "hash in principal",
			in:   "ali#ce " + k,
			want: &Entry{Principals: []string{"ali#ce"}},
		},
		// Quoted principals.
		{
			name: "quoted principal",
			in:   `"al ice,bob" ` + k,
			want: &Entry{Principals: []string{"al ice", "bob"}},
		},
		{
			name: "quote inside principal",
			in:   `alice,"b,ob" ` + k,
			want: &Entry{Principals: []string{"alice", "b", "ob"}},
		},
		{
			name: "quoted principal keeps backslash",
			in:   `"al\ice" ` + k,
			want: &Entry{Principals: []string{`al\ice`}},
		},
		{
			name: "options right after quoted principal",
			in:   `"alice"namespaces="file" ` + k,
			want: &Entry{Principals: []string{"alice"}, Namespaces: []string{"file"}},
		},
		{
			name: "empty quoted principal",
			in:   `"" ` + k,
			want: &Entry{Principals: []string{""}},
		},
		// Trailing comments.
		{
			name: "trailing comment",
			in:   "a@x " + k + " # trailing",
			want: &Entry{Principals: []string{"a@x"}, Comment: "# trailing"},
		},
		{
			name: "comment with tabs and CRs",
			in:   "a@x " + k + " \t c \t d \r\r",
			want: &Entry{Principals: []string{"a@x"}, Comment: "c \t d"},
		},
		{
			name: "NUL ends the line",
			in:   "a@x " + k + " c\x00rest",
			want: &Entry{Principals: []string{"a@x"}, Comment: "c"},
		},
		{
			name: "CR separates principal",
			in:   "\ra@x\r" + k,
			want: &Entry{Principals: []string{"a@x"}},
		},
		{
			name: "CR in base64 skipped",
			in:   "a@x ssh-ed25519 \r" + edBase64[:10] + "\r" + edBase64[10:],
			want: &Entry{Principals: []string{"a@x"}},
		},
		// Patterns of 1023 bytes or more are kept as written.
		{
			name: "long principal pattern",
			in:   long + ",a@x " + k,
			want: &Entry{Principals: []string{long, "a@x"}},
		},
		{
			name: "long negated principal pattern",
			in:   "a@x,!" + long + " " + k,
			want: &Entry{Principals: []string{"a@x", "!" + long}},
		},
		{
			name: "long namespace pattern",
			in:   `a@x namespaces="file,` + long + `" ` + k,
			want: &Entry{Principals: []string{"a@x"}, Namespaces: []string{"file", long}},
		},
		{
			name: "certificate key",
			in:   "a@x " + certLine(t, key, ca, false),
			want: &Entry{Principals: []string{"a@x"}},
		},

		// Refused lines: options and times.
		{
			name: "unquoted valid-after",
			in:   "a@x valid-after=20240101 " + k,
			err:  ErrMalformedEntry,
		},
		{
			name: "unquoted namespaces",
			in:   "a@x namespaces=git " + k,
			err:  ErrMalformedEntry,
		},
		{
			name: "namespaces without value",
			in:   "a@x namespaces= " + k,
			err:  ErrMalformedEntry,
		},
		{
			name: "duplicate namespaces",
			in:   `a@x namespaces="git",namespaces="file" ` + k,
			err:  ErrMalformedEntry,
		},
		{
			name: "duplicate namespaces, other case",
			in:   `a@x namespaces="git",NAMESPACES="file" ` + k,
			err:  ErrMalformedEntry,
		},
		{
			name: "duplicate valid-after",
			in:   `a@x valid-after="20250101",valid-after="20250102" ` + k,
			err:  ErrMalformedEntry,
		},
		{
			name: "unterminated option quote",
			in:   `a@x namespaces="git ` + k,
			err:  ErrMalformedEntry,
		},
		{
			name: "escaped closing quote",
			in:   `a@x namespaces="git\" ` + k,
			err:  ErrMalformedEntry,
		},
		{
			name: "trailing comma",
			in:   `a@x namespaces="file", ` + k,
			err:  ErrMalformedEntry,
		},
		{
			name: "only commas",
			in:   "a@x ,, " + k,
			err:  ErrMalformedEntry,
		},
		{
			name: "hash in options",
			in:   "a@x cert-authority#x " + k,
			err:  ErrMalformedEntry,
		},
		{
			name: "hash as options",
			in:   "a@x # " + k,
			err:  ErrMalformedEntry,
		},
		{
			name: "hash before key",
			in:   `a@x namespaces="file" # x ` + k,
			err:  ErrMalformedEntry,
		},
		{
			name: "no blank before hash",
			in:   "a@x " + k + "#c",
			err:  ErrMalformedEntry,
		},
		{
			name: "text after value",
			in:   `a@x namespaces="file"x ` + k,
			err:  ErrUnknownOption,
		},
		{
			name: "quoted option",
			in:   `a@x "namespaces=file" ` + k,
			err:  ErrUnknownOption,
		},
		{
			name: "cert-authority with value",
			in:   `a@x cert-authority="x" ` + k,
			err:  ErrUnknownOption,
		},
		{
			name: "namespaces without equals",
			in:   "a@x namespaces " + k,
			err:  ErrUnknownOption,
		},
		{
			name: "CR after options",
			in:   `a@x namespaces="file"` + "\r" + k,
			err:  ErrMalformedEntry,
		},
		{
			name: "valid-before at epoch",
			in:   `a@x valid-before="19700101Z" ` + k,
			err:  ErrMalformedEntry,
		},
		{
			name: "valid-before year 1",
			in:   `a@x valid-before="00010101Z" ` + k,
			err:  ErrMalformedEntry,
		},
		{
			name: "bad time",
			in:   `a@x valid-after="2024" ` + k,
			err:  ErrMalformedEntry,
		},
		{
			name: "empty time",
			in:   `a@x valid-before="" ` + k,
			err:  ErrMalformedEntry,
		},
		{
			name: "valid-before equals valid-after",
			in:   `a@x valid-after="20250101",valid-before="20250101" ` + k,
			err:  ErrMalformedEntry,
		},
		{
			name: "valid-before before valid-after",
			in:   `a@x valid-before="20250101",valid-after="20260101" ` + k,
			err:  ErrMalformedEntry,
		},
		{
			name: "unknown option",
			in:   "a@x foo " + k,
			err:  ErrUnknownOption,
		},
		{
			name: "no-touch-required",
			in:   "a@x no-touch-required " + k,
			err:  ErrUnknownOption,
		},
		{
			name: "blank splits principals",
			in:   "a@x, b@x " + k,
			err:  ErrUnknownOption,
		},
		{
			name: "key type mismatch",
			in:   "a@x ssh-rsa " + edBase64,
			err:  ErrKeyTypeMismatch,
		},
		{
			name: "certificate blob as plain type",
			in:   "a@x ssh-ed25519 " + strings.Fields(certLine(t, key, ca, false))[1],
			err:  ErrKeyTypeMismatch,
		},

		// Malformed lines.
		{
			name: "missing key",
			in:   "a@x",
			err:  ErrMalformedEntry,
		},
		{
			name: "missing key after options",
			in:   "a@x cert-authority",
			err:  ErrMalformedEntry,
		},
		{
			name: "bad base64",
			in:   "a@x ssh-ed25519 !!!!",
			err:  ErrMalformedEntry,
		},
		{
			name: "truncated blob",
			in:   "a@x ssh-ed25519 AAAA",
			err:  ErrMalformedEntry,
		},
		{
			name: "unknown key type",
			in:   "a@x ssh-foo AAAA",
			err:  ErrMalformedEntry,
		},
		{
			name: "NUL in principal",
			in:   "a@x\x00 " + k,
			err:  ErrMalformedEntry,
		},
		{
			name: "unterminated principal quote",
			in:   `"a@x ` + k,
			err:  ErrMalformedEntry,
		},
		{
			name: "quote opened mid principal",
			in:   `a"@x ` + k,
			err:  ErrMalformedEntry,
		},
		{
			name: "DSA key",
			in: "a@x ssh-dss " + base64.StdEncoding.EncodeToString(ssh.Marshal(struct {
				Name       string
				P, Q, G, Y *big.Int
			}{"ssh-dss", big.NewInt(23), big.NewInt(11), big.NewInt(4), big.NewInt(8)})),
			err: ErrMalformedEntry,
		},
		{
			name: "RSA 1023-bit key",
			in:   "a@x " + keyLine(ssh.KeyAlgoRSA, rsaBlob(1023)),
			err:  ErrMalformedEntry,
		},
		{
			name: "RSA key with negative modulus",
			in:   "a@x " + keyLine(ssh.KeyAlgoRSA, negativeRSABlob(2048)),
			err:  ErrMalformedEntry,
		},
		{
			name: "cert-authority RSA key with negative modulus",
			in:   "a@x cert-authority " + keyLine(ssh.KeyAlgoRSA, negativeRSABlob(2048)),
			err:  ErrMalformedEntry,
		},
		{
			name: "certificate with bad CA signature",
			in:   "a@x " + certLine(t, key, ca, true),
			err:  ErrMalformedEntry,
		},
		{
			name: "certificate type 3",
			in:   "a@x " + certTypeLine(t, key, 3),
			err:  ErrMalformedEntry,
		},
		{
			name: "certificate of RSA 512-bit key",
			in:   "a@x " + certLine(t, rsa512, ca, false),
			err:  ErrMalformedEntry,
		},
		{
			name: "certificate from RSA 1023-bit CA",
			in:   "a@x " + certLine(t, key, rsa1023CA, false),
			err:  ErrMalformedEntry,
		},
	}
}

func TestParse(t *testing.T) {
	key, _ := testKey(t)
	for _, c := range parseCases(t, key) {
		t.Run(c.name, func(t *testing.T) {
			e, rest, err := Parse([]byte(c.in+"\n"), c.opts)
			assert.Empty(t, rest)
			if c.err != nil {
				require.ErrorIs(t, err, c.err)
				require.ErrorIs(t, err, ErrMalformedEntry)
				assert.Nil(t, e)
				return
			}
			require.NoError(t, err)
			want := *c.want
			assertEntry(t, &want, e)
		})
	}
	t.Run("certificate key from an ssh-rsa CA signature", func(t *testing.T) {
		cert, _ := sha1CACert(t)
		e, _, err := Parse([]byte("a@x "+keyLine(cert.Type(), cert.Marshal())+"\n"), nil)
		if !fips140.Enabled() {
			require.NoError(t, err)
			assertEntry(t, &Entry{Principals: []string{"a@x"}}, e)
			return
		}
		// golang.org/x/crypto/ssh does not verify it in FIPS 140-3 mode.
		assert.ErrorIs(t, err, ErrMalformedEntry)
		assert.Nil(t, e)
	})
}

// assertEntry compares e with want, comparing keys by encoding and times
// by instant. want.Key nil means "any key".
func assertEntry(t *testing.T, want, e *Entry) {
	t.Helper()
	require.NotNil(t, e)
	require.NotNil(t, e.Key)
	if want.Key != nil {
		assert.Equal(t, want.Key.Marshal(), e.Key.Marshal())
	}
	assert.Equal(t, want.Principals, e.Principals)
	assert.Equal(t, want.CertAuthority, e.CertAuthority)
	assert.Equal(t, want.Namespaces, e.Namespaces)
	assert.True(t, want.ValidAfter.Equal(e.ValidAfter),
		"ValidAfter %v, want %v", e.ValidAfter, want.ValidAfter)
	assert.True(t, want.ValidBefore.Equal(e.ValidBefore),
		"ValidBefore %v, want %v", e.ValidBefore, want.ValidBefore)
	assert.Equal(t, want.Comment, e.Comment)
	assert.Zero(t, e.Line)
}

// lineEndingInputs returns the same line, a@x namespaces="file" k c,
// written with different line endings and separators.
func lineEndingInputs(k string) map[string]string {
	typ, b64, _ := strings.Cut(k, " ")
	return map[string]string{
		"LF":               `a@x namespaces="file" ` + k + " c\n",
		"CRLF":             `a@x namespaces="file" ` + k + " c\r\n",
		"final CR":         `a@x namespaces="file" ` + k + " c\r",
		"no final newline": `a@x namespaces="file" ` + k + " c",
		"tabs":             "a@x\tnamespaces=\"file\"\t" + typ + "\t" + b64 + "\tc\t\n",
		"mixed blanks":     " \t a@x \t namespaces=\"file\" \t " + typ + " \t " + b64 + " \t c \t\r\n",
		"blank lines":      "\n\r\n \t\r\n# c\r\n  # d\na@x namespaces=\"file\" " + k + " c\r\n\r\n",
	}
}

func TestParse_LineEndings(t *testing.T) {
	_, k := testKey(t)
	var first *Entry
	for name, in := range lineEndingInputs(k) {
		t.Run(name, func(t *testing.T) {
			e, _, err := Parse([]byte(in), nil)
			require.NoError(t, err)
			assert.Equal(t, []string{"a@x"}, e.Principals)
			assert.Equal(t, []string{"file"}, e.Namespaces)
			assert.Equal(t, "c", e.Comment)
			if first == nil {
				first = e
				return
			}
			assert.Equal(t, first, e)
		})
	}
}

func TestParse_Rest(t *testing.T) {
	key, k := testKey(t)
	in := []byte("# c\nbad\r\n\n\x00ignored " + k + "\nvalid " + k + "\n# end\n")

	e, rest, err := Parse(in, nil)
	require.ErrorIs(t, err, ErrMalformedEntry)
	assert.Nil(t, e)
	assert.Equal(t, in[len("# c\nbad\r\n"):], rest)

	e, rest, err = Parse(rest, nil)
	require.NoError(t, err)
	assert.Equal(t, []string{"valid"}, e.Principals)
	assert.Equal(t, key.Marshal(), e.Key.Marshal())
	assert.Equal(t, []byte("# end\n"), rest)

	e, rest, err = Parse(rest, nil)
	assert.Equal(t, io.EOF, err)
	assert.Nil(t, e)
	assert.Empty(t, rest)

	_, _, err = Parse(nil, nil)
	assert.Equal(t, io.EOF, err)
	assert.False(t, errors.Is(err, ErrMalformedEntry))
}

// parseAllInput is the file of TestParseAll, with CRLF
// line endings: lines 3 and 6 are refused.
func parseAllInput(k string) string {
	return strings.Join([]string{
		"# comment",
		"a@x " + k,
		"foo ssh-ed25519 !!!",
		"",
		`b@x namespaces="file" ` + k + " c",
		"a@x bogus-opt " + k,
		"c@x " + k,
	}, "\r\n") + "\r\n"
}

// parseErrors returns the *ParseError values joined in err.
func parseErrors(t *testing.T, err error) []*ParseError {
	t.Helper()
	joined, ok := err.(interface{ Unwrap() []error })
	require.True(t, ok, "%T is not a joined error", err)
	var out []*ParseError
	for _, e := range joined.Unwrap() {
		var pe *ParseError
		require.ErrorAs(t, e, &pe)
		out = append(out, pe)
	}
	return out
}

func TestParseAll(t *testing.T) {
	key, k := testKey(t)

	l, err := ParseAll(strings.NewReader(parseAllInput(k)), nil)
	require.Error(t, err)
	require.Len(t, l, 3)
	for i, want := range []struct {
		line      int
		principal string
	}{{2, "a@x"}, {5, "b@x"}, {7, "c@x"}} {
		assert.Equal(t, want.line, l[i].Line)
		assert.Equal(t, []string{want.principal}, l[i].Principals)
		assert.Equal(t, key.Marshal(), l[i].Key.Marshal())
	}
	assert.Equal(t, []string{"file"}, l[1].Namespaces)
	assert.Equal(t, "c", l[1].Comment)

	assert.ErrorIs(t, err, ErrMalformedEntry)
	assert.ErrorIs(t, err, ErrUnknownOption)
	errs := parseErrors(t, err)
	require.Len(t, errs, 2)
	for i, want := range []struct {
		line int
		text string
	}{{3, "foo ssh-ed25519 !!!"}, {6, "a@x bogus-opt " + k}} {
		pe := errs[i]
		assert.Equal(t, want.line, pe.Line)
		assert.Equal(t, want.text, pe.Text)
		assert.ErrorIs(t, pe, ErrMalformedEntry)
	}
	assert.ErrorIs(t, errs[1], ErrUnknownOption)
	var first *ParseError
	require.ErrorAs(t, err, &first)
	assert.Equal(t, 3, first.Line)

	t.Run("all valid", func(t *testing.T) {
		l, err := ParseAll(strings.NewReader("# c\n\na@x "+k+"\nb@x "+k), nil)
		require.NoError(t, err)
		require.Len(t, l, 2)
		assert.Equal(t, 3, l[0].Line)
		assert.Equal(t, 4, l[1].Line)
	})
	t.Run("empty", func(t *testing.T) {
		l, err := ParseAll(strings.NewReader(""), nil)
		assert.NoError(t, err)
		assert.Empty(t, l)
	})
	t.Run("options", func(t *testing.T) {
		l, err := ParseAll(strings.NewReader(`a@x valid-after="202406011400" `+k),
			&ParseOptions{Location: time.UTC})
		require.NoError(t, err)
		require.Len(t, l, 1)
		assert.True(t, time.Date(2024, 6, 1, 14, 0, 0, 0, time.UTC).Equal(l[0].ValidAfter))
	})
	t.Run("short text keeps no line ending", func(t *testing.T) {
		_, err := ParseAll(strings.NewReader("bad\r\n"), nil)
		var pe *ParseError
		require.ErrorAs(t, err, &pe)
		assert.Equal(t, "bad", pe.Text)
	})
}

func TestParseAll_LongLines(t *testing.T) {
	_, k := testKey(t)
	comment := strings.Repeat("c", 2<<20)
	principals := strings.Repeat("p", 2<<20) + ",a@x"
	in := "a@x " + k + " " + comment + "\r\n" + principals + " " + k + "\n" +
		"bad " + comment + "\n" + "b@x " + k

	// No line is too long: as in ssh-keygen, every line is read whole.
	l, err := ParseAll(strings.NewReader(in), nil)
	require.Len(t, l, 3)
	assert.Equal(t, 1, l[0].Line)
	assert.Equal(t, comment, l[0].Comment)
	assert.Equal(t, 2, l[1].Line)
	assert.Equal(t, []string{strings.Repeat("p", 2<<20), "a@x"}, l[1].Principals)
	assert.Equal(t, 4, l[2].Line)

	errs := parseErrors(t, err)
	require.Len(t, errs, 1)
	assert.Equal(t, 3, errs[0].Line)
	assert.Equal(t, ("bad " + comment)[:256], errs[0].Text)
}

type errReader struct{ err error }

func (r errReader) Read([]byte) (int, error) { return 0, r.err }

func TestParseAll_ReadError(t *testing.T) {
	_, k := testKey(t)
	boom := errors.New("boom")
	l, err := ParseAll(io.MultiReader(strings.NewReader("a@x "+k+"\nbad\n"), errReader{boom}), nil)
	assert.Nil(t, l)
	assert.Equal(t, boom, err)
}
