package allowedsigners

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/fips140"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"encoding/binary"
	"errors"
	"io"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

// listKeys holds the keys and certificates the list cases refer to. The
// unit tests build it in Go; TestParity_AllowedSigners builds it from
// keys ssh-keygen can sign with.
type listKeys struct {
	// keys holds the plain keys by name: "signer" signs plain
	// signatures and is the key of every certificate, "ca" signs the
	// certificates, "other" signs nothing. "ecdsa" and "rsa" are
	// further signers, and "rsabige" an RSA key whose exponent is over
	// 24 bits, which x/crypto refuses to parse.
	keys map[string]ssh.PublicKey
	// blobs holds the wire encoding of keys and certs by name, as lines
	// list them; for "rsabige" it is the only form.
	blobs map[string][]byte
	// certs holds certificates of signer by name, all from ca.
	certs map[string]*ssh.Certificate
}

// listCertSpec is a certificate of listKeys, by name.
type listCertSpec struct {
	principals    []string
	after, before string // RFC 3339; empty means 2026-01-01 and 2028-01-01
	host          bool
	critical      map[string]string
	extensions    map[string]string
	// rewrap re-encodes the empty value of the permit-pty extension as
	// an empty string inside a string, and has the CA sign that
	// encoding.
	rewrap bool
}

var listCertSpecs = map[string]listCertSpec{
	"base":    {principals: []string{"a@x"}},
	"multi":   {principals: []string{"a@x", "b@x", "c@x"}},
	"none":    {},
	"expired": {principals: []string{"a@x"}, after: "2020-01-01T00:00:00Z", before: "2021-01-01T00:00:00Z"},
	"future":  {principals: []string{"a@x"}, after: "2030-01-01T00:00:00Z", before: "2031-01-01T00:00:00Z"},
	"host":    {principals: []string{"a@x"}, host: true},
	"crit":    {principals: []string{"a@x"}, critical: map[string]string{"unknown-critical@example.org": ""}},
	"known": {principals: []string{"a@x"}, critical: map[string]string{
		"force-command": "true", "source-address": "10.0.0.0/8", "verify-required": "",
	}},
	"edge":    {principals: []string{"a@x"}, after: "2026-06-01T12:00:00Z", before: "2026-06-01T13:00:00Z"},
	"bang":    {principals: []string{"!alice", "al*"}},
	"comma":   {principals: []string{"a,b", "c"}},
	"dcomma":  {principals: []string{"a,,b", "c"}},
	"newline": {principals: []string{"a\nb", "c"}},
	// Empty certificate principals, which SignCert refuses to make.
	"empty":      {principals: []string{""}},
	"emptyfirst": {principals: []string{"", "c"}},
	"emptycomma": {principals: []string{"", ",a", "c"}},
	"newlineb":   {principals: []string{"\nb", ""}},
	"rewrap": {principals: []string{"a@x"}, extensions: map[string]string{"permit-pty": ""},
		rewrap: true},
}

// newListKeys builds a listKeys from the given plain keys, signing its
// certificates with ca. rsabige is the wire encoding of that key.
func newListKeys(t testing.TB, keys map[string]ssh.PublicKey, ca ssh.Signer, rsabige []byte) *listKeys {
	t.Helper()
	k := &listKeys{keys: keys, blobs: map[string][]byte{}, certs: map[string]*ssh.Certificate{}}
	for name, key := range keys {
		k.blobs[name] = key.Marshal()
	}
	k.blobs["rsabige"] = rsabige
	for name, spec := range listCertSpecs {
		blob := buildCert(t, keys["signer"], ca, spec)
		key, err := ssh.ParsePublicKey(blob)
		require.NoError(t, err, name)
		k.certs[name], k.blobs[name] = key.(*ssh.Certificate), blob
	}
	return k
}

func buildCert(t testing.TB, key ssh.PublicKey, ca ssh.Signer, spec listCertSpec) []byte {
	t.Helper()
	at := func(s, def string) uint64 {
		if s == "" {
			s = def
		}
		ts, err := time.Parse(time.RFC3339, s)
		require.NoError(t, err)
		return uint64(ts.Unix())
	}
	c := &ssh.Certificate{
		Key:             key,
		Serial:          1,
		CertType:        ssh.UserCert,
		KeyId:           "id",
		ValidPrincipals: spec.principals,
		ValidAfter:      at(spec.after, "2026-01-01T00:00:00Z"),
		ValidBefore:     at(spec.before, "2028-01-01T00:00:00Z"),
		Permissions:     ssh.Permissions{CriticalOptions: spec.critical, Extensions: spec.extensions},
	}
	if spec.host {
		c.CertType = ssh.HostCert
	}
	// Sign by hand: SignCert refuses a user certificate without
	// principals, and cannot sign a non-canonical encoding.
	c.Nonce = make([]byte, 32)
	_, err := rand.Read(c.Nonce)
	require.NoError(t, err)
	c.SignatureKey = ca.PublicKey()
	c.Signature = &ssh.Signature{Format: "placeholder"}
	b := c.Marshal()
	tbs := b[:len(b)-4-len(ssh.Marshal(c.Signature))]
	if spec.rewrap {
		// Swap in the wrapped empty value of permit-pty.
		canonical := append([]byte{0, 0, 0, 18, 0, 0, 0, 10}, "permit-pty\x00\x00\x00\x00"...)
		wrapped := append([]byte{0, 0, 0, 22, 0, 0, 0, 10}, "permit-pty\x00\x00\x00\x04\x00\x00\x00\x00"...)
		require.Equal(t, 1, bytes.Count(tbs, canonical))
		tbs = bytes.Replace(tbs, canonical, wrapped, 1)
	}
	sig, err := ca.Sign(rand.Reader, tbs)
	require.NoError(t, err)
	sigBlob := ssh.Marshal(sig)
	out := binary.BigEndian.AppendUint32(append([]byte(nil), tbs...), uint32(len(sigBlob)))
	return append(out, sigBlob...)
}

// goListKeys returns a listKeys built in Go.
func goListKeys(t testing.TB) *listKeys {
	t.Helper()
	keys := map[string]ssh.PublicKey{}
	for _, name := range []string{"signer", "other"} {
		k, _ := testKey(t)
		keys[name] = k
	}
	ca := testSigner(t)
	keys["ca"] = ca.PublicKey()
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	keys["ecdsa"], err = ssh.NewPublicKey(&ec.PublicKey)
	require.NoError(t, err)
	keys["rsa"], err = ssh.ParsePublicKey(rsaBlob(2048))
	require.NoError(t, err)
	n := new(big.Int).Lsh(big.NewInt(1), 1023)
	n.Add(n, big.NewInt(1))
	return newListKeys(t, keys, ca, rsaBlobE(n, 1<<25+1))
}

// sha1Signer signs as an RSA key with "ssh-rsa" (SHA-1), with [rsa]:
// [ssh] makes no such signature in FIPS 140-3 mode.
type sha1Signer struct {
	k   *rsa.PrivateKey
	pub ssh.PublicKey
}

func (s sha1Signer) PublicKey() ssh.PublicKey { return s.pub }

func (s sha1Signer) Sign(rand io.Reader, data []byte) (*ssh.Signature, error) {
	h := sha1.Sum(data)
	sig, err := rsa.SignPKCS1v15(rand, s.k, crypto.SHA1, h[:])
	if err != nil {
		return nil, err
	}
	return &ssh.Signature{Format: ssh.KeyAlgoRSA, Blob: sig}, nil
}

// sha1CACert returns a certificate for "a@x" whose RSA CA signed it with
// "ssh-rsa", and the CA's "type base64" form.
func sha1CACert(t testing.TB) (ssh.PublicKey, string) {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	pub, err := ssh.NewPublicKey(&k.PublicKey)
	require.NoError(t, err)
	key, _ := testKey(t)
	c := &ssh.Certificate{
		Key:             key,
		CertType:        ssh.UserCert,
		ValidPrincipals: []string{"a@x"},
		ValidBefore:     ssh.CertTimeInfinity,
	}
	require.NoError(t, c.SignCert(rand.Reader, sha1Signer{k, pub}))
	return c, keyLine(pub.Type(), pub.Marshal())
}

// rsaBlobE encodes an RSA public key with modulus n and exponent e.
func rsaBlobE(n *big.Int, e int64) []byte {
	return ssh.Marshal(struct {
		Name string
		E    *big.Int
		N    *big.Int
	}{ssh.KeyAlgoRSA, big.NewInt(e), n})
}

// rsaBigE returns a 1024-bit RSA key whose public exponent is 2^25+1.
func rsaBigE(t testing.TB) *rsa.PrivateKey {
	t.Helper()
	e := big.NewInt(1<<25 + 1)
	for {
		k, err := rsa.GenerateKey(rand.Reader, 1024)
		require.NoError(t, err)
		p1 := new(big.Int).Sub(k.Primes[0], big.NewInt(1))
		q1 := new(big.Int).Sub(k.Primes[1], big.NewInt(1))
		phi := new(big.Int).Mul(p1, q1)
		d := new(big.Int).ModInverse(e, phi)
		if d == nil {
			continue
		}
		k.E, k.D = int(e.Int64()), d
		k.Precomputed = rsa.PrecomputedValues{}
		k.Precompute()
		require.NoError(t, k.Validate())
		return k
	}
}

// key returns the key a case signs with: a plain key or a certificate.
func (k *listKeys) key(name string) ssh.PublicKey {
	if c, ok := k.certs[name]; ok {
		return c
	}
	if key, ok := k.keys[name]; ok {
		return key
	}
	// rsabige: x/crypto parses it only through NewPublicKey.
	var w struct {
		Name string
		E, N *big.Int
	}
	if err := ssh.Unmarshal(k.blobs[name], &w); err != nil {
		panic(err)
	}
	key, err := ssh.NewPublicKey(&rsa.PublicKey{N: w.N, E: int(w.E.Int64())})
	if err != nil {
		panic(err)
	}
	return key
}

// expand replaces every "{name}" in s with the "type base64" form of
// that key or certificate.
func (k *listKeys) expand(s string) string {
	var pairs []string
	for name, blob := range k.blobs {
		key, err := ssh.ParsePublicKey(blob)
		typ := ssh.KeyAlgoRSA
		if err == nil {
			typ = key.Type()
		}
		pairs = append(pairs, "{"+name+"}", keyLine(typ, blob))
	}
	return strings.NewReplacer(pairs...).Replace(s)
}

// list parses lines, expanded, ignoring refused lines.
func (k *listKeys) list(t testing.TB, lines string, loc *time.Location) List {
	t.Helper()
	if loc == nil {
		loc = time.UTC
	}
	l, _ := ParseAll(strings.NewReader(k.expand(lines)), &ParseOptions{Location: loc})
	return l
}

// listCase is shared by the Authorize, FindPrincipals and
// MatchPrincipals tests and TestParity_AllowedSigners.
type listCase struct {
	name string
	// stricter, if not empty, describes the difference where the call
	// refuses what ssh-keygen accepts.
	stricter string
	// lines is the allowed signers file, with "{name}" for keys.
	lines string
	// key names the signing key or certificate; empty means "signer".
	key string
	// principal and namespace are for Authorize; empty namespace means
	// "file". For MatchPrincipals, principal is the name.
	principal, namespace string
	// at is the verify time as ssh-keygen's -Overify-time takes it,
	// read in UTC; empty means parityVerifyAt, "now" a zero time.
	at string
	// zone is the time zone ssh-keygen runs in, and the location lines
	// are parsed with; empty means UTC.
	zone string

	// wantLine and wantErr are Authorize's result.
	wantLine int
	wantErr  error
	// want is FindPrincipals' or MatchPrincipals' result.
	want []string
	// reason is a substring of ssh-keygen's -Y verify output for a
	// case Authorize refuses.
	reason string
	// varies marks a stricter case where whether ssh-keygen accepts
	// depends on its version or platform: Authorize must refuse, and
	// ssh-keygen may accept or refuse with reason.
	varies bool
}

// The differences of the stricter listCases.
const (
	stricterEmptyName    = "an empty principal is refused"
	stricterPatternName  = `a principal that starts with "!" or holds "," is refused`
	stricterCritical     = "an unknown critical option is refused"
	stricterKeyParse     = "a line whose key golang.org/x/crypto/ssh refuses is refused"
	stricterNonCanonical = "a certificate CA-signed over a non-canonical encoding is refused"
)

func (c *listCase) keyName() string {
	if c.key == "" {
		return "signer"
	}
	return c.key
}

func (c *listCase) ns() string {
	if c.namespace == "" {
		return "file"
	}
	return c.namespace
}

// time returns the verify time and the location of c.
func (c *listCase) time(t testing.TB) (time.Time, *time.Location) {
	t.Helper()
	loc := time.UTC
	if c.zone != "" {
		l, err := time.LoadLocation(c.zone)
		if err != nil {
			t.Skipf("time zone %s not available: %v", c.zone, err)
		}
		loc = l
	}
	at := c.at
	switch at {
	case "now":
		return time.Time{}, loc
	case "":
		at = parityVerifyAt
	}
	at = strings.TrimSuffix(at, "Z")
	layout := "20060102150405"[:len(at)]
	ts, err := time.Parse(layout, at)
	require.NoError(t, err)
	return ts, loc
}

var (
	long1022 = strings.Repeat("a", 1022)
	long1023 = strings.Repeat("a", 1023)
)

const (
	notPermitted = `not permitted for use in signature namespace "file"`
	notListed    = "name is not a listed principal"
)

// authorizeCases are the Authorize cases. reason is checked only by the
// parity test.
var authorizeCases = []listCase{
	// Principal patterns.
	{name: "exact principal", lines: "a@x,b@x {signer}", principal: "b@x", wantLine: 1},
	{name: "wildcard principal", lines: "*@x {signer}", principal: "a@x", wantLine: 1},
	{
		name:      "negated principal",
		lines:     "*@x,!a@x {signer}",
		principal: "a@x",
		wantErr:   ErrPrincipalNotFound,
		reason:    genericFailure,
	},
	{
		name:      "negation wins in any order",
		lines:     "!a@x,a@x {signer}",
		principal: "a@x",
		wantErr:   ErrPrincipalNotFound,
		reason:    genericFailure,
	},
	{
		name:      "only negations",
		lines:     "!b@x {signer}",
		principal: "a@x",
		wantErr:   ErrPrincipalNotFound,
		reason:    genericFailure,
	},
	{
		name:      "case-sensitive",
		lines:     "A@x {signer}",
		principal: "a@x",
		wantErr:   ErrPrincipalNotFound,
		reason:    genericFailure,
	},
	{name: "empty elements skipped", lines: ",a@x,,b@x, {signer}", principal: "b@x", wantLine: 1},
	{
		name:      "empty element does not match the empty name",
		lines:     "a@x, {signer}",
		principal: "",
		wantErr:   ErrPrincipalNotFound,
		reason:    genericFailure,
	},
	// Authorize refuses the empty name, which ssh-keygen matches
	// with * and with an empty element that is not last.
	{
		name:      "star matches the empty name",
		stricter:  stricterEmptyName,
		lines:     "* {signer}",
		principal: "",
		wantErr:   ErrPrincipalNotFound,
	},
	{
		name:      "leading empty element matches the empty name",
		stricter:  stricterEmptyName,
		lines:     ",a@x {signer}",
		principal: "",
		wantErr:   ErrPrincipalNotFound,
	},
	{
		name:      "middle empty element matches the empty name",
		stricter:  stricterEmptyName,
		lines:     "a@x,,b@x {signer}",
		principal: "",
		wantErr:   ErrPrincipalNotFound,
	},
	{
		name:      "empty certificate principal",
		stricter:  stricterEmptyName,
		lines:     ", cert-authority {ca}",
		key:       "empty",
		principal: "",
		wantErr:   ErrPrincipalNotFound,
	},
	// ? matches one byte: é is two.
	{name: "non-ASCII, byte-wise ?", lines: "a??@x {signer}", principal: "aé@x", wantLine: 1},
	{
		name:      "non-ASCII, one ? is one byte",
		lines:     "a?@x {signer}",
		principal: "aé@x",
		wantErr:   ErrPrincipalNotFound,
		reason:    genericFailure,
	},
	// Names that are patterns.
	{
		name:      "star as principal",
		lines:     "a@x,b@x {signer}",
		principal: "*",
		wantErr:   ErrPrincipalNotFound,
		reason:    genericFailure,
	},
	{
		name:      "list as principal",
		lines:     "a@x,b@x {signer}",
		principal: "a@x,b@x",
		wantErr:   ErrPrincipalNotFound,
		reason:    genericFailure,
	},
	{
		name:      "negation as principal",
		lines:     "a@x,b@x {signer}",
		principal: "!b@x",
		wantErr:   ErrPrincipalNotFound,
		reason:    genericFailure,
	},
	{
		name:      "negated name excluded by its negation",
		lines:     "!alice,bob {signer}",
		principal: "!alice",
		wantErr:   ErrPrincipalNotFound,
		reason:    genericFailure,
	},
	{
		name:      "name with a comma, namespace not allowed",
		lines:     `* namespaces="git" {signer}`,
		principal: "a,b",
		wantErr:   ErrPrincipalNotFound,
		reason:    notPermitted,
	},
	// Names that are patterns, which ssh-keygen may match literally.
	{
		name:      "name starting with !",
		stricter:  stricterPatternName,
		lines:     "!b@x,*@x {signer}",
		principal: "!b@x",
		wantErr:   ErrPrincipalNotFound,
	},
	{
		name:      "name with a comma",
		stricter:  stricterPatternName,
		lines:     "* {signer}",
		principal: "a,b",
		wantErr:   ErrPrincipalNotFound,
	},
	{
		name:      "negation excludes the name",
		lines:     "!b@x,*@x {signer}",
		principal: "b@x",
		wantErr:   ErrPrincipalNotFound,
		reason:    genericFailure,
	},
	{
		name:      "certificate principal starting with !",
		stricter:  stricterPatternName,
		lines:     "* cert-authority {ca}",
		key:       "bang",
		principal: "!alice",
		wantErr:   ErrPrincipalNotFound,
	},

	// Long patterns.
	{name: "1022-byte pattern", lines: long1022 + ",a@x {signer}", principal: "a@x", wantLine: 1},
	{
		name:      "1023-byte pattern",
		lines:     long1023 + ",a@x {signer}",
		principal: "a@x",
		wantErr:   ErrPrincipalNotFound,
		reason:    genericFailure,
	},
	{
		name:      "1023-byte wildcard pattern",
		lines:     "a@x,*" + long1022 + " {signer}",
		principal: "a@x",
		wantErr:   ErrPrincipalNotFound,
		reason:    genericFailure,
	},
	{
		name:      "1023-byte negated pattern",
		lines:     "a@x,!" + long1023 + " {signer}",
		principal: "a@x",
		wantErr:   ErrPrincipalNotFound,
		reason:    genericFailure,
	},
	{
		name:      "1022-byte negated pattern",
		lines:     "a@x,!" + long1022 + " {signer}",
		principal: "a@x",
		wantLine:  1,
	},
	{
		name:      "long pattern line skipped",
		lines:     long1023 + ",a@x {signer}\na@x {signer}",
		principal: "a@x",
		wantLine:  2,
	},
	{
		name:      "long pattern on a cert-authority line",
		lines:     long1023 + ",a@x cert-authority {ca}",
		key:       "base",
		principal: "a@x",
		wantErr:   ErrPrincipalNotFound,
		reason:    genericFailure,
	},
	{name: "long requested principal", lines: "* {signer}", principal: long1023, wantLine: 1},
	{
		name:      "1022-byte namespace pattern",
		lines:     `a@x namespaces="file,` + long1022 + `" {signer}`,
		principal: "a@x",
		wantLine:  1,
	},
	{
		name:      "1023-byte namespace pattern",
		lines:     `a@x namespaces="file,` + long1023 + `" {signer}`,
		principal: "a@x",
		wantErr:   ErrNamespaceNotAllowed,
		reason:    notPermitted,
	},
	{
		name:      "1022-byte negated namespace pattern",
		lines:     `a@x namespaces="file,!` + long1022 + `" {signer}`,
		principal: "a@x",
		wantLine:  1,
	},
	{
		name:      "1023-byte negated namespace pattern",
		lines:     `a@x namespaces="file,!` + long1023 + `" {signer}`,
		principal: "a@x",
		wantErr:   ErrNamespaceNotAllowed,
		reason:    notPermitted,
	},
	{
		name:      "long namespace line skipped",
		lines:     `a@x namespaces="` + long1023 + `" {signer}` + "\na@x {signer}",
		principal: "a@x",
		wantLine:  2,
	},

	// Namespaces.
	{
		name:      "namespace in list",
		lines:     `a@x namespaces="git,file" {signer}`,
		principal: "a@x",
		wantLine:  1,
	},
	{
		name:      "namespace pattern",
		lines:     `a@x namespaces="fi?e" {signer}`,
		principal: "a@x",
		wantLine:  1,
	},
	{
		name:      "namespace refused",
		lines:     `a@x namespaces="g*" {signer}`,
		principal: "a@x",
		wantErr:   ErrNamespaceNotAllowed,
		reason:    notPermitted,
	},
	{
		name:      "namespace blank significant",
		lines:     `a@x namespaces="git, file" {signer}`,
		principal: "a@x",
		wantErr:   ErrNamespaceNotAllowed,
		reason:    notPermitted,
	},
	{
		name:      "namespace negation",
		lines:     `a@x namespaces="!git,*" {signer}`,
		principal: "a@x",
		wantLine:  1,
	},
	{
		name:      "namespace negated",
		lines:     `a@x namespaces="!file,*" {signer}`,
		principal: "a@x",
		wantErr:   ErrNamespaceNotAllowed,
		reason:    notPermitted,
	},
	{
		name:      "empty namespaces",
		lines:     `a@x namespaces="" {signer}`,
		principal: "a@x",
		wantErr:   ErrNamespaceNotAllowed,
		reason:    notPermitted,
	},

	// Several lines.
	{
		name:      "unrestricted line after a refused namespace",
		lines:     "a@x namespaces=\"file\" {signer}\na@x {signer}",
		principal: "a@x",
		namespace: "git",
		wantLine:  2,
	},
	{
		name:      "every line refuses the namespace",
		lines:     "a@x namespaces=\"git\" {signer}\na@x namespaces=\"git\" {signer}",
		principal: "a@x",
		wantErr:   ErrNamespaceNotAllowed,
		reason:    notPermitted,
	},
	// A refused line does not hide a later one.
	{
		name:      "refused line before a valid one",
		lines:     "a@x foo {signer}\na@x {signer}",
		principal: "a@x",
		wantLine:  2,
	},
	{
		name:      "expired line before a valid one",
		lines:     "a@x valid-before=\"20200101\" {signer}\na@x {signer}",
		principal: "a@x",
		wantLine:  2,
	},
	{
		name:      "other principal first",
		lines:     "b@x {signer}\na@x {signer}",
		principal: "a@x",
		wantLine:  2,
	},
	{
		name:      "negated line first",
		lines:     "!a@x {signer}\na@x {signer}",
		principal: "a@x",
		wantLine:  2,
	},
	{
		name:      "other key",
		lines:     "a@x {other}",
		principal: "a@x",
		wantErr:   ErrPrincipalNotFound,
		reason:    genericFailure,
	},
	// The namespace failure is reported over the validity one.
	{
		name:      "namespace reported first",
		lines:     "a@x valid-before=\"20200101\" {signer}\na@x namespaces=\"git\" {signer}",
		principal: "a@x",
		wantErr:   ErrNamespaceNotAllowed,
		reason:    notPermitted,
	},

	// Validity bounds.
	{
		name:      "valid-before at its bound",
		lines:     `a@x valid-before="20260601" {signer}`,
		principal: "a@x",
		at:        "202606010000",
		wantLine:  1,
	},
	{
		name:      "valid-before just after",
		lines:     `a@x valid-before="20260601" {signer}`,
		principal: "a@x",
		at:        "202606010001",
		wantErr:   ErrOutsideValidity,
		reason:    "key has expired",
	},
	{
		name:      "valid-before seconds",
		lines:     `a@x valid-before="20260601120000" {signer}`,
		principal: "a@x",
		at:        "20260601120000",
		wantLine:  1,
	},
	{
		name:      "valid-before second after",
		lines:     `a@x valid-before="20260601120000" {signer}`,
		principal: "a@x",
		at:        "20260601120001",
		wantErr:   ErrOutsideValidity,
		reason:    "key has expired",
	},
	{
		name:      "valid-after just before",
		lines:     `a@x valid-after="20260601" {signer}`,
		principal: "a@x",
		at:        "202605312359",
		wantErr:   ErrOutsideValidity,
		reason:    "key is not yet valid",
	},
	{
		name:      "valid-after at its bound",
		lines:     `a@x valid-after="20260601" {signer}`,
		principal: "a@x",
		at:        "202606010000",
		wantLine:  1,
	},
	{
		name:      "valid-after just after",
		lines:     `a@x valid-after="20260601" {signer}`,
		principal: "a@x",
		at:        "202606010001",
		wantLine:  1,
	},
	{
		name:      "now, expired",
		lines:     `a@x valid-before="20200101" {signer}`,
		principal: "a@x",
		at:        "now",
		wantErr:   ErrOutsideValidity,
		reason:    "key has expired",
	},
	{
		name:      "now, valid",
		lines:     `a@x valid-after="20200101" {signer}`,
		principal: "a@x",
		at:        "now",
		wantLine:  1,
	},
	// Daylight saving: OpenSSH 10.5 and earlier read 14:00 in Amsterdam
	// as 13:00Z, 10.6 as 12:00Z in June. The strict valid-before is
	// 12:00Z in June.
	{
		name:      "Amsterdam valid-before, before both readings",
		zone:      "Europe/Amsterdam",
		lines:     `a@x valid-before="202406011400" {signer}`,
		principal: "a@x",
		at:        "202406011159Z",
		wantLine:  1,
	},
	{
		name:      "Amsterdam valid-before, between the readings",
		stricter:  stricterZone,
		varies:    true,
		zone:      "Europe/Amsterdam",
		lines:     `a@x valid-before="202406011400" {signer}`,
		principal: "a@x",
		at:        "202406011230Z",
		wantErr:   ErrOutsideValidity,
		reason:    "key has expired",
	},
	{
		name:      "Amsterdam valid-before, after both readings",
		zone:      "Europe/Amsterdam",
		lines:     `a@x valid-before="202406011400" {signer}`,
		principal: "a@x",
		at:        "202406011301Z",
		wantErr:   ErrOutsideValidity,
		reason:    "key has expired",
	},
	{
		name:      "Amsterdam valid-after, between the readings",
		stricter:  stricterZone,
		varies:    true,
		zone:      "Europe/Amsterdam",
		lines:     `a@x valid-after="202406011400" {signer}`,
		principal: "a@x",
		at:        "202406011230Z",
		wantErr:   ErrOutsideValidity,
		reason:    "key is not yet valid",
	},
	{
		name:      "Amsterdam valid-after, at the later reading",
		zone:      "Europe/Amsterdam",
		lines:     `a@x valid-after="202406011400" {signer}`,
		principal: "a@x",
		at:        "202406011300Z",
		wantLine:  1,
	},
	// 19:30 in New York on 31 December 1969 is after the epoch at the
	// standard offset and before it at the summer one, which would make
	// the bound invalid. OpenSSH 10.3 to 10.6 accept the line.
	{
		name:      "New York valid-after near the epoch",
		stricter:  stricterZone,
		zone:      "America/New_York",
		lines:     `a@x valid-after="196912311930" {signer}`,
		principal: "a@x",
		wantErr:   ErrOutsideValidity,
	},

	// Certificates.
	{
		name:      "certificate",
		lines:     "a@x cert-authority {ca}",
		key:       "base",
		principal: "a@x",
		wantLine:  1,
	},
	{
		name:      "certificate, wildcard line",
		lines:     "* cert-authority {ca}",
		key:       "multi",
		principal: "b@x",
		wantLine:  1,
	},
	{
		name:      "certificate lacks the principal",
		lines:     "* cert-authority {ca}",
		key:       "multi",
		principal: "d@x",
		wantErr:   ErrPrincipalNotFound,
		reason:    notListed,
	},
	{
		name:      "certificate pattern is literal",
		lines:     "* cert-authority {ca}",
		key:       "bang",
		principal: "alice",
		wantErr:   ErrPrincipalNotFound,
		reason:    notListed,
	},
	{
		name:      "certificate principal as written",
		lines:     "* cert-authority {ca}",
		key:       "bang",
		principal: "al*",
		wantLine:  1,
	},
	{
		name:      "line principal mismatch",
		lines:     "b@x cert-authority {ca}",
		key:       "base",
		principal: "b@x",
		wantErr:   ErrPrincipalNotFound,
		reason:    notListed,
	},
	{
		name:      "line negation refuses first",
		lines:     "!a@x,* cert-authority {ca}",
		key:       "base",
		principal: "a@x",
		wantErr:   ErrPrincipalNotFound,
		reason:    genericFailure,
	},
	{
		name:      "certificate without principals",
		lines:     "* cert-authority {ca}",
		key:       "none",
		principal: "a@x",
		wantErr:   ErrPrincipalNotFound,
		reason:    "Certificate lacks principal list",
	},
	{
		name:      "expired certificate",
		lines:     "a@x cert-authority {ca}",
		key:       "expired",
		principal: "a@x",
		wantErr:   ErrOutsideValidity,
		reason:    "Certificate invalid: expired",
	},
	{
		name:      "certificate not yet valid",
		lines:     "a@x cert-authority {ca}",
		key:       "future",
		principal: "a@x",
		wantErr:   ErrOutsideValidity,
		reason:    "Certificate invalid: not yet valid",
	},
	{
		name:      "host certificate",
		lines:     "a@x cert-authority {ca}",
		key:       "host",
		principal: "a@x",
		wantErr:   ErrCertificateRejected,
		reason:    "not a user certificate",
	},
	{
		name:      "unknown critical option",
		stricter:  stricterCritical,
		lines:     "a@x cert-authority {ca}",
		key:       "crit",
		principal: "a@x",
		wantErr:   ErrCertificateRejected,
	},
	{
		name:      "known critical options",
		lines:     "a@x cert-authority {ca}",
		key:       "known",
		principal: "a@x",
		wantLine:  1,
	},
	{
		name:      "comma in a certificate principal",
		lines:     "* cert-authority {ca}",
		key:       "comma",
		principal: "c",
		wantLine:  1,
	},
	{
		name:      "part of a comma principal",
		lines:     "* cert-authority {ca}",
		key:       "comma",
		principal: "a",
		wantErr:   ErrPrincipalNotFound,
		reason:    notListed,
	},
	{
		name:      "certificate window start",
		lines:     "a@x cert-authority {ca}",
		key:       "edge",
		principal: "a@x",
		at:        "20260601120000",
		wantLine:  1,
	},
	{
		name:      "certificate window before start",
		lines:     "a@x cert-authority {ca}",
		key:       "edge",
		principal: "a@x",
		at:        "20260601115959",
		wantErr:   ErrOutsideValidity,
		reason:    "not yet valid",
	},
	{
		name:      "certificate window last second",
		lines:     "a@x cert-authority {ca}",
		key:       "edge",
		principal: "a@x",
		at:        "20260601125959",
		wantLine:  1,
	},
	{
		name:      "certificate window end",
		lines:     "a@x cert-authority {ca}",
		key:       "edge",
		principal: "a@x",
		at:        "20260601130000",
		wantErr:   ErrOutsideValidity,
		reason:    "Certificate invalid: expired",
	},
	{
		name:      "cert-authority line expired",
		lines:     `a@x cert-authority,valid-before="20260101" {ca}`,
		key:       "base",
		principal: "a@x",
		wantErr:   ErrOutsideValidity,
		reason:    "key has expired",
	},
	{
		name:      "cert-authority line not yet valid",
		lines:     `a@x cert-authority,valid-after="20270101" {ca}`,
		key:       "base",
		principal: "a@x",
		wantErr:   ErrOutsideValidity,
		reason:    "key is not yet valid",
	},
	{
		name:      "cert-authority line window",
		lines:     `a@x cert-authority,valid-after="20250101",valid-before="20270101" {ca}`,
		key:       "base",
		principal: "a@x",
		wantLine:  1,
	},
	// The validity failure is reported over the certificate one.
	{
		name:      "validity reported over the certificate",
		lines:     "a@x cert-authority {ca}\na@x cert-authority,valid-before=\"20200101\" {ca}",
		key:       "host",
		principal: "a@x",
		wantErr:   ErrOutsideValidity,
		reason:    "not a user certificate",
	},
	{
		name:      "host certificate over a namespace failure",
		lines:     "a@x cert-authority,namespaces=\"git\" {ca}",
		key:       "host",
		principal: "a@x",
		wantErr:   ErrNamespaceNotAllowed,
		reason:    genericFailure,
	},

	// Certificates and plain lines.
	{
		name:      "certificate against its key's plain line",
		lines:     "a@x {signer}",
		key:       "base",
		principal: "a@x",
		wantErr:   ErrPrincipalNotFound,
		reason:    genericFailure,
	},
	{
		name:      "plain key against a cert-authority line for it",
		lines:     "a@x cert-authority {signer}",
		principal: "a@x",
		wantErr:   ErrPrincipalNotFound,
		reason:    genericFailure,
	},
	{
		name:      "plain key against a cert-authority line",
		lines:     "a@x cert-authority {ca}\na@x {signer}",
		principal: "a@x",
		wantLine:  2,
	},
	{
		name:      "certificate on a plain line",
		lines:     "a@x {base}",
		key:       "base",
		principal: "a@x",
		wantLine:  1,
	},
	// A certificate listed as a plain line is a plain key: its own
	// checks do not apply.
	{
		name:      "expired certificate on a plain line",
		lines:     "zed {expired}",
		key:       "expired",
		principal: "zed",
		wantLine:  1,
	},
	{
		name:      "certificate from another CA",
		lines:     "a@x cert-authority {other}",
		key:       "base",
		principal: "a@x",
		wantErr:   ErrPrincipalNotFound,
		reason:    genericFailure,
	},

	// Key types.
	{name: "ECDSA key", lines: "a@x {ecdsa}", key: "ecdsa", principal: "a@x", wantLine: 1},
	{name: "RSA key", lines: "a@x {rsa}", key: "rsa", principal: "a@x", wantLine: 1},
	{
		name:      "RSA exponent over 24 bits",
		stricter:  stricterKeyParse,
		lines:     "a@x {rsabige}",
		key:       "rsabige",
		principal: "a@x",
		wantErr:   ErrPrincipalNotFound,
	},

	// The CA signature is checked over the canonical encoding.
	{
		name:      "certificate signed over a non-canonical encoding",
		stricter:  stricterNonCanonical,
		lines:     "a@x cert-authority {ca}",
		key:       "rewrap",
		principal: "a@x",
		wantErr:   ErrCertificateRejected,
	},
}

func TestAuthorize(t *testing.T) {
	k := goListKeys(t)
	for _, c := range authorizeCases {
		t.Run(c.name, func(t *testing.T) {
			at, loc := c.time(t)
			l := k.list(t, c.lines, loc)
			e, err := l.Authorize(k.key(c.keyName()), c.principal, c.ns(), at)
			if c.wantErr != nil {
				require.ErrorIs(t, err, c.wantErr)
				assert.Nil(t, e)
				// A stricter refusal wraps ErrStricter, except for a
				// line ParseAll refused, which Authorize never sees.
				wantStricter := c.stricter != "" && c.stricter != stricterKeyParse
				assert.Equal(t, wantStricter, errors.Is(err, ErrStricter), "ErrStricter in %v", err)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, c.wantLine, e.Line)
		})
	}
}

func TestAuthorize_Errors(t *testing.T) {
	k := goListKeys(t)
	at := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	signer := k.keys["signer"]

	t.Run("forged CA signature", func(t *testing.T) {
		c := *k.certs["base"]
		sig := *c.Signature
		sig.Blob = bytes.Clone(sig.Blob)
		sig.Blob[0] ^= 1
		c.Signature = &sig
		l := k.list(t, "a@x cert-authority {ca}", nil)
		_, err := l.Authorize(&c, "a@x", "file", at)
		assert.ErrorIs(t, err, ErrCertificateRejected)
		// The CA may have signed another encoding of the certificate.
		assert.ErrorIs(t, err, ErrStricter)
		assert.Equal(t, 1, strings.Count(err.Error(), "allowedsigners: "), "prefix once in %q", err)
	})
	t.Run("ssh-rsa CA signature", func(t *testing.T) {
		cert, ca := sha1CACert(t)
		e, err := k.list(t, "a@x cert-authority "+ca, nil).Authorize(cert, "a@x", "file", at)
		if !fips140.Enabled() {
			require.NoError(t, err)
			assert.Equal(t, 1, e.Line)
			return
		}
		// golang.org/x/crypto/ssh does not verify it in FIPS 140-3 mode.
		assert.ErrorIs(t, err, ErrCertificateRejected)
		assert.ErrorIs(t, err, ErrStricter)
		assert.Nil(t, e)
	})
	t.Run("nil key", func(t *testing.T) {
		_, err := k.list(t, "* {signer}", nil).Authorize(nil, "a@x", "file", at)
		assert.ErrorIs(t, err, ErrPrincipalNotFound)
	})
	t.Run("hand-built entries", func(t *testing.T) {
		l := List{nil, {Principals: []string{"a@x"}}, {Principals: []string{"a@x"}, Key: signer, Line: 3}}
		e, err := l.Authorize(signer, "a@x", "file", at)
		require.NoError(t, err)
		assert.Equal(t, 3, e.Line)
	})
}

// findCases are the FindPrincipals cases.
var findCases = []listCase{
	// Plain lines.
	{name: "first line only", lines: "b@x {signer}\na@x {signer}", want: []string{"b@x"}},
	{
		name:  "patterns of the first line",
		lines: "b@x,a@x {signer}\na@x,c@x {signer}",
		want:  []string{"b@x", "a@x"},
	},
	{
		name:  "patterns as written",
		lines: "al*,!alice,alice,alice {signer}",
		want:  []string{"al*", "!alice", "alice", "alice"},
	},
	{name: "stops at an empty element", lines: "alice,,bob {signer}", want: []string{"alice"}},
	{name: "trailing comma", lines: "alice,bob, {signer}", want: []string{"alice", "bob"}},
	// ssh-keygen selects the line and prints nothing.
	{
		name:    "leading empty element",
		lines:   ",alice {signer}\nbob {signer}",
		wantErr: ErrPrincipalNotFound,
	},
	{
		name:    "empty principals field",
		lines:   `"" {signer}` + "\nbob {signer}",
		wantErr: ErrPrincipalNotFound,
	},
	{name: "quoted principals", lines: `alice,"b,ob" {signer}`, want: []string{"alice", "b", "ob"}},
	{
		name:  "expired first line falls through",
		lines: "a@x valid-before=\"20200101\" {signer}\nb@x {signer}",
		want:  []string{"b@x"},
	},
	{
		name:  "not yet valid first line falls through",
		lines: "a@x valid-after=\"20300101\" {signer}\nb@x {signer}",
		want:  []string{"b@x"},
	},
	{
		name:  "line within its window",
		lines: "a@x valid-after=\"20250101\",valid-before=\"20270101\" {signer}\nb@x {signer}",
		want:  []string{"a@x"},
	},
	{name: "no matching line", lines: "a@x {other}", wantErr: ErrPrincipalNotFound},
	{
		name:  "plain key skips cert-authority lines",
		lines: "a@x cert-authority {signer}\nb@x {signer}",
		want:  []string{"b@x"},
	},
	{
		name:  "long patterns printed",
		lines: long1023 + ",a@x {signer}",
		want:  []string{long1023, "a@x"},
	},
	{
		name:    "now",
		lines:   "a@x valid-before=\"20200101\" {signer}",
		at:      "now",
		wantErr: ErrPrincipalNotFound,
	},

	// Namespaces are ignored.
	{name: "namespaces ignored", lines: `a@x namespaces="git" {signer}`, want: []string{"a@x"}},
	{name: "empty namespaces ignored", lines: `a@x namespaces="" {signer}`, want: []string{"a@x"}},
	{
		name:    "expired line",
		lines:   `a@x valid-before="20200101" {signer}`,
		wantErr: ErrPrincipalNotFound,
	},
	{
		name:  "expired line, earlier time",
		lines: `a@x valid-before="20200101" {signer}`,
		at:    "20190101",
		want:  []string{"a@x"},
	},

	// Certificates. Patterns glob certificate principals, without
	// negation, in line order, then certificate order.
	{
		name:  "certificate, one pattern",
		lines: "a@x cert-authority {ca}",
		key:   "multi",
		want:  []string{"a@x"},
	},
	{
		name:  "certificate, line order",
		lines: "c*,a@x cert-authority {ca}",
		key:   "multi",
		want:  []string{"c@x", "a@x"},
	},
	{
		name:  "certificate, star",
		lines: "* cert-authority {ca}",
		key:   "multi",
		want:  []string{"a@x", "b@x", "c@x"},
	},
	{
		name:  "certificate, negation not applied",
		lines: "!b@x,* cert-authority {ca}",
		key:   "multi",
		want:  []string{"a@x", "b@x", "c@x"},
	},
	{
		name:  "certificate, duplicates",
		lines: "a*,*a@x cert-authority {ca}",
		key:   "multi",
		want:  []string{"a@x", "a@x"},
	},
	{
		name:    "certificate, only negations",
		lines:   "!a@x,!b@x cert-authority {ca}",
		key:     "multi",
		wantErr: ErrPrincipalNotFound,
	},
	{
		name:  "certificate, negated star",
		lines: "!* cert-authority {ca}",
		key:   "bang",
		want:  []string{"!alice"},
	},
	{
		name:  "certificate, literal principals",
		lines: "* cert-authority {ca}",
		key:   "bang",
		want:  []string{"!alice", "al*"},
	},
	{
		name:  "certificate, no match falls through",
		lines: "x cert-authority {ca}\nb* cert-authority {ca}",
		key:   "multi",
		want:  []string{"b@x"},
	},
	{
		name:  "certificate, plain line after a non-matching cert-authority line",
		lines: "x cert-authority {ca}\nzed {multi}",
		key:   "multi",
		want:  []string{"zed"},
	},
	{
		name:  "certificate, plain line for its key skipped",
		lines: "a@x {signer}\nb@x cert-authority {ca}",
		key:   "multi",
		want:  []string{"b@x"},
	},
	{
		name:  "certificate, line stops at an empty element",
		lines: "b@x,,a@x cert-authority {ca}",
		key:   "multi",
		want:  []string{"b@x"},
	},
	{
		name:  "certificate, leading empty element",
		lines: ",a@x cert-authority {ca}\nb@x cert-authority {ca}",
		key:   "multi",
		want:  []string{"b@x"},
	},
	{
		name:  "certificate, comma split",
		lines: "* cert-authority {ca}",
		key:   "comma",
		want:  []string{"a", "b", "c"},
	},
	{
		name:  "certificate, comma principal globbed whole",
		lines: "a* cert-authority {ca}",
		key:   "comma",
		want:  []string{"a", "b"},
	},
	{
		name:    "certificate, part of a comma principal",
		lines:   "a,b cert-authority {ca}",
		key:     "comma",
		wantErr: ErrPrincipalNotFound,
	},
	{
		name:  "certificate, comma principal not matched",
		lines: "c,a cert-authority {ca}",
		key:   "comma",
		want:  []string{"c"},
	},
	{
		name:  "certificate, empty element inside a principal",
		lines: "* cert-authority {ca}",
		key:   "dcomma",
		want:  []string{"a"},
	},
	// An empty principal adds no comma while the result is empty, and an
	// empty result skips the line.
	{
		name:  "certificate, only an empty principal",
		lines: "* cert-authority {ca}\nzed {empty}",
		key:   "empty",
		want:  []string{"zed"},
	},
	{
		name:  "certificate, empty principal first",
		lines: "* cert-authority {ca}\nzed {emptyfirst}",
		key:   "emptyfirst",
		want:  []string{"c"},
	},
	{
		name:    "certificate, empty principal before a leading comma",
		lines:   "* cert-authority {ca}\nzed {emptycomma}",
		key:     "emptycomma",
		wantErr: ErrPrincipalNotFound,
	},
	// The output lines, empty ones included.
	{
		name:  "certificate, leading newline",
		lines: "* cert-authority {ca}",
		key:   "newlineb",
		want:  []string{"", "b"},
	},
	{
		name:  "certificate, newline in a principal",
		lines: "* cert-authority {ca}",
		key:   "newline",
		want:  []string{"a", "b", "c"},
	},
	{
		name:  "certificate, long pattern",
		lines: long1023 + ",a* cert-authority {ca}",
		key:   "multi",
		want:  []string{"a@x"},
	},
	{
		name:  "certificate on a plain line",
		lines: "zed {expired}",
		key:   "expired",
		want:  []string{"zed"},
	},

	// Certificate checks.
	{
		name:    "expired certificate",
		lines:   "* cert-authority {ca}\nzed {signer}",
		key:     "expired",
		wantErr: ErrPrincipalNotFound,
	},
	{
		name:    "certificate not yet valid",
		lines:   "* cert-authority {ca}",
		key:     "future",
		wantErr: ErrPrincipalNotFound,
	},
	{
		name:    "host certificate",
		lines:   "* cert-authority {ca}",
		key:     "host",
		wantErr: ErrPrincipalNotFound,
	},
	{
		name:    "certificate without principals",
		lines:   "* cert-authority {ca}",
		key:     "none",
		wantErr: ErrPrincipalNotFound,
	},
	{
		name:    "certificate window end",
		lines:   "* cert-authority {ca}",
		key:     "edge",
		at:      "20260601130000",
		wantErr: ErrPrincipalNotFound,
	},
	{
		name:  "certificate window last second",
		lines: "* cert-authority {ca}",
		key:   "edge",
		at:    "20260601125959",
		want:  []string{"a@x"},
	},
	{
		name:  "expired cert-authority line",
		lines: "a@x cert-authority,valid-before=\"20250101\" {ca}\nb@x cert-authority {ca}",
		key:   "multi",
		want:  []string{"b@x"},
	},
	{
		name:  "unknown critical option",
		lines: "* cert-authority {ca}",
		key:   "crit",
		want:  []string{"a@x"},
	},

	// A line whose validity depends on the offset fails closed.
	{
		name:  "Amsterdam valid-before, before both readings",
		zone:  "Europe/Amsterdam",
		lines: "a@x valid-before=\"202406011400\" {signer}\nb@x {signer}",
		at:    "202406011159Z",
		want:  []string{"a@x"},
	},
	{
		name:     "Amsterdam valid-before, between the readings",
		stricter: stricterZone,
		zone:     "Europe/Amsterdam",
		lines:    "a@x valid-before=\"202406011400\" {signer}\nb@x {signer}",
		at:       "202406011230Z",
		wantErr:  ErrValidityAmbiguous,
	},
	{
		name:     "Amsterdam valid-after, between the readings",
		stricter: stricterZone,
		zone:     "Europe/Amsterdam",
		lines:    "a@x valid-after=\"202406011400\" {signer}\nb@x {signer}",
		at:       "202406011230Z",
		wantErr:  ErrValidityAmbiguous,
	},
	{
		name:  "Amsterdam valid-before, after both readings",
		zone:  "Europe/Amsterdam",
		lines: "a@x valid-before=\"202406011400\" {signer}\nb@x {signer}",
		at:    "202406011301Z",
		want:  []string{"b@x"},
	},
	{
		name:     "New York valid-after near the epoch",
		stricter: stricterZone,
		zone:     "America/New_York",
		lines:    `a@x valid-after="196912311930" {signer}`,
		wantErr:  ErrValidityAmbiguous,
	},
	// An ambiguous line that would print nothing does not stop the
	// lookup.
	{
		name:    "Amsterdam ambiguous line without a match",
		zone:    "Europe/Amsterdam",
		lines:   "x cert-authority,valid-before=\"202406011400\" {ca}\nb@x {signer}",
		at:      "202406011230Z",
		key:     "multi",
		wantErr: ErrPrincipalNotFound,
	},

	// Keys and certificates golang.org/x/crypto/ssh refuses.
	{name: "ECDSA key", lines: "a@x {ecdsa}", key: "ecdsa", want: []string{"a@x"}},
	{
		name:     "RSA exponent over 24 bits",
		stricter: stricterKeyParse,
		lines:    "a@x {rsabige}",
		key:      "rsabige",
		wantErr:  ErrPrincipalNotFound,
	},
	{
		name:     "certificate signed over a non-canonical encoding",
		stricter: stricterNonCanonical,
		lines:    "a@x cert-authority {ca}",
		key:      "rewrap",
		wantErr:  ErrCertificateRejected,
	},
}

func TestFindPrincipals(t *testing.T) {
	k := goListKeys(t)
	for _, c := range findCases {
		t.Run(c.name, func(t *testing.T) {
			at, loc := c.time(t)
			got, err := k.list(t, c.lines, loc).FindPrincipals(k.key(c.keyName()), at)
			if c.wantErr != nil {
				require.ErrorIs(t, err, c.wantErr)
				assert.Nil(t, got)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, c.want, got)
		})
	}

	t.Run("forged CA signature", func(t *testing.T) {
		c := *k.certs["base"]
		sig := *c.Signature
		sig.Blob = bytes.Clone(sig.Blob)
		sig.Blob[0] ^= 1
		c.Signature = &sig
		_, err := k.list(t, "* cert-authority {ca}", nil).FindPrincipals(&c, time.Time{})
		assert.ErrorIs(t, err, ErrCertificateRejected)
	})
	t.Run("ssh-rsa CA signature", func(t *testing.T) {
		cert, ca := sha1CACert(t)
		got, err := k.list(t, "a@x cert-authority "+ca, nil).FindPrincipals(cert, time.Time{})
		if !fips140.Enabled() {
			require.NoError(t, err)
			assert.Equal(t, []string{"a@x"}, got)
			return
		}
		// golang.org/x/crypto/ssh does not verify it in FIPS 140-3 mode.
		assert.ErrorIs(t, err, ErrCertificateRejected)
		assert.Nil(t, got)
	})
	t.Run("nil key", func(t *testing.T) {
		_, err := k.list(t, "* {signer}", nil).FindPrincipals(nil, time.Time{})
		assert.ErrorIs(t, err, ErrPrincipalNotFound)
	})
}

// matchCases are the MatchPrincipals cases; principal is the name.
var matchCases = []listCase{
	{name: "exact", lines: "alice,bob {signer}", principal: "alice", want: []string{"alice,bob"}},
	{name: "no match", lines: "alice,bob {signer}", principal: "carol"},
	{
		name:      "wildcard",
		lines:     "al*,!alicex {signer}",
		principal: "alice",
		want:      []string{"al*,!alicex"},
	},
	{name: "negation", lines: "al*,!alicex {signer}", principal: "alicex"},
	{
		name:      "negation first",
		lines:     "!alice,* {signer}",
		principal: "bob",
		want:      []string{"!alice,*"},
	},
	{
		name:      "options and time ignored",
		lines:     `alice,bob valid-before="20200101",namespaces="git" {signer}`,
		principal: "bob",
		want:      []string{"alice,bob"},
	},
	{
		name:      "cert-authority line",
		lines:     "alice cert-authority {ca}",
		principal: "alice",
		want:      []string{"alice"},
	},
	{
		name:      "every matching line",
		lines:     "alice,bob {signer}\nal* {ca}\nx {signer}\n*,,y {signer}",
		principal: "alice",
		want:      []string{"alice,bob", "al*", "*,,y"},
	},
	{
		name:      "empty elements kept",
		lines:     ",alice {signer}",
		principal: "alice",
		want:      []string{",alice"},
	},
	{
		name:      "quoted principals",
		lines:     `"al ice" {signer}`,
		principal: "al ice",
		want:      []string{"al ice"},
	},
	{name: "non-ASCII", lines: "a??@x {signer}", principal: "aé@x", want: []string{"a??@x"}},
	{
		name:      "name with !",
		lines:     "!b@x,*@x {signer}",
		principal: "!b@x",
		want:      []string{"!b@x,*@x"},
	},
	{name: "1023-byte pattern", lines: long1023 + ",a@x {signer}", principal: "a@x"},
	{
		name:      "1022-byte pattern",
		lines:     long1022 + ",a@x {signer}",
		principal: "a@x",
		want:      []string{long1022 + ",a@x"},
	},
}

func TestMatchPrincipals(t *testing.T) {
	k := goListKeys(t)
	for _, c := range matchCases {
		t.Run(c.name, func(t *testing.T) {
			assert.Equal(t, c.want, k.list(t, c.lines, nil).MatchPrincipals(c.principal))
		})
	}
}

// TestList_WireEncodedKeys checks that Authorize and FindPrincipals match
// a key that only holds a wire encoding, as an SSH agent's does, like the
// key it encodes: also if the encoding is not canonical, and also for a
// certificate, whose CA entry then applies.
func TestList_WireEncodedKeys(t *testing.T) {
	ca := testSigner(t)
	key, _ := testKey(t)
	cert := &ssh.Certificate{Key: key, CertType: ssh.UserCert, ValidPrincipals: []string{"a@x"}, ValidBefore: ssh.CertTimeInfinity}
	require.NoError(t, cert.SignCert(rand.Reader, ca))

	canonical := rsaBlob(1024)
	// The exponent 65537 with a leading zero byte, which x/crypto parses.
	nonMinimal := bytes.Replace(canonical, []byte{0, 0, 0, 3, 1, 0, 1}, []byte{0, 0, 0, 4, 0, 1, 0, 1}, 1)
	require.NotEqual(t, canonical, nonMinimal)

	list, err := ParseAll(strings.NewReader(
		"rsa@x "+keyLine(ssh.KeyAlgoRSA, canonical)+"\n"+
			"a@x cert-authority "+string(ssh.MarshalAuthorizedKey(ca.PublicKey()))), nil)
	require.NoError(t, err)

	tests := []struct {
		name          string
		key           ssh.PublicKey
		principal     string
		wantLine      int
		wantPrincipal string
	}{
		{"key in a non-canonical encoding", &agent.Key{Format: ssh.KeyAlgoRSA, Blob: nonMinimal}, "rsa@x", 1, "rsa@x"},
		{"certificate", &agent.Key{Format: cert.Type(), Blob: cert.Marshal()}, "a@x", 2, "a@x"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e, err := list.Authorize(tt.key, tt.principal, "file", time.Time{})
			require.NoError(t, err)
			assert.Equal(t, tt.wantLine, e.Line)

			principals, err := list.FindPrincipals(tt.key, time.Time{})
			require.NoError(t, err)
			assert.Equal(t, []string{tt.wantPrincipal}, principals)
		})
	}
}
