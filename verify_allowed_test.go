package sshsig

import (
	"bytes"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"

	"github.com/hiddeco/sshsig/allowedsigners"
	"github.com/hiddeco/sshsig/krl"
)

// allowedMessage is the message every VerifyAllowed case signs.
var allowedMessage = []byte("tree 0000\n\nsigned commit\n")

// allowedAt is the time of every VerifyAllowed case that sets none, a
// commit time as Git passes it.
var allowedAt = time.Date(2024, 6, 1, 13, 30, 0, 0, time.UTC)

// allowedWorld holds the keys and signatures of the VerifyAllowed tests,
// built in Go once per test and shared read-only between subtests.
type allowedWorld struct {
	// keys holds the plain keys by name: signer, other and ca.
	keys map[string]*testKey
	// sigs holds signatures in wire format by name.
	sigs map[string][]byte
}

func newAllowedWorld(t testing.TB) *allowedWorld {
	t.Helper()
	w := &allowedWorld{keys: map[string]*testKey{}, sigs: map[string][]byte{}}
	for _, name := range []string{"signer", "other", "ca"} {
		w.keys[name] = newEd25519Key(t)
	}
	signer, ca := w.keys["signer"], w.keys["ca"]
	cert := func(principals ...string) *testKey {
		c := certTemplate(signer.PublicKey())
		c.ValidPrincipals = principals
		blob := certBlob(t, c, ca, nil, nil)
		typ, _, _ := cutString(blob)
		return &testKey{typ: typ, blob: blob, sign: signer.sign}
	}
	alice := cert("alice")
	critical := certTemplate(signer.PublicKey())
	critical.ValidPrincipals = []string{"alice", "bob"}
	critical.CriticalOptions = map[string]string{"unknown-critical@example.org": ""}
	criticalBlob := certBlob(t, critical, ca, nil, nil)
	criticalTyp, _, _ := cutString(criticalBlob)
	forged := &testKey{typ: alice.typ, blob: flipLast(alice.blob), sign: signer.sign}
	rsa := newRSAKey(t, 1024, e65537, ssh.KeyAlgoRSASHA512, nil)
	nonCanonical := certKey(t, rsa, ca, nonMinimalE(t), nonMinimalE(t))

	for name, k := range map[string]*testKey{
		"signer":        signer,
		"other":         w.keys["other"],
		"cert":          alice,
		"cert newline":  cert("\nb", "b"),
		"cert blank":    cert("\n"),
		"cert bang":     cert("!alice", "alice"),
		"cert critical": {typ: criticalTyp, blob: criticalBlob, sign: signer.sign},
		"forged cert":   forged,
		"non-canonical": nonCanonical,
	} {
		w.sigs[name] = signatureBlob(k, "git", allowedMessage)
	}
	w.sigs["signer in file"] = signatureBlob(signer, "file", allowedMessage)
	return w
}

// expand replaces {name} in s by the authorized key of the plain key
// name.
func (w *allowedWorld) expand(s string) string {
	for name, k := range w.keys {
		s = strings.ReplaceAll(s, "{"+name+"}", k.typ+" "+base64.StdEncoding.EncodeToString(k.blob))
	}
	return s
}

// verifyAllowedCase is a call of VerifyAllowed, or of the Git
// verification flow of ExampleVerifyAllowed_git. Its fields also describe
// the case to ssh-keygen in the parity tests.
type verifyAllowedCase struct {
	name string
	// stricter, if not empty, describes the difference where the call
	// refuses what ssh-keygen (or Git, for the Git flow) accepts.
	stricter string
	// varies marks a stricter case where whether ssh-keygen accepts
	// depends on its version or platform: the call must refuse, and
	// ssh-keygen may do either.
	varies bool
	// lines is the allowed_signers file, with {name} for a key.
	lines string
	// revoked is the plain key list of revoked keys, if any.
	revoked string
	// sig names the signature; empty means "signer".
	sig string
	// message is the message verified; nil means allowedMessage.
	message []byte
	// principal is VerifyOptions.Principal. The Git flow ignores it.
	principal string
	// zone is the location of bounds without "Z", and of the time given
	// to ssh-keygen; empty means UTC.
	zone string
	// at is the time; zero means allowedAt.
	at time.Time

	// want is the principal of the result, and line the line of its
	// entry, when the call accepts the signature. For the Git flow, an
	// empty want with no errs is a good signature with no principal
	// matched.
	want string
	line int
	// errs are errors the result must wrap, and notErrs errors it must
	// not.
	errs, notErrs []error
}

func (c *verifyAllowedCase) time() time.Time {
	if c.at.IsZero() {
		return allowedAt
	}
	return c.at
}

func (c *verifyAllowedCase) sigName() string {
	if c.sig == "" {
		return "signer"
	}
	return c.sig
}

func (c *verifyAllowedCase) msg() []byte {
	if c.message == nil {
		return allowedMessage
	}
	return c.message
}

// location returns the zone of c, or skips t if it is not available.
func (c *verifyAllowedCase) location(t *testing.T) *time.Location {
	t.Helper()
	if c.zone == "" {
		return time.UTC
	}
	loc, err := time.LoadLocation(c.zone)
	if err != nil {
		t.Skip(err)
	}
	return loc
}

// options returns the VerifyOptions of c.
func (c *verifyAllowedCase) options(t *testing.T, w *allowedWorld) VerifyOptions {
	t.Helper()
	list, err := allowedsigners.ParseAll(strings.NewReader(w.expand(c.lines)),
		&allowedsigners.ParseOptions{Location: c.location(t)})
	require.NoError(t, err)
	opts := VerifyOptions{AllowedSigners: list, Principal: c.principal, Namespace: "git", Time: c.time()}
	if c.revoked != "" {
		k, err := krl.Parse([]byte(w.expand(c.revoked) + "\n"))
		require.NoError(t, err)
		opts.IsRevoked = k.IsRevoked
	}
	return opts
}

// signature returns the parsed signature of c.
func (c *verifyAllowedCase) signature(t *testing.T, w *allowedWorld) *Signature {
	t.Helper()
	sig, err := ParseSignature(w.sigs[c.sigName()])
	require.NoError(t, err)
	return sig
}

// run calls VerifyAllowed for c.
func (c *verifyAllowedCase) run(t *testing.T, w *allowedWorld) (*VerifyResult, error) {
	t.Helper()
	return VerifyAllowed(bytes.NewReader(c.msg()), c.signature(t, w), c.options(t, w))
}

// VerifyGitSignature is the Git verification flow of
// ExampleVerifyAllowed_git, set by package sshsig_test so that the tests
// here check the code the example shows.
var VerifyGitSignature func(message []byte, sig *Signature, opts VerifyOptions, local *time.Location) (*VerifyResult, error)

// runGit calls VerifyGitSignature for c.
func (c *verifyAllowedCase) runGit(t *testing.T, w *allowedWorld) (*VerifyResult, error) {
	t.Helper()
	require.NotNil(t, VerifyGitSignature, "set by package sshsig_test")
	return VerifyGitSignature(c.msg(), c.signature(t, w), c.options(t, w), c.location(t))
}

// check checks the result of a call for c.
func (c *verifyAllowedCase) check(t *testing.T, res *VerifyResult, err error) {
	t.Helper()
	if c.errs == nil {
		require.NoError(t, err)
		assert.Equal(t, c.want, res.Principal)
		if c.want == "" {
			assert.Nil(t, res.Entry)
			return
		}
		assert.Equal(t, c.line, res.Entry.Line)
		return
	}
	assert.Nil(t, res)
	for _, want := range c.errs {
		assert.ErrorIs(t, err, want)
	}
	for _, not := range c.notErrs {
		assert.NotErrorIs(t, err, not)
	}
}

var errNotPrincipal = []error{allowedsigners.ErrPrincipalNotFound}

// The differences the stricter cases check.
const (
	stricterNonCanonical = "a certificate CA-signed over a non-canonical encoding is refused"
	stricterAmbiguous    = `a bound without "Z" counts only where every UTC offset accepts the time`
	stricterPattern      = `a principal that starts with "!" is refused`
	stricterCritical     = "an unknown critical option is refused"
	stricterEmpty        = "an empty principal is refused"
	stricterRevoked      = "a revoked key with no principal matched is refused; Git checks revocation only for a principal"
	stricterGitTime      = "a result that depends on the UTC offset ssh-keygen reads Git's commit time with is refused"
)

func verifyAllowedCases() []verifyAllowedCase {
	return []verifyAllowedCase{
		{
			name:      "principal given",
			lines:     "alice {signer}",
			principal: "alice",
			want:      "alice",
			line:      1,
		},
		{
			name:      "other entry",
			lines:     "bob {other}\nalice {signer}",
			principal: "alice",
			want:      "alice",
			line:      2,
		},
		{
			name:      "not listed",
			lines:     "alice {signer}",
			principal: "bob",
			errs:      errNotPrincipal,
		},
		{
			name:      "namespace not allowed",
			lines:     `alice namespaces="file" {signer}`,
			principal: "alice",
			errs:      []error{allowedsigners.ErrNamespaceNotAllowed},
		},
		{
			name:      "later line allows the namespace",
			lines:     "alice namespaces=\"file\" {signer}\nalice {signer}",
			principal: "alice",
			want:      "alice",
			line:      2,
		},
		{
			name:      "wildcard principal",
			lines:     "* {signer}",
			principal: "carol",
			want:      "carol",
			line:      1,
		},
		{
			name:      "principal with a blank",
			lines:     `"al ice" {signer}`,
			principal: "al ice",
			want:      "al ice",
			line:      1,
		},
		{
			name:      "unknown signer",
			lines:     "alice {signer}",
			sig:       "other",
			principal: "alice",
			errs:      errNotPrincipal,
		},
		{
			name:      "expired line",
			lines:     `alice valid-before="20200101" {signer}`,
			principal: "alice",
			errs:      []error{allowedsigners.ErrOutsideValidity},
		},
		{
			name:      "certificate",
			lines:     "alice cert-authority {ca}",
			sig:       "cert",
			principal: "alice",
			want:      "alice",
			line:      1,
		},
		{
			name:      "certificate, other principal",
			lines:     "bob cert-authority {ca}",
			sig:       "cert",
			principal: "bob",
			errs:      errNotPrincipal,
		},
		{
			name:      "forged certificate",
			lines:     "alice cert-authority {ca}",
			sig:       "forged cert",
			principal: "alice",
			errs:      []error{ErrInvalidSignature, ErrInvalidCertificate},
			notErrs:   errNotPrincipal,
		},
		{
			name:      "non-canonical certificate",
			stricter:  stricterNonCanonical,
			lines:     "alice cert-authority {ca}",
			sig:       "non-canonical",
			principal: "alice",
			errs:      []error{allowedsigners.ErrCertificateRejected, allowedsigners.ErrStricter},
		},
		{
			name:      "tampered message",
			lines:     "alice {signer}",
			message:   []byte("tampered\n"),
			principal: "alice",
			errs:      []error{ErrInvalidSignature, ErrSignatureMismatch},
		},
		{
			name:      "other namespace",
			lines:     "alice {signer}",
			sig:       "signer in file",
			principal: "alice",
			errs:      []error{ErrInvalidSignature, ErrNamespaceMismatch},
			notErrs:   errNotPrincipal,
		},
		// ssh-keygen applies +01:00 to the bound, Authorize +02:00.
		{
			name:      "ambiguous validity",
			stricter:  stricterAmbiguous,
			zone:      "Europe/Amsterdam",
			lines:     `alice valid-before="202401151400" {signer}`,
			at:        time.Date(2024, 1, 15, 12, 30, 0, 0, time.UTC),
			principal: "alice",
			errs:      []error{allowedsigners.ErrOutsideValidity, allowedsigners.ErrStricter},
		},
		{
			name:      "negated name",
			stricter:  stricterPattern,
			lines:     "!b@x,*@x {signer}",
			principal: "!b@x",
			errs:      []error{allowedsigners.ErrPrincipalNotFound, allowedsigners.ErrStricter},
		},
		{
			name:      "certificate principal starting with !",
			stricter:  stricterPattern,
			lines:     "* cert-authority {ca}",
			sig:       "cert bang",
			principal: "!alice",
			errs:      []error{allowedsigners.ErrPrincipalNotFound, allowedsigners.ErrStricter},
		},
		{
			name:      "critical option",
			stricter:  stricterCritical,
			lines:     "alice,bob cert-authority {ca}",
			sig:       "cert critical",
			principal: "alice",
			errs:      []error{allowedsigners.ErrCertificateRejected, allowedsigners.ErrStricter},
		},
		{
			name:     "empty principal",
			stricter: stricterEmpty,
			lines:    "* {signer}",
			errs:     []error{ErrMissingPrincipal},
			notErrs:  []error{ErrInvalidSignature},
		},
		{
			name:      "revoked",
			lines:     "alice {signer}",
			revoked:   "{signer}",
			principal: "alice",
			errs:      []error{ErrRevoked},
		},
		{
			name:      "revoked, not listed",
			lines:     "alice {signer}",
			sig:       "other",
			revoked:   "{other}",
			principal: "alice",
			errs:      []error{ErrRevoked},
			notErrs:   errNotPrincipal,
		},
		{
			name:      "other key revoked",
			lines:     "alice {signer}",
			revoked:   "{other}",
			principal: "alice",
			want:      "alice",
			line:      1,
		},
		{
			name:      "certificate's key revoked",
			lines:     "alice cert-authority {ca}",
			sig:       "cert",
			revoked:   "{signer}",
			principal: "alice",
			errs:      []error{ErrRevoked},
		},
	}
}

// gitCases are the cases of the Git verification flow of
// ExampleVerifyAllowed_git. For a bad signature the flow returns the
// error of FindPrincipals, of the principal that stopped it, or of the
// last principal it tried.
func gitCases() []verifyAllowedCase {
	return []verifyAllowedCase{
		{
			name:  "first principal",
			lines: "alice,bob {signer}",
			want:  "alice",
			line:  1,
		},
		{
			name:  "first matching line",
			lines: "bob {signer}\nalice {signer}",
			want:  "bob",
			line:  1,
		},
		{
			name:  "principals tried in order",
			lines: "!alice,bob {signer}",
			want:  "bob",
			line:  1,
		},
		{
			name:  "every principal fails",
			lines: "!alice,!bob {signer}",
			errs:  errNotPrincipal,
		},
		{
			name:  "first line's namespace not allowed",
			lines: "a@x namespaces=\"file\" {signer}\nb@x {signer}",
			errs:  []error{allowedsigners.ErrNamespaceNotAllowed},
		},
		{
			name:  "first line wins over namespace",
			lines: "alice namespaces=\"git\" {signer}\nbob {signer}",
			want:  "alice",
			line:  1,
		},
		{
			name:  "wildcard principal",
			lines: "* {signer}",
			want:  "*",
			line:  1,
		},
		{
			name:  "principal with a blank",
			lines: `"al ice" {signer}`,
			want:  "al ice",
			line:  1,
		},
		{
			name:  "unknown signer",
			lines: "alice {signer}",
			sig:   "other",
		},
		{name: "empty first principal", lines: ",alice {signer}\nbob {signer}"},
		{name: "expired line", lines: `alice valid-before="20200101" {signer}`},
		{
			name:  "certificate",
			lines: "alice cert-authority {ca}",
			sig:   "cert",
			want:  "alice",
			line:  1,
		},
		{
			name:  "certificate, other principal",
			lines: "bob cert-authority {ca}",
			sig:   "cert",
		},
		{
			name:  "empty first output line skipped",
			lines: "* cert-authority {ca}",
			sig:   "cert newline",
			want:  "b",
			line:  1,
		},
		{
			name:  "only empty output lines",
			lines: "* cert-authority {ca}",
			sig:   "cert blank",
		},
		{
			name:  "forged certificate",
			lines: "alice cert-authority {ca}",
			sig:   "forged cert",
			errs:  []error{allowedsigners.ErrCertificateRejected},
		},
		{
			name:     "non-canonical certificate",
			stricter: stricterNonCanonical,
			lines:    "alice cert-authority {ca}",
			sig:      "non-canonical",
			errs:     []error{allowedsigners.ErrCertificateRejected},
		},
		{
			name:    "tampered message",
			lines:   "alice {signer}",
			message: []byte("tampered\n"),
			errs:    []error{ErrInvalidSignature, ErrSignatureMismatch},
		},
		{
			name:    "unknown signer, tampered message",
			lines:   "alice {signer}",
			sig:     "other",
			message: []byte("tampered\n"),
			errs:    []error{ErrSignatureMismatch},
		},
		{
			name:  "other namespace",
			lines: "alice {signer}",
			sig:   "signer in file",
			errs:  []error{ErrInvalidSignature, ErrNamespaceMismatch},
		},
		{
			name:     "ambiguous validity",
			stricter: stricterAmbiguous,
			zone:     "Europe/Amsterdam",
			lines:    `alice valid-before="202406011400" {signer}`,
			at:       time.Date(2024, 6, 1, 12, 30, 0, 0, time.UTC),
			errs:     []error{allowedsigners.ErrValidityAmbiguous},
		},
		// Git gives ssh-keygen the commit time as wall-clock time without
		// "Z". OpenSSH 10.5 and earlier read it at the standard offset:
		// in summer, an hour after the commit. 10.6 reads it at the
		// offset in force. The flow fails where the offset changes the
		// result.
		{
			name:     "commit time read at another offset, no principal",
			stricter: stricterGitTime,
			zone:     "Europe/Amsterdam",
			at:       time.Date(2024, 6, 1, 12, 30, 0, 0, time.UTC),
			lines:    `alice valid-before="202406011300Z" {signer}`,
			errs:     []error{allowedsigners.ErrValidityAmbiguous},
		},
		// Reading the time an hour late, ssh-keygen 10.5 and earlier
		// refuse; 10.6 verifies alice.
		{
			name:     "commit time read at another offset, other line",
			stricter: stricterGitTime,
			varies:   true,
			zone:     "Europe/Amsterdam",
			at:       time.Date(2024, 6, 1, 12, 30, 0, 0, time.UTC),
			lines:    "alice valid-before=\"202406011300Z\" {signer}\nbob namespaces=\"file\" {signer}",
			errs:     []error{allowedsigners.ErrValidityAmbiguous},
		},
		// A principal Authorize refuses only by a stricter rule stops the
		// flow: Git may report it, so a later one must not be.
		{
			name:     "stricter refusal of a negated name, later principal allowed",
			stricter: stricterPattern,
			lines:    "!b@x,*@x {signer}",
			errs:     []error{allowedsigners.ErrStricter},
		},
		{
			name:     "stricter refusal of a certificate principal, later principal allowed",
			stricter: stricterPattern,
			lines:    "* cert-authority {ca}",
			sig:      "cert bang",
			errs:     []error{allowedsigners.ErrStricter},
		},
		{
			name:     "stricter refusal of an ambiguous bound, later principal allowed",
			stricter: stricterAmbiguous,
			zone:     "Europe/Amsterdam",
			at:       time.Date(2024, 1, 15, 12, 30, 0, 0, time.UTC),
			lines:    "alice,bob namespaces=\"file\" {signer}\nalice valid-before=\"202401151400\" {signer}\nbob {signer}",
			errs:     []error{allowedsigners.ErrStricter},
		},
		{
			name:     "stricter refusal of a critical option, later principal allowed",
			stricter: stricterCritical,
			lines:    "alice,bob cert-authority {ca}",
			sig:      "cert critical",
			errs:     []error{allowedsigners.ErrStricter},
		},
		{
			name:  "refusal ssh-keygen shares, later principal allowed",
			lines: "!b@x,b@x,c@x {signer}",
			want:  "c@x",
			line:  1,
		},
		{
			name:    "revoked",
			lines:   "alice {signer}",
			revoked: "{signer}",
			errs:    []error{ErrRevoked},
		},
		{
			name:     "revoked, no principal",
			stricter: stricterRevoked,
			lines:    "alice {signer}",
			sig:      "other",
			revoked:  "{other}",
			errs:     []error{ErrRevoked},
		},
		{
			name:    "other key revoked",
			lines:   "alice {signer}",
			revoked: "{other}",
			want:    "alice",
			line:    1,
		},
		{
			name:    "certificate's key revoked",
			lines:   "alice cert-authority {ca}",
			sig:     "cert",
			revoked: "{signer}",
			errs:    []error{ErrRevoked},
		},
	}
}

func TestVerifyAllowed(t *testing.T) {
	w := newAllowedWorld(t)
	for _, c := range verifyAllowedCases() {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			res, err := c.run(t, w)
			c.check(t, res, err)
		})
	}
}

// TestVerifyAllowed_Git checks the Git verification flow of
// ExampleVerifyAllowed_git.
func TestVerifyAllowed_Git(t *testing.T) {
	w := newAllowedWorld(t)
	for _, c := range gitCases() {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			res, err := c.runGit(t, w)
			c.check(t, res, err)
		})
	}
}

// TestVerifyAllowed_Calls covers what TestParity_VerifyAllowed cannot
// express to ssh-keygen.
func TestVerifyAllowed_Calls(t *testing.T) {
	w := newAllowedWorld(t)
	list, err := allowedsigners.ParseAll(strings.NewReader(w.expand("alice {signer}")), nil)
	require.NoError(t, err)
	sig, err := ParseSignature(w.sigs["signer"])
	require.NoError(t, err)
	opts := VerifyOptions{AllowedSigners: list, Principal: "alice", Namespace: "git", Time: allowedAt}

	t.Run("empty namespace", func(t *testing.T) {
		o := opts
		o.Namespace = ""
		_, err := VerifyAllowed(bytes.NewReader(allowedMessage), sig, o)
		assert.ErrorIs(t, err, ErrMissingNamespace)
		assert.NotErrorIs(t, err, ErrInvalidSignature)
	})
	t.Run("empty namespace before empty principal", func(t *testing.T) {
		o := opts
		o.Namespace, o.Principal = "", ""
		_, err := VerifyAllowed(bytes.NewReader(allowedMessage), sig, o)
		assert.ErrorIs(t, err, ErrMissingNamespace)
	})
	t.Run("empty principal before the signature", func(t *testing.T) {
		o := opts
		o.Principal = ""
		_, err := VerifyAllowed(bytes.NewReader(allowedMessage), nil, o)
		assert.ErrorIs(t, err, ErrMissingPrincipal)
		assert.NotErrorIs(t, err, ErrInvalidSignature)
	})
	t.Run("read error", func(t *testing.T) {
		errRead := errors.New("read failed")
		_, err := VerifyAllowed(iotest.ErrReader(errRead), sig, opts)
		assert.ErrorIs(t, err, errRead)
		assert.NotErrorIs(t, err, ErrInvalidSignature)
	})
	t.Run("IsRevoked gets the signing key", func(t *testing.T) {
		cs, err := ParseSignature(w.sigs["cert"])
		require.NoError(t, err)
		o := opts
		var got ssh.PublicKey
		o.IsRevoked = func(k ssh.PublicKey) bool { got = k; return false }
		o.AllowedSigners, err = allowedsigners.ParseAll(
			strings.NewReader(w.expand("alice cert-authority {ca}")), nil)
		require.NoError(t, err)
		_, err = VerifyAllowed(bytes.NewReader(allowedMessage), cs, o)
		require.NoError(t, err)
		assert.Equal(t, cs.PublicKey, got)
	})
	t.Run("IsRevoked not called for a bad signature", func(t *testing.T) {
		o := opts
		o.IsRevoked = func(ssh.PublicKey) bool { t.Error("IsRevoked called"); return true }
		_, err := VerifyAllowed(bytes.NewReader([]byte("tampered")), sig, o)
		assert.ErrorIs(t, err, ErrInvalidSignature)
	})
	t.Run("zero time is now", func(t *testing.T) {
		o := opts
		o.Time = time.Time{}
		o.AllowedSigners, err = allowedsigners.ParseAll(
			strings.NewReader(w.expand(`alice valid-before="20200101" {signer}`)), nil)
		require.NoError(t, err)
		_, err := VerifyAllowed(bytes.NewReader(allowedMessage), sig, o)
		assert.ErrorIs(t, err, allowedsigners.ErrOutsideValidity)
	})
	t.Run("invalid signature", func(t *testing.T) {
		dsa := newDSAKey(t)
		for _, tt := range []struct {
			name   string
			mutate func(s Signature) *Signature
			err    error
		}{
			{
				name:   "nil signature",
				mutate: func(Signature) *Signature { return nil },
				err:    ErrMalformedSignature,
			},
			{
				name: "unsupported hash algorithm",
				mutate: func(s Signature) *Signature {
					s.HashAlgorithm = "sha1"
					return &s
				},
				err: ErrUnsupportedHashAlgorithm,
			},
			{
				name: "unsupported signature version",
				mutate: func(s Signature) *Signature {
					s.Version = 2
					return &s
				},
				err: ErrUnsupportedSignatureVersion,
			},
			{
				// ParseSignature refuses this format, so it is set by hand.
				name: "unsupported signature format",
				mutate: func(s Signature) *Signature {
					s.Signature = &ssh.Signature{Format: ssh.KeyAlgoRSASHA256, Blob: s.Signature.Blob}
					return &s
				},
				err: ErrUnsupportedSignatureFormat,
			},
			{
				// ParseSignature refuses a DSA key, so it is set by hand.
				name: "unsupported key type",
				mutate: func(s Signature) *Signature {
					s.PublicKey, s.Signature = dsa.PublicKey(), dsa.sign(nil)
					return &s
				},
				err: ErrUnsupportedKeyType,
			},
		} {
			t.Run(tt.name, func(t *testing.T) {
				_, err := VerifyAllowed(bytes.NewReader(allowedMessage), tt.mutate(*sig), opts)
				assert.ErrorIs(t, err, ErrInvalidSignature)
				assert.ErrorIs(t, err, tt.err)
			})
		}
	})
}
