package allowedsigners

import (
	"bytes"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"

	"github.com/hiddeco/sshsig/internal/sshkeygen"
)

const (
	// parityVerifyAt is the -Overify-time of every case that sets none.
	parityVerifyAt = "20260601"
	// genericFailure is what a failed -Y verify prints on stdout.
	genericFailure = "Could not verify signature."
)

var parityMessage = []byte("hi\n")

// parityWorld holds the keys and signatures every parity case uses.
//
// A test builds one world and shares it, read-only, between its parallel
// subtests. Each subtest works on its own copy from forCase, whose t and
// Runner belong to that subtest.
type parityWorld struct {
	t testing.TB
	r *sshkeygen.Runner
	// signer is the key plain lines list. It is also the CA of cert, a
	// certificate of another key for principal a@x, so cert-authority
	// lines list it too.
	signer, other ssh.PublicKey
	// sigs holds signature paths by sigKey.
	sigs map[sigKey]string
}

// sigKey names a signature: by signer, or by cert when cert is set, in
// namespace.
type sigKey struct {
	cert      bool
	namespace string
}

// paritySignatures are the signatures a world makes.
var paritySignatures = []sigKey{
	{false, "file"}, {false, "git"}, {false, `fi"le`}, {false, "fi le\tx"},
	{true, "file"},
}

func newParityWorld(t *testing.T) *parityWorld {
	t.Helper()
	r := sshkeygen.New(t)
	signerPriv, signer := r.GenerateKey("signer", "ed25519")
	memberPriv, _ := r.GenerateKey("member", "ed25519")
	_, other := r.GenerateKey("other", "ed25519")
	certPath, _ := r.SignCert(signerPriv, memberPriv+".pub", "member", []string{"a@x"}, 1, "20200101:20991231")
	w := &parityWorld{t: t, r: r, signer: signer, other: other, sigs: map[sigKey]string{}}
	for _, s := range paritySignatures {
		key := signerPriv
		if s.cert {
			key = certPath
		}
		w.sigs[s] = r.Sign(key, s.namespace, parityMessage)
	}
	return w
}

// forCase returns a copy of w for the subtest t, with a Runner of its own
// working in a fresh directory.
func (w *parityWorld) forCase(t *testing.T) *parityWorld {
	t.Helper()
	c := *w
	c.t, c.r = t, sshkeygen.New(t)
	return &c
}

// checkNoValidate is the positive control: ssh-keygen accepts the
// signature without an allowed signers file.
func (w *parityWorld) checkNoValidate(s sigKey) {
	w.t.Helper()
	_, stderr, code := w.r.Run(parityMessage, "-Y", "check-novalidate", "-n", s.namespace, "-s", w.sigs[s])
	require.Equal(w.t, 0, code, "check-novalidate %+v: %s", s, stderr)
}

// findPrincipals runs ssh-keygen -Y find-principals on the allowed
// signers file at path. It reports every line it refuses on stderr as
// "<path>:<line>: <reason>".
func (w *parityWorld) findPrincipals(path string, s sigKey, at string) (stdout, stderr string, code int) {
	w.t.Helper()
	return w.r.Run(nil, "-Y", "find-principals", "-f", path, "-s", w.sigs[s], "-Overify-time="+at)
}

// verify runs ssh-keygen -Y verify and returns stdout and stderr together.
func (w *parityWorld) verify(path, principal string, s sigKey, at string) (out string, code int) {
	w.t.Helper()
	stdout, stderr, code := w.r.Run(parityMessage, "-Y", "verify", "-f", path, "-I", principal,
		"-n", s.namespace, "-s", w.sigs[s], "-Overify-time="+at)
	return stdout + stderr, code
}

// parseParity says how ssh-keygen checks a parseCases line: whether the
// line is refused is the same for Go and ssh-keygen, and an accepted line
// verifies the case's signature.
type parseParity struct {
	// stricter, if not empty, describes the difference where Parse
	// refuses a line ssh-keygen accepts.
	stricter string
	// principal is the -I of -Y verify; empty means "a@x".
	principal string
	// sig is the signature checked; its zero value is signer's in "file".
	sig sigKey
	// at is the -Overify-time; empty means parityVerifyAt.
	at string
	// reason is, for a refused line, the text ssh-keygen gives after
	// "<path>:1: ". For an accepted line it is a -Y verify output
	// substring when the signature is rejected for another reason than
	// the line; empty means it verifies.
	reason string
	// unmatched marks an accepted line that no signature of the world
	// matches: only that ssh-keygen keeps the line is checked.
	unmatched bool
	// noVerify skips -Y verify, which cannot name the principal; -Y
	// find-principals must still match the line.
	noVerify bool
}

// parseParities holds a parseParity for every parseCases case, by name.
var parseParities = map[string]parseParity{
	"principals and comment":               {},
	"cert-authority and namespaces":        {sig: sigKey{true, "file"}},
	"namespace blank kept":                 {sig: sigKey{false, "git"}},
	"namespace empty element skipped":      {},
	"namespace escaped quote":              {sig: sigKey{false, `fi"le`}},
	"namespace with blank inside quotes":   {sig: sigKey{false, "fi le\tx"}},
	"validity":                             {at: "20240601"},
	"option names are case-insensitive":    {sig: sigKey{true, "file"}},
	"leading comma skipped":                {},
	"empty option element skipped":         {sig: sigKey{true, "file"}},
	"empty namespaces":                     {reason: `not permitted for use in signature namespace "file"`},
	"comma namespaces":                     {reason: `not permitted for use in signature namespace "file"`},
	"repeated cert-authority":              {sig: sigKey{true, "file"}},
	"principals as written":                {principal: "bob"},
	"hash in principal":                    {principal: "ali#ce"},
	"quoted principal":                     {principal: "al ice"},
	"quote inside principal":               {principal: "ob"},
	"quoted principal keeps backslash":     {principal: `al\ice`},
	"options right after quoted principal": {principal: "alice"},
	"empty quoted principal":               {noVerify: true},
	"trailing comment":                     {},
	"comment with tabs and CRs":            {},
	"NUL ends the line":                    {},
	"CR separates principal":               {},
	"CR in base64 skipped":                 {},
	"certificate key":                      {unmatched: true},
	// Patterns of 1023 bytes or more are kept as written; -Y verify then
	// matches no principal, or no namespace, on the line, while
	// find-principals selects it.
	"long principal pattern":                       {reason: genericFailure},
	"long negated principal pattern":               {reason: genericFailure},
	"long namespace pattern":                       {reason: `not permitted for use in signature namespace "file"`},
	"unquoted valid-after":                         {reason: "bad options: missing start quote"},
	"unquoted namespaces":                          {reason: "bad options: missing start quote"},
	"namespaces without value":                     {reason: "bad options: missing start quote"},
	"duplicate namespaces":                         {reason: `bad options: multiple "namespaces" clauses`},
	"duplicate namespaces, other case":             {reason: `bad options: multiple "namespaces" clauses`},
	"duplicate valid-after":                        {reason: `bad options: multiple "valid-after" clauses`},
	"unterminated option quote":                    {reason: "invalid options"},
	"escaped closing quote":                        {reason: "invalid options"},
	"trailing comma":                               {reason: "bad options: unexpected end-of-options"},
	"only commas":                                  {reason: "bad options: unexpected end-of-options"},
	"hash in options":                              {reason: "bad options: unknown key option"},
	"hash as options":                              {reason: "bad options: unknown key option"},
	"hash before key":                              {reason: "invalid key"},
	"no blank before hash":                         {reason: "invalid key"},
	"text after value":                             {reason: "bad options: unknown key option"},
	"quoted option":                                {reason: "bad options: unknown key option"},
	"cert-authority with value":                    {reason: "bad options: unknown key option"},
	"namespaces without equals":                    {reason: "bad options: unknown key option"},
	"CR after options":                             {reason: "invalid key"},
	"valid-before at epoch":                        {reason: `bad options: invalid "valid-before" time`},
	"valid-before year 1":                          {reason: `bad options: invalid "valid-before" time`},
	"bad time":                                     {reason: `bad options: invalid "valid-after" time`},
	"empty time":                                   {reason: `bad options: invalid "valid-before" time`},
	"valid-before equals valid-after":              {reason: `bad options: "valid-before" time is before "valid-after"`},
	"valid-before before valid-after":              {reason: `bad options: "valid-before" time is before "valid-after"`},
	"unknown option":                               {reason: "bad options: unknown key option"},
	"no-touch-required":                            {reason: "bad options: unknown key option"},
	"blank splits principals":                      {reason: "bad options: unknown key option"},
	"key type mismatch":                            {reason: "invalid key"},
	"certificate blob as plain type":               {reason: "invalid key"},
	"missing key":                                  {reason: "missing key"},
	"missing key after options":                    {reason: "missing key"},
	"bad base64":                                   {reason: "invalid key"},
	"truncated blob":                               {reason: "invalid key"},
	"unknown key type":                             {reason: "invalid key"},
	"NUL in principal":                             {reason: "invalid line"},
	"unterminated principal quote":                 {reason: "invalid line"},
	"quote opened mid principal":                   {reason: "invalid line"},
	"DSA key":                                      {reason: "invalid key"},
	"RSA 1023-bit key":                             {reason: "invalid key"},
	"RSA key with negative modulus":                {reason: "invalid key"},
	"cert-authority RSA key with negative modulus": {reason: "invalid key"},
	"certificate with bad CA signature":            {reason: "invalid key"},
	"certificate type 3":                           {reason: "invalid key"},
	"certificate of RSA 512-bit key":               {reason: "invalid key"},
}

// TestParity_Parse checks that ssh-keygen refuses a line, with the
// documented reason, exactly when Parse does, and that it verifies a
// signature against each line Parse accepts.
func TestParity_Parse(t *testing.T) {
	world := newParityWorld(t)
	cases := parseCases(t, world.signer)
	names := map[string]bool{}
	for _, c := range cases {
		names[c.name] = true
	}
	for name := range parseParities {
		assert.True(t, names[name], "parseParities has %q, which is not a parseCases case", name)
	}

	for _, c := range cases {
		p, ok := parseParities[c.name]
		if !assert.True(t, ok, "parseCases case %q has no parseParities entry", c.name) {
			continue
		}
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			w := world.forCase(t)
			sig, at, principal := p.sig, p.at, p.principal
			if sig.namespace == "" {
				sig.namespace = "file"
			}
			if at == "" {
				at = parityVerifyAt
			}
			if principal == "" {
				principal = "a@x"
			}
			w.checkNoValidate(sig)

			// ssh-keygen runs under TZ=UTC.
			opts := c.opts
			if opts == nil {
				opts = &ParseOptions{Location: time.UTC}
			}
			_, _, perr := Parse([]byte(c.in+"\n"), opts)
			path := w.r.WriteFile("allowed_signers", []byte(c.in+"\n"))
			_, stderr, fpCode := w.findPrincipals(path, sig, at)
			refused := strings.Contains(stderr, path+":1: ")
			out, code := w.verify(path, principal, sig, at)

			switch {
			case p.stricter != "":
				require.Error(t, perr, "a stricter case is one Go refuses")
				assert.False(t, refused, "ssh-keygen refuses the line: %s", stderr)
				assert.Equal(t, 0, code, "ssh-keygen rejects the signature: %s", out)
			case perr != nil:
				require.NotEmpty(t, p.reason, "Go refuses the line: %v", perr)
				assert.Contains(t, stderr, path+":1: "+p.reason, "Go: %v", perr)
				assert.NotEqual(t, 0, code, "ssh-keygen verifies against a line Go refuses (%v): %s", perr, out)
				assert.Contains(t, out, genericFailure)
			default:
				assert.False(t, refused, "ssh-keygen refuses a line Go accepts: %s", stderr)
				if p.unmatched {
					return
				}
				assert.Equal(t, 0, fpCode, "find-principals: %s", stderr)
				if p.noVerify {
					return
				}
				if p.reason == "" {
					assert.Equal(t, 0, code, "ssh-keygen rejects the signature: %s", out)
					assert.Contains(t, out, "Good ")
				} else {
					assert.NotEqual(t, 0, code, "ssh-keygen verifies: %s", out)
					assert.Contains(t, out, p.reason)
				}
			}
		})
	}
}

// fileParity is a whole allowed signers file for TestParity_ParseFile.
type fileParity struct {
	name string
	// stricter, if not empty, describes the difference where ParseAll
	// refuses a line ssh-keygen accepts.
	stricter string
	content  func(w *parityWorld) string
	// good is whether ssh-keygen -Y verify accepts signer's signature
	// for a@x in "file"; Go must find an entry for signer then too,
	// except in a stricter case.
	good bool
}

// fileParities are the files of TestParity_ParseFile. ssh-keygen reports
// each refused line by number; Go must refuse the same lines.
func fileParities() []fileParity {
	signer := func(w *parityWorld) string { return authorizedKey(w.signer) }
	other := func(w *parityWorld) string { return authorizedKey(w.other) }
	cases := []fileParity{
		// Only the bad lines are refused. With other's key no
		// line matches, so ssh-keygen reads, and reports, every line.
		{name: "refuses only bad lines",
			content: func(w *parityWorld) string { return parseAllInput(other(w)) }},
		// ssh-keygen stops at the first line matching the key.
		{name: "bad lines before a good one", good: true,
			content: func(w *parityWorld) string {
				return "a@x bogus " + signer(w) + "\nb@x\n# c\na@x " + signer(w) + "\n"
			}},
		// Every TestParse line in one file, for other's key.
		{name: "every TestParse line",
			content: func(w *parityWorld) string {
				var b strings.Builder
				for _, c := range parseCases(w.t, w.other) {
					b.WriteString(c.in + "\n")
				}
				return b.String()
			}},
		// ssh-keygen reads a line of any length. Here only line 1
		// names a@x, so it must be read whole.
		{name: "line with a 2 MiB comment", good: true,
			content: func(w *parityWorld) string {
				return "a@x " + signer(w) + " " + strings.Repeat("c", 2<<20) + "\r\nb@x " + signer(w) + "\n"
			}},
		// The long line does not match, and counts as one line: the bad
		// line after it is line 2.
		{name: "bad line after a 2 MiB line", good: true,
			content: func(w *parityWorld) string {
				return "b@x " + other(w) + " " + strings.Repeat("c", 2<<20) + "\r\nb@x\na@x " + signer(w) + "\n"
			}},
	}
	for name, in := range lineEndingInputs("K") {
		cases = append(cases, fileParity{name: "line endings: " + name, good: true,
			content: func(w *parityWorld) string { return strings.ReplaceAll(in, "K", signer(w)) }})
	}
	sort.Slice(cases, func(i, j int) bool { return cases[i].name < cases[j].name })
	return cases
}

// refusedLines returns the line numbers of the "<path>:<line>: <reason>"
// messages in ssh-keygen's stderr, in order and without repeats.
func refusedLines(stderr, path string) []int {
	var lines []int
	for _, l := range strings.Split(stderr, "\n") {
		rest, ok := strings.CutPrefix(l, path+":")
		if !ok {
			continue
		}
		num, _, ok := strings.Cut(rest, ": ")
		n, err := strconv.Atoi(num)
		if ok && err == nil && !slices.Contains(lines, n) {
			lines = append(lines, n)
		}
	}
	return lines
}

// TestParity_ParseFile checks that ParseAll refuses the lines ssh-keygen
// reports, by number, and that ssh-keygen verifies against a file
// exactly when ParseAll finds the signer's line in it.
func TestParity_ParseFile(t *testing.T) {
	world := newParityWorld(t)
	for _, c := range fileParities() {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			w := world.forCase(t)
			sig := sigKey{false, "file"}
			w.checkNoValidate(sig)

			content := c.content(w)
			l, err := ParseAll(strings.NewReader(content), &ParseOptions{Location: time.UTC})
			var goRefused []int
			if err != nil {
				for _, e := range err.(interface{ Unwrap() []error }).Unwrap() {
					goRefused = append(goRefused, e.(*ParseError).Line)
				}
			}
			goFound := slices.ContainsFunc(l, func(e *Entry) bool {
				return bytes.Equal(e.Key.Marshal(), w.signer.Marshal())
			})

			path := w.r.WriteFile("allowed_signers", []byte(content))
			_, stderr, _ := w.findPrincipals(path, sig, parityVerifyAt)
			sshRefused := refusedLines(stderr, path)
			out, code := w.verify(path, "a@x", sig, parityVerifyAt)

			if c.stricter != "" {
				assert.NotEmpty(t, goRefused, "a stricter case is one Go refuses")
				assert.Empty(t, sshRefused, "ssh-keygen refuses: %s", stderr)
				assert.False(t, goFound)
			} else {
				assert.Equal(t, sshRefused, goRefused, "refused lines; ssh-keygen: %s", stderr)
				assert.Equal(t, c.good, goFound, "Go finds the signer's line")
			}
			if c.good {
				assert.Equal(t, 0, code, "ssh-keygen rejects the signature: %s", out)
			} else {
				assert.NotEqual(t, 0, code, "ssh-keygen verifies: %s", out)
			}
		})
	}
}

// stricterZone is the difference of the stricter boundParities, and of
// the listCases that read a bound written without "Z".
const stricterZone = `a bound without "Z" counts only where every UTC offset accepts the time`

// boundParity checks one bound written without "Z" against ssh-keygen in
// a zone with daylight saving. An Entry that is definitely valid at a
// time must verify there, and one that is not possibly valid must not.
type boundParity struct {
	name, zone, options string
	// at is a "Z" verify time.
	at string
	// stricter is set when ssh-keygen verifies at but the Entry is not
	// definitely valid there.
	stricter string
	// platform is set when the reading ssh-keygen picks depends on the
	// platform it runs on, and at lies between the readings: only the
	// guarantees that hold for every reading are checked.
	platform bool
}

// boundParities cover daylight saving: the strict bounds of
// an Entry never admit a time ssh-keygen rejects, and the lenient ones
// admit every time it accepts.
var boundParities = []boundParity{
	// ssh-keygen reads 14:00 in Amsterdam as 13:00Z all year. The strict
	// valid-before is 12:00Z in June.
	{name: "valid-before, before both readings", zone: "Europe/Amsterdam",
		options: `valid-before="202406011400"`, at: "202406011159Z"},
	{name: "valid-before, between the readings", zone: "Europe/Amsterdam",
		options: `valid-before="202406011400"`, at: "202406011230Z", stricter: stricterZone},
	{name: "valid-before, at ssh-keygen's reading", zone: "Europe/Amsterdam",
		options: `valid-before="202406011400"`, at: "202406011300Z", stricter: stricterZone},
	{name: "valid-before, after both readings", zone: "Europe/Amsterdam",
		options: `valid-before="202406011400"`, at: "202406011301Z"},
	{name: "valid-after, before both readings", zone: "Europe/Amsterdam",
		options: `valid-after="202406011400"`, at: "202406011159Z"},
	{name: "valid-after, at ssh-keygen's reading", zone: "Europe/Amsterdam",
		options: `valid-after="202406011400"`, at: "202406011300Z"},
	// Dublin flags its winter time as daylight saving, and platforms
	// disagree on its standard offset: ssh-keygen reads 14:00 in January
	// as 14:00Z on macOS and as 13:00Z with glibc. The strict
	// valid-before is 13:00Z and the strict valid-after 14:00Z.
	{name: "Dublin valid-before, between the readings", zone: "Europe/Dublin",
		options: `valid-before="202401011400"`, at: "202401011330Z", platform: true},
	{name: "Dublin valid-after, at the later reading", zone: "Europe/Dublin",
		options: `valid-after="202401011400"`, at: "202401011400Z"},
	{name: "Dublin valid-after, between the readings", zone: "Europe/Dublin",
		options: `valid-after="202401011400"`, at: "202401011359Z", platform: true},
	{name: "valid-after, between the readings", zone: "Europe/Amsterdam",
		options: `valid-after="202406011400"`, at: "202406011230Z"},
}

func TestParity_Bounds(t *testing.T) {
	world := newParityWorld(t)
	for _, c := range boundParities {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			loc, err := time.LoadLocation(c.zone)
			if err != nil {
				t.Skipf("time zone %s not available: %v", c.zone, err)
			}
			w := world.forCase(t)
			w.r.TZ = c.zone
			sig := sigKey{false, "file"}
			w.checkNoValidate(sig)

			line := "a@x " + c.options + " " + authorizedKey(w.signer)
			e, _, err := Parse([]byte(line), &ParseOptions{Location: loc})
			require.NoError(t, err)
			at, err := time.Parse("200601021504Z", c.at)
			require.NoError(t, err)
			definitely, possibly := e.validity(at)

			path := w.r.WriteFile("allowed_signers", []byte(line+"\n"))
			out, code := w.verify(path, "a@x", sig, c.at)
			good := code == 0
			if good {
				assert.True(t, possibly, "the lenient window misses a time ssh-keygen accepts")
			} else {
				assert.Contains(t, out, genericFailure)
			}
			if c.stricter != "" {
				assert.True(t, good, "ssh-keygen rejects: %s", out)
				assert.False(t, definitely, "a stricter case is one Go does not accept for certain")
				return
			}
			if c.platform {
				// Whichever reading ssh-keygen picks, the Entry is not
				// definitely valid between them, and possibly valid
				// wherever ssh-keygen accepts (checked above).
				assert.False(t, definitely, "Go accepts between the readings")
				assert.True(t, possibly, "the lenient window misses a reading")
				t.Logf("ssh-keygen accepts: %v: %s", good, out)
				return
			}
			assert.Equal(t, good, definitely, "ssh-keygen: %s", out)
		})
	}
}

func authorizedKey(k ssh.PublicKey) string {
	return strings.TrimSuffix(string(ssh.MarshalAuthorizedKey(k)), "\n")
}
