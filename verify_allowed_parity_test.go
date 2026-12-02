package sshsig

import (
	"encoding/pem"
	"runtime"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/hiddeco/sshsig/internal/sshkeygen"
)

// The outcome classes of a verification.
const (
	// classGood is a good signature by the principal following it.
	classGood = "good as "
	// classUnknown is a good signature with no principal matched, which
	// only the Git flow reports.
	classUnknown = "good, unknown signer"
	// classBad is a bad signature.
	classBad = "bad"
)

// goClass is the outcome class of a VerifyAllowed or Git flow result.
func goClass(res *VerifyResult, err error) string {
	switch {
	case err != nil:
		return classBad
	case res.Principal == "":
		return classUnknown
	default:
		return classGood + res.Principal
	}
}

// keygen runs ssh-keygen for the case c.
type keygen struct {
	r       *sshkeygen.Runner
	c       *verifyAllowedCase
	allowed string
	sig     string
	// at is the -O verify-time option for VerifyAllowed: the instant, in
	// UTC with "Z", as VerifyOptions.Time.
	at string
	// gitAt is the -O verify-time option for the Git flow: the time in
	// the local zone without "Z", as Git passes the committer time.
	gitAt   string
	revoked []string
}

func newKeygen(t *testing.T, w *allowedWorld, c *verifyAllowedCase) *keygen {
	t.Helper()
	r := sshkeygen.New(t)
	if c.zone != "" {
		r.TZ = c.zone
	}
	k := &keygen{
		r:       r,
		c:       c,
		allowed: r.WriteFile("allowed_signers", []byte(w.expand(c.lines)+"\n")),
		sig:     r.WriteFile("sig", pem.EncodeToMemory(&pem.Block{Type: PEMType, Bytes: w.sigs[c.sigName()]})),
		at:      "-Overify-time=" + c.time().UTC().Format("20060102150405Z"),
		gitAt:   "-Overify-time=" + c.time().In(c.location(t)).Format("20060102150405"),
	}
	if c.revoked != "" {
		k.revoked = []string{"-r", r.WriteFile("revoked", []byte(w.expand(c.revoked)+"\n"))}
	}
	return k
}

// verify reports whether "ssh-keygen -Y verify -I principal" accepts the
// signature, with the -O verify-time option at.
func (k *keygen) verify(principal, at string) bool {
	args := append([]string{
		"-Y", "verify", "-n", "git", "-f", k.allowed, "-I", principal, "-s", k.sig, at,
	}, k.revoked...)
	_, _, code := k.r.Run(k.c.msg(), args...)
	return code == 0
}

// git returns the outcome class of the sequence of ssh-keygen calls Git
// makes to verify a commit signed with SSH.
func (k *keygen) git() string {
	stdout, _, code := k.r.Run(nil, "-Y", "find-principals", "-f", k.allowed, "-s", k.sig, k.gitAt)
	if code == 0 {
		tried := false
		for _, p := range strings.Split(stdout, "\n") {
			if p == "" {
				continue
			}
			if k.verify(p, k.gitAt) {
				return classGood + p
			}
			tried = true
		}
		if tried {
			return classBad
		}
	}
	if _, _, code := k.r.Run(k.c.msg(), "-Y", "check-novalidate", "-n", "git", "-s", k.sig, k.gitAt); code == 0 {
		return classUnknown
	}
	return classBad
}

// checkParity compares the outcome class got of c with want, that of
// ssh-keygen or Git. A stricter case is one where got is bad and want
// is not, or, if it varies, may not be.
func checkParity(t *testing.T, c *verifyAllowedCase, got, want string) {
	t.Helper()
	t.Logf("sshsig: %s; ssh-keygen: %s", got, want)
	if c.stricter != "" {
		assert.Equal(t, classBad, got, "stricter (%s): sshsig refuses", c.stricter)
		if !c.varies {
			assert.NotEqual(t, classBad, want, "stricter (%s): ssh-keygen accepts", c.stricter)
		}
		return
	}
	require.Equal(t, want, got)
}

// skipZone skips a case with a time zone on Windows.
func skipZone(t *testing.T, c *verifyAllowedCase) {
	t.Helper()
	if c.zone != "" && runtime.GOOS == "windows" {
		t.Skip("time zone cases do not run on Windows")
	}
}

// TestParity_VerifyAllowed checks every TestVerifyAllowed case against
// "ssh-keygen -Y verify -I principal", comparing the outcome classes:
// good for the principal, or bad.
func TestParity_VerifyAllowed(t *testing.T) {
	sshkeygen.New(t) // skip, or fail, before building anything
	w := newAllowedWorld(t)
	for _, c := range verifyAllowedCases() {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			skipZone(t, &c)
			res, err := c.run(t, w)
			want := classBad
			if k := newKeygen(t, w, &c); k.verify(c.principal, k.at) {
				want = classGood + c.principal
			}
			checkParity(t, &c, goClass(res, err), want)
		})
	}
}

// TestParity_VerifyAllowedGit checks every TestVerifyAllowed_Git case of
// the Git flow of ExampleVerifyAllowed_git against the sequence of
// ssh-keygen calls Git makes, comparing the outcome classes: good for a
// principal, good with no principal matched, or bad.
func TestParity_VerifyAllowedGit(t *testing.T) {
	sshkeygen.New(t) // skip, or fail, before building anything
	w := newAllowedWorld(t)
	for _, c := range gitCases() {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			skipZone(t, &c)
			res, err := c.runGit(t, w)
			checkParity(t, &c, goClass(res, err), newKeygen(t, w, &c).git())
		})
	}
}
