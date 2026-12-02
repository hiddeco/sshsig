package sshsig_test

import (
	"bytes"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/hiddeco/sshsig"
	"github.com/hiddeco/sshsig/allowedsigners"
	"github.com/hiddeco/sshsig/krl"
)

// verifyGitSignature verifies sig over message as "git verify-commit"
// does for a commit signed with SSH, with gpg.ssh.allowedSignersFile and
// gpg.ssh.revocationFile set, and Git running in the time zone local.
// opts.Time is the committer time, which Git has to the second;
// opts.Principal is ignored.
//
// Git runs "ssh-keygen -Y find-principals" for the key, and then
// "ssh-keygen -Y verify" with each non-empty line it printed as the
// principal, in order, until one succeeds. With no such line, it checks
// the signature only, with "ssh-keygen -Y check-novalidate", and reports
// a good signature with no principal matched.
//
// verifyGitSignature returns the result of sshsig.VerifyAllowed for the
// principal Git reports, or a result with no Principal and Entry for a
// good signature with no principal matched. An error means a bad
// signature. Where Git may report a good signature for a principal
// that sshsig.VerifyAllowed refuses, it fails rather than report a
// later principal.
//
// Git passes the committer time to ssh-keygen as wall-clock time in
// local, without a UTC offset, and ssh-keygen reads it with one offset of
// its own: OpenSSH 10.5 and earlier take the zone's standard one, 10.6
// the one in force. Which offset that is differs between versions,
// platforms and zones, so it may be any offset local has, and it may lie
// either side of the commit's, by other than an hour: some zones mark
// their winter time as daylight saving, and some shift by 30 minutes. So
// the flow is run at the commit time and at that wall-clock time read with
// every offset local has around that year, and a result is reported only
// when all agree. Otherwise verifyGitSignature fails with an error
// wrapping allowedsigners.ErrValidityAmbiguous.
func verifyGitSignature(message []byte, sig *sshsig.Signature, opts sshsig.VerifyOptions, local *time.Location) (*sshsig.VerifyResult, error) {
	if opts.Time.IsZero() {
		opts.Time = time.Now()
	}
	// Git passes whole seconds; so do the readings of gitTimes.
	opts.Time = opts.Time.Truncate(time.Second)
	res, err := gitFlow(message, sig, opts)
	for _, t := range gitTimes(opts.Time, local) {
		o := opts
		o.Time = t
		r, e := gitFlow(message, sig, o)
		if (e == nil) != (err == nil) || e == nil && r.Principal != res.Principal {
			const msg = "the commit time read at another UTC offset gives another result"
			if err != nil {
				return nil, fmt.Errorf("%w: %s: %w", allowedsigners.ErrValidityAmbiguous, msg, err)
			}
			return nil, fmt.Errorf("%w: %s", allowedsigners.ErrValidityAmbiguous, msg)
		}
	}
	return res, err
}

// gitTimes returns the instants other than t, a whole second, at which
// ssh-keygen may read the time Git passes for t: the wall-clock time of
// t in local, at each UTC offset local has from a month before t's year
// to a month after it.
func gitTimes(t time.Time, local *time.Location) []time.Time {
	wall := t.In(local)
	year := wall.Year()
	seen := map[int]bool{}
	var times []time.Time
	// Sample every half hour, as package allowedsigners does: every
	// offset period lasts far longer.
	end := time.Date(year+1, time.February, 1, 0, 0, 0, 0, time.UTC)
	for u := time.Date(year-1, time.December, 1, 0, 0, 0, 0, time.UTC); !u.After(end); u = u.Add(30 * time.Minute) {
		_, off := u.In(local).Zone()
		if seen[off] {
			continue
		}
		seen[off] = true
		at := time.Date(year, wall.Month(), wall.Day(),
			wall.Hour(), wall.Minute(), wall.Second(), 0, time.FixedZone("", off))
		if !at.Equal(t) {
			times = append(times, at)
		}
	}
	return times
}

// gitFlow runs the ssh-keygen calls of Git with the time opts.Time.
func gitFlow(message []byte, sig *sshsig.Signature, opts sshsig.VerifyOptions) (*sshsig.VerifyResult, error) {
	principals, err := opts.AllowedSigners.FindPrincipals(sig.PublicKey, opts.Time)
	if err != nil && !errors.Is(err, allowedsigners.ErrPrincipalNotFound) {
		// The lines ssh-keygen prints cannot be determined
		// (allowedsigners.ErrValidityAmbiguous), or the certificate is
		// refused: fail closed.
		return nil, err
	}

	var last error
	for _, p := range principals {
		if p == "" {
			continue
		}
		o := opts
		o.Principal = p
		res, err := sshsig.VerifyAllowed(bytes.NewReader(message), sig, o)
		if err == nil {
			return res, nil
		}
		if errors.Is(err, allowedsigners.ErrStricter) {
			// ssh-keygen may accept p, so Git may report a good
			// signature for p: stop rather than name a later principal.
			return nil, err
		}
		last = err
	}
	if last != nil {
		return nil, last
	}

	// No principal: check the signature. Unlike Git, also refuse a
	// revoked key.
	if err := sshsig.Verify(bytes.NewReader(message), sig, sig.PublicKey, sig.HashAlgorithm, opts.Namespace); err != nil {
		return nil, err
	}
	if opts.IsRevoked != nil && opts.IsRevoked(sig.PublicKey) {
		return nil, sshsig.ErrRevoked
	}
	return &sshsig.VerifyResult{}, nil
}

// This example verifies an SSH-signed commit using an allowed signers
// file and a revocation file, as in “git verify-commit”.
func ExampleVerifyAllowed_git() {
	dir := filepath.Join("testdata", "verify-allowed")
	read := func(name string) []byte {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			panic(err)
		}
		return b
	}

	// Parse the allowed signers file. A refused line is reported in err,
	// and the other lines can still be used, as ssh-keygen does.
	allowed, err := allowedsigners.ParseAll(bytes.NewReader(read("allowed_signers")), nil)
	var refused *allowedsigners.ParseError
	switch {
	case errors.As(err, &refused):
		log.Printf("allowed_signers: refused lines: %v", err)
	case err != nil:
		panic(err)
	}
	// Parse the revocation file, a KRL or a list of keys.
	revoked, err := krl.Parse(read("revoked_keys"))
	if err != nil {
		panic(err)
	}

	// The signed payload is the commit object without its signature
	// header. Git checks validity periods at the committer time.
	commit := read("commit")
	committed := time.Unix(1717248600, 0)

	for _, name := range []string{"alice.sig", "mallory.sig", "stranger.sig"} {
		sig, err := sshsig.Unarmor(read(name))
		if err != nil {
			panic(err)
		}
		res, err := verifyGitSignature(commit, sig, sshsig.VerifyOptions{
			AllowedSigners: allowed,
			IsRevoked:      revoked.IsRevoked,
			Namespace:      "git",
			Time:           committed,
		}, time.Local)
		switch {
		case err != nil:
			fmt.Printf("%s: bad signature: %v\n", name, err)
		case res.Principal == "":
			// The signature is valid, but no principal in the allowed
			// signers file matches its key.
			fmt.Printf("%s: good signature with %s, no principal matched\n",
				name, ssh.FingerprintSHA256(sig.PublicKey))
		default:
			fmt.Printf("%s: good signature for %s\n", name, res.Principal)
		}
	}
	// Output:
	// alice.sig: good signature for alice@example.com
	// mallory.sig: bad signature: key is revoked
	// stranger.sig: good signature with SHA256:FYBcAsq04iPG7Ce3vUzxROqGd3hRskFj4DDuq2S+AfY, no principal matched
}
