package sshsig_test

import "github.com/hiddeco/sshsig"

// The tests of package sshsig check the Git verification flow of
// ExampleVerifyAllowed_git, against ssh-keygen too. It is set here rather
// than in the example's file, so that the file shows as a whole in the
// documentation.
func init() {
	sshsig.VerifyGitSignature = verifyGitSignature
}
