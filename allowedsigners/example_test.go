package allowedsigners_test

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/hiddeco/sshsig/allowedsigners"
)

// The keys the examples look up.
const (
	aliceKey   = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHULU0SgfyGoL27ZP4S8dKurKe0vzq9EOivvrI94sVow"
	malloryKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIIivFszENI9yErMbHbjZ35Z+TxV/vRDAL+K86gJkDxze"
)

func parseKey(line string) ssh.PublicKey {
	key, _, _, _, err := ssh.ParseAuthorizedKey([]byte(line))
	if err != nil {
		panic(err)
	}
	return key
}

// This example finds the principals a signing key may sign as, as
// “ssh-keygen -Y find-principals” does, for a verifier that does not know
// in advance who signed.
func ExampleList_FindPrincipals() {
	allowed, err := allowedsigners.ParseAll(strings.NewReader(
		"alice@example.com,release@example.com "+aliceKey+"\n"+
			"mallory@example.com "+malloryKey+"\n"), nil)
	if err != nil {
		panic(err)
	}

	// The candidates may be patterns, and are not checked against the
	// namespace or the signature: pass each to Authorize, or to
	// sshsig.VerifyAllowed, before trusting it. Entries must be valid at
	// the time given; the zero time means now.
	principals, err := allowed.FindPrincipals(parseKey(aliceKey), time.Time{})
	if err != nil {
		panic(err)
	}
	fmt.Println(principals)

	unknown := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFZUkVwBt10j7lHHQ4ElZYyUEXmTgBlS+IGqfWDmDKOE"
	_, err = allowed.FindPrincipals(parseKey(unknown), time.Time{})
	fmt.Println(errors.Is(err, allowedsigners.ErrPrincipalNotFound))
	// Output:
	// [alice@example.com release@example.com]
	// true
}

// This example checks whether a key may sign as a principal, in a
// namespace, at a time, as “ssh-keygen -Y verify -I principal” does. Use
// [github.com/hiddeco/sshsig.VerifyAllowed] to check a signature and its
// signer together.
func ExampleList_Authorize() {
	// alice may sign commits and files until the end of 2026.
	allowed, err := allowedsigners.ParseAll(strings.NewReader(
		`alice@example.com namespaces="git,file",valid-before="20270101Z" `+aliceKey+"\n"), nil)
	if err != nil {
		panic(err)
	}
	alice := parseKey(aliceKey)

	authorize := func(namespace string, t time.Time) {
		e, err := allowed.Authorize(alice, "alice@example.com", namespace, t)
		fmt.Printf("%s at %s: ", namespace, t.Format(time.DateOnly))
		switch {
		case errors.Is(err, allowedsigners.ErrOutsideValidity):
			fmt.Println("outside the validity period")
		case errors.Is(err, allowedsigners.ErrNamespaceNotAllowed):
			fmt.Println("namespace not allowed")
		case err != nil:
			fmt.Println(err)
		default:
			fmt.Printf("allowed by line %d\n", e.Line)
		}
	}
	before := time.Date(2026, time.June, 1, 0, 0, 0, 0, time.UTC)
	after := time.Date(2027, time.June, 1, 0, 0, 0, 0, time.UTC)
	authorize("git", before)
	authorize("file", before)
	authorize("file", after)
	authorize("email", before)
	// Output:
	// git at 2026-06-01: allowed by line 1
	// file at 2026-06-01: allowed by line 1
	// file at 2027-06-01: outside the validity period
	// email at 2026-06-01: namespace not allowed
}
