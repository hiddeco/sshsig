// Package krl parses OpenSSH key revocation lists and reports whether a
// public key or certificate is revoked.
//
// [Parse] accepts the same two formats as “ssh-keygen -Y verify -r”.
// It uses [ParseBinary] for a binary KRL in the [OpenSSH KRL format]
// and [ParseKeyList] for a plain list of public keys.
// Both parsers reject the entire input on error.
//
// The package refuses four edge cases that ssh-keygen accepts, which
// [github.com/hiddeco/sshsig] lists with those of the other packages:
//
//   - Binary KRL signature sections are unsupported.
//   - A certificate cannot serve as a CA key in a binary KRL.
//   - A certificate in a plain key list whose key or CA key is an RSA key
//     with an exponent [golang.org/x/crypto/ssh] cannot parse (under 3,
//     even, or over 24 bits) is rejected.
//   - Certificates listed in plain key lists must carry the user-presence
//     flag when signed by a security-key CA.
//
// Such an RSA key listed on its own, or as the CA key of a binary KRL
// certificate section, is skipped instead, as ssh-keygen loads it: the
// parsers check it as any other key, but [KRL.IsRevoked] already reports
// every key and certificate it cannot parse as revoked.
//
// Where hybrid ML-DSA-44 and Ed25519 keys are not supported (see
// [github.com/hiddeco/sshsig]), [ParseKeyList] rejects a list that holds
// one or a certificate of or from one, and [ParseBinary] a KRL with a
// section for one as CA. A file that gains such an entry is then rejected
// as a whole, with every revocation in it: update every verifier before
// adding one, and treat a parse error as fatal.
//
// In FIPS 140-3 mode (see [github.com/hiddeco/sshsig]), ParseKeyList also
// rejects a list that holds a certificate whose RSA CA signed with
// "ssh-rsa" (SHA-1), which golang.org/x/crypto/ssh does not verify there,
// with an error wrapping [ErrUnsupported]. A list that loads outside the
// mode is then rejected as a whole in it.
//
// [OpenSSH KRL format]: https://github.com/openssh/openssh-portable/blob/V_10_3_P1/PROTOCOL.krl
package krl
