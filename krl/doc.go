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
// [OpenSSH KRL format]: https://github.com/openssh/openssh-portable/blob/V_10_3_P1/PROTOCOL.krl
package krl
