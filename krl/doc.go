// Package krl parses OpenSSH key revocation lists and reports whether a
// public key or certificate is revoked.
//
// [Parse] accepts the same two formats as “ssh-keygen -Y verify -r”.
// It uses [ParseBinary] for a binary KRL in the [OpenSSH KRL format]
// and [ParseKeyList] for a plain list of public keys.
// Both parsers reject the entire input on error.
//
// The package applies stricter rules than ssh-keygen in four cases.
//
//   - Binary KRL signature sections are unsupported.
//   - A certificate cannot serve as a CA key in a binary KRL.
//   - RSA exponents that [golang.org/x/crypto/ssh] cannot parse are rejected.
//   - Certificates listed in plain key lists must carry the user-presence
//     flag when signed by a security-key CA.
//
// [OpenSSH KRL format]: https://github.com/openssh/openssh-portable/blob/V_10_3_P1/PROTOCOL.krl
package krl
