// Package sshsig provides an API to sign and verify messages using SSH keys.
// It is an implementation of the SSH signature format described in
// [PROTOCOL.sshsig].
//
// [Verify] checks a signature against a message, a public key, and a
// namespace. [VerifyAllowed] also checks that the signing key is authorized
// for a principal and can check whether the key has been revoked.
//
// The [github.com/hiddeco/sshsig/allowedsigners] package reads OpenSSH
// allowed_signers files. The [github.com/hiddeco/sshsig/krl] package reads
// binary OpenSSH key revocation lists and plain lists of revoked keys.
//
// # Differences from ssh-keygen
//
// [Verify] and [VerifyAllowed] follow the signature checks of
// “ssh-keygen -Y check-novalidate” and “ssh-keygen -Y verify”,
// respectively, with the following differences. They are checked
// against ssh-keygen from OpenSSH 10.3 on, built with OpenSSL and with
// LibreSSL.
//
//   - [golang.org/x/crypto/ssh] rejects RSA public exponents below 3, even,
//     or over 24 bits, certificates with unsorted or duplicate critical
//     options or extensions, and security-key signatures without the
//     user-presence flag. The signature restriction also applies to
//     security-key CAs. Whether ssh-keygen accepts a signature by an RSA
//     key with exponent 1, which anyone can forge, depends on the
//     cryptographic library it is built with.
//   - The allowed signers parser rejects entries with such RSA keys too. A
//     rejected entry leaves the other entries usable. The revocation file
//     parsers skip such keys, which
//     [github.com/hiddeco/sshsig/krl.KRL.IsRevoked] reports as revoked, but
//     reject a file listing a certificate of or from such a key.
//   - Hybrid ML-DSA and Ed25519 keys ("ssh-mldsa44-ed25519"), which
//     ssh-keygen accepts from OpenSSH 10.6, are not supported.
//     [ParseSignature] rejects a signature by such a key, the allowed
//     signers parser rejects an entry for one, and
//     [github.com/hiddeco/sshsig/krl.ParseKeyList] rejects a list that
//     holds one.
//   - [Sign], [ParseSignature] and [Verify] reject namespaces containing a
//     NUL byte, including a single trailing NUL byte, which ssh-keygen
//     ignores.
//   - The allowed signers parser rejects a "valid-after" or "valid-before"
//     time at or before the Unix epoch, as ssh-keygen does, but
//     ssh-keygen 10.6p2 on Linux accepts a "valid-before" in year 1 and
//     verifies against the entry.
//   - Allowed signers lookups reject a match when its validity depends on
//     the UTC offset used to interpret a bound. ssh-keygen's offset for a
//     bound without "Z" depends on its version and platform: OpenSSH 10.6
//     uses the offset in force, earlier releases the zone's standard one.
//     Use timestamps ending in "Z" or set
//     [allowedsigners.ParseOptions.Location] to [time.UTC].
//   - Authorization rejects empty principals, principals beginning with
//     "!", and principals containing ",". It also rejects unrecognized
//     certificate critical options. Certificate lookups check CA signatures
//     over the canonical encoding. [Verify] can use the encoding preserved
//     in the signature.
//   - [github.com/hiddeco/sshsig/krl.ParseBinary] rejects KRLs with a
//     signature section or a certificate section that lists a certificate
//     as the CA key.
//
// [PROTOCOL.sshsig]: https://github.com/openssh/openssh-portable/blob/V_9_2_P1/PROTOCOL.sshsig
package sshsig
