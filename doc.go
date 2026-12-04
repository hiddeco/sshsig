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
//   - Hybrid ML-DSA-44 and Ed25519 keys ("ssh-mldsa44-ed25519"), their
//     certificates ("ssh-mldsa44-ed25519-cert") and certificates from CAs
//     with such keys, which ssh-keygen accepts from OpenSSH 10.6, are
//     supported from Go 1.27, but not with the FIPS 140-3 Go Cryptographic
//     Module v1.0.0. Where they are not, [ParseSignature] and [Sign]
//     reject such a key or certificate, [Verify],
//     [github.com/hiddeco/sshsig/allowedsigners.List.Authorize] and
//     [github.com/hiddeco/sshsig/allowedsigners.List.FindPrincipals]
//     reject such a certificate a caller built, the allowed signers parser
//     rejects an entry for one, [github.com/hiddeco/sshsig/krl.ParseKeyList]
//     rejects a list that holds one,
//     [github.com/hiddeco/sshsig/krl.ParseBinary] rejects a KRL with a
//     section for one as CA, and
//     [github.com/hiddeco/sshsig/krl.KRL.IsRevoked] reports one as
//     revoked. See the section on hybrid ML-DSA keys below.
//   - In FIPS 140-3 mode ([crypto/fips140.Enabled]), for example in a
//     program built with GOFIPS140=v1.0.0, which turns the mode on by
//     default, or run with GODEBUG=fips140=on, certificates whose RSA CA
//     signed with "ssh-rsa" (SHA-1), which ssh-keygen accepts, are
//     refused: [golang.org/x/crypto/ssh] does not verify such signatures.
//     [Verify] returns an error wrapping [ErrUnsupportedSignatureFormat],
//     [github.com/hiddeco/sshsig/allowedsigners.List.Authorize] one
//     wrapping [github.com/hiddeco/sshsig/allowedsigners.ErrCertificateRejected]
//     and [github.com/hiddeco/sshsig/allowedsigners.ErrStricter],
//     [github.com/hiddeco/sshsig/allowedsigners.List.FindPrincipals] one
//     wrapping allowedsigners.ErrCertificateRejected, the allowed signers
//     parser rejects an entry for one, and
//     [github.com/hiddeco/sshsig/krl.ParseKeyList] rejects a list that
//     holds one with an error wrapping
//     [github.com/hiddeco/sshsig/krl.ErrUnsupported]. As the signature
//     cannot be checked, these errors say nothing about whether the
//     certificate is authentic.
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
// # Hybrid ML-DSA keys
//
// Hybrid ML-DSA-44 and Ed25519 keys are accepted in the encoding of
// draft-ietf-sshm-composite-sigs-01, which OpenSSH 10.6 uses. A signature
// by one verifies only if both its ML-DSA-44 and its Ed25519 signature do.
// Allowed signers entries that list such a key as a signer or trust one
// as a CA, rejected where these keys are not supported, authorize their
// principals once they are, such as after moving to Go 1.27. [Sign]
// accepts a signer of such a key, or of a certificate of or from one, such
// as an SSH agent.
//
// Certificates of hybrid keys and from hybrid CAs are accepted wherever
// other certificates are. golang.org/x/crypto/ssh cannot represent a
// certificate of a hybrid key as an [*ssh.Certificate], so
// [Signature.PublicKey] and allowed signers entries hold one in another
// type. Code that finds certificates by type assertion, such as a
// [VerifyOptions.IsRevoked] function that revokes by serial or key ID,
// takes it for a plain key and so misses its revocation: use
// [CertificateOf].
//
// golang.org/x/crypto/ssh does not parse these keys. Use [VerifyAllowed],
// or pass [Verify] the key of an allowed signers entry. Pass it the key of
// a signature only after comparing its fingerprint with that of a key you
// trust. To refuse these keys, check the type of the signature's key and,
// for a certificate, the types of the Key and SignatureKey that
// [CertificateOf] returns: a certificate from a hybrid CA has the type of
// its key, such as "ssh-ed25519-cert-v01@openssh.com".
//
// [PROTOCOL.sshsig]: https://github.com/openssh/openssh-portable/blob/V_9_2_P1/PROTOCOL.sshsig
package sshsig
