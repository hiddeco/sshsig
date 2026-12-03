# sshsig

[![Go Reference](https://pkg.go.dev/badge/github.com/hiddeco/sshsig.svg)][godoc]

This Go library implements the [`SSHSIG` wire protocol][sshsig-protocol], and
can be used to sign and verify messages using SSH keys.

Compared to other implementations, this library does all the following:

- Accepts an `io.Reader` as input for signing and verifying messages.
- Performs simple public key fingerprint and namespace mismatch checks in
  `Verify`. Malicious input will still fail signature verification, but this
  provides more useful error messages.
- Properly uses `rsa-sha2-256` or `rsa-sha2-512` (matching the hash algorithm,
  like OpenSSH) as signature algorithm when signing with an RSA private key, as
  [described in the protocol][sshsig-rsa-req].
- Does not accept a `Sign` operation without a `namespace` as [specified in the
  protocol][sshsig-namespace-req].
- Allows `Verify` operations to be performed with an empty `namespace`, for
  compatibility with loose implementations. An empty `namespace` only matches
  signatures created with an empty `namespace`; it does not skip the namespace
  check.
- Rejects the key types and sizes `ssh-keygen` rejects: DSA and ML-DSA keys,
  and RSA keys under 1024 bits. Hybrid ML-DSA-44 and Ed25519 keys
  (`ssh-mldsa44-ed25519`), their certificates and certificates from such keys,
  which `ssh-keygen` accepts from OpenSSH 10.6, are supported from Go 1.27,
  except with the FIPS 140-3 Go Cryptographic Module v1.0.0, and refused
  otherwise. As `golang.org/x/crypto/ssh` does not parse these keys, verify
  against an allowed signers entry, or compare the fingerprint of the
  signature's key with a key you trust. A certificate of a hybrid key is not
  an `*ssh.Certificate`: code that looks into certificates, such as a custom
  revocation check, must read them with `CertificateOf`, or it treats such a
  certificate as a plain key and misses revocations by serial or key ID.
- Checks the certificate authority's signature of a certificate that made a
  signature, as `ssh-keygen -Y check-novalidate` does.
- Provides `Armor` and `Unarmor` functions to encode/decode the signature
  to/from an (armored) PEM format.

For more information about the use of this library, see the [Go Reference][godoc].

## Allowed signers and revocation

This library can also verify SSH signatures against the allowed signers and
revocation files used by OpenSSH and Git.

- Provides an [`allowedsigners`][godoc-allowedsigners] package to read
  [`allowed_signers` files][ssh-keygen-allowed-signers] and check whether a key
  may sign as a principal in a given namespace and at a given time.
- Provides a [`krl`][godoc-krl] package to read binary OpenSSH key revocation
  lists and plain lists of revoked keys.
- Provides a `VerifyAllowed` function to verify a signature and check whether
  its signing key is authorized for the expected principal and namespace,
  with optional revocation checking.

See the Go Reference for an [example of verifying an SSH-signed Git
commit][godoc-example-git] and for [differences from
`ssh-keygen`][godoc-differences].

## Acknowledgements

There are several other implementations of the `SSHSIG` protocol in Go, from
which this library has borrowed ideas:

- [go-sshsig][go-sshsig] by Paul Tagliamonte
- [Sigstore Rekor][rekor-ssh] from the Sigstore project

[sshsig-protocol]: https://github.com/openssh/openssh-portable/blob/V_9_2_P1/PROTOCOL.sshsig
[sshsig-rsa-req]: https://github.com/openssh/openssh-portable/blob/V_9_2_P1/PROTOCOL.sshsig#L69-L72
[sshsig-namespace-req]: https://github.com/openssh/openssh-portable/blob/V_9_2_P1/PROTOCOL.sshsig#L57
[go-sshsig]: https://github.com/paultag/go-sshsig/tree/a684343203bd83859fbe5783fc976948b4413010
[rekor-ssh]: https://github.com/sigstore/rekor/tree/v1.0.1/pkg/pki/ssh
[godoc]: https://pkg.go.dev/github.com/hiddeco/sshsig
[godoc-allowedsigners]: https://pkg.go.dev/github.com/hiddeco/sshsig/allowedsigners
[godoc-krl]: https://pkg.go.dev/github.com/hiddeco/sshsig/krl
[ssh-keygen-allowed-signers]: https://man.openbsd.org/ssh-keygen.1#ALLOWED_SIGNERS
[godoc-differences]: https://pkg.go.dev/github.com/hiddeco/sshsig#hdr-Differences_from_ssh_keygen
[godoc-example-git]: https://pkg.go.dev/github.com/hiddeco/sshsig#example-VerifyAllowed-Git
