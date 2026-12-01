// Package allowedsigners parses OpenSSH allowed_signers files, the format
// read by “ssh-keygen -Y verify” and described under ALLOWED SIGNERS in
// [ssh-keygen(1)].
//
// Each line holds a comma-separated list of principal patterns, optional
// options (cert-authority, namespaces, valid-after and valid-before), a
// public key and an optional comment. [ParseAll] reads a whole file and
// [Parse] one entry at a time; both refuse a bad line on its own, so the
// rest of a file stays usable.
//
// The package accepts and refuses the same input as the ssh-keygen
// commands it mirrors, except in a few edge cases, where it refuses what
// ssh-keygen accepts. The tests run both side by side against OpenSSH 10.3
// and later. These doc comments state the edge cases:
//   - [Parse] refuses a few lines ssh-keygen accepts, whose key no
//     signature can be verified with.
//   - A bound written without “Z” is read with every UTC offset
//     ssh-keygen could apply; see [ParseOptions.Location].
//
// The parsers may be called concurrently.
//
// Like ssh-keygen, the parsers limit neither line length nor file size:
// bound untrusted input before parsing it, for example with
// [io.LimitReader].
//
// [ssh-keygen(1)]: https://man.openbsd.org/ssh-keygen.1#ALLOWED_SIGNERS
package allowedsigners
