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
// [List.Authorize] reports whether a key may sign as a principal in a
// namespace, as “ssh-keygen -Y verify -I principal” does, and
// [List.FindPrincipals] and [List.MatchPrincipals] reproduce
// “-Y find-principals” and “-Y match-principals”.
//
// See [github.com/hiddeco/sshsig] for differences from ssh-keygen.
//
// // The methods of [List] do not modify it or its entries, so a List may
// be used from several goroutines at once as long as none of them
// modifies it. The parsers may be called concurrently.
//
// Like ssh-keygen, the parsers limit neither line length nor file size:
// bound untrusted input before parsing it, for example with
// [io.LimitReader].
//
// [ssh-keygen(1)]: https://man.openbsd.org/ssh-keygen.1#ALLOWED_SIGNERS
package allowedsigners
