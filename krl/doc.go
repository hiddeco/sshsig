// Package krl parses OpenSSH key revocation lists and reports whether a
// public key or certificate is revoked.
//
// [ParseBinary] reads the binary KRL format described in PROTOCOL.krl and
// written by "ssh-keygen -k". Input that is malformed or unsupported
// anywhere fails as a whole; no partial [KRL] is returned.
//
// A parsed [KRL] is never modified, so it is safe for concurrent use by
// multiple goroutines.
package krl
