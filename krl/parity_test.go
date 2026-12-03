package krl

import (
	"bytes"
	"crypto/fips140"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"

	"github.com/hiddeco/sshsig/internal/composite"
	"github.com/hiddeco/sshsig/internal/sshkeygen"
)

const (
	parityNamespace = "file"
	parityVerifyAt  = "20260601"
	// genericFailure is what a failed -Y verify prints on stdout.
	genericFailure = "Could not verify signature."
)

var parityMessage = []byte("hi\n")

// parityWorld holds the keys, certificates and signatures every parity case
// verifies against. Its subjects are the four signatures below.
//
// A test builds one world and shares it, read-only, between its parallel
// subtests: the files it names are only read after newParityWorld returns.
// Each subtest works on its own copy from forCase, whose t and Runner
// belong to that subtest.
type parityWorld struct {
	t       testing.TB
	r       *sshkeygen.Runner
	caPub   string // path
	allowed string // allowed signers path
	keys    map[string]ssh.PublicKey
	sigs    map[string]string // signature paths
	ecdsa   string            // authorized_keys line of a key that signed nothing
}

// paritySubjects are the signatures every case is verified with, in
// order: a plain key, its certificate, another plain key and its
// certificate.
var paritySubjects = []string{"user", "user-cert", "other", "other-cert"}

func newParityWorld(t *testing.T) *parityWorld {
	t.Helper()
	r := sshkeygen.New(t)
	const validity = "20260101:20271231"
	w := &parityWorld{t: t, r: r, keys: map[string]ssh.PublicKey{}, sigs: map[string]string{}}

	caPriv, caPub := r.GenerateKey("ca", "ed25519")
	userPriv, userPub := r.GenerateKey("user", "ed25519")
	otherPriv, otherPub := r.GenerateKey("other", "ed25519")
	userCertPath, userCert := r.SignCert(caPriv, userPriv+".pub", "alice-cert", []string{"alice"}, 5, validity)
	otherCertPath, otherCert := r.SignCert(caPriv, otherPriv+".pub", "bob-cert", []string{"alice"},
		2000000, validity)
	_, ecdsaPub := r.GenerateKey("ecdsa", "ecdsa")
	w.ecdsa = authorizedKey(ecdsaPub)
	w.caPub = caPriv + ".pub"
	w.keys = map[string]ssh.PublicKey{
		"ca": caPub, "user": userPub, "other": otherPub,
		"user-cert": userCert, "other-cert": otherCert, "ecdsa": ecdsaPub,
	}
	w.sigs = map[string]string{
		"user":       r.Sign(userPriv, parityNamespace, parityMessage),
		"user-cert":  r.Sign(userCertPath, parityNamespace, parityMessage),
		"other":      r.Sign(otherPriv, parityNamespace, parityMessage),
		"other-cert": r.Sign(otherCertPath, parityNamespace, parityMessage),
	}
	w.allowed = r.WriteFile("allowed_signers", []byte(strings.Join([]string{
		"alice " + authorizedKey(userPub),
		"alice " + authorizedKey(otherPub),
		"alice cert-authority " + authorizedKey(caPub),
	}, "\n")+"\n"))
	return w
}

// forCase returns a copy of w for the subtest t, with a Runner of its own
// working in a fresh directory. The keys, certificates, signatures and
// allowed signers file stay shared.
func (w *parityWorld) forCase(t *testing.T) *parityWorld {
	t.Helper()
	c := *w
	c.t, c.r = t, sshkeygen.New(t)
	return &c
}

func (w *parityWorld) line(name string) string { return authorizedKey(w.keys[name]) }
func (w *parityWorld) blob(name string) []byte { return w.keys[name].Marshal() }

// fields returns the key type and base64 fields of the key named name.
func (w *parityWorld) fields(name string) (typ, b64 string) {
	typ, b64, _ = strings.Cut(w.line(name), " ")
	return typ, b64
}

// file writes a revocation file and returns its path.
func (w *parityWorld) file(content []byte) string { return w.r.WriteFile("revocations", content) }

// verify runs ssh-keygen -Y verify for subject; revocation may be empty.
func (w *parityWorld) verify(subject, revocation string) (out string, code int) {
	args := []string{"-Y", "verify", "-f", w.allowed, "-I", "alice", "-n", parityNamespace,
		"-s", w.sigs[subject], "-Overify-time=" + parityVerifyAt}
	if revocation != "" {
		args = append(args, "-r", revocation)
	}
	stdout, stderr, code := w.r.Run(parityMessage, args...)
	return stdout + stderr, code
}

type parityCase struct {
	name string
	// stricter marks inputs that Go refuses and ssh-keygen accepts.
	stricter bool
	// build returns the path of the revocation file.
	build func(w *parityWorld) string
	// parseErr is whether Parse must fail; otherwise revoked lists the
	// subjects IsRevoked must report as revoked. For a stricter case it
	// lists the subjects ssh-keygen rejects.
	parseErr bool
	revoked  []string
	// reason is the output substring of ssh-keygen giving the reason for
	// rejection of the subjects that are rejected; the default is the
	// generic failure message.
	reason string
	// unreadable marks a path ssh-keygen cannot read as a revocation file.
	// Parse takes bytes and has no counterpart, so only ssh-keygen's
	// rejection of every subject is asserted.
	unreadable bool
}

// listCase is a parityCase for a key list built from content.
func listCase(name string, content func(w *parityWorld) string, revoked ...string) parityCase {
	return parityCase{name: name, revoked: revoked,
		build: func(w *parityWorld) string { return w.file([]byte(content(w))) }}
}

// stricterInFIPSMode returns c, marked stricter in FIPS 140-3 mode
// ([fips140.Enabled]), where ParseKeyList refuses the list that
// ssh-keygen loads: c lists a certificate whose CA signed with "ssh-rsa"
// (SHA-1), which [ssh] does not verify there.
func stricterInFIPSMode(c parityCase) parityCase {
	if fips140.Enabled() {
		c.stricter, c.parseErr = true, true
	}
	return c
}

func badListCase(name string, content func(w *parityWorld) string) parityCase {
	c := listCase(name, content)
	c.parseErr = true
	return c
}

// specCase regenerates a spec with ssh-keygen -k.
func specCase(name string, spec func(w *parityWorld) []string, useCA bool, revoked ...string) parityCase {
	return parityCase{name: name, revoked: revoked,
		build: func(w *parityWorld) string {
			ca := ""
			if useCA {
				ca = w.caPub
			}
			return w.r.GenerateKRL("generated.krl", spec(w), ca)
		}}
}

func binaryCase(name string, krl func(w *parityWorld) []byte, revoked ...string) parityCase {
	return parityCase{name: name, revoked: revoked,
		build: func(w *parityWorld) string { return w.file(krl(w)) }}
}

// caVerdict is how a key list holding a caCertCase certificate is read.
type caVerdict int

const (
	caAccepted caVerdict = iota // both load it; it revokes the other key
	caRefused                   // both refuse the list
	caStricter                  // ssh-keygen loads it; Go refuses it
)

// caCertCase is a key list holding a certificate of the other key from a
// CA of type algo signed in Go, with the signature changed by set.
// ssh-keygen cannot sign with a security key without hardware, nor write
// a non-minimal ECDSA r.
func caCertCase(name, algo string, set func(*caSigner), v caVerdict) parityCase {
	content := func(w *parityWorld) string {
		ca := newCASigner(w.t, algo)
		set(ca)
		return certLine(w.t, certTemplate(w.keys["other"]), ca) + "\n"
	}
	switch v {
	case caRefused:
		return badListCase(name, content)
	case caStricter:
		c := listCase(name, content, "other", "other-cert")
		c.stricter, c.parseErr = true, true
		return c
	}
	return listCase(name, content, "other", "other-cert")
}

// mldsaSigner holds an ML-DSA public key and makes signatures of the
// right size that verify under nothing: ssh-keygen 10.3 cannot load the
// key, and x/crypto parses it only when built with Go 1.27 or later.
type mldsaSigner struct {
	algo string
	blob []byte
}

func (s mldsaSigner) PublicKey() ssh.PublicKey { return rawKey{s.algo, s.blob} }

func (s mldsaSigner) Sign(rand io.Reader, _ []byte) (*ssh.Signature, error) {
	sig := make([]byte, 2420) // an ML-DSA-44 signature
	if _, err := io.ReadFull(rand, sig); err != nil {
		return nil, err
	}
	return &ssh.Signature{Format: s.algo, Blob: sig}, nil
}

// rsaExponentCase is a key list holding one RSA key with exponent e,
// which x/crypto refuses to parse, followed by the list in after. Both
// load it, and the RSA key revokes none of the subjects.
func rsaExponentCase(name string, e []byte, after func(w *parityWorld) string, revoked ...string) parityCase {
	return listCase(name, func(w *parityWorld) string {
		return keyLine(ssh.KeyAlgoRSA, rsaBlobE(2048, e)) + "\n" + after(w)
	}, revoked...)
}

func parityCases() []parityCase {
	l := func(names ...string) func(w *parityWorld) string {
		return func(w *parityWorld) string {
			var b strings.Builder
			for _, n := range names {
				b.WriteString(w.line(n) + "\n")
			}
			return b.String()
		}
	}
	userAll := []string{"user", "user-cert"}
	otherAll := []string{"other", "other-cert"}
	caAll := []string{"user-cert", "other-cert"}

	cases := []parityCase{
		// Key lists.
		listCase("list key", l("user"), userAll...),
		listCase("list two keys", l("user", "other"), append(userAll, otherAll...)...),
		listCase("list key comment",
			func(w *parityWorld) string { return w.line("user") + " my comment\n" },
			userAll...),
		listCase("list comments and blanks",
			func(w *parityWorld) string { return "# c\n\n" + w.line("user") + "\n# d\n" },
			userAll...),
		listCase("list indented comment",
			func(w *parityWorld) string { return "  # c\n" + w.line("user") + "\n" },
			userAll...),
		listCase("list trailing comment",
			func(w *parityWorld) string { return w.line("user") + " # c\n" },
			userAll...),
		listCase("list CRLF",
			func(w *parityWorld) string { return w.line("user") + "\r\n" },
			userAll...),
		listCase("list final CR",
			func(w *parityWorld) string { return w.line("other") + "\r" },
			otherAll...),
		listCase("list leading spaces",
			func(w *parityWorld) string { return "   " + w.line("user") + "\n" },
			userAll...),
		listCase("list leading tab",
			func(w *parityWorld) string { return "\t" + w.line("user") + "\n" },
			userAll...),
		listCase("list trailing spaces",
			func(w *parityWorld) string { return w.line("user") + "   \n" },
			userAll...),
		listCase("list no final newline",
			func(w *parityWorld) string { return w.line("user") },
			userAll...),
		listCase("list duplicate", l("user", "user"), userAll...),
		listCase("list comment without newline",
			func(w *parityWorld) string { return w.line("user") + "\n# c" },
			userAll...),
		listCase("list empty", func(*parityWorld) string { return "" }),
		listCase("list only blanks", func(*parityWorld) string { return "\n\n  \n" }),
		listCase("list only comments", func(*parityWorld) string { return "# a\n# b\n" }),
		listCase("list NUL starts a line",
			func(w *parityWorld) string {
				return w.line("user") + "\n\x00" + w.line("other") + "\n"
			},
			userAll...),
		badListCase("list garbage last",
			func(w *parityWorld) string { return w.line("other") + "\ngarbage line\n" }),
		badListCase("list garbage first",
			func(w *parityWorld) string { return "garbage line\n" + w.line("other") + "\n" }),
		badListCase("list options",
			func(w *parityWorld) string { return "no-touch-required " + w.line("other") + "\n" }),
		badListCase("list principal",
			func(w *parityWorld) string { return "alice " + w.line("other") + "\n" }),
		badListCase("list BOM",
			func(w *parityWorld) string { return "\xef\xbb\xbf" + w.line("other") + "\n" }),
		listCase("list CR in comment",
			func(w *parityWorld) string { return w.line("other") + " c\rX\n" },
			otherAll...),
		listCase("list CR CR LF in comment",
			func(w *parityWorld) string { return w.line("other") + " c\r\r\n" },
			otherAll...),
		listCase("list CR CR LF",
			func(w *parityWorld) string { return w.line("other") + "\r\r\n" },
			otherAll...),
		badListCase("list lone CR line",
			func(w *parityWorld) string { return w.line("other") + "\r\n\r\n" }),
		badListCase("list CR inside",
			func(w *parityWorld) string { return w.line("other") + "\rX\n" }),
		listCase("list CR starts base64",
			func(w *parityWorld) string {
				typ, b64 := w.fields("user")
				return typ + " \r" + b64 + "\n"
			},
			userAll...),
		listCase("list CR inside base64",
			func(w *parityWorld) string {
				typ, b64 := w.fields("user")
				return typ + " " + b64[:20] + "\r" + b64[20:] + "\n"
			},
			userAll...),
		listCase("list VT and FF inside base64",
			func(w *parityWorld) string {
				typ, b64 := w.fields("user")
				return typ + " \v" + b64[:20] + "\f" + b64[20:] + "\v comment\f\n"
			},
			userAll...),
		badListCase("list FF as type separator",
			func(w *parityWorld) string {
				return strings.Replace(w.line("user"), " ", "\f", 1) + "\n"
			}),
		listCase("list canonical base64 padding",
			func(w *parityWorld) string {
				return keyLine(ssh.KeyAlgoRSA, rsaModulusBlob([]byte{1})) + "\n" +
					keyLine(ssh.KeyAlgoRSA, rsaModulusBlob([]byte{1, 2, 3})) + "\n" + w.line("user")
			},
			userAll...),
		badListCase("list nonzero unused bits before single padding",
			func(w *parityWorld) string {
				return w.line("user") + "\n" + badTwoPadBits
			}),
		badListCase("list nonzero unused bits before double padding",
			func(w *parityWorld) string {
				return w.line("user") + "\n" + badFourPadBits
			}),
		listCase("list CRs inside base64 and comment",
			func(w *parityWorld) string {
				typ, b64 := w.fields("user")
				return typ + " " + b64[:20] + "\r\r" + b64[20:] + " c\r\n"
			},
			userAll...),
		badListCase("list CR after type",
			func(w *parityWorld) string {
				typ, b64 := w.fields("other")
				return typ + "\r " + b64 + "\n"
			}),
		badListCase("list CR between type and base64",
			func(w *parityWorld) string {
				typ, b64 := w.fields("other")
				return typ + "\r" + b64 + "\n"
			}),
		badListCase("list leading CR",
			func(w *parityWorld) string { return "\r" + w.line("other") + "\n" }),
		badListCase("list CR as base64 field",
			func(w *parityWorld) string {
				typ, b64 := w.fields("other")
				return typ + " \r " + b64 + "\n"
			}),
		badListCase("list bad base64",
			func(*parityWorld) string { return "ssh-ed25519 AAAA!!!!\n" }),
		badListCase("list no key data", func(*parityWorld) string { return "ssh-ed25519\n" }),
		badListCase("list unknown type",
			func(w *parityWorld) string {
				return "ssh-foo " + strings.Fields(w.line("other"))[1] + "\n"
			}),
		badListCase("list long line",
			func(*parityWorld) string { return strings.Repeat("x", 100000) + "\n" }),
		badListCase("list fingerprint",
			func(w *parityWorld) string { return ssh.FingerprintSHA256(w.keys["other"]) + "\n" }),
		badListCase("list sha256 prefix",
			func(w *parityWorld) string {
				return "sha256:" + ssh.FingerprintSHA256(w.keys["other"]) + "\n"
			}),
		{
			name:       "list missing file",
			unreadable: true,
			build:      func(w *parityWorld) string { return filepath.Join(w.r.Dir, "no_such_file") },
		},
		{
			name:       "list directory",
			unreadable: true,
			build:      func(w *parityWorld) string { return w.r.Dir },
		},
		listCase("list certificate", l("user-cert"), userAll...),
		listCase("list certificate with comment",
			func(w *parityWorld) string { return w.line("user-cert") + " c\n" },
			userAll...),
		listCase("list other certificate", l("other-cert"), otherAll...),
		listCase("list CA key", l("ca"), caAll...),
		listCase("list unrelated ecdsa key", func(w *parityWorld) string { return w.ecdsa + "\n" }),

		// Key types, RSA sizes and certificate signatures. An
		// accepted entry is unrelated to the subjects, except for the
		// certificate of the user key.
		badListCase("list DSA key",
			func(w *parityWorld) string { return pubLine(testDSA(w.t).PublicKey()) + "\n" }),
		listCase("list security keys",
			func(w *parityWorld) string {
				ed := cat(str([]byte(ssh.KeyAlgoSKED25519)), str(make([]byte, 32)), str([]byte("ssh:")))
				ec := w.keys["ecdsa"].Marshal()
				point := ec[len(ec)-4-65:] // the uncompressed P-256 point string
				ec = cat(str([]byte(ssh.KeyAlgoSKECDSA256)), str([]byte("nistp256")), point, str([]byte("ssh:")))
				return keyLine(ssh.KeyAlgoSKED25519, ed) + "\n" + keyLine(ssh.KeyAlgoSKECDSA256, ec) + "\n"
			}),
		badListCase("list RSA negative modulus after a valid key",
			func(w *parityWorld) string {
				return w.line("user") + "\n" + keyLine(ssh.KeyAlgoRSA, negativeRSABlob) + "\n"
			}),
		listCase("list RSA zero modulus before a valid key",
			func(w *parityWorld) string {
				return keyLine(ssh.KeyAlgoRSA, rsaModulusBlob(nil)) + "\n" + w.line("user") + "\n"
			},
			userAll...),
		badListCase("list certificate of RSA key with negative modulus",
			func(w *parityWorld) string {
				c := certTemplate(rawKey{ssh.KeyAlgoRSA, negativeRSABlob})
				return certLine(w.t, c, testSigner(w.t)) + "\n"
			}),
		listCase("list RSA 512-bit key",
			func(*parityWorld) string {
				return keyLine(ssh.KeyAlgoRSA, rsaBlobE(512, e65537)) + "\n"
			}),
		listCase("list RSA 16384-bit key",
			func(*parityWorld) string {
				return keyLine(ssh.KeyAlgoRSA, rsaBlobE(16384, e65537)) + "\n"
			}),
		badListCase("list RSA 16385-bit key",
			func(*parityWorld) string {
				return keyLine(ssh.KeyAlgoRSA, rsaBlobE(16385, e65537)) + "\n"
			}),
		listCase("list certificate signed in Go",
			func(w *parityWorld) string {
				return certLine(w.t, certTemplate(w.keys["user"]), testSigner(w.t)) + "\n"
			},
			userAll...),
		badListCase("list certificate with flipped signature",
			func(w *parityWorld) string {
				c := certTemplate(w.keys["user"])
				return keyLine(c.Type(), flip(signedCertBlob(w.t, c, testSigner(w.t), nil), -1, 0x01)) + "\n"
			}),
		badListCase("list certificate with changed key ID",
			func(w *parityWorld) string {
				c := certTemplate(w.keys["user"])
				blob := signedCertBlob(w.t, c, testSigner(w.t), nil)
				return keyLine(c.Type(), bytes.Replace(blob, []byte("listed"), []byte("Listed"), 1)) + "\n"
			}),
		badListCase("list DSA certificate",
			func(w *parityWorld) string {
				return dsaCertLine(w.t, testSigner(w.t)) + "\n"
			}),
		badListCase("list certificate from DSA CA",
			func(w *parityWorld) string {
				return certLine(w.t, certTemplate(w.keys["user"]), testDSA(w.t)) + "\n"
			}),
		listCase("list certificate of RSA 512-bit key",
			func(w *parityWorld) string {
				return certLine(w.t, certTemplate(newRawRSA(512, e65537)), testSigner(w.t)) + "\n"
			}),
		badListCase("list certificate of RSA 16385-bit key",
			func(w *parityWorld) string {
				return certLine(w.t, certTemplate(newRawRSA(16385, e65537)), testSigner(w.t)) + "\n"
			}),
		listCase("list certificate from RSA 1024-bit CA",
			func(w *parityWorld) string {
				return certLine(w.t, certTemplate(w.keys["other"]), testRSA(w.t, 1024, ssh.KeyAlgoRSASHA256)) + "\n"
			},
			otherAll...),
		badListCase("list certificate from RSA 1023-bit CA",
			func(w *parityWorld) string {
				return certLine(w.t, certTemplate(w.keys["other"]), testRSA(w.t, 1023, ssh.KeyAlgoRSASHA256)) + "\n"
			}),
		stricterInFIPSMode(listCase("list certificate from RSA CA, ssh-rsa signature",
			func(w *parityWorld) string {
				return certLine(w.t, certTemplate(w.keys["other"]), testRSA(w.t, 2048, ssh.KeyAlgoRSA)) + "\n"
			},
			otherAll...)),
		badListCase("list certificate from RSA 16385-bit CA",
			func(w *parityWorld) string {
				return string(readTestdata(w.t, "rsa16385-ca-cert.pub"))
			}),
		// Certificates in an encoding Certificate.Marshal does not
		// write. ssh-keygen checks the CA signature over the listed bytes.
		listCase("list certificate of RSA key with non-minimal exponent, signed as listed",
			func(w *parityWorld) string {
				c := certTemplate(newRawRSA(2048, e65537))
				return keyLine(c.Type(), signedCertBlob(w.t, c, testSigner(w.t), nonMinimalE(w.t))) + "\n"
			}),
		badListCase("list certificate of RSA key with non-minimal exponent, signed canonically",
			func(w *parityWorld) string {
				c := certTemplate(newRawRSA(2048, e65537))
				return keyLine(c.Type(), relistedCertBlob(w.t, c, testSigner(w.t), nonMinimalE(w.t))) + "\n"
			}),
		listCase("list certificate with wrapped empty extension value, signed as listed",
			func(w *parityWorld) string {
				c := certTemplate(w.keys["other"])
				c.Extensions = map[string]string{"permit-pty": ""}
				return keyLine(c.Type(), signedCertBlob(w.t, c, testSigner(w.t), emptyWrappedExtension(w.t))) + "\n"
			},
			otherAll...),
		badListCase("list certificate with wrapped empty extension value, signed canonically",
			func(w *parityWorld) string {
				c := certTemplate(w.keys["other"])
				c.Extensions = map[string]string{"permit-pty": ""}
				return keyLine(c.Type(), relistedCertBlob(w.t, c, testSigner(w.t), emptyWrappedExtension(w.t))) + "\n"
			}),
		listCase("list certificate from RSA CA with non-minimal exponent, signed as listed",
			func(w *parityWorld) string {
				c, ca := certTemplate(w.keys["other"]), testRSA(w.t, 2048, ssh.KeyAlgoRSASHA512)
				return keyLine(c.Type(), signedCertBlob(w.t, c, ca, nonMinimalCAE(w.t, ca.PublicKey()))) + "\n"
			},
			otherAll...),
		badListCase("list certificate from RSA CA with non-minimal exponent, signed canonically",
			func(w *parityWorld) string {
				c, ca := certTemplate(w.keys["other"]), testRSA(w.t, 2048, ssh.KeyAlgoRSASHA512)
				return keyLine(c.Type(), relistedCertBlob(w.t, c, ca, nonMinimalCAE(w.t, ca.PublicKey()))) + "\n"
			}),
		badListCase("list certificate from certificate CA",
			func(w *parityWorld) string {
				return certLine(w.t, certTemplate(w.keys["other"]), testCertSigner(w.t)) + "\n"
			}),

		// Certificates from security-key CAs, by the flags and
		// counter that follow the signature, and from an ECDSA CA whose r
		// has extra leading zero bytes.
		caCertCase("list certificate from sk-ecdsa CA, flags 1",
			ssh.KeyAlgoSKECDSA256,
			func(s *caSigner) { s.flags = 1 },
			caAccepted),
		caCertCase("list certificate from sk-ecdsa CA, flags 5",
			ssh.KeyAlgoSKECDSA256,
			func(s *caSigner) { s.flags, s.counter = 5, 42 },
			caAccepted),
		caCertCase("list certificate from sk-ecdsa CA, byte after counter",
			ssh.KeyAlgoSKECDSA256,
			func(s *caSigner) { s.extra = []byte{0} },
			caRefused),
		caCertCase("list certificate from sk-ed25519 CA, flags 1",
			ssh.KeyAlgoSKED25519,
			func(s *caSigner) { s.flags = 1 },
			caAccepted),
		caCertCase("list certificate from sk-ed25519 CA, flags 5",
			ssh.KeyAlgoSKED25519,
			func(s *caSigner) { s.flags, s.counter = 5, 42 },
			caAccepted),
		caCertCase("list certificate from sk-ed25519 CA, byte after counter",
			ssh.KeyAlgoSKED25519,
			func(s *caSigner) { s.extra = []byte{0} },
			caRefused),
		caCertCase("list certificate from ECDSA CA, minimal r",
			ssh.KeyAlgoECDSA256,
			func(*caSigner) {},
			caAccepted),
		caCertCase("list certificate from ECDSA CA, r with 1 extra zero byte",
			ssh.KeyAlgoECDSA256,
			func(s *caSigner) { s.rPad = 1 },
			caAccepted),
		caCertCase("list certificate from ECDSA CA, r with 2 extra zero bytes",
			ssh.KeyAlgoECDSA256,
			func(s *caSigner) { s.rPad = 2 },
			caAccepted),

		// ML-DSA keys, which ssh-keygen 10.3 does not support.
		badListCase("list ML-DSA-44 key",
			func(w *parityWorld) string {
				return keyLine(ssh.KeyAlgoMLDSA44, mldsaBlob(w.t, ssh.KeyAlgoMLDSA44)) + "\n"
			}),
		badListCase("list ML-DSA-44 certificate",
			func(w *parityWorld) string {
				return certLine(w.t, certTemplate(rawKey{ssh.KeyAlgoMLDSA44, mldsaBlob(w.t, ssh.KeyAlgoMLDSA44)}),
					testSigner(w.t)) + "\n"
			}),
		badListCase("list certificate from ML-DSA-44 CA",
			func(w *parityWorld) string {
				return certLine(w.t, certTemplate(w.keys["other"]),
					mldsaSigner{ssh.KeyAlgoMLDSA44, mldsaBlob(w.t, ssh.KeyAlgoMLDSA44)}) + "\n"
			}),

		// KRLs regenerated with ssh-keygen -k.
		specCase("krl key",
			func(w *parityWorld) []string { return []string{"key: " + w.line("user")} },
			false,
			userAll...),
		specCase("krl sha1",
			func(w *parityWorld) []string { return []string{"sha1: " + w.line("user")} },
			false,
			userAll...),
		specCase("krl sha256",
			func(w *parityWorld) []string { return []string{"sha256: " + w.line("user")} },
			false,
			userAll...),
		specCase("krl hash",
			func(w *parityWorld) []string {
				return []string{"hash: " + ssh.FingerprintSHA256(w.keys["user"])}
			},
			false,
			userAll...),
		specCase("krl CA key",
			func(w *parityWorld) []string { return []string{"key: " + w.line("ca")} },
			false,
			caAll...),
		specCase("krl serial list",
			func(*parityWorld) []string { return []string{"serial: 5"} },
			true,
			"user-cert"),
		specCase("krl serial range",
			func(*parityWorld) []string { return []string{"serial: 1-1000000"} },
			true,
			"user-cert"),
		specCase("krl serial bitmap",
			func(*parityWorld) []string { return []string{"serial: 3-7"} },
			true,
			"user-cert"),
		specCase("krl key ID",
			func(*parityWorld) []string { return []string{"id: bob-cert"} },
			true,
			"other-cert"),
		specCase("krl unrelated",
			func(w *parityWorld) []string {
				return []string{"key: " + w.line("other"), "serial: 77", "id: nobody"}
			},
			true,
			otherAll...),

		// Hand-built KRLs with CA keys ssh-keygen -k cannot be given.
		binaryCase("krl sk-ecdsa CA key",
			func(w *parityWorld) []byte {
				return cat(hdr, certSec(newCASigner(w.t, ssh.KeyAlgoSKECDSA256).PublicKey().Marshal(), sec(0x20, u64(5))))
			}),
		binaryCase("krl sk-ed25519 CA key",
			func(w *parityWorld) []byte {
				return cat(hdr, certSec(newCASigner(w.t, ssh.KeyAlgoSKED25519).PublicKey().Marshal(), sec(0x20, u64(5))))
			}),
		// ssh-keygen prints only the generic failure message.
		{
			name:     "krl RSA CA key with negative modulus",
			parseErr: true,
			build: func(w *parityWorld) string {
				return w.file(cat(hdr, certSec(negativeRSABlob, sec(0x20, u64(5)))))
			},
		},
		{
			name:     "krl ML-DSA-44 CA key",
			parseErr: true,
			build: func(w *parityWorld) string {
				return w.file(cat(hdr, certSec(mldsaBlob(w.t, ssh.KeyAlgoMLDSA44), sec(0x20, u64(5)))))
			},
		},

		// Hand-built KRLs.
		binaryCase("krl header only", func(*parityWorld) []byte { return hdr }),
		binaryCase("krl empty-CA key ID",
			func(*parityWorld) []byte {
				return cat(hdr, certSec(nil, sec(0x23, str([]byte("alice-cert")))))
			},
			"user-cert"),
		binaryCase("krl empty-CA serial",
			func(*parityWorld) []byte {
				return cat(hdr, certSec(nil, sec(0x20, u64(5))))
			},
			"user-cert"),
		// ssh-keygen -Y verify -r prints no reason on stderr for a
		// trailing byte or for the magic followed by garbage,
		// only the generic failure message.
		{
			name:     "krl trailing byte",
			parseErr: true,
			build:    func(w *parityWorld) string { return w.file(cat(hdr, []byte{0})) },
		},
		{
			name:     "krl truncated",
			parseErr: true,
			reason:   "parse KRL header: incomplete message",
			build:    func(w *parityWorld) string { return w.file(hdr[:20]) },
		},
		{
			name:     "krl magic then garbage",
			parseErr: true,
			build:    func(w *parityWorld) string { return w.file([]byte("SSHKRL\n\x00xy")) },
		},
		{
			name:     "krl unknown section",
			parseErr: true,
			reason:   "Unsupported KRL section 99",
			build:    func(w *parityWorld) string { return w.file(cat(hdr, sec(99))) },
		},
		{
			name:     "krl critical extension",
			parseErr: true,
			reason:   "unsupported critical section",
			build: func(w *parityWorld) string {
				return w.file(cat(hdr, sec(0xff, ext("x@example.org", 1, ""))))
			},
		},

		// Stricter than ssh-keygen.
		{
			name:     "krl signature section",
			stricter: true,
			parseErr: true,
			revoked:  otherAll,
			build: func(w *parityWorld) string {
				return w.file(cat(hdr, sec(0x02, str(w.blob("other"))),
					[]byte{0x04}, str(w.blob("ca")), str(make([]byte, 64))))
			},
		},
		{
			name:     "krl CA key is a certificate",
			stricter: true,
			parseErr: true,
			build: func(w *parityWorld) string {
				return w.file(cat(hdr, certSec(w.blob("user-cert"), sec(0x20, u64(5)))))
			},
		},
		rsaExponentCase("list RSA key with exponent 4", []byte{4}, l()),
		rsaExponentCase("list RSA key with exponent 2^25+1", []byte{2, 0, 0, 1}, l()),
		rsaExponentCase("list RSA key with exponent 2^33+1", []byte{2, 0, 0, 0, 1}, l()),
		rsaExponentCase("list RSA key with empty exponent", nil, l()),
		rsaExponentCase("list RSA key with exponent 4, then a key", []byte{4}, l("user"), userAll...),
		badListCase("list RSA key with negative exponent",
			func(*parityWorld) string {
				return keyLine(ssh.KeyAlgoRSA, rsaBlobE(2048, []byte{0x80, 0, 1})) + "\n"
			}),
		{
			name:     "list certificate of RSA key with exponent 4",
			stricter: true,
			parseErr: true,
			build: func(w *parityWorld) string {
				c := certTemplate(newRawRSA(2048, []byte{4}))
				return w.file([]byte(certLine(w.t, c, testSigner(w.t)) + "\n"))
			},
		},
		{
			name:     "list certificate from RSA CA with exponent 2^25+1",
			stricter: true,
			parseErr: true,
			revoked:  otherAll,
			build: func(w *parityWorld) string {
				return w.file([]byte(certLine(w.t, certTemplate(w.keys["other"]), testRSAExp(w.t, 1<<25+1)) + "\n"))
			},
		},
		binaryCase("krl RSA CA key with exponent 4",
			func(*parityWorld) []byte {
				return cat(hdr, certSec(rsaBlobE(2048, []byte{4}), sec(0x20, u64(5))))
			}),
		binaryCase("krl RSA CA key with exponent 2^25+1",
			func(*parityWorld) []byte {
				return cat(hdr, certSec(rsaBlobE(2048, []byte{2, 0, 0, 1}), sec(0x20, u64(5))))
			}),
		binaryCase("krl RSA CA key with exponent 4, then a key",
			func(w *parityWorld) []byte {
				return cat(hdr, certSec(rsaBlobE(2048, []byte{4}), sec(0x20, u64(5))), sec(0x02, str(w.blob("user"))))
			},
			userAll...),
		{
			name:     "krl RSA CA key with negative exponent",
			parseErr: true,
			build: func(w *parityWorld) string {
				return w.file(cat(hdr, certSec(rsaBlobE(2048, []byte{0x80, 0, 1}), sec(0x20, u64(5)))))
			},
		},
		// x/crypto requires the user-presence flag in a security key
		// signature, also from a CA; ssh-keygen does not.
		caCertCase("list certificate from sk-ecdsa CA, flags 0",
			ssh.KeyAlgoSKECDSA256,
			func(s *caSigner) { s.flags = 0 },
			caStricter),
		caCertCase("list certificate from sk-ecdsa CA, flags 4",
			ssh.KeyAlgoSKECDSA256,
			func(s *caSigner) { s.flags = 4 },
			caStricter),
		caCertCase("list certificate from sk-ed25519 CA, flags 0",
			ssh.KeyAlgoSKED25519,
			func(s *caSigner) { s.flags = 0 },
			caStricter),
		caCertCase("list certificate from sk-ed25519 CA, flags 4",
			ssh.KeyAlgoSKED25519,
			func(s *caSigner) { s.flags = 4 },
			caStricter),
	}
	for _, algorithm := range []string{ssh.KeyAlgoRSASHA256, ssh.KeyAlgoRSASHA512} {
		cases = append(cases, listCase("list RSA alias "+algorithm, func(w *parityWorld) string {
			return keyLine(algorithm, readKey(w.t, "ca-rsa.pub").Marshal())
		}), listCase("list certificate RSA alias "+algorithm, func(w *parityWorld) string {
			c := certTemplate(newRawRSA(2048, e65537))
			return keyLine(algorithm+"-cert-v01@openssh.com", signedCertBlob(w.t, c, testSigner(w.t), nil))
		}), badListCase("list RSA alias for Ed25519 "+algorithm, func(w *parityWorld) string {
			return keyLine(algorithm, w.blob("user"))
		}))
	}
	for _, tc := range listedCertificates {
		content := func(w *parityWorld) string {
			c := certTemplate(w.keys["user"])
			tc.set(c)
			return certLine(w.t, c, testSigner(w.t))
		}
		if tc.accepted {
			cases = append(cases, listCase("list "+tc.name, content, userAll...))
		} else {
			cases = append(cases, badListCase("list "+tc.name, content))
		}
	}
	return cases
}

func TestParity_Revocation(t *testing.T) {
	world := newParityWorld(t)
	for _, c := range parityCases() {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			w := world.forCase(t)
			if c.stricter {
				require.True(t, c.parseErr, "a stricter case is one Go refuses")
			}

			// Positive controls: ssh-keygen accepts every signature, with
			// and without the allowed signers file.
			for _, s := range paritySubjects {
				_, stderr, code := w.r.Run(parityMessage,
					"-Y", "check-novalidate", "-n", parityNamespace, "-s", w.sigs[s])
				require.Equal(t, 0, code, "check-novalidate %s: %s", s, stderr)
				out, code := w.verify(s, "")
				require.Equal(t, 0, code, "verify %s without -r: %s", s, out)
			}

			path := c.build(w)
			if c.unreadable {
				for _, s := range paritySubjects {
					out, code := w.verify(s, path)
					assert.NotEqual(t, 0, code, "ssh-keygen accepts %s", s)
					assert.Contains(t, out, genericFailure, s)
				}
				return
			}
			var k *KRL
			var perr error
			b, err := os.ReadFile(path)
			require.NoError(t, err)
			k, perr = Parse(b)
			if c.parseErr {
				require.Error(t, perr)
				assert.Nil(t, k)
			} else {
				require.NoError(t, perr)
			}

			reason := c.reason
			if reason == "" {
				reason = genericFailure
			}
			for _, s := range paritySubjects {
				out, code := w.verify(s, path)
				goRevoked := perr != nil || k.IsRevoked(w.keys[s])
				if !c.parseErr {
					assert.Equal(t, slices.Contains(c.revoked, s), goRevoked, "Go verdict for %s", s)
				}
				sshRejects := code != 0
				if c.stricter {
					assert.Equal(t, slices.Contains(c.revoked, s), sshRejects, "ssh-keygen verdict for %s: %s", s, out)
					assert.True(t, goRevoked, "Go refuses %s", s)
					continue
				}
				assert.Equal(t, goRevoked, sshRejects, "ssh-keygen verdict for %s (rc=%d): %s", s, code, out)
				if sshRejects {
					assert.Contains(t, out, reason, s)
				}
			}
		})
	}
}

// TestParity_HybridMLDSA checks IsRevoked against “ssh-keygen -Q” for
// KRLs that revoke hybrid ML-DSA-44 and Ed25519 keys, certificates of
// them and certificates from them: by key, by serial and key ID from a
// CA, by CA key, and by certificate. It needs OpenSSH 10.6, which enabled
// the key type, and Go 1.27. TestHybridMLDSA checks the refusal where
// hybrid keys are not supported, and key lists, which “ssh-keygen -Q”
// does not read, are checked against “ssh-keygen -Y verify -r” in the
// root package.
func TestParity_HybridMLDSA(t *testing.T) {
	r := sshkeygen.New(t)
	r.SkipBefore(10, 6)
	if !composite.Supported() {
		t.Skip("hybrid ML-DSA keys are not supported")
	}
	hybrid, _ := r.GenerateKey("hybrid", "mldsa44-ed25519")
	hybrid2, _ := r.GenerateKey("hybrid2", "mldsa44-ed25519")
	ed, _ := r.GenerateKey("ed", "ed25519")
	hybridCA, _ := r.GenerateKey("hybrid-ca", "mldsa44-ed25519")
	edCA, _ := r.GenerateKey("ed-ca", "ed25519")
	// certify returns the path of a certificate of the key at priv from
	// the CA at caPriv, with serial and key ID id. x/crypto parses none
	// of these certificates, so Runner.SignCert cannot be used.
	certify := func(caPriv, priv, serial, id string) string {
		_, stderr, code := r.Run(nil, "-q", "-s", caPriv, "-I", id, "-z", serial, priv+".pub")
		require.Equal(t, 0, code, stderr)
		return priv + "-cert.pub"
	}
	// readKey reads the key or certificate at path as IsRevoked takes it.
	readKey := func(path string) ssh.PublicKey {
		b, err := os.ReadFile(path)
		require.NoError(t, err)
		fields := strings.Fields(string(b))
		require.GreaterOrEqual(t, len(fields), 2, path)
		blob, err := keyListBase64.DecodeString(fields[1])
		require.NoError(t, err)
		return rawKey{fields[0], blob}
	}
	line := func(path string) string {
		b, err := os.ReadFile(path)
		require.NoError(t, err)
		return strings.TrimSpace(string(b))
	}
	var (
		hybridHH = certify(hybridCA, hybrid2, "8", "hh")
		hybridHE = certify(edCA, hybrid, "7", "he")
		edEH     = certify(hybridCA, ed, "7", "eh")
		all      = []string{hybrid + ".pub", hybrid2 + ".pub", hybridHH, hybridHE, edEH}
	)

	tests := []struct {
		name string
		// spec are the lines of the KRL specification, and ca the CA it
		// is for, if any.
		spec []string
		ca   string
		// revoked are the subjects both revoke; they revoke no other.
		revoked []string
	}{
		{
			name:    "hybrid key",
			spec:    []string{"key: " + line(hybrid+".pub")},
			revoked: []string{hybrid + ".pub", hybridHE},
		},
		{
			name:    "serial from the hybrid CA",
			spec:    []string{"serial: 7"},
			ca:      hybridCA + ".pub",
			revoked: []string{edEH},
		},
		{
			name:    "serial from the Ed25519 CA",
			spec:    []string{"serial: 7"},
			ca:      edCA + ".pub",
			revoked: []string{hybridHE},
		},
		{
			name:    "key ID from the hybrid CA",
			spec:    []string{"id: hh"},
			ca:      hybridCA + ".pub",
			revoked: []string{hybridHH},
		},
		{
			name:    "hybrid CA key",
			spec:    []string{"key: " + line(hybridCA+".pub")},
			revoked: []string{hybridHH, edEH},
		},
		{
			name:    "certificate of a hybrid key from the hybrid CA",
			spec:    []string{line(hybridHH)},
			revoked: []string{hybridHH},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			file := r.GenerateKRL("krl", tt.spec, tt.ca)
			b, err := os.ReadFile(file)
			require.NoError(t, err)
			k, err := Parse(b)
			require.NoError(t, err)
			for _, subject := range all {
				want := slices.Contains(tt.revoked, subject)
				out, stderr, code := r.Run(nil, "-Q", "-f", file, subject)
				require.Contains(t, []int{0, 1}, code, out+stderr)
				assert.Equal(t, want, code == 1, "ssh-keygen -Q %s: %s", filepath.Base(subject), out+stderr)
				assert.Equal(t, want, k.IsRevoked(readKey(subject)), "IsRevoked(%s)", filepath.Base(subject))
			}
		})
	}
}
