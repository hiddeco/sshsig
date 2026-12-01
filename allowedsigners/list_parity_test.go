package allowedsigners

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"encoding/pem"
	"os"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"

	"github.com/hiddeco/sshsig/internal/sshkeygen"
)

// listWorld holds the keys, certificates and signatures of
// TestParity_AllowedSigners, shared read-only between its subtests.
type listWorld struct {
	k *listKeys
	// sigs holds signature paths by key or certificate name and
	// namespace.
	sigs map[[2]string]string
}

// writePrivateKey writes key as an OpenSSH private key file, with its
// public key next to it, and returns its path.
func writePrivateKey(t testing.TB, r *sshkeygen.Runner, name string, key crypto.PrivateKey) string {
	t.Helper()
	b, err := ssh.MarshalPrivateKey(key, "")
	require.NoError(t, err)
	path := r.WriteFile(name, pem.EncodeToMemory(b))
	s, err := ssh.NewSignerFromKey(key)
	require.NoError(t, err)
	r.WriteFile(name+".pub", ssh.MarshalAuthorizedKey(s.PublicKey()))
	return path
}

func newListWorld(t *testing.T) *listWorld {
	t.Helper()
	r := sshkeygen.New(t)
	keys := map[string]ssh.PublicKey{}
	privs := map[string]string{}
	for _, name := range []string{"signer", "other", "ca"} {
		privs[name], keys[name] = r.GenerateKey(name, "ed25519")
	}
	privs["ecdsa"], keys["ecdsa"] = r.GenerateKey("ecdsa", "ecdsa")
	// 1024-bit RSA keys are the quickest to make, and ssh-keygen
	// accepts them.
	rsaKey, err := rsa.GenerateKey(rand.Reader, 1024)
	require.NoError(t, err)
	privs["rsa"] = writePrivateKey(t, r, "rsa", rsaKey)
	keys["rsa"], err = ssh.NewPublicKey(&rsaKey.PublicKey)
	require.NoError(t, err)
	bigE := rsaBigE(t)
	privs["rsabige"] = writePrivateKey(t, r, "rsabige", bigE)

	caPEM, err := os.ReadFile(privs["ca"])
	require.NoError(t, err)
	ca, err := ssh.ParsePrivateKey(caPEM)
	require.NoError(t, err)
	w := &listWorld{
		k:    newListKeys(t, keys, ca, rsaBlobE(bigE.N, int64(bigE.E))),
		sigs: map[[2]string]string{},
	}

	signerPEM, err := os.ReadFile(privs["signer"])
	require.NoError(t, err)
	for name := range w.k.certs {
		// ssh-keygen finds the private key by the certificate's name.
		r.WriteFile(name, signerPEM)
		privs[name] = r.WriteFile(name+"-cert.pub", []byte(w.k.expand("{"+name+"}")+"\n"))
	}
	for _, cs := range [][]listCase{authorizeCases, findCases} {
		for _, c := range cs {
			s := [2]string{c.keyName(), c.ns()}
			if w.sigs[s] == "" {
				w.sigs[s] = r.Sign(privs[s[0]], s[1], parityMessage)
			}
		}
	}
	return w
}

// run runs ssh-keygen -Y <mode> -f <c's file> args for c, with a Runner
// of the subtest t, in c's zone, and with -Overify-time unless c.at is
// "now". With a signature in args, check-novalidate must accept it
// first, unless c.invalidSig.
func (w *listWorld) run(t *testing.T, c *listCase, mode string, args ...string) (stdout, stderr string, code int) {
	t.Helper()
	r := sshkeygen.New(t)
	if c.zone != "" {
		r.TZ = c.zone
	}
	if i := slices.Index(args, "-s"); i >= 0 && !c.invalidSig {
		_, stderr, code := r.Run(parityMessage, "-Y", "check-novalidate", "-n", c.ns(), "-s", args[i+1])
		require.Equal(t, 0, code, "check-novalidate: %s", stderr)
	}
	path := r.WriteFile("allowed_signers", []byte(w.k.expand(c.lines)+"\n"))
	args = append([]string{"-Y", mode, "-f", path}, args...)
	if c.at != "now" {
		at := c.at
		if at == "" {
			at = parityVerifyAt
		}
		args = append(args, "-Overify-time="+at)
	}
	var stdin []byte
	if mode == "verify" {
		stdin = parityMessage
	}
	return r.Run(stdin, args...)
}

func (w *listWorld) sig(c *listCase) string {
	return w.sigs[[2]string{c.keyName(), c.ns()}]
}

// stdoutLines splits ssh-keygen's stdout into lines; none is nil.
func stdoutLines(s string) []string {
	if s == "" {
		return nil
	}
	return strings.Split(strings.TrimSuffix(s, "\n"), "\n")
}

func skipZone(t *testing.T, c *listCase) {
	t.Helper()
	if c.zone != "" && runtime.GOOS == "windows" {
		t.Skip("time zone cases do not run on Windows")
	}
}

// TestParity_AllowedSigners runs every Authorize, FindPrincipals and
// MatchPrincipals case through ssh-keygen -Y verify, find-principals and
// match-principals.
func TestParity_AllowedSigners(t *testing.T) {
	world := newListWorld(t)
	for _, c := range authorizeCases {
		t.Run("authorize/"+c.name, func(t *testing.T) {
			t.Parallel()
			skipZone(t, &c)
			at, loc := c.time(t)
			e, err := world.k.list(t, c.lines, loc).Authorize(world.k.key(c.keyName()), c.principal, c.ns(), at)
			stdout, stderr, code := world.run(t, &c, "verify", "-I", c.principal, "-n", c.ns(), "-s", world.sig(&c))
			out := stdout + stderr
			switch {
			case c.varies:
				require.Error(t, err, "a stricter case is one Go refuses")
				if code != 0 {
					assert.Contains(t, out, c.reason, "Authorize: %v", err)
				}
				t.Logf("ssh-keygen exit status %d: %s", code, out)
			case c.stricter != "":
				require.Error(t, err, "a stricter case is one Go refuses")
				assert.Equal(t, 0, code, "ssh-keygen rejects: %s", out)
			case err == nil:
				assert.Equal(t, c.wantLine, e.Line)
				assert.Equal(t, 0, code, "ssh-keygen rejects what Authorize accepts: %s", out)
				assert.Contains(t, out, "Good ")
			default:
				require.NotEmpty(t, c.reason, "Authorize: %v", err)
				assert.NotEqual(t, 0, code, "ssh-keygen accepts what Authorize refuses (%v): %s", err, out)
				assert.Contains(t, out, c.reason, "Authorize: %v", err)
			}
		})
	}
	for _, c := range findCases {
		t.Run("find/"+c.name, func(t *testing.T) {
			t.Parallel()
			skipZone(t, &c)
			at, loc := c.time(t)
			got, err := world.k.list(t, c.lines, loc).FindPrincipals(world.k.key(c.keyName()), at)
			stdout, stderr, code := world.run(t, &c, "find-principals", "-s", world.sig(&c))
			lines := stdoutLines(stdout)
			if c.stricter != "" {
				require.Error(t, err, "a stricter case is one Go refuses")
				assert.Equal(t, 0, code, "ssh-keygen: %s", stderr)
				assert.NotEmpty(t, lines, "ssh-keygen prints no principal: %s", stderr)
				return
			}
			assert.Equal(t, lines, got, "ssh-keygen (exit %d): %s; Go: %v", code, stderr, err)
		})
	}
	for _, c := range matchCases {
		t.Run("match/"+c.name, func(t *testing.T) {
			t.Parallel()
			c.at = "now" // match-principals takes no verify time
			stdout, stderr, _ := world.run(t, &c, "match-principals", "-I", c.principal)
			got := world.k.list(t, c.lines, nil).MatchPrincipals(c.principal)
			assert.Equal(t, stdoutLines(stdout), got, "ssh-keygen: %s", stderr)
		})
	}
}
