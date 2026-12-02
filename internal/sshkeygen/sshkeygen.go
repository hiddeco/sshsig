// Package sshkeygen drives the system ssh-keygen as a black box for tests.
package sshkeygen

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

// ParityVersion is the oldest OpenSSH release the parity tests support;
// [New] skips, or fails, a test against an older one. It is a minimum,
// not a reference: a parity test must hold for every release from this
// one on that CI runs, which are this one, the latest and the macOS
// runner's own. Where releases differ, a test checks only what holds
// for all of them, or asks [Runner.Version].
const ParityVersion = "10.3"

var versionRe = regexp.MustCompile(`OpenSSH.*?_(\d+)\.(\d+)`)

// parseVersion extracts the major and minor version from “ssh -V” output.
func parseVersion(s string) (major, minor int, err error) {
	m := versionRe.FindStringSubmatch(s)
	if m == nil {
		return 0, 0, fmt.Errorf("sshkeygen: cannot parse version %q", s)
	}
	if major, err = strconv.Atoi(m[1]); err != nil {
		return 0, 0, err
	}
	if minor, err = strconv.Atoi(m[2]); err != nil {
		return 0, 0, err
	}
	return major, minor, nil
}

// Runner runs ssh-keygen in a scratch directory.
//
// Use a separate Runner for each test or subtest. A Runner must only
// be used by one goroutine at a time.
type Runner struct {
	// Dir is the working directory of every command.
	Dir string
	// TZ sets the TZ environment variable for ssh-keygen. It defaults to "UTC".
	TZ string

	t            testing.TB
	bin          string
	major, minor int
	n            int
}

// New returns a [Runner] working in the directory returned by t.TempDir.
// It skips t when ssh-keygen is unavailable or older than [ParityVersion].
// With SSHSIG_OPENSSH_REQUIRED=1, it fails t instead.
func New(t testing.TB) *Runner {
	t.Helper()
	return newRunner(t, system)
}

// environment is what [New] consults: the PATH lookup, the process
// environment and the “ssh -V” output for an ssh-keygen binary. Tests
// replace it to reach every branch of newRunner without touching PATH.
type environment struct {
	lookPath func(file string) (string, error)
	getenv   func(key string) string
	version  func(keygen string) string
}

var system = environment{
	lookPath: exec.LookPath,
	getenv:   os.Getenv,
	version: func(keygen string) string {
		sshBin := filepath.Join(filepath.Dir(keygen), "ssh")
		if _, err := os.Stat(sshBin); err != nil {
			sshBin = "ssh"
		}
		out, _ := exec.Command(sshBin, "-V").CombinedOutput()
		return string(out)
	},
}

func newRunner(t testing.TB, env environment) *Runner {
	t.Helper()

	unavailable := func(format string, args ...any) {
		t.Helper()
		if env.getenv("SSHSIG_OPENSSH_REQUIRED") == "1" {
			t.Fatalf(format, args...)
		}
		t.Skipf(format, args...)
	}

	bin, err := env.lookPath("ssh-keygen")
	if err != nil {
		unavailable("ssh-keygen not found: %v", err)
		return nil
	}
	major, minor, err := parseVersion(env.version(bin))
	if err != nil {
		unavailable("cannot determine OpenSSH version: %v", err)
		return nil
	}
	wantMajor, wantMinor, err := parseVersion("OpenSSH_" + ParityVersion)
	if err != nil {
		t.Fatalf("bad ParityVersion: %v", err)
	}
	if major < wantMajor || (major == wantMajor && minor < wantMinor) {
		unavailable("OpenSSH %d.%d is older than %s", major, minor, ParityVersion)
		return nil
	}

	return &Runner{
		Dir: t.TempDir(), TZ: "UTC",
		t: t, bin: bin, major: major, minor: minor,
	}
}

// Version returns the major and minor version of the OpenSSH in use.
func (r *Runner) Version() (major, minor int) { return r.major, r.minor }

// WriteFile writes data to name inside [Runner.Dir] and returns its path.
func (r *Runner) WriteFile(name string, data []byte) (path string) {
	r.t.Helper()
	path = filepath.Join(r.Dir, name)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		r.t.Fatalf("write %s: %v", name, err)
	}
	return path
}

// Run runs ssh-keygen with stdin and args and returns its output and
// exit status. The caller handles nonzero exit statuses.
func (r *Runner) Run(stdin []byte, args ...string) (stdout, stderr string, code int) {
	r.t.Helper()
	cmd := exec.Command(r.bin, args...)
	cmd.Dir = r.Dir
	tz := r.TZ
	if tz == "" {
		tz = "UTC"
	}
	cmd.Env = append(os.Environ(), "TZ="+tz)
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	var so, se bytes.Buffer
	cmd.Stdout, cmd.Stderr = &so, &se
	err := cmd.Run()
	if err != nil {
		var ee *exec.ExitError
		if !errors.As(err, &ee) {
			r.t.Fatalf("run ssh-keygen %v: %v", args, err)
		}
		code = ee.ExitCode()
	}
	return so.String(), se.String(), code
}

func (r *Runner) must(stdin []byte, args ...string) string {
	r.t.Helper()
	stdout, stderr, code := r.Run(stdin, args...)
	if code != 0 {
		r.t.Fatalf("ssh-keygen %s: exit %d: %s", strings.Join(args, " "), code, stderr)
	}
	return stdout
}

// GenerateKey creates an unencrypted key pair named name.
func (r *Runner) GenerateKey(name, keyType string) (privPath string, pub ssh.PublicKey) {
	r.t.Helper()
	privPath = filepath.Join(r.Dir, name)
	r.must(nil, "-q", "-t", keyType, "-N", "", "-C", "", "-f", privPath)
	return privPath, r.readPub(privPath + ".pub")
}

func (r *Runner) readPub(path string) ssh.PublicKey {
	r.t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		r.t.Fatal(err)
	}
	pub, _, _, _, err := ssh.ParseAuthorizedKey(b)
	if err != nil {
		r.t.Fatalf("parse %s: %v", path, err)
	}
	return pub
}

// Sign signs msg using keyPath. To embed a certificate in the signature,
// pass the path ending in "-cert.pub".
func (r *Runner) Sign(keyPath, namespace string, msg []byte) (sigPath string) {
	r.t.Helper()
	r.n++
	msgPath := r.WriteFile(fmt.Sprintf("sign-%d.msg", r.n), msg)
	r.must(nil, "-Y", "sign", "-f", keyPath, "-n", namespace, msgPath)
	return msgPath + ".sig"
}

// SignCert issues a user certificate with an absolute validity window.
func (r *Runner) SignCert(caPrivPath, pubPath, keyID string, principals []string, serial uint64, validity string, extra ...string) (certPath string, cert *ssh.Certificate) {
	r.t.Helper()
	args := []string{"-q", "-s", caPrivPath, "-I", keyID,
		"-z", strconv.FormatUint(serial, 10), "-V", validity}
	if len(principals) > 0 {
		args = append(args, "-n", strings.Join(principals, ","))
	}
	args = append(args, extra...)
	args = append(args, pubPath)
	r.must(nil, args...)

	certPath = strings.TrimSuffix(pubPath, ".pub") + "-cert.pub"
	c, ok := r.readPub(certPath).(*ssh.Certificate)
	if !ok {
		r.t.Fatalf("%s is not a certificate", certPath)
	}
	return certPath, c
}

// GenerateKRL builds a KRL named name from spec lines. When supplied,
// caPubPath scopes certificate serial and key ID revocations to that CA.
func (r *Runner) GenerateKRL(name string, spec []string, caPubPath string) (path string) {
	r.t.Helper()
	specPath := r.WriteFile(name+".spec", []byte(strings.Join(spec, "\n")+"\n"))
	path = filepath.Join(r.Dir, name)
	args := []string{"-k", "-f", path}
	if caPubPath != "" {
		args = append(args, "-s", caPubPath)
	}
	args = append(args, specPath)
	r.must(nil, args...)
	return path
}
