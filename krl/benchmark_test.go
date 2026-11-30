package krl

import (
	"crypto/ed25519"
	"encoding/binary"
	"fmt"
	"runtime"
	"testing"

	"golang.org/x/crypto/ssh"
)

// Derive a reproducible signing key for the benchmark fixtures.
func benchmarkSigner(b *testing.B, i int) ssh.Signer {
	b.Helper()
	var seed [ed25519.SeedSize]byte
	binary.BigEndian.PutUint64(seed[:8], uint64(i+1))
	key, err := ssh.NewSignerFromKey(ed25519.NewKeyFromSeed(seed[:]))
	if err != nil {
		b.Fatal(err)
	}
	return key
}

func BenchmarkBinaryKRL(b *testing.B) {
	for _, size := range []int{1, 128, 2048} {
		for _, shape := range []string{"issuers", "repeated-issuer", "ranges", "bitmaps"} {
			b.Run(fmt.Sprintf("%s/%d", shape, size), func(b *testing.B) {
				ca := benchmarkSigner(b, 0)
				var sections, subs []byte
				for i := range size {
					n := uint64(4*i + 1)
					switch shape {
					case "issuers":
						ca = benchmarkSigner(b, i)
						sections = append(sections, certSec(ca.PublicKey().Marshal(), sec(0x20, u64(n)))...)
					case "repeated-issuer":
						sections = append(sections, certSec(ca.PublicKey().Marshal(), sec(0x20, u64(n)))...)
					case "ranges":
						subs = append(subs, sec(0x21, u64(n), u64(n+1))...)
					case "bitmaps":
						subs = append(subs, sec(0x22, u64(n), str([]byte{5}))...)
					}
				}
				if len(subs) > 0 {
					sections = certSec(ca.PublicKey().Marshal(), subs)
				}
				wire := cat(hdr, sections)
				b.Run("parse", func(b *testing.B) {
					b.ReportAllocs()
					for b.Loop() {
						if _, err := ParseBinary(wire); err != nil {
							b.Fatal(err)
						}
					}
					b.ReportMetric(retainedKRLBytes(b, wire), "retained-B/KRL")
				})
				list, err := ParseBinary(wire)
				if err != nil {
					b.Fatal(err)
				}
				for _, name := range []string{"hit", "miss"} {
					b.Run(name, func(b *testing.B) {
						hit := name == "hit"
						cert := certTemplate(benchmarkSigner(b, size).PublicKey())
						cert.Serial = uint64(4*size - 3)
						if !hit {
							cert.Serial += 3
						}
						query, err := ssh.ParsePublicKey(signedCertBlob(b, cert, ca, nil))
						if err != nil {
							b.Fatal(err)
						}
						b.ReportAllocs()
						for b.Loop() {
							if list.IsRevoked(query) != hit {
								b.Fatal("incorrect lookup")
							}
						}
					})
				}
			})
		}
	}
}

// Measure live heap separately from the timed parse and its transient
// allocations. Holding several lists reduces the noise from GC bookkeeping.
func retainedKRLBytes(b *testing.B, wire []byte) float64 {
	var lists [64]*KRL
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	for i := range lists {
		var err error
		lists[i], err = ParseBinary(wire)
		if err != nil {
			b.Fatal(err)
		}
	}
	runtime.GC()
	runtime.ReadMemStats(&after)
	runtime.KeepAlive(wire)
	runtime.KeepAlive(lists)
	return float64(int64(after.HeapAlloc)-int64(before.HeapAlloc)) / float64(len(lists))
}
