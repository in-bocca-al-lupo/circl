package frodo

import (
	"testing"

	"github.com/cloudflare/circl/kem/schemes"
)

var benchSchemes = []string{
	"FrodoKEM-640-SHAKE-Salted",
	"FrodoKEM-976-SHAKE",
	"FrodoKEM-1344-SHAKE",
	"eFrodoKEM-976-SHAKE",
	"eFrodoKEM-1344-SHAKE",
}

func BenchmarkFrodo(b *testing.B) {
	for _, name := range benchSchemes {
		s := schemes.ByName(name)
		if s == nil {
			b.Fatal(name)
		}
		seed := make([]byte, s.SeedSize())
		eseed := make([]byte, s.EncapsulationSeedSize())
		pk, sk := s.DeriveKeyPair(seed)
		ct, _, err := s.EncapsulateDeterministically(pk, eseed)
		if err != nil {
			b.Fatal(err)
		}

		b.Run(name+"/KeyGen", func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				s.DeriveKeyPair(seed)
			}
		})
		b.Run(name+"/Encaps", func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				_, _, _ = s.EncapsulateDeterministically(pk, eseed)
			}
		})
		b.Run(name+"/Decaps", func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				_, _ = s.Decapsulate(sk, ct)
			}
		})
	}
}
