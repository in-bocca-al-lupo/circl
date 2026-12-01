package frodo

import (
	"bytes"
	"errors"
	"flag"
	"testing"

	"github.com/cloudflare/circl/kem"
)

// When fuzzing, restrict the targets to one scheme, for example:
//
//	go test -run '^$' -fuzz FuzzDecapsulate ./kem/frodo -args -frodo.scheme FrodoKEM-976-SHAKE
var fuzzScheme = flag.String("frodo.scheme", "", "restrict fuzz targets to this scheme")

func fuzzParams(t testing.TB) []*frodoParams {
	t.Helper()
	if *fuzzScheme == "" {
		return allParams
	}
	p := paramsByName(*fuzzScheme)
	if p == nil {
		t.Fatalf("unknown scheme %q", *fuzzScheme)
	}
	return []*frodoParams{p}
}

// resize returns b truncated or zero-padded to n bytes.
func resize(b []byte, n int) []byte {
	out := make([]byte, n)
	copy(out, b)
	return out
}

// FuzzDecapsulate checks that decapsulating arbitrary bytes never panics
// and is deterministic. Inputs of the wrong length must be rejected, and are
// then resized so that every input exercises decapsulation.
func FuzzDecapsulate(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte{0xFF})
	for _, p := range fuzzParams(f) {
		fix := p.getFixture(f)
		f.Add(fix.ct)
		f.Add(flipBit(fix.ct, 8*len(fix.ct)-1))
		f.Add(bytes.Repeat([]byte{0xFF}, len(fix.ct)))
	}
	f.Fuzz(func(t *testing.T, ct []byte) {
		for _, p := range fuzzParams(t) {
			s := p.scheme
			fix := p.getFixture(t)
			if len(ct) != s.CiphertextSize() {
				if _, err := s.Decapsulate(fix.sk, ct); !errors.Is(err, kem.ErrCiphertextSize) {
					t.Fatalf("%s: ct of length %d: got %v", s.Name(), len(ct), err)
				}
			}
			c := resize(ct, s.CiphertextSize())
			ss1 := decaps(t, s, fix.sk, c)
			ss2 := decaps(t, s, fix.sk, c)
			if len(ss1) != s.SharedKeySize() || !bytes.Equal(ss1, ss2) {
				t.Fatalf("%s: decapsulation is not deterministic", s.Name())
			}
			if bytes.Equal(c, fix.ct) != bytes.Equal(ss1, fix.ss) {
				t.Fatalf("%s: wrong shared secret", s.Name())
			}
		}
	})
}

// FuzzUnmarshalPublicKey checks that parsing arbitrary bytes never panics
// and that accepted keys round trip.
func FuzzUnmarshalPublicKey(f *testing.F) {
	f.Add([]byte{})
	for _, p := range fuzzParams(f) {
		fix := p.getFixture(f)
		f.Add(fix.ppk)
		f.Add(bytes.Repeat([]byte{0xFF}, len(fix.ppk)))
		f.Add(fix.ppk[1:])
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		for _, p := range fuzzParams(t) {
			s := p.scheme
			pk, err := s.UnmarshalBinaryPublicKey(b)
			if len(b) != s.PublicKeySize() {
				if !errors.Is(err, kem.ErrPubKeySize) {
					t.Fatalf("%s: pk of length %d: got %v", s.Name(), len(b), err)
				}
				continue
			}
			if err != nil {
				t.Fatalf("%s: %v", s.Name(), err)
			}
			packed, err := pk.MarshalBinary()
			if err != nil {
				t.Fatalf("%s: %v", s.Name(), err)
			}
			if p.canonicalPk && !bytes.Equal(packed, b) {
				t.Fatalf("%s: pk does not round trip", s.Name())
			}
			pk2, err := s.UnmarshalBinaryPublicKey(packed)
			if err != nil || !pk.Equal(pk2) {
				t.Fatalf("%s: pk does not round trip", s.Name())
			}
		}
	})
}

// FuzzUnmarshalPrivateKey checks that parsing arbitrary bytes never panics
// and that accepted keys round trip.
func FuzzUnmarshalPrivateKey(f *testing.F) {
	f.Add([]byte{})
	for _, p := range fuzzParams(f) {
		fix := p.getFixture(f)
		f.Add(fix.psk)
		f.Add(flipBit(fix.psk, 0))
		f.Add(flipBit(fix.psk, 8*len(fix.psk)-1))
		f.Add(fix.psk[1:])
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		for _, p := range fuzzParams(t) {
			s := p.scheme
			sk, err := s.UnmarshalBinaryPrivateKey(b)
			if len(b) != s.PrivateKeySize() {
				if !errors.Is(err, kem.ErrPrivKeySize) {
					t.Fatalf("%s: sk of length %d: got %v", s.Name(), len(b), err)
				}
				continue
			}
			if err != nil {
				if !p.checksPkh || !errors.Is(err, kem.ErrPrivKey) {
					t.Fatalf("%s: %v", s.Name(), err)
				}
				continue
			}
			packed, err := sk.MarshalBinary()
			if err != nil {
				t.Fatalf("%s: %v", s.Name(), err)
			}
			if p.canonicalPk && !bytes.Equal(packed, b) {
				t.Fatalf("%s: sk does not round trip", s.Name())
			}
			sk2, err := s.UnmarshalBinaryPrivateKey(packed)
			if err != nil || !sk.Equal(sk2) {
				t.Fatalf("%s: sk does not round trip", s.Name())
			}
		}
	})
}

// FuzzRoundTrip checks that encapsulation with an arbitrary seed is
// deterministic and decapsulates to the same shared secret. Seeds of the
// wrong length must be rejected, and are then resized.
func FuzzRoundTrip(f *testing.F) {
	f.Add([]byte{})
	for _, p := range fuzzParams(f) {
		fix := p.getFixture(f)
		f.Add(fix.eseed)
		f.Add(bytes.Repeat([]byte{0xFF}, len(fix.eseed)))
	}
	f.Fuzz(func(t *testing.T, seed []byte) {
		for _, p := range fuzzParams(t) {
			s := p.scheme
			fix := p.getFixture(t)
			if len(seed) != s.EncapsulationSeedSize() {
				_, _, err := s.EncapsulateDeterministically(fix.pk, seed)
				if !errors.Is(err, kem.ErrSeedSize) {
					t.Fatalf("%s: seed of length %d: got %v", s.Name(), len(seed), err)
				}
			}
			e := resize(seed, s.EncapsulationSeedSize())
			ct, ss, err := s.EncapsulateDeterministically(fix.pk, e)
			if err != nil {
				t.Fatalf("%s: %v", s.Name(), err)
			}
			ct2, ss2, err := s.EncapsulateDeterministically(fix.pk, e)
			if err != nil || !bytes.Equal(ct, ct2) || !bytes.Equal(ss, ss2) {
				t.Fatalf("%s: encapsulation is not deterministic", s.Name())
			}
			if !bytes.Equal(ct[len(ct)-p.saltSize:], e[p.secSize:]) {
				t.Fatalf("%s: ct does not end with salt", s.Name())
			}
			if !bytes.Equal(decaps(t, s, fix.sk, ct), ss) {
				t.Fatalf("%s: shared secrets differ", s.Name())
			}
		}
	})
}
