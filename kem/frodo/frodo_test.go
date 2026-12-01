package frodo

import (
	"bytes"
	"crypto/sha3"
	"encoding/binary"
	"errors"
	"reflect"
	"sync"
	"testing"

	"github.com/cloudflare/circl/internal/test"
	"github.com/cloudflare/circl/kem"
	"github.com/cloudflare/circl/kem/frodo/efrodo1344shake"
	"github.com/cloudflare/circl/kem/frodo/efrodo976shake"
	"github.com/cloudflare/circl/kem/frodo/frodo1344shake"
	"github.com/cloudflare/circl/kem/frodo/frodo640shake"
	"github.com/cloudflare/circl/kem/frodo/frodo640shakesalted"
	"github.com/cloudflare/circl/kem/frodo/frodo976shake"
	"github.com/cloudflare/circl/kem/schemes"
)

// lenA/8, the size of seedA and z, which is the same for all parameter sets.
const seedASize = 16

// frodoParams holds the parameters of draft-longa-cfrg-frodokem-03
// (Tables 1 to 3 and 6) that are needed to check an implementation
// independently through its public API.
type frodoParams struct {
	scheme kem.Scheme

	// shake is SHAKE128 for FrodoKEM-640 and SHAKE256 otherwise.
	shake func(data []byte, length int) []byte

	n          int // n
	logQ       int // D
	d          int // T_X has d+1 entries, so |S[i,j]| <= d
	secSize    int // lensec/8
	seedSESize int // lenSE/8
	saltSize   int // lensalt/8

	// Table 6.
	skSize, pkSize, ctSize, ssSize int

	// pkh is checked by UnmarshalBinaryPrivateKey.
	checksPkh bool

	// Every byte string of length pkSize unpacks and packs to itself.
	// This holds for q = 2^16, but not for the Round 3 FrodoKEM-640,
	// whose q = 2^15 drops the top bit of each coefficient.
	canonicalPk bool

	// Typed nil keys are rejected with an error rather than a panic.
	nilSafe bool

	typedNilPk kem.PublicKey
	typedNilSk kem.PrivateKey
	zeroSk     kem.PrivateKey
}

var allParams = []*frodoParams{
	{
		// The Round 3 FrodoKEM-640-SHAKE, which corresponds to
		// eFrodoKEM-640-SHAKE in the draft.
		scheme: frodo640shake.Scheme(), shake: sha3.SumSHAKE128,
		n: 640, logQ: 15, d: 12, secSize: 16, seedSESize: 16, saltSize: 0,
		skSize: 19888, pkSize: 9616, ctSize: 9720, ssSize: 16,
		typedNilPk: (*frodo640shake.PublicKey)(nil),
		typedNilSk: (*frodo640shake.PrivateKey)(nil),
		zeroSk:     new(frodo640shake.PrivateKey),
	},
	{
		// The standard (salted) FrodoKEM-640-SHAKE of the draft.
		scheme: frodo640shakesalted.Scheme(), shake: sha3.SumSHAKE128,
		n: 640, logQ: 15, d: 12, secSize: 16, seedSESize: 32, saltSize: 32,
		skSize: 19888, pkSize: 9616, ctSize: 9752, ssSize: 16,
		checksPkh: true, canonicalPk: true, nilSafe: true,
		typedNilPk: (*frodo640shakesalted.PublicKey)(nil),
		typedNilSk: (*frodo640shakesalted.PrivateKey)(nil),
		zeroSk:     new(frodo640shakesalted.PrivateKey),
	},
	{
		scheme: frodo976shake.Scheme(), shake: sha3.SumSHAKE256,
		n: 976, logQ: 16, d: 10, secSize: 24, seedSESize: 48, saltSize: 48,
		skSize: 31296, pkSize: 15632, ctSize: 15792, ssSize: 24,
		checksPkh: true, canonicalPk: true, nilSafe: true,
		typedNilPk: (*frodo976shake.PublicKey)(nil),
		typedNilSk: (*frodo976shake.PrivateKey)(nil),
		zeroSk:     new(frodo976shake.PrivateKey),
	},
	{
		scheme: frodo1344shake.Scheme(), shake: sha3.SumSHAKE256,
		n: 1344, logQ: 16, d: 6, secSize: 32, seedSESize: 64, saltSize: 64,
		skSize: 43088, pkSize: 21520, ctSize: 21696, ssSize: 32,
		checksPkh: true, canonicalPk: true, nilSafe: true,
		typedNilPk: (*frodo1344shake.PublicKey)(nil),
		typedNilSk: (*frodo1344shake.PrivateKey)(nil),
		zeroSk:     new(frodo1344shake.PrivateKey),
	},
	{
		scheme: efrodo976shake.Scheme(), shake: sha3.SumSHAKE256,
		n: 976, logQ: 16, d: 10, secSize: 24, seedSESize: 24, saltSize: 0,
		skSize: 31296, pkSize: 15632, ctSize: 15744, ssSize: 24,
		checksPkh: true, canonicalPk: true, nilSafe: true,
		typedNilPk: (*efrodo976shake.PublicKey)(nil),
		typedNilSk: (*efrodo976shake.PrivateKey)(nil),
		zeroSk:     new(efrodo976shake.PrivateKey),
	},
	{
		scheme: efrodo1344shake.Scheme(), shake: sha3.SumSHAKE256,
		n: 1344, logQ: 16, d: 6, secSize: 32, seedSESize: 32, saltSize: 0,
		skSize: 43088, pkSize: 21520, ctSize: 21632, ssSize: 32,
		checksPkh: true, canonicalPk: true, nilSafe: true,
		typedNilPk: (*efrodo1344shake.PublicKey)(nil),
		typedNilSk: (*efrodo1344shake.PrivateKey)(nil),
		zeroSk:     new(efrodo1344shake.PrivateKey),
	},
}

// c1Size returns the size of c1 = Pack(B').
func (p *frodoParams) c1Size() int { return p.logQ * p.n * 8 / 8 }

// c2Size returns the size of c2 = Pack(C).
func (p *frodoParams) c2Size() int { return p.logQ * 8 * 8 / 8 }

// fixture is a deterministic key pair and an honest encapsulation to it.
type fixture struct {
	kseed, eseed []byte
	pk           kem.PublicKey
	sk           kem.PrivateKey
	ppk, psk     []byte
	ct, ss       []byte
}

var (
	fixturesMu sync.Mutex
	fixtures   = map[string]*fixture{}
)

// counterBytes returns n bytes b[i] = start + i (mod 256).
func counterBytes(n int, start byte) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = start + byte(i)
	}
	return b
}

// getFixture returns the cached fixture for p, computing it on first use,
// since FrodoKEM-1344 operations take tens of milliseconds each.
func (p *frodoParams) getFixture(t testing.TB) *fixture {
	t.Helper()
	fixturesMu.Lock()
	defer fixturesMu.Unlock()
	if f, ok := fixtures[p.scheme.Name()]; ok {
		return f
	}
	f := &fixture{
		kseed: counterBytes(p.scheme.SeedSize(), 0x00),
		eseed: counterBytes(p.scheme.EncapsulationSeedSize(), 0x80),
	}
	f.pk, f.sk = p.scheme.DeriveKeyPair(f.kseed)
	var err error
	f.ppk, err = f.pk.MarshalBinary()
	test.CheckNoErr(t, err, "MarshalBinary(pk)")
	f.psk, err = f.sk.MarshalBinary()
	test.CheckNoErr(t, err, "MarshalBinary(sk)")
	f.ct, f.ss, err = p.scheme.EncapsulateDeterministically(f.pk, f.eseed)
	test.CheckNoErr(t, err, "EncapsulateDeterministically")
	fixtures[p.scheme.Name()] = f
	return f
}

// paramsByName returns the parameters of the named scheme, or nil.
func paramsByName(name string) *frodoParams {
	for _, p := range allParams {
		if p.scheme.Name() == name {
			return p
		}
	}
	return nil
}

func forAll(t *testing.T, f func(t *testing.T, p *frodoParams)) {
	for _, p := range allParams {
		t.Run(p.scheme.Name(), func(t *testing.T) { f(t, p) })
	}
}

func decaps(t testing.TB, s kem.Scheme, sk kem.PrivateKey, ct []byte) []byte {
	t.Helper()
	ss, err := s.Decapsulate(sk, ct)
	test.CheckNoErr(t, err, "Decapsulate")
	return ss
}

func flipBit(b []byte, bit int) []byte {
	c := bytes.Clone(b)
	c[bit/8] ^= 1 << (bit % 8)
	return c
}

func TestSchemesRegistered(t *testing.T) {
	forAll(t, func(t *testing.T, p *frodoParams) {
		if schemes.ByName(p.scheme.Name()) != p.scheme {
			t.Fatal("scheme not registered in kem/schemes")
		}
	})
}

// TestSizes checks the sizes against Table 6 and Tables 1 to 3.
func TestSizes(t *testing.T) {
	forAll(t, func(t *testing.T, p *frodoParams) {
		s := p.scheme
		for _, c := range []struct {
			what      string
			got, want int
		}{
			{"PrivateKeySize", s.PrivateKeySize(), p.skSize},
			{"PublicKeySize", s.PublicKeySize(), p.pkSize},
			{"CiphertextSize", s.CiphertextSize(), p.ctSize},
			{"SharedKeySize", s.SharedKeySize(), p.ssSize},
			// sk = s || seedA || b || S^T || pkh
			{"sk layout", p.skSize, p.secSize + p.pkSize + 2*p.n*8 + p.secSize},
			// pk = seedA || b
			{"pk layout", p.pkSize, seedASize + p.c1Size()},
			// ct = c1 || c2 || salt
			{"ct layout", p.ctSize, p.c1Size() + p.c2Size() + p.saltSize},
			// (s, seedSE, z)
			{"SeedSize", s.SeedSize(), p.secSize + p.seedSESize + seedASize},
			// (u, salt)
			{"EncapsulationSeedSize", s.EncapsulationSeedSize(), p.secSize + p.saltSize},
			{"ss", p.ssSize, p.secSize},
		} {
			if c.got != c.want {
				test.ReportError(t, c.got, c.want, c.what)
			}
		}
	})
}

func TestRoundTrip(t *testing.T) {
	forAll(t, func(t *testing.T, p *frodoParams) {
		s := p.scheme
		pk, sk, err := s.GenerateKeyPair()
		test.CheckNoErr(t, err, "GenerateKeyPair")
		ct, ss, err := s.Encapsulate(pk)
		test.CheckNoErr(t, err, "Encapsulate")
		if len(ct) != s.CiphertextSize() || len(ss) != s.SharedKeySize() {
			t.Fatal("wrong output lengths")
		}
		if !bytes.Equal(decaps(t, s, sk, ct), ss) {
			t.Fatal("shared secrets differ")
		}
	})
}

func TestDeterministic(t *testing.T) {
	forAll(t, func(t *testing.T, p *frodoParams) {
		s := p.scheme
		f := p.getFixture(t)

		pk, sk := s.DeriveKeyPair(bytes.Clone(f.kseed))
		if !pk.Equal(f.pk) || !sk.Equal(f.sk) {
			t.Fatal("DeriveKeyPair is not deterministic")
		}
		psk, _ := sk.MarshalBinary()
		if !bytes.Equal(psk, f.psk) {
			t.Fatal("DeriveKeyPair is not deterministic")
		}
		// s only affects the private key.
		pk2, sk2 := s.DeriveKeyPair(flipBit(f.kseed, 0))
		if !pk2.Equal(f.pk) || sk2.Equal(f.sk) {
			t.Fatal("DeriveKeyPair mishandles s")
		}
		// seedSE and z affect both keys.
		for _, bit := range []int{8 * p.secSize, 8 * (p.secSize + p.seedSESize)} {
			pk2, sk2 = s.DeriveKeyPair(flipBit(f.kseed, bit))
			if pk2.Equal(f.pk) || sk2.Equal(f.sk) {
				t.Fatalf("DeriveKeyPair ignores bit %d of the seed", bit)
			}
		}

		ct, ss, err := s.EncapsulateDeterministically(f.pk, bytes.Clone(f.eseed))
		test.CheckNoErr(t, err, "EncapsulateDeterministically")
		if !bytes.Equal(ct, f.ct) || !bytes.Equal(ss, f.ss) {
			t.Fatal("EncapsulateDeterministically is not deterministic")
		}
		if !bytes.Equal(decaps(t, s, f.sk, f.ct), f.ss) {
			t.Fatal("shared secrets differ")
		}
		// u is the first secSize bytes of the seed.
		ct2, ss2, err := s.EncapsulateDeterministically(f.pk, flipBit(f.eseed, 0))
		test.CheckNoErr(t, err, "EncapsulateDeterministically")
		if bytes.Equal(ct2, f.ct) || bytes.Equal(ss2, f.ss) {
			t.Fatal("EncapsulateDeterministically ignores u")
		}
	})
}

func TestMarshal(t *testing.T) {
	forAll(t, func(t *testing.T, p *frodoParams) {
		s := p.scheme
		f := p.getFixture(t)

		pk, err := s.UnmarshalBinaryPublicKey(f.ppk)
		test.CheckNoErr(t, err, "UnmarshalBinaryPublicKey")
		ppk, _ := pk.MarshalBinary()
		if !pk.Equal(f.pk) || !bytes.Equal(ppk, f.ppk) {
			t.Fatal("public key does not round trip")
		}

		sk, err := s.UnmarshalBinaryPrivateKey(f.psk)
		test.CheckNoErr(t, err, "UnmarshalBinaryPrivateKey")
		psk, _ := sk.MarshalBinary()
		if !sk.Equal(f.sk) || !bytes.Equal(psk, f.psk) {
			t.Fatal("private key does not round trip")
		}
		if !sk.Public().Equal(f.pk) {
			t.Fatal("Public() of an unmarshaled private key differs")
		}
		if pk.Scheme() != s || sk.Scheme() != s {
			t.Fatal("wrong Scheme()")
		}
		if !bytes.Equal(decaps(t, s, sk, f.ct), f.ss) {
			t.Fatal("unmarshaled private key decapsulates differently")
		}
	})
}

// TestKeyLayout checks KeyGenInternal (§7.1.1) through the public API:
// seedA = SHAKE(z, lenA), pk = seedA || b, sk = s || pk || S^T || pkh with
// pkh = SHAKE(pk, lensec), and S^T sampled from [-d, d].
func TestKeyLayout(t *testing.T) {
	forAll(t, func(t *testing.T, p *frodoParams) {
		f := p.getFixture(t)
		sec := p.secSize
		sk := f.psk
		z := f.kseed[sec+p.seedSESize:]

		if !bytes.Equal(f.ppk[:seedASize], p.shake(z, seedASize)) {
			t.Fatal("seedA != SHAKE(z, lenA)")
		}
		if !bytes.Equal(sk[:sec], f.kseed[:sec]) {
			t.Fatal("sk does not start with s")
		}
		if !bytes.Equal(sk[sec:sec+p.pkSize], f.ppk) {
			t.Fatal("sk does not embed pk after s")
		}
		if !bytes.Equal(sk[len(sk)-sec:], p.shake(f.ppk, sec)) {
			t.Fatal("sk does not end with pkh = SHAKE(pk, lensec)")
		}

		sT := sk[sec+p.pkSize : len(sk)-sec]
		var nonZero int
		for i := 0; i < len(sT); i += 2 {
			v := int(int16(binary.LittleEndian.Uint16(sT[i:])))
			if v < -p.d || v > p.d {
				t.Fatalf("S^T[%d] = %d is outside [-%d, %d]", i/2, v, p.d, p.d)
			}
			if v != 0 {
				nonZero++
			}
		}
		if nonZero < len(sT)/4 {
			t.Fatalf("S^T has only %d non-zero entries", nonZero)
		}
	})
}

// TestEncapsulationFormula recomputes the shared secret of §7.2 from the
// encapsulation seed: seedSE || k = SHAKE(pkh || u || salt) and
// ss = SHAKE(c1 || c2 || salt || k).
func TestEncapsulationFormula(t *testing.T) {
	forAll(t, func(t *testing.T, p *frodoParams) {
		f := p.getFixture(t)
		sec := p.secSize
		u, salt := f.eseed[:sec], f.eseed[sec:]

		if !bytes.Equal(f.ct[len(f.ct)-p.saltSize:], salt) {
			t.Fatal("ct does not end with salt")
		}
		pkh := p.shake(f.ppk, sec)
		g2 := p.shake(bytes.Join([][]byte{pkh, u, salt}, nil), p.seedSESize+sec)
		k := g2[p.seedSESize:]
		want := p.shake(append(bytes.Clone(f.ct), k...), sec)
		if !bytes.Equal(f.ss, want) {
			test.ReportError(t, f.ss, want)
		}
	})
}

// TestImplicitRejection checks that a modified ciphertext c' decapsulates
// deterministically to SHAKE(c' || s), with s taken from the private key,
// as in §7.3 with kHat = s.
func TestImplicitRejection(t *testing.T) {
	forAll(t, func(t *testing.T, p *frodoParams) {
		s := p.scheme
		f := p.getFixture(t)
		c1Size := p.c1Size()
		c2Size := p.c2Size()
		secret := f.psk[:p.secSize]

		bits := map[string]int{
			"c1 first": 0,
			"c1 last":  8*c1Size - 1,
			"c2":       8*c1Size + 8*c2Size/2 + 3,
		}
		if p.saltSize > 0 {
			bits["salt"] = 8*(c1Size+c2Size) + 5
		}
		for what, bit := range bits {
			ct := flipBit(f.ct, bit)
			ss1 := decaps(t, s, f.sk, ct)
			ss2 := decaps(t, s, f.sk, ct)
			if !bytes.Equal(ss1, ss2) {
				t.Fatalf("%s: decapsulation is not deterministic", what)
			}
			if bytes.Equal(ss1, f.ss) {
				t.Fatalf("%s: modified ciphertext was accepted", what)
			}
			want := p.shake(append(ct, secret...), p.secSize)
			if !bytes.Equal(ss1, want) {
				t.Fatalf("%s: ss != SHAKE(c' || s)", what)
			}
		}
	})
}

// TestRejectionEveryLane flips one coefficient of c1 in every row and in
// every position of the packed comparison used by decapsulation, so that a
// coefficient skipped by the comparison would be detected.
func TestRejectionEveryLane(t *testing.T) {
	forAll(t, func(t *testing.T, p *frodoParams) {
		if !p.nilSafe {
			t.Skip("frodo640shake does not use the packed comparison")
		}
		f := p.getFixture(t)
		for k := range 8 {
			for lane := range 4 {
				idx := k*p.n + 4*((k*31+lane*7)%(p.n/4)) + lane
				// Flip the most significant bit of coefficient idx of c1.
				pos := p.logQ * idx
				ct := flipBit(f.ct, 8*(pos/8)+7-pos%8)
				if bytes.Equal(decaps(t, p.scheme, f.sk, ct), f.ss) {
					t.Fatalf("row %d lane %d: modified ciphertext was accepted", k, lane)
				}
			}
		}
	})
}

// TestEqualNil is a regression test: Equal must not panic on nil keys.
func TestEqualNil(t *testing.T) {
	forAll(t, func(t *testing.T, p *frodoParams) {
		if !p.nilSafe {
			t.Skip("frodo640shake is unchanged")
		}
		f := p.getFixture(t)
		typedNil := reflect.Zero(reflect.TypeOf(f.sk)).Interface().(kem.PrivateKey)
		if f.sk.Equal(typedNil) || typedNil.Equal(f.sk) || !typedNil.Equal(typedNil) {
			t.Fatal("wrong Equal result for a nil private key")
		}
	})
}

func TestSalt(t *testing.T) {
	forAll(t, func(t *testing.T, p *frodoParams) {
		s := p.scheme
		f := p.getFixture(t)
		if p.saltSize == 0 {
			// The ephemeral ciphertext is c1 || c2 and the seed is just u.
			if s.CiphertextSize() != p.c1Size()+p.c2Size() ||
				s.EncapsulationSeedSize() != p.secSize {
				t.Fatal("ephemeral variant has a salt")
			}
			return
		}

		// Same u, different salt.
		seed := flipBit(f.eseed, 8*p.secSize+1)
		ct, ss, err := s.EncapsulateDeterministically(f.pk, seed)
		test.CheckNoErr(t, err, "EncapsulateDeterministically")
		if bytes.Equal(ss, f.ss) {
			t.Fatal("salt does not affect the shared secret")
		}
		if bytes.Equal(ct[:len(ct)-p.saltSize], f.ct[:len(f.ct)-p.saltSize]) {
			t.Fatal("salt does not affect c1 || c2")
		}
		if !bytes.Equal(ct[len(ct)-p.saltSize:], seed[p.secSize:]) {
			t.Fatal("ct does not end with salt")
		}
		if !bytes.Equal(decaps(t, s, f.sk, ct), ss) {
			t.Fatal("shared secrets differ")
		}
	})
}

func TestUnmarshalPrivateKeyChecksPkh(t *testing.T) {
	forAll(t, func(t *testing.T, p *frodoParams) {
		if !p.checksPkh {
			t.Skip("Round 3 FrodoKEM-640 does not check pkh")
		}
		s := p.scheme
		f := p.getFixture(t)
		sec := p.secSize
		bad := map[string]int{
			"seedA": 8 * sec,
			"b":     8*(sec+p.pkSize) - 1,
			"pkh":   8*len(f.psk) - 1,
		}
		for what, bit := range bad {
			_, err := s.UnmarshalBinaryPrivateKey(flipBit(f.psk, bit))
			if !errors.Is(err, kem.ErrPrivKey) {
				t.Fatalf("%s: got %v, want %v", what, err, kem.ErrPrivKey)
			}
		}

		// s and S^T are not covered by pkh.
		for what, bit := range map[string]int{"s": 0, "S^T": 8 * (sec + p.pkSize)} {
			sk, err := s.UnmarshalBinaryPrivateKey(flipBit(f.psk, bit))
			test.CheckNoErr(t, err, what)
			if sk.Equal(f.sk) {
				t.Fatalf("%s: modified private key is Equal", what)
			}
		}
	})
}

// TestWrongLengths checks that malformed lengths are reported as errors.
func TestWrongLengths(t *testing.T) {
	forAll(t, func(t *testing.T, p *frodoParams) {
		s := p.scheme
		f := p.getFixture(t)
		lengths := func(n int) [][]byte {
			return [][]byte{nil, {}, make([]byte, 1), make([]byte, n-1), make([]byte, n+1)}
		}
		for _, b := range lengths(p.pkSize) {
			if _, err := s.UnmarshalBinaryPublicKey(b); !errors.Is(err, kem.ErrPubKeySize) {
				t.Fatalf("pk of length %d: got %v", len(b), err)
			}
		}
		for _, b := range lengths(p.skSize) {
			if _, err := s.UnmarshalBinaryPrivateKey(b); !errors.Is(err, kem.ErrPrivKeySize) {
				t.Fatalf("sk of length %d: got %v", len(b), err)
			}
		}
		for _, b := range lengths(p.ctSize) {
			if _, err := s.Decapsulate(f.sk, b); !errors.Is(err, kem.ErrCiphertextSize) {
				t.Fatalf("ct of length %d: got %v", len(b), err)
			}
		}
		for _, b := range lengths(s.EncapsulationSeedSize()) {
			if _, _, err := s.EncapsulateDeterministically(f.pk, b); !errors.Is(err, kem.ErrSeedSize) {
				t.Fatalf("seed of length %d: got %v", len(b), err)
			}
		}
		// DeriveKeyPair documents a panic.
		for _, b := range lengths(s.SeedSize()) {
			if test.CheckPanic(func() { s.DeriveKeyPair(b) }) != nil {
				t.Fatalf("DeriveKeyPair accepted a seed of length %d", len(b))
			}
		}
	})
}

// TestKeyMismatch checks that nil keys and keys of other schemes are
// rejected with an error.
func TestKeyMismatch(t *testing.T) {
	forAll(t, func(t *testing.T, p *frodoParams) {
		s := p.scheme
		ct := make([]byte, s.CiphertextSize())
		seed := make([]byte, s.EncapsulationSeedSize())

		pks := map[string]kem.PublicKey{"nil": nil}
		sks := map[string]kem.PrivateKey{"nil": nil}
		if p.nilSafe {
			pks["typed nil"] = p.typedNilPk
			sks["typed nil"] = p.typedNilSk
			sks["zero value"] = p.zeroSk
		}
		for _, q := range allParams {
			if q != p {
				g := q.getFixture(t)
				pks[q.scheme.Name()] = g.pk
				sks[q.scheme.Name()] = g.sk
			}
		}
		for what, pk := range pks {
			if _, _, err := s.Encapsulate(pk); !errors.Is(err, kem.ErrTypeMismatch) {
				t.Fatalf("Encapsulate(%s): got %v", what, err)
			}
			if _, _, err := s.EncapsulateDeterministically(pk, seed); !errors.Is(err, kem.ErrTypeMismatch) {
				t.Fatalf("EncapsulateDeterministically(%s): got %v", what, err)
			}
		}
		for what, sk := range sks {
			if _, err := s.Decapsulate(sk, ct); !errors.Is(err, kem.ErrTypeMismatch) {
				t.Fatalf("Decapsulate(%s): got %v", what, err)
			}
		}
	})
}

// TestExtremePublicKeys checks that the all-zero and all-0xFF strings are
// accepted as public keys and can be encapsulated to, since q = 2^16 makes
// every string of the right length a valid public key.
func TestExtremePublicKeys(t *testing.T) {
	forAll(t, func(t *testing.T, p *frodoParams) {
		s := p.scheme
		seed := counterBytes(s.EncapsulationSeedSize(), 1)
		for _, fill := range []byte{0x00, 0xFF} {
			b := bytes.Repeat([]byte{fill}, p.pkSize)
			pk, err := s.UnmarshalBinaryPublicKey(b)
			test.CheckNoErr(t, err, "UnmarshalBinaryPublicKey")
			packed, _ := pk.MarshalBinary()
			if p.canonicalPk && !bytes.Equal(packed, b) {
				t.Fatalf("pk 0x%02x... does not round trip", fill)
			}
			ct, ss, err := s.EncapsulateDeterministically(pk, seed)
			test.CheckNoErr(t, err, "EncapsulateDeterministically")
			ct2, ss2, err := s.EncapsulateDeterministically(pk, seed)
			test.CheckNoErr(t, err, "EncapsulateDeterministically")
			if len(ct) != p.ctSize || len(ss) != p.ssSize ||
				!bytes.Equal(ct, ct2) || !bytes.Equal(ss, ss2) {
				t.Fatalf("pk 0x%02x...: bad encapsulation", fill)
			}
		}
	})
}

func TestEqual(t *testing.T) {
	forAll(t, func(t *testing.T, p *frodoParams) {
		s := p.scheme
		f := p.getFixture(t)
		pk, _ := s.UnmarshalBinaryPublicKey(f.ppk)
		sk, _ := s.UnmarshalBinaryPrivateKey(f.psk)
		otherPk, otherSk := s.DeriveKeyPair(counterBytes(s.SeedSize(), 0x40))

		for _, c := range []struct {
			what      string
			got, want bool
		}{
			{"pk == pk", f.pk.Equal(f.pk), true},
			{"pk == unmarshaled pk", f.pk.Equal(pk), true},
			{"pk == sk.Public()", f.pk.Equal(f.sk.Public()), true},
			{"pk != other pk", f.pk.Equal(otherPk), false},
			{"pk != nil", f.pk.Equal(nil), false},
			{"sk == sk", f.sk.Equal(f.sk), true},
			{"sk == unmarshaled sk", f.sk.Equal(sk), true},
			{"sk != other sk", f.sk.Equal(otherSk), false},
			{"sk != nil", f.sk.Equal(nil), false},
		} {
			if c.got != c.want {
				test.ReportError(t, c.got, c.want, c.what)
			}
		}
		for _, q := range allParams {
			if q != p {
				g := q.getFixture(t)
				if f.pk.Equal(g.pk) || f.sk.Equal(g.sk) {
					t.Fatalf("key is Equal to a %s key", q.scheme.Name())
				}
			}
		}
		if p.nilSafe {
			if f.pk.Equal(p.typedNilPk) || p.typedNilPk.Equal(f.pk) {
				t.Fatal("pk is Equal to a typed nil pk")
			}
			if !p.typedNilPk.Equal(p.typedNilPk) {
				t.Fatal("typed nil pk is not Equal to itself")
			}
			if f.sk.Equal(p.zeroSk) || p.zeroSk.Equal(f.sk) {
				t.Fatal("sk is Equal to the zero value")
			}
		}
	})
}
