package hybrid

import (
	"bytes"
	"testing"

	"github.com/cloudflare/circl/dh/x25519"
	"github.com/cloudflare/circl/dh/x448"
	"github.com/cloudflare/circl/internal/sha3"
	"github.com/cloudflare/circl/internal/test"
	"github.com/cloudflare/circl/kem"
	"github.com/cloudflare/circl/kem/frodo/frodo976shake"
)

type frodoHybridCase struct {
	scheme kem.Scheme
	xSize  int
	// xShared computes the raw X25519/X448 shared secret with the dh
	// package, independently of xScheme.
	xShared func(sk, pk []byte) ([]byte, bool)
	// xPublic computes the raw X25519/X448 public key with the dh package.
	xPublic func(sk []byte) []byte
}

func frodoHybridCases() []frodoHybridCase {
	return []frodoHybridCase{
		{
			X25519FrodoKEM976SHAKE(), x25519.Size,
			func(sk, pk []byte) ([]byte, bool) {
				var s, p, ss x25519.Key
				copy(s[:], sk)
				copy(p[:], pk)
				ok := x25519.Shared(&ss, &s, &p)
				return ss[:], ok
			},
			func(sk []byte) []byte {
				var s, p x25519.Key
				copy(s[:], sk)
				x25519.KeyGen(&p, &s)
				return p[:]
			},
		},
		{
			X448FrodoKEM976SHAKE(), x448.Size,
			func(sk, pk []byte) ([]byte, bool) {
				var s, p, ss x448.Key
				copy(s[:], sk)
				copy(p[:], pk)
				ok := x448.Shared(&ss, &s, &p)
				return ss[:], ok
			},
			func(sk []byte) []byte {
				var s, p x448.Key
				copy(s[:], sk)
				x448.KeyGen(&p, &s)
				return p[:]
			},
		},
	}
}

func mustMarshal(t *testing.T, m interface{ MarshalBinary() ([]byte, error) }) []byte {
	t.Helper()
	b, err := m.MarshalBinary()
	test.CheckNoErr(t, err, "MarshalBinary failed")
	return b
}

func TestFrodoHybridSizes(t *testing.T) {
	frodo := frodo976shake.Scheme()
	for _, c := range frodoHybridCases() {
		t.Run(c.scheme.Name(), func(t *testing.T) {
			sch := c.scheme
			test.CheckOk(sch.PublicKeySize() == c.xSize+frodo976shake.PublicKeySize,
				"wrong public key size", t)
			test.CheckOk(sch.PrivateKeySize() == c.xSize+frodo976shake.PrivateKeySize,
				"wrong private key size", t)
			// 15792 bytes is the salted FrodoKEM-976 ciphertext; the
			// ephemeral variant has 15744 bytes.
			test.CheckOk(frodo.CiphertextSize() == 15792, "not salted FrodoKEM-976", t)
			test.CheckOk(sch.CiphertextSize() == c.xSize+15792, "wrong ciphertext size", t)
			test.CheckOk(sch.SharedKeySize() == c.xSize+frodo976shake.SharedKeySize,
				"wrong shared key size", t)
			test.CheckOk(sch.SeedSize() == frodo976shake.KeySeedSize, "wrong seed size", t)
			test.CheckOk(sch.EncapsulationSeedSize() == frodo976shake.EncapsulationSeedSize,
				"wrong encapsulation seed size", t)
		})
	}
}

// The public key, ciphertext and shared secret are the classical part
// followed by the FrodoKEM part, and the classical part is raw X25519/X448.
func TestFrodoHybridConcatenationOrder(t *testing.T) {
	frodo := frodo976shake.Scheme()
	for _, c := range frodoHybridCases() {
		t.Run(c.scheme.Name(), func(t *testing.T) {
			sch := c.scheme
			pk, sk, err := sch.GenerateKeyPair()
			test.CheckNoErr(t, err, "GenerateKeyPair failed")
			ppk := mustMarshal(t, pk)
			psk := mustMarshal(t, sk)

			xSk, fSk := psk[:c.xSize], psk[c.xSize:]
			xPk, fPk := ppk[:c.xSize], ppk[c.xSize:]
			test.CheckOk(bytes.Equal(c.xPublic(xSk), xPk),
				"classical public key is not the first part", t)

			fsk, err := frodo.UnmarshalBinaryPrivateKey(fSk)
			test.CheckNoErr(t, err, "FrodoKEM private key is not the second part")
			test.CheckOk(bytes.Equal(mustMarshal(t, fsk.Public()), fPk),
				"FrodoKEM public key is not the second part", t)

			ct, ss, err := sch.Encapsulate(pk)
			test.CheckNoErr(t, err, "Encapsulate failed")
			xCt, fCt := ct[:c.xSize], ct[c.xSize:]

			xSS, ok := c.xShared(xSk, xCt)
			test.CheckOk(ok, "classical shared secret failed", t)
			fSS, err := frodo.Decapsulate(fsk, fCt)
			test.CheckNoErr(t, err, "FrodoKEM Decapsulate failed")

			want := append(append([]byte{}, xSS...), fSS...)
			test.CheckOk(bytes.Equal(ss, want),
				"shared secret is not ss_X || ss_Frodo", t)

			ss2, err := sch.Decapsulate(sk, ct)
			test.CheckNoErr(t, err, "Decapsulate failed")
			test.CheckOk(bytes.Equal(ss2, want), "Decapsulate gave another secret", t)
		})
	}
}

func TestFrodoHybridTamperedCiphertext(t *testing.T) {
	for _, c := range frodoHybridCases() {
		t.Run(c.scheme.Name(), func(t *testing.T) {
			sch := c.scheme
			pk, sk, err := sch.GenerateKeyPair()
			test.CheckNoErr(t, err, "GenerateKeyPair failed")
			ct, ss, err := sch.Encapsulate(pk)
			test.CheckNoErr(t, err, "Encapsulate failed")

			// Classical part: replace the ephemeral key by another valid one.
			other, _, err := sch.Encapsulate(pk)
			test.CheckNoErr(t, err, "Encapsulate failed")
			bad := append([]byte{}, ct...)
			copy(bad[:c.xSize], other[:c.xSize])
			got, err := sch.Decapsulate(sk, bad)
			test.CheckNoErr(t, err, "Decapsulate failed")
			test.CheckOk(!bytes.Equal(got[:c.xSize], ss[:c.xSize]),
				"tampered classical part kept the classical secret", t)
			test.CheckOk(bytes.Equal(got[c.xSize:], ss[c.xSize:]),
				"tampered classical part changed the FrodoKEM secret", t)

			// FrodoKEM part: flip a bit in the matrix B' and in the salt.
			for _, i := range []int{c.xSize, len(ct) - 1} {
				bad = append([]byte{}, ct...)
				bad[i] ^= 0x01
				got, err = sch.Decapsulate(sk, bad)
				test.CheckNoErr(t, err, "Decapsulate failed")
				test.CheckOk(bytes.Equal(got[:c.xSize], ss[:c.xSize]),
					"tampered FrodoKEM part changed the classical secret", t)
				test.CheckOk(!bytes.Equal(got[c.xSize:], ss[c.xSize:]),
					"tampered FrodoKEM part kept the FrodoKEM secret", t)
			}
		})
	}
}

// A low-order X25519 point in the classical part (which comes first here,
// unlike X25519MLKEM768) is rejected.
func TestFrodoHybridLowOrderX25519(t *testing.T) {
	lowOrder := mustDecodeString("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800")
	sch := X25519FrodoKEM976SHAKE()
	pk, sk, err := sch.GenerateKeyPair()
	test.CheckNoErr(t, err, "GenerateKeyPair failed")

	ppk := mustMarshal(t, pk)
	copy(ppk, lowOrder)
	badPk, err := sch.UnmarshalBinaryPublicKey(ppk)
	test.CheckNoErr(t, err, "UnmarshalBinaryPublicKey failed")
	_, _, err = sch.Encapsulate(badPk)
	test.CheckIsErr(t, err, "Encapsulate accepted a low-order point")

	ct, _, err := sch.Encapsulate(pk)
	test.CheckNoErr(t, err, "Encapsulate failed")
	copy(ct, lowOrder)
	_, err = sch.Decapsulate(sk, ct)
	test.CheckIsErr(t, err, "Decapsulate accepted a low-order point")
}

func TestFrodoHybridWrongSizes(t *testing.T) {
	for _, c := range frodoHybridCases() {
		t.Run(c.scheme.Name(), func(t *testing.T) {
			sch := c.scheme
			pk, sk, err := sch.GenerateKeyPair()
			test.CheckNoErr(t, err, "GenerateKeyPair failed")
			ppk := mustMarshal(t, pk)
			psk := mustMarshal(t, sk)
			ct, _, err := sch.Encapsulate(pk)
			test.CheckNoErr(t, err, "Encapsulate failed")

			for _, d := range []int{-1, 1} {
				_, err = sch.UnmarshalBinaryPublicKey(resize(ppk, d))
				test.CheckOk(err == kem.ErrPubKeySize, "wrong public key size accepted", t)
				_, err = sch.UnmarshalBinaryPrivateKey(resize(psk, d))
				test.CheckOk(err == kem.ErrPrivKeySize, "wrong private key size accepted", t)
				_, err = sch.Decapsulate(sk, resize(ct, d))
				test.CheckOk(err == kem.ErrCiphertextSize, "wrong ciphertext size accepted", t)
				eseed := make([]byte, sch.EncapsulationSeedSize()+d)
				_, _, err = sch.EncapsulateDeterministically(pk, eseed)
				test.CheckOk(err == kem.ErrSeedSize, "wrong encapsulation seed size accepted", t)
				seed := make([]byte, sch.SeedSize()+d)
				err = test.CheckPanic(func() { sch.DeriveKeyPair(seed) })
				test.CheckNoErr(t, err, "wrong seed size accepted by DeriveKeyPair")
			}
		})
	}
}

func resize(b []byte, d int) []byte {
	if d < 0 {
		return append([]byte{}, b[:len(b)+d]...)
	}
	return append(append([]byte{}, b...), make([]byte, d)...)
}

// DeriveKeyPair and EncapsulateDeterministically expand the seed with
// SHAKE256 and read the seed of the classical part first, then that of
// FrodoKEM, as for every other scheme in this package.
func TestFrodoHybridDeterministic(t *testing.T) {
	frodo := frodo976shake.Scheme()
	for _, c := range frodoHybridCases() {
		t.Run(c.scheme.Name(), func(t *testing.T) {
			sch := c.scheme
			xSch := x25519Kem
			if c.xSize == x448.Size {
				xSch = x448Kem
			}

			seed := make([]byte, sch.SeedSize())
			for i := range seed {
				seed[i] = byte(i)
			}
			h := sha3.NewShake256()
			_, _ = h.Write(seed)
			xSeed := make([]byte, xSch.SeedSize())
			fSeed := make([]byte, frodo.SeedSize())
			_, _ = h.Read(xSeed)
			_, _ = h.Read(fSeed)
			xPk, xSk := xSch.DeriveKeyPair(xSeed)
			fPk, fSk := frodo.DeriveKeyPair(fSeed)

			pk, sk := sch.DeriveKeyPair(seed)
			test.CheckOk(bytes.Equal(mustMarshal(t, pk),
				append(mustMarshal(t, xPk), mustMarshal(t, fPk)...)),
				"derived public key differs", t)
			test.CheckOk(bytes.Equal(mustMarshal(t, sk),
				append(mustMarshal(t, xSk), mustMarshal(t, fSk)...)),
				"derived private key differs", t)

			eseed := make([]byte, sch.EncapsulationSeedSize())
			for i := range eseed {
				eseed[i] = byte(0xff - i)
			}
			h.Reset()
			_, _ = h.Write(eseed)
			xESeed := make([]byte, xSch.EncapsulationSeedSize())
			fESeed := make([]byte, frodo.EncapsulationSeedSize())
			_, _ = h.Read(xESeed)
			_, _ = h.Read(fESeed)
			xCt, xSS, err := xSch.EncapsulateDeterministically(xPk, xESeed)
			test.CheckNoErr(t, err, "classical EncapsulateDeterministically failed")
			fCt, fSS, err := frodo.EncapsulateDeterministically(fPk, fESeed)
			test.CheckNoErr(t, err, "FrodoKEM EncapsulateDeterministically failed")

			ct, ss, err := sch.EncapsulateDeterministically(pk, eseed)
			test.CheckNoErr(t, err, "EncapsulateDeterministically failed")
			test.CheckOk(bytes.Equal(ct, append(xCt, fCt...)), "ciphertext differs", t)
			test.CheckOk(bytes.Equal(ss, append(xSS, fSS...)), "shared secret differs", t)

			ss2, err := sch.Decapsulate(sk, ct)
			test.CheckNoErr(t, err, "Decapsulate failed")
			test.CheckOk(bytes.Equal(ss, ss2), "Decapsulate gave another secret", t)
		})
	}
}
