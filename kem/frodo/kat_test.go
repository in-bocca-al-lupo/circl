package frodo

// Code to generate the NIST "PQCsignKAT" test vectors.
// See PQCsignKAT_sign.c and randombytes.c in the reference implementation.

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"io"
	"testing"

	"github.com/cloudflare/circl/internal/nist"
	"github.com/cloudflare/circl/internal/test"
	"github.com/cloudflare/circl/kem/schemes"
)

func TestPQCgenKATKem(t *testing.T) {
	// The reference .rsp files of the ephemeral variants use the name of the
	// standard variant in their header, so header is given separately.
	kats := []struct {
		name   string
		header string
		want   string
	}{
		// Computed from:
		// https://github.com/microsoft/PQCrypto-LWEKE/blob/66fc7744c3aae6acfc5fcc587ec7f2cdec48d216/KAT/PQCkemKAT_19888_shake.rsp
		// The same file is eFrodoKEM/KAT/PQCkemKAT_19888_shake.rsp at e1edeb3af1.
		{"FrodoKEM-640-SHAKE", "FrodoKEM-640-SHAKE", "604a10cfc871dfaed9cb5b057c644ab03b16852cea7f39bc7f9831513b5b1cfa"},

		// Computed from the SHA-256 of FrodoKEM/KAT/PQCkemKAT_{19888,31296,43088}_shake.rsp and
		// eFrodoKEM/KAT/PQCkemKAT_{31296,43088}_shake.rsp at
		// https://github.com/microsoft/PQCrypto-LWEKE/tree/e1edeb3af1
		{"FrodoKEM-640-SHAKE-Salted", "FrodoKEM-640-SHAKE", "712ed35063d8b8329f610c42d6e3037cd1c24346f85f21651e927d6cb7057b0d"},
		{"FrodoKEM-976-SHAKE", "FrodoKEM-976-SHAKE", "e29858b32dbd88f926e2a45d3d464812642e1df7cd45fcf9c3db4b4c683f45f0"},
		{"FrodoKEM-1344-SHAKE", "FrodoKEM-1344-SHAKE", "05cdb3dad681f448da3b86eaa8404e6555593199b4311b6738fcfabf79f288dd"},
		{"eFrodoKEM-976-SHAKE", "FrodoKEM-976-SHAKE", "32b0ad60047273fb52696f0516acac7ed083e31f5478b416d579ae5e8d8e734c"},
		{"eFrodoKEM-1344-SHAKE", "FrodoKEM-1344-SHAKE", "591adc09a718afbc0ac36e1f57a191e557fe4eec7899e078104b9706b75e2f96"},
	}
	for _, kat := range kats {
		t.Run(kat.name, func(t *testing.T) {
			testPQCgenKATKem(t, kat.name, kat.header, kat.want)
		})
	}
}

func testPQCgenKATKem(t *testing.T, name, header, expected string) {
	scheme := schemes.ByName(name)
	if scheme == nil {
		t.Fatal()
	}

	var seed [48]byte
	kseed := make([]byte, scheme.SeedSize())
	eseed := make([]byte, scheme.EncapsulationSeedSize())
	for i := 0; i < 48; i++ {
		seed[i] = byte(i)
	}
	f := sha256.New()
	g := nist.NewDRBG(&seed)
	mustWrite(t, f, "# %s\n\n", header)
	for i := 0; i < 100; i++ {
		g.Fill(seed[:])
		mustWrite(t, f, "count = %d\n", i)
		mustWrite(t, f, "seed = %X\n", seed)

		g2 := nist.NewDRBG(&seed)

		g2.Fill(kseed[:])

		pk, sk := scheme.DeriveKeyPair(kseed)
		ppk, _ := pk.MarshalBinary()
		psk, _ := sk.MarshalBinary()

		g2.Fill(eseed)
		ct, ss, err := scheme.EncapsulateDeterministically(pk, eseed)
		if err != nil {
			t.Fatal(err)
		}
		ss2, _ := scheme.Decapsulate(sk, ct)
		if !bytes.Equal(ss, ss2) {
			t.Fatal()
		}
		mustWrite(t, f, "pk = %X\n", ppk)
		mustWrite(t, f, "sk = %X\n", psk)
		mustWrite(t, f, "ct = %X\n", ct)
		mustWrite(t, f, "ss = %X\n\n", ss)
	}
	if fmt.Sprintf("%x", f.Sum(nil)) != expected {
		t.Fatal()
	}
}

func mustWrite(t *testing.T, f io.Writer, format string, data any) {
	_, err := fmt.Fprintf(f, format, data)
	test.CheckNoErr(t, err, "fprintf failed")
}
