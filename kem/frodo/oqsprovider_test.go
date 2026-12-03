package frodo

import (
	"bytes"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cloudflare/circl/kem"
	"github.com/cloudflare/circl/kem/hybrid"
	"github.com/cloudflare/circl/kem/schemes"
)

// Vectors in testdata/oqsprovider were produced by encapsulating, with
// oqs-provider bad5f86 (on liboqs 43f2367) through EVP_PKEY_encapsulate, to
// the public key that DeriveKeyPair(seed) gives here. Each file holds the
// scheme name, then the seed, ciphertext and shared secret in hex. They check
// that this package decapsulates the ciphertexts of an independent
// implementation, and that FrodoKEM-640-SHAKE here is liboqs's
// eFrodoKEM-640-SHAKE.
func TestOQSProviderVectors(t *testing.T) {
	for group, want := range map[string]kem.Scheme{
		"x448_frodo976shake": hybrid.X448FrodoKEM976SHAKE(),
		"frodo640shake":      schemes.ByName("FrodoKEM-640-SHAKE-Salted"),
		"efrodo640shake":     schemes.ByName("FrodoKEM-640-SHAKE"),
	} {
		t.Run(group, func(t *testing.T) {
			data, err := os.ReadFile(filepath.Clean(filepath.Join("testdata", "oqsprovider", group+".txt")))
			if err != nil {
				t.Fatal(err)
			}
			lines := strings.Split(strings.TrimSpace(string(data)), "\n")
			if lines[0] != want.Name() {
				t.Fatalf("scheme %q, want %q", lines[0], want.Name())
			}
			v := map[string][]byte{}
			for _, l := range lines[1:] {
				k, h, _ := strings.Cut(l, " ")
				if v[k], err = hex.DecodeString(h); err != nil {
					t.Fatal(err)
				}
			}
			_, sk := want.DeriveKeyPair(v["seed"])
			ss, err := want.Decapsulate(sk, v["ct"])
			if err != nil || !bytes.Equal(ss, v["ss"]) {
				t.Fatalf("shared secret mismatch (err %v)", err)
			}
		})
	}
}
