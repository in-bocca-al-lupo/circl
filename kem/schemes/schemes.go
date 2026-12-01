// Package schemes contains a register of KEM schemes.
//
// # Schemes Implemented
//
// Based on standard elliptic curves:
//
//	HPKE_KEM_P256_HKDF_SHA256, HPKE_KEM_P384_HKDF_SHA384, HPKE_KEM_P521_HKDF_SHA512
//
// Based on standard Diffie-Hellman functions:
//
//	HPKE_KEM_X25519_HKDF_SHA256, HPKE_KEM_X448_HKDF_SHA512
//
// Post-quantum kems:
//
//	FrodoKEM-640-SHAKE, FrodoKEM-640-SHAKE-Salted, FrodoKEM-976-SHAKE, FrodoKEM-1344-SHAKE
//	eFrodoKEM-976-SHAKE, eFrodoKEM-1344-SHAKE
//	Kyber512, Kyber768, Kyber1024
//	ML-KEM-512, ML-KEM-768, ML-KEM-1024
//
// Hybrid kems:
//
//	Kyber512-X25519, Kyber768-X25519, Kyber768-X448, Kyber1024-X448
//	P256Kyber768Draft00, X25519MLKEM768
//	X25519-FrodoKEM-976-SHAKE, X448-FrodoKEM-976-SHAKE
//	X-Wing
package schemes

import (
	"strings"

	"github.com/cloudflare/circl/hpke"
	"github.com/cloudflare/circl/kem"
	"github.com/cloudflare/circl/kem/frodo/efrodo1344shake"
	"github.com/cloudflare/circl/kem/frodo/efrodo976shake"
	"github.com/cloudflare/circl/kem/frodo/frodo1344shake"
	"github.com/cloudflare/circl/kem/frodo/frodo640shake"
	"github.com/cloudflare/circl/kem/frodo/frodo640shakesalted"
	"github.com/cloudflare/circl/kem/frodo/frodo976shake"
	"github.com/cloudflare/circl/kem/hybrid"
	"github.com/cloudflare/circl/kem/kyber/kyber1024"
	"github.com/cloudflare/circl/kem/kyber/kyber512"
	"github.com/cloudflare/circl/kem/kyber/kyber768"
	"github.com/cloudflare/circl/kem/mlkem/mlkem1024"
	"github.com/cloudflare/circl/kem/mlkem/mlkem512"
	"github.com/cloudflare/circl/kem/mlkem/mlkem768"
	"github.com/cloudflare/circl/kem/xwing"
)

var allSchemes = [...]kem.Scheme{
	hpke.KEM_P256_HKDF_SHA256.Scheme(),
	hpke.KEM_P384_HKDF_SHA384.Scheme(),
	hpke.KEM_P521_HKDF_SHA512.Scheme(),
	hpke.KEM_X25519_HKDF_SHA256.Scheme(),
	hpke.KEM_X448_HKDF_SHA512.Scheme(),
	frodo640shake.Scheme(),
	frodo640shakesalted.Scheme(),
	frodo976shake.Scheme(),
	frodo1344shake.Scheme(),
	efrodo976shake.Scheme(),
	efrodo1344shake.Scheme(),
	kyber512.Scheme(),
	kyber768.Scheme(),
	kyber1024.Scheme(),
	mlkem512.Scheme(),
	mlkem768.Scheme(),
	mlkem1024.Scheme(),
	hybrid.Kyber512X25519(),
	hybrid.Kyber768X25519(),
	hybrid.Kyber768X448(),
	hybrid.Kyber1024X448(),
	hybrid.P256Kyber768Draft00(),
	hybrid.X25519MLKEM768(),
	hybrid.X25519FrodoKEM976SHAKE(),
	hybrid.X448FrodoKEM976SHAKE(),
	xwing.Scheme(),
}

var allSchemeNames map[string]kem.Scheme

func init() {
	allSchemeNames = make(map[string]kem.Scheme)
	for _, scheme := range allSchemes {
		allSchemeNames[strings.ToLower(scheme.Name())] = scheme
	}
}

// ByName returns the scheme with the given name and nil if it is not
// supported.
//
// Names are case insensitive.
func ByName(name string) kem.Scheme {
	return allSchemeNames[strings.ToLower(name)]
}

// All returns all KEM schemes supported.
func All() []kem.Scheme { a := allSchemes; return a[:] }
