//go:generate go run gen.go

// Package frodo provides the key encapsulation mechanism FrodoKEM.
//
// The frodo640shake package is compatible with the implementation submitted
// to round 3 of the NIST PQC competition [1], which corresponds to
// eFrodoKEM-640-SHAKE in [3]. It draws heavily from the PQClean
// implementation [2].
//
// The frodo640shakesalted, frodo976shake and frodo1344shake packages
// implement the standard (salted) FrodoKEM-640-SHAKE, FrodoKEM-976-SHAKE and
// FrodoKEM-1344-SHAKE, and the efrodo976shake and efrodo1344shake packages
// implement the ephemeral eFrodoKEM-976-SHAKE and eFrodoKEM-1344-SHAKE, as
// specified in [3] and ISO/IEC 18033-2:2006/Amd 2. They are generated from
// templates/pkg.templ.go by gen.go.
//
// The scheme name FrodoKEM-640-SHAKE-Salted is specific to this library:
// the specification and liboqs call that scheme FrodoKEM-640-SHAKE, a name
// this library already uses for the round 3 (ephemeral) variant.
//
// The salted and ephemeral packages above are experimental research code that
// has not been independently audited, and they are not intended for production use.
//
// FrodoKEM is based on the plain (unstructured) Learning With Errors problem,
// so it does not rely on the algebraic ring or module structure that
// ML-KEM uses.
//
// References:
//
//	[1] https://frodokem.org/files/FrodoKEM-specification-20210604.pdf
//	[2] https://github.com/PQClean/PQClean/tree/master/crypto_kem/frodokem640shake/clean
//	[3] https://datatracker.ietf.org/doc/draft-longa-cfrg-frodokem/03/
package frodo
