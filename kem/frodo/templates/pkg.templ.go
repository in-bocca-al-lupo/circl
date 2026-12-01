// +build ignore
// The previous line (and this one up to the warning below) is removed by the
// template generator.

// Code generated from pkg.templ.go. DO NOT EDIT.

// Package {{.Pkg}} implements the IND-CCA2 secure key encapsulation mechanism
// {{.Name}} as specified in draft-longa-cfrg-frodokem-03 and
// ISO/IEC 18033-2:2006/Amd 2.
{{- if .Ephemeral }}
//
// {{.Name}} is the ephemeral variant: it MUST NOT be used when a single
// public key may produce 2^8 or more ciphertexts (§8 of the draft). Use
// {{.Standard}} otherwise.
{{- end }}
package {{.Pkg}}

import (
	"bytes"
	cryptoRand "crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"io"

	"github.com/cloudflare/circl/internal/sha3"
	"github.com/cloudflare/circl/kem"
)

const (
	paramN = {{.N}}

	// Denoted by 'nHat' in the FrodoKEM spec.
	paramNbar = 8

	// Denoted by 'D' in the FrodoKEM spec. Since q = 2^16, arithmetic
	// modulo q is the natural uint16 wraparound.
	logQ = 16

	// Denoted by 'B' in the FrodoKEM spec.
	extractedBits = {{.B}}

	seedASize = 16

	// lensec/8: size of s, pkh, u and k.
	secSize = {{.SecSize}}

	// lenSE/8.
	seedSESize = {{.SeedSESize}}

	// lensalt/8.
	saltSize = {{.SaltSize}}

	matrixBpPackedSize = (logQ * paramN * paramNbar) / 8
	matrixCPackedSize  = (logQ * paramNbar * paramNbar) / 8
)

const (
	// Size of seed for NewKeyFromSeed.
	// = len(s) + len(seedSE) + len(z).
	KeySeedSize = secSize + seedSESize + seedASize

	// Size of seed for EncapsulateTo.
	// = len(u) + len(salt).
	EncapsulationSeedSize = secSize + saltSize

	// Size of the established shared key.
	SharedKeySize = secSize

	// Size of the encapsulated shared key.
	CiphertextSize = matrixBpPackedSize + matrixCPackedSize + saltSize

	// Size of a packed public key.
	PublicKeySize = seedASize + matrixBpPackedSize

	// Size of a packed private key.
	PrivateKeySize = secSize + PublicKeySize + 2*paramN*paramNbar + secSize
)

// cdfTable is T_X from Table 5 of the spec.
var cdfTable = [...]uint16{ {{- .CDF -}} }

// Multi-dimensional arrays are stored in 1-dimensional arrays in
// row-major order.
type (
	nByNbarU16    [paramN * paramNbar]uint16
	nbarByNU16    [paramNbar * paramN]uint16
	nbarByNbarU16 [paramNbar * paramNbar]uint16
)

// Type of a {{.Name}} public key
type PublicKey struct {
	seedA   [seedASize]byte
	matrixB nByNbarU16
}

// Type of a {{.Name}} private key
type PrivateKey struct {
	s  [secSize]byte
	pk *PublicKey

	// matrixS stores transpose(S).
	matrixS nbarByNU16

	// pkh = SHAKE(packed(pk)).
	hpk [secSize]byte
}

func newShake() sha3.State { return sha3.{{.Shake}}() }

// expandSeed reads the 16-bit little-endian strings r^(i) of the spec
// from xof into out.
func expandSeed(out []uint16, xof *sha3.State) {
	var buf [2 * paramN]byte
	for len(out) > 0 {
		n := min(len(out), paramN)
		_, _ = xof.Read(buf[:2*n])
		for i := range n {
			out[i] = binary.LittleEndian.Uint16(buf[2*i:])
		}
		out = out[n:]
	}
}

// genRow computes row i of A = Gen(seedA) using SHAKE128 (§6.7.2).
func genRow(row *[paramN]uint16, i int, seedA *[seedASize]byte, xof *sha3.State) {
	var in [2 + seedASize]byte
	binary.LittleEndian.PutUint16(in[:], uint16(i))
	copy(in[2:], seedA[:])
	xof.Reset()
	_, _ = xof.Write(in[:])
	expandSeed(row[:], xof)
}

// mulAddASPlusE computes out = A*S + E, where sT = transpose(S), generating
// A one row at a time.
func mulAddASPlusE(out *nByNbarU16, seedA *[seedASize]byte, sT *nbarByNU16, e *nByNbarU16) {
	var row [paramN]uint16
	xof := sha3.NewShake128()
	for i := range paramN {
		genRow(&row, i, seedA, &xof)
		for k := range paramNbar {
			sum := e[i*paramNbar+k]
			sk := sT[k*paramN : (k+1)*paramN]
			for j, a := range row {
				sum += a * sk[j]
			}
			out[i*paramNbar+k] = sum
		}
	}
}

// mulAddSAPlusE computes out = S'*A + E', generating A one row at a time.
func mulAddSAPlusE(out *nbarByNU16, s, e []uint16, seedA *[seedASize]byte) {
	var row [paramN]uint16
	xof := sha3.NewShake128()
	copy(out[:], e)
	for i := range paramN {
		genRow(&row, i, seedA, &xof)
		for k := range paramNbar {
			ski := s[k*paramN+i]
			ok := out[k*paramN : (k+1)*paramN]
			for j, a := range row {
				ok[j] += ski * a
			}
		}
	}
}

// mulAddSBPlusE computes out = S'*B + E".
func mulAddSBPlusE(out *nbarByNbarU16, s []uint16, b *nByNbarU16, e []uint16) {
	copy(out[:], e)
	for k := range paramNbar {
		sk := s[k*paramN : (k+1)*paramN]
		for i, ski := range sk {
			bi := b[i*paramNbar : (i+1)*paramNbar]
			for l := range paramNbar {
				out[k*paramNbar+l] += ski * bi[l]
			}
		}
	}
}

// mulBS computes out = B'*S, where sT = transpose(S).
func mulBS(out *nbarByNbarU16, bp *nbarByNU16, sT *nbarByNU16) {
	for k := range paramNbar {
		bk := bp[k*paramN : (k+1)*paramN]
		for l := range paramNbar {
			sl := sT[l*paramN : (l+1)*paramN]
			var sum uint16
			for j, b := range bk {
				sum += b * sl[j]
			}
			out[k*paramNbar+l] = sum
		}
	}
}

// sample maps uniform 16-bit strings to the error distribution X using
// inversion sampling in constant time (§6.5).
func sample(r []uint16) {
	for i, ri := range r {
		var e uint16
		sign := ri & 1
		t := ri >> 1
		for _, c := range cdfTable[:len(cdfTable)-1] {
			e += (c - t) >> 15
		}
		// If sign = 1, -sign = 0xFFFF flips the bits of e, and adding sign
		// completes the two's complement negation.
		r[i] = ((-sign) ^ e) + sign
	}
}

// pack implements Pack (§6.4) for D = 16: big-endian 16-bit coefficients.
func pack(out []byte, in []uint16) {
	for i, v := range in {
		binary.BigEndian.PutUint16(out[2*i:], v)
	}
}

// unpack implements Unpack (§6.4) for D = 16.
func unpack(out []uint16, in []byte) {
	for i := range out {
		out[i] = binary.BigEndian.Uint16(in[2*i:])
	}
}

// encodeMessage implements Encode (§6.3). Each group of extractedBits bytes
// of msg holds eight extractedBits-bit values, least significant bit first.
func encodeMessage(out *nbarByNbarU16, msg *[secSize]byte) {
	const mask = (1 << extractedBits) - 1
	var buf [8]byte
	for g := range paramNbar {
		copy(buf[:], msg[g*extractedBits:(g+1)*extractedBits])
		x := binary.LittleEndian.Uint64(buf[:])
		for j := range 8 {
			out[g*8+j] = uint16((x>>(j*extractedBits))&mask) << (logQ - extractedBits)
		}
	}
}

// decodeMessage implements Decode (§6.3): it rounds each entry to its
// extractedBits most significant bits.
func decodeMessage(out *[secSize]byte, m *nbarByNbarU16) {
	const mask = (1 << extractedBits) - 1
	var buf [8]byte
	for g := range paramNbar {
		var x uint64
		for j := range 8 {
			c := (m[g*8+j] + (1 << (logQ - extractedBits - 1))) >> (logQ - extractedBits)
			x |= uint64(c&mask) << (j * extractedBits)
		}
		binary.LittleEndian.PutUint64(buf[:], x)
		copy(out[g*extractedBits:(g+1)*extractedBits], buf[:extractedBits])
	}
}

// ctCompareU16 returns 0 if lhs and rhs are equal and 1 otherwise, in time
// independent of their contents.
func ctCompareU16(lhs, rhs []uint16) int {
	var v uint16
	for i := range lhs {
		v |= lhs[i] ^ rhs[i]
	}
	return int((v | -v) >> 15)
}

// NewKeyFromSeed derives a public/private keypair deterministically
// from the given seed = s || seedSE || z (KeyGenInternal, §7.1.1).
//
// Panics if seed is not of length KeySeedSize.
func newKeyFromSeed(seed []byte) (*PublicKey, *PrivateKey) {
	if len(seed) != KeySeedSize {
		panic("seed must be of length KeySeedSize")
	}

	var sk PrivateKey
	var pk PublicKey
	var E nByNbarU16

	// seedA = SHAKE(z, lenA)
	xof := newShake()
	_, _ = xof.Write(seed[secSize+seedSESize:])
	_, _ = xof.Read(pk.seedA[:])

	// (S^T, E) from SHAKE(0x5F || seedSE)
	xof.Reset()
	_, _ = xof.Write([]byte{0x5F})
	_, _ = xof.Write(seed[secSize : secSize+seedSESize])
	expandSeed(sk.matrixS[:], &xof)
	expandSeed(E[:], &xof)
	sample(sk.matrixS[:])
	sample(E[:])

	// B = A*S + E
	mulAddASPlusE(&pk.matrixB, &pk.seedA, &sk.matrixS, &E)

	copy(sk.s[:], seed[:secSize])
	sk.pk = &pk
	pk.hash(&sk.hpk)

	return &pk, &sk
}

// hash computes pkh = SHAKE(seedA || b, lensec).
func (pk *PublicKey) hash(out *[secSize]byte) {
	var ppk [PublicKeySize]byte
	pk.Pack(ppk[:])
	xof := newShake()
	_, _ = xof.Write(ppk[:])
	_, _ = xof.Read(out[:])
}

// GenerateKeyPair generates public and private keys using entropy from rand.
// If rand is nil, crypto/rand.Reader will be used.
func GenerateKeyPair(rand io.Reader) (*PublicKey, *PrivateKey, error) {
	var seed [KeySeedSize]byte
	if rand == nil {
		rand = cryptoRand.Reader
	}
	_, err := io.ReadFull(rand, seed[:])
	if err != nil {
		return nil, nil, err
	}
	pk, sk := newKeyFromSeed(seed[:])
	return pk, sk, nil
}

// encrypt computes B' and C = Enc(pk, u; seedSE), as shared by
// encapsulation (§7.2) and the re-encryption in decapsulation (§7.3).
func (pk *PublicKey) encrypt(bp *nbarByNU16, c *nbarByNbarU16, u *[secSize]byte, seedSE []byte) {
	var r [2*paramN*paramNbar + paramNbar*paramNbar]uint16
	sp := r[:paramN*paramNbar]
	ep := r[paramN*paramNbar : 2*paramN*paramNbar]
	epp := r[2*paramN*paramNbar:]

	xof := newShake()
	_, _ = xof.Write([]byte{0x96})
	_, _ = xof.Write(seedSE)
	expandSeed(r[:], &xof)
	sample(r[:])

	// B' = S'*A + E'
	mulAddSAPlusE(bp, sp, ep, &pk.seedA)

	// C = S'*B + E" + Encode(u)
	var v nbarByNbarU16
	mulAddSBPlusE(&v, sp, &pk.matrixB, epp)
	encodeMessage(c, u)
	for i := range c {
		c[i] += v[i]
	}
}

// g2 computes seedSE || k = SHAKE(pkh || u || salt).
func g2(out *[seedSESize + secSize]byte, pkh, u, salt []byte) {
	xof := newShake()
	_, _ = xof.Write(pkh)
	_, _ = xof.Write(u)
	_, _ = xof.Write(salt)
	_, _ = xof.Read(out[:])
}

// EncapsulateTo generates a shared key and a ciphertext containing said key
// from the public key and the randomness from seed = u || salt, and writes
// the shared key to ss and ciphertext to ct.
//
// Panics if ss, ct, or seed are not of length SharedKeySize, CiphertextSize
// and EncapsulationSeedSize respectively.
//
// seed may be nil, in which case crypto/rand.Reader is used to generate one.
func (pk *PublicKey) EncapsulateTo(ct, ss, seed []byte) {
	if seed == nil {
		seed = make([]byte, EncapsulationSeedSize)
		if _, err := cryptoRand.Read(seed); err != nil {
			panic(err)
		}
	}
	if len(seed) != EncapsulationSeedSize {
		panic("seed must be of length EncapsulationSeedSize")
	}
	if len(ct) != CiphertextSize {
		panic("ct must be of length CiphertextSize")
	}
	if len(ss) != SharedKeySize {
		panic("ss must be of length SharedKeySize")
	}

	var u [secSize]byte
	copy(u[:], seed[:secSize])
	salt := seed[secSize:]

	var pkh [secSize]byte
	pk.hash(&pkh)

	var G2out [seedSESize + secSize]byte
	g2(&G2out, pkh[:], u[:], salt)

	var bp nbarByNU16
	var c nbarByNbarU16
	pk.encrypt(&bp, &c, &u, G2out[:seedSESize])

	pack(ct[:matrixBpPackedSize], bp[:])
	pack(ct[matrixBpPackedSize:matrixBpPackedSize+matrixCPackedSize], c[:])
	copy(ct[matrixBpPackedSize+matrixCPackedSize:], salt)

	// ss = SHAKE(c1 || c2 || salt || k, lensec)
	xof := newShake()
	_, _ = xof.Write(ct)
	_, _ = xof.Write(G2out[seedSESize:])
	_, _ = xof.Read(ss)
}

// DecapsulateTo computes the shared key that is encapsulated in ct
// from the private key.
//
// Panics if ct or ss are not of length CiphertextSize and SharedKeySize
// respectively.
func (sk *PrivateKey) DecapsulateTo(ss, ct []byte) {
	if len(ct) != CiphertextSize {
		panic("ct must be of length CiphertextSize")
	}
	if len(ss) != SharedKeySize {
		panic("ss must be of length SharedKeySize")
	}

	var bp, bbp nbarByNU16
	var c, cc, m nbarByNbarU16
	unpack(bp[:], ct[:matrixBpPackedSize])
	unpack(c[:], ct[matrixBpPackedSize:matrixBpPackedSize+matrixCPackedSize])
	salt := ct[matrixBpPackedSize+matrixCPackedSize:]

	// M = C - B'*S, u' = Decode(M)
	mulBS(&m, &bp, &sk.matrixS)
	for i := range m {
		m[i] = c[i] - m[i]
	}
	var u [secSize]byte
	decodeMessage(&u, &m)

	var G2out [seedSESize + secSize]byte
	g2(&G2out, sk.hpk[:], u[:], salt)
	sk.pk.encrypt(&bbp, &cc, &u, G2out[:seedSESize])

	// kHat = k' if B' == B" and C == C', else s. The selection must not
	// branch on secret data, see:
	//     Qian Guo, Thomas Johansson, Alexander Nilsson. A key-recovery timing
	//     attack on post-quantum primitives using the Fujisaki-Okamoto
	//     transformation and its application on FrodoKEM. In CRYPTO 2020.
	kHat := G2out[seedSESize:]
	selector := ctCompareU16(bp[:], bbp[:]) | ctCompareU16(c[:], cc[:])
	subtle.ConstantTimeCopy(selector, kHat, sk.s[:])

	// ss = SHAKE(c1 || c2 || salt || kHat, lensec)
	xof := newShake()
	_, _ = xof.Write(ct)
	_, _ = xof.Write(kHat)
	_, _ = xof.Read(ss)
}

// Packs sk to buf as s || seedA || b || S^T || pkh.
//
// Panics if buf is not of size PrivateKeySize.
func (sk *PrivateKey) Pack(buf []byte) {
	if len(buf) != PrivateKeySize {
		panic("buf must be of length PrivateKeySize")
	}
	copy(buf[:secSize], sk.s[:])
	buf = buf[secSize:]
	sk.pk.Pack(buf[:PublicKeySize])
	buf = buf[PublicKeySize:]
	for i, v := range sk.matrixS {
		binary.LittleEndian.PutUint16(buf[2*i:], v)
	}
	copy(buf[2*len(sk.matrixS):], sk.hpk[:])
}

// Unpacks sk from buf.
//
// Panics if buf is not of size PrivateKeySize.
func (sk *PrivateKey) Unpack(buf []byte) {
	if len(buf) != PrivateKeySize {
		panic("buf must be of length PrivateKeySize")
	}
	copy(sk.s[:], buf[:secSize])
	buf = buf[secSize:]
	sk.pk = new(PublicKey)
	sk.pk.Unpack(buf[:PublicKeySize])
	buf = buf[PublicKeySize:]
	for i := range sk.matrixS {
		sk.matrixS[i] = binary.LittleEndian.Uint16(buf[2*i:])
	}
	copy(sk.hpk[:], buf[2*len(sk.matrixS):])
}

// Packs pk to buf as seedA || b.
//
// Panics if buf is not of size PublicKeySize.
func (pk *PublicKey) Pack(buf []byte) {
	if len(buf) != PublicKeySize {
		panic("buf must be of length PublicKeySize")
	}
	copy(buf[:seedASize], pk.seedA[:])
	pack(buf[seedASize:], pk.matrixB[:])
}

// Unpacks pk from buf. Every byte string of length PublicKeySize is a valid
// public key since q = 2^16.
//
// Panics if buf is not of size PublicKeySize.
func (pk *PublicKey) Unpack(buf []byte) {
	if len(buf) != PublicKeySize {
		panic("buf must be of length PublicKeySize")
	}
	copy(pk.seedA[:], buf[:seedASize])
	unpack(pk.matrixB[:], buf[seedASize:])
}

// Boilerplate down below for the KEM scheme API.

type scheme struct{}

var sch kem.Scheme = &scheme{}

// Scheme returns a KEM interface.
func Scheme() kem.Scheme { return sch }

func (*scheme) Name() string               { return "{{.Name}}" }
func (*scheme) PublicKeySize() int         { return PublicKeySize }
func (*scheme) PrivateKeySize() int        { return PrivateKeySize }
func (*scheme) SeedSize() int              { return KeySeedSize }
func (*scheme) SharedKeySize() int         { return SharedKeySize }
func (*scheme) CiphertextSize() int        { return CiphertextSize }
func (*scheme) EncapsulationSeedSize() int { return EncapsulationSeedSize }

func (sk *PrivateKey) Scheme() kem.Scheme { return sch }
func (pk *PublicKey) Scheme() kem.Scheme  { return sch }

func (sk *PrivateKey) MarshalBinary() ([]byte, error) {
	var ret [PrivateKeySize]byte
	sk.Pack(ret[:])
	return ret[:], nil
}

func (sk *PrivateKey) Equal(other kem.PrivateKey) bool {
	oth, ok := other.(*PrivateKey)
	if !ok {
		return false
	}
	if sk.pk == nil && oth.pk == nil {
		return true
	}
	if sk.pk == nil || oth.pk == nil {
		return false
	}
	return ctCompareU16(sk.matrixS[:], oth.matrixS[:]) == 0 &&
		subtle.ConstantTimeCompare(sk.s[:], oth.s[:]) == 1 &&
		sk.pk.Equal(oth.pk) &&
		bytes.Equal(sk.hpk[:], oth.hpk[:])
}

func (pk *PublicKey) Equal(other kem.PublicKey) bool {
	oth, ok := other.(*PublicKey)
	if !ok {
		return false
	}
	if pk == nil || oth == nil {
		return pk == oth
	}
	return pk.seedA == oth.seedA && pk.matrixB == oth.matrixB
}

func (sk *PrivateKey) Public() kem.PublicKey {
	return sk.pk
}

func (pk *PublicKey) MarshalBinary() ([]byte, error) {
	var ret [PublicKeySize]byte
	pk.Pack(ret[:])
	return ret[:], nil
}

func (*scheme) GenerateKeyPair() (kem.PublicKey, kem.PrivateKey, error) {
	return GenerateKeyPair(cryptoRand.Reader)
}

func (*scheme) DeriveKeyPair(seed []byte) (kem.PublicKey, kem.PrivateKey) {
	if len(seed) != KeySeedSize {
		panic(kem.ErrSeedSize)
	}
	return newKeyFromSeed(seed)
}

func (*scheme) Encapsulate(pk kem.PublicKey) (ct, ss []byte, err error) {
	pub, ok := pk.(*PublicKey)
	if !ok || pub == nil {
		return nil, nil, kem.ErrTypeMismatch
	}
	ct = make([]byte, CiphertextSize)
	ss = make([]byte, SharedKeySize)
	pub.EncapsulateTo(ct, ss, nil)
	return ct, ss, nil
}

func (*scheme) EncapsulateDeterministically(
	pk kem.PublicKey, seed []byte,
) (ct, ss []byte, err error) {
	if len(seed) != EncapsulationSeedSize {
		return nil, nil, kem.ErrSeedSize
	}
	pub, ok := pk.(*PublicKey)
	if !ok || pub == nil {
		return nil, nil, kem.ErrTypeMismatch
	}
	ct = make([]byte, CiphertextSize)
	ss = make([]byte, SharedKeySize)
	pub.EncapsulateTo(ct, ss, seed)
	return ct, ss, nil
}

func (*scheme) Decapsulate(sk kem.PrivateKey, ct []byte) ([]byte, error) {
	if len(ct) != CiphertextSize {
		return nil, kem.ErrCiphertextSize
	}
	priv, ok := sk.(*PrivateKey)
	if !ok || priv == nil || priv.pk == nil {
		return nil, kem.ErrTypeMismatch
	}
	ss := make([]byte, SharedKeySize)
	priv.DecapsulateTo(ss, ct)
	return ss, nil
}

func (*scheme) UnmarshalBinaryPublicKey(buf []byte) (kem.PublicKey, error) {
	if len(buf) != PublicKeySize {
		return nil, kem.ErrPubKeySize
	}
	var ret PublicKey
	ret.Unpack(buf)
	return &ret, nil
}

// UnmarshalBinaryPrivateKey parses a private key, rejecting keys whose pkh
// does not match the embedded public key.
func (*scheme) UnmarshalBinaryPrivateKey(buf []byte) (kem.PrivateKey, error) {
	if len(buf) != PrivateKeySize {
		return nil, kem.ErrPrivKeySize
	}
	var ret PrivateKey
	ret.Unpack(buf)
	var hpk [secSize]byte
	ret.pk.hash(&hpk)
	if subtle.ConstantTimeCompare(hpk[:], ret.hpk[:]) != 1 {
		return nil, kem.ErrPrivKey
	}
	return &ret, nil
}
