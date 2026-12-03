// +build ignore
// The previous line (and this one up to the warning below) is removed by the
// template generator.

// Code generated from pkg.templ.go. DO NOT EDIT.

// Package {{.Pkg}} implements the IND-CCA2 secure key encapsulation mechanism
// {{.Name}} as specified in draft-longa-cfrg-frodokem-03 and
// ISO/IEC 18033-2:2006/Amd 2.
{{- if ne .SchemeName .Name }}
//
// Its scheme name is {{.SchemeName}}, since the name {{.Name}} is used by
// the frodo640shake package for the round 3 version, which is
// eFrodoKEM-640-SHAKE.
{{- end }}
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
	"github.com/cloudflare/circl/simd/keccakf1600"
)

const (
	paramN = {{.N}}

	// Denoted by 'nHat' in the FrodoKEM spec.
	paramNbar = 8

	// Denoted by 'D' in the FrodoKEM spec. Arithmetic is done modulo 2^16
	// (the natural uint16 wraparound) and reduced modulo q = 2^logQ with
	// qMask where needed; for logQ = 16 the reduction is a no-op.
	logQ  = {{.LogQ}}
	qMask = (1 << logQ) - 1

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
	// Size of seed for DeriveKeyPair.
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
	var buf [512]byte
	for len(out) > 0 {
		n := min(len(out), len(buf)/2)
		_, _ = xof.Read(buf[:2*n])
		for i := range n {
			out[i] = binary.LittleEndian.Uint16(buf[2*i:])
		}
		out = out[n:]
	}
}

// Number of rows of A generated at once: one per instance of the four-way
// Keccak-f[1600].
const rowsPerPass = 4

// Number of 64-bit words holding a row of A, four entries per word.
const rowWords = paramN / 4

// rowBlock holds rowsPerPass consecutive rows of A, each as 64-bit words
// holding four consecutive entries, least significant first. paramN is a
// multiple of 4.
type rowBlock [rowsPerPass][rowWords]uint64

// The matrix products involving A process two 16-bit entries at a time,
// held in the low and high 32 bits of a uint64. As products of 16-bit
// values fit in 32 bits, the low half of x+a*y, where x and y are such
// words, a is a 16-bit scalar and the halves of x are less than 2^16,
// does not carry into the high half. Masking the result with swarMask after
// each such step thus keeps both halves correct modulo 2^16, and hence
// modulo q.
const swarMask = 0x0000FFFF0000FFFF

// nbarByNSWAR stores an nbar-by-n matrix with its rows in the above
// representation: word 2m of a row holds the entries 4m and 4m+2, and word
// 2m+1 the entries 4m+1 and 4m+3.
type nbarByNSWAR [paramNbar][2 * rowWords]uint64

// toSWAR converts the four consecutive entries in v into the words of
// nbarByNSWAR.
func toSWAR(v uint64) (even, odd uint64) {
	return v & swarMask, (v >> 16) & swarMask
}

// rowToSWAR converts a row of entries into the nbarByNSWAR representation.
func rowToSWAR(out *[2 * rowWords]uint64, in *[paramN]uint16) {
	for m := range rowWords {
		out[2*m] = uint64(in[4*m]) | uint64(in[4*m+2])<<32
		out[2*m+1] = uint64(in[4*m+1]) | uint64(in[4*m+3])<<32
	}
}

// useX4 reports whether to generate the rows of A four at a time with the
// four-way Keccak-f[1600].
var useX4 = keccakf1600.IsEnabledX4()

// genRows computes rows i, ..., i+rowsPerPass-1 of A = Gen(seedA) using
// SHAKE128 (§6.7.2): row i is SHAKE128(le16(i) || seedA, 2n bytes) read
// as 16-bit little-endian entries.
func genRows(rows *rowBlock, i int, seedA *[seedASize]byte, xof *sha3.State) {
	if useX4 {
		genRowsX4(rows, i, seedA)
		return
	}
	var in [2 + seedASize]byte
	var buf [8 * rowWords]byte
	copy(in[2:], seedA[:])
	for r := range rows {
		binary.LittleEndian.PutUint16(in[:], uint16(i+r))
		xof.Reset()
		_, _ = xof.Write(in[:])
		_, _ = xof.Read(buf[:])
		for m := range rows[r] {
			rows[r][m] = binary.LittleEndian.Uint64(buf[8*m:])
		}
	}
}

// genRowsX4 is genRows running the four SHAKE128 instances in parallel.
func genRowsX4(rows *rowBlock, i int, seedA *[seedASize]byte) {
	// Rate of SHAKE128 in 64-bit lanes.
	const rate = 168 / 8

	var perm keccakf1600.StateX4
	state := perm.Initialize(false)

	// Absorb le16(i+r) || seedA (18 bytes), the SHAKE domain separator
	// 0x1F and the final bit of padding.
	s0 := binary.LittleEndian.Uint64(seedA[0:])
	s1 := binary.LittleEndian.Uint64(seedA[6:])
	s2 := uint64(binary.LittleEndian.Uint16(seedA[14:]))
	for r := range rows {
		state[0*4+r] = uint64(uint16(i+r)) | s0<<16
		state[1*4+r] = s1
		state[2*4+r] = s2 | 0x1F<<16
		state[(rate-1)*4+r] = 0x80 << 56
	}

	for off := 0; off < rowWords; off += rate {
		perm.Permute()
		n := min(rate, rowWords-off)
		for r := range rows {
			row := rows[r][off : off+n]
			for l := range row {
				row[l] = state[4*l+r]
			}
		}
	}
}

// mulAddASPlusE computes out = A*S + E, where sT = transpose(S), generating
// A rowsPerPass rows at a time. E is sampled from xofE as needed.
//
// Rows i and i+1 of A are processed together: word j of pair holds entry
// j of row i in its low half and that of row i+1 in its high half (see
// swarMask).
func mulAddASPlusE(out *nByNbarU16, seedA *[seedASize]byte, sT *nbarByNU16, xofE *sha3.State) {
	var rows rowBlock
	var pair [paramN]uint64
	var e [rowsPerPass * paramNbar]uint16
	xof := sha3.NewShake128()
	for i := 0; i < paramN; i += rowsPerPass {
		genRows(&rows, i, seedA, &xof)
		expandSeed(e[:], xofE)
		sample(e[:])
		for r := 0; r < rowsPerPass; r += 2 {
			r0, r1 := &rows[r], &rows[r+1]
			for m := range rowWords {
				v, w := r0[m], r1[m]
				pair[4*m] = v&0xFFFF | (w&0xFFFF)<<32
				pair[4*m+1] = (v>>16)&0xFFFF | ((w>>16)&0xFFFF)<<32
				pair[4*m+2] = (v>>32)&0xFFFF | ((w>>32)&0xFFFF)<<32
				pair[4*m+3] = v>>48 | (w>>48)<<32
			}
			// Accumulators for the entries (i+r, k) and (i+r+1, k) of out.
			var acc [paramNbar]uint64
			for k := range acc {
				acc[k] = uint64(e[r*paramNbar+k]) | uint64(e[(r+1)*paramNbar+k])<<32
			}
			c0, c1, c2, c3 := acc[0], acc[1], acc[2], acc[3]
			c4, c5, c6, c7 := acc[4], acc[5], acc[6], acc[7]
			for j, x := range &pair {
				c0 = (c0 + x*uint64(sT[0*paramN+j])) & swarMask
				c1 = (c1 + x*uint64(sT[1*paramN+j])) & swarMask
				c2 = (c2 + x*uint64(sT[2*paramN+j])) & swarMask
				c3 = (c3 + x*uint64(sT[3*paramN+j])) & swarMask
				c4 = (c4 + x*uint64(sT[4*paramN+j])) & swarMask
				c5 = (c5 + x*uint64(sT[5*paramN+j])) & swarMask
				c6 = (c6 + x*uint64(sT[6*paramN+j])) & swarMask
				c7 = (c7 + x*uint64(sT[7*paramN+j])) & swarMask
			}
			acc = [paramNbar]uint64{c0, c1, c2, c3, c4, c5, c6, c7}
			for k, a := range acc {
				out[(i+r)*paramNbar+k] = uint16(a)
				out[(i+r+1)*paramNbar+k] = uint16(a >> 32)
			}
		}
	}
}

// mulAddSAPlusE computes bp = S'*A + bp, generating A rowsPerPass rows at
// a time.
func mulAddSAPlusE(bp *nbarByNSWAR, s *nbarByNU16, seedA *[seedASize]byte) {
	var rows rowBlock
	var aw [rowsPerPass][2 * rowWords]uint64
	xof := sha3.NewShake128()
	for i := 0; i < paramN; i += rowsPerPass {
		genRows(&rows, i, seedA, &xof)
		for r := range rows {
			ar := &aw[r]
			for m, v := range &rows[r] {
				ar[2*m], ar[2*m+1] = toSWAR(v)
			}
		}
		a0, a1, a2, a3 := &aw[0], &aw[1], &aw[2], &aw[3]
		for k := range bp {
			sk := (*[rowsPerPass]uint16)(s[k*paramN+i:])
			s0, s1, s2, s3 := uint64(sk[0]), uint64(sk[1]), uint64(sk[2]), uint64(sk[3])
			bk := &bp[k]
			for j := range bk {
				t := bk[j]
				t = (t + s0*a0[j]) & swarMask
				t = (t + s1*a1[j]) & swarMask
				t = (t + s2*a2[j]) & swarMask
				t = (t + s3*a3[j]) & swarMask
				bk[j] = t
			}
		}
	}
}

// mulAddSBPlusE computes out = S'*B + E".
func mulAddSBPlusE(out *nbarByNbarU16, s *nbarByNU16, b *nByNbarU16, e *nbarByNbarU16) {
	*out = *e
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

// mulBS computes out = B'*S, where sT = transpose(S) and B' is given packed.
func mulBS(out *nbarByNbarU16, bp []byte, sT *nbarByNU16) {
	var bk [paramN]uint16
	for k := range paramNbar {
		unpack16(bk[:], bp[2*k*paramN:2*(k+1)*paramN])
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

// packSWAR is pack for a matrix in the nbarByNSWAR representation.
func packSWAR(out []byte, in *nbarByNSWAR) {
	for k := range in {
		row := in[k][:]
		dst := out[2*k*paramN : 2*(k+1)*paramN]
		for m := range rowWords {
			even, odd := row[2*m], row[2*m+1]
			binary.BigEndian.PutUint16(dst[8*m:], uint16(even))
			binary.BigEndian.PutUint16(dst[8*m+2:], uint16(odd))
			binary.BigEndian.PutUint16(dst[8*m+4:], uint16(even>>32))
			binary.BigEndian.PutUint16(dst[8*m+6:], uint16(odd>>32))
		}
	}
}

// ctComparePackedSWAR returns 0 if lhs equals the matrix packed in rhs and
// 1 otherwise, in time independent of their contents.
func ctComparePackedSWAR(lhs *nbarByNSWAR, rhs []byte) int {
	var v uint16
	for k := range lhs {
		row := lhs[k][:]
		src := rhs[2*k*paramN : 2*(k+1)*paramN]
		for m := range rowWords {
			even, odd := row[2*m], row[2*m+1]
			v |= uint16(even)&qMask ^ binary.BigEndian.Uint16(src[8*m:])
			v |= uint16(odd)&qMask ^ binary.BigEndian.Uint16(src[8*m+2:])
			v |= uint16(even>>32)&qMask ^ binary.BigEndian.Uint16(src[8*m+4:])
			v |= uint16(odd>>32)&qMask ^ binary.BigEndian.Uint16(src[8*m+6:])
		}
	}
	return int((v | -v) >> 15)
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

// pack implements Pack (§6.4): the logQ-bit coefficients of in, reduced
// modulo q, are concatenated most significant bit first.
func pack(out []byte, in []uint16) {
	if logQ == 16 {
		pack16(out, in)
		return
	}
	var acc uint32
	bits, j := 0, 0
	for _, v := range in {
		acc = acc<<logQ | uint32(v&qMask)
		bits += logQ
		for bits >= 8 {
			bits -= 8
			out[j] = byte(acc >> bits)
			j++
		}
	}
}

// unpack implements Unpack (§6.4). Every byte string of the right length
// is a valid encoding.
func unpack(out []uint16, in []byte) {
	if logQ == 16 {
		unpack16(out, in)
		return
	}
	var acc uint32
	bits, j := 0, 0
	for i := range out {
		for bits < logQ {
			acc = acc<<8 | uint32(in[j])
			j++
			bits += 8
		}
		bits -= logQ
		out[i] = uint16(acc>>bits) & qMask
	}
}

// pack16 packs 16-bit coefficients big-endian, which is Pack for logQ = 16
// and the internal representation of B' otherwise.
func pack16(out []byte, in []uint16) {
	for i, v := range in {
		binary.BigEndian.PutUint16(out[2*i:], v)
	}
}

// unpack16 is the inverse of pack16.
func unpack16(out []uint16, in []byte) {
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
			c := (m[g*8+j]&qMask + (1 << (logQ - extractedBits - 1))) >> (logQ - extractedBits)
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

// newKeyFromSeed derives a public/private keypair deterministically
// from the given seed = s || seedSE || z (KeyGenInternal, §7.1.1).
//
// Panics if seed is not of length KeySeedSize.
func newKeyFromSeed(seed []byte) (*PublicKey, *PrivateKey) {
	if len(seed) != KeySeedSize {
		panic("seed must be of length KeySeedSize")
	}

	var sk PrivateKey
	var pk PublicKey

	// seedA = SHAKE(z, lenA)
	xof := newShake()
	_, _ = xof.Write(seed[secSize+seedSESize:])
	_, _ = xof.Read(pk.seedA[:])

	// (S^T, E) from SHAKE(0x5F || seedSE)
	xof.Reset()
	_, _ = xof.Write([]byte{0x5F})
	_, _ = xof.Write(seed[secSize : secSize+seedSESize])
	expandSeed(sk.matrixS[:], &xof)
	sample(sk.matrixS[:])

	// B = A*S + E, with E read from xof.
	mulAddASPlusE(&pk.matrixB, &pk.seedA, &sk.matrixS, &xof)
	for i := range pk.matrixB {
		pk.matrixB[i] &= qMask
	}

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

// generateKeyPair generates public and private keys using entropy from rand.
// If rand is nil, crypto/rand.Reader will be used.
func generateKeyPair(rand io.Reader) (*PublicKey, *PrivateKey, error) {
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
func (pk *PublicKey) encrypt(bp *nbarByNSWAR, c *nbarByNbarU16, u *[secSize]byte, seedSE []byte) {
	var sp nbarByNU16
	var epp nbarByNbarU16

	// S' || E' || E" from SHAKE(0x96 || seedSE). E' is stored in bp.
	xof := newShake()
	_, _ = xof.Write([]byte{0x96})
	_, _ = xof.Write(seedSE)
	expandSeed(sp[:], &xof)
	sample(sp[:])
	var ep [paramN]uint16
	for k := range bp {
		expandSeed(ep[:], &xof)
		sample(ep[:])
		rowToSWAR(&bp[k], &ep)
	}
	expandSeed(epp[:], &xof)
	sample(epp[:])

	// B' = S'*A + E'
	mulAddSAPlusE(bp, &sp, &pk.seedA)

	// C = S'*B + E" + Encode(u)
	var v nbarByNbarU16
	mulAddSBPlusE(&v, &sp, &pk.matrixB, &epp)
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

	var bp nbarByNSWAR
	var c nbarByNbarU16
	pk.encrypt(&bp, &c, &u, G2out[:seedSESize])

	if logQ == 16 {
		packSWAR(ct[:matrixBpPackedSize], &bp)
	} else {
		var wide [2 * paramN * paramNbar]byte
		var t nbarByNU16
		packSWAR(wide[:], &bp)
		unpack16(t[:], wide[:])
		pack(ct[:matrixBpPackedSize], t[:])
	}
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

	var bbp nbarByNSWAR
	var c, cc, m nbarByNbarU16
	// bp holds B' as big-endian 16-bit coefficients, as for logQ = 16.
	bp := ct[:matrixBpPackedSize]
	var wide [2 * paramN * paramNbar]byte
	if logQ != 16 {
		var t nbarByNU16
		unpack(t[:], bp)
		pack16(wide[:], t[:])
		bp = wide[:]
	}
	unpack(c[:], ct[matrixBpPackedSize:matrixBpPackedSize+matrixCPackedSize])
	salt := ct[matrixBpPackedSize+matrixCPackedSize:]

	// M = C - B'*S, u' = Decode(M)
	mulBS(&m, bp, &sk.matrixS)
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
	for i := range cc {
		cc[i] &= qMask
	}
	selector := ctComparePackedSWAR(&bbp, bp) | ctCompareU16(c[:], cc[:])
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
// public key since each packed entry is exactly logQ bits, so already < q.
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

func (*scheme) Name() string               { return "{{.SchemeName}}" }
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
	if sk == nil || oth == nil {
		return sk == oth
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
	return generateKeyPair(cryptoRand.Reader)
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
