// Package novocipher provides Go bindings for the NovoCipher block cipher.
//
// This is a pure Go implementation that matches the reference Python/C/Rust
// implementations. It does NOT use CGO — it's a complete reimplementation.
//
// For CGO-based bindings (calling the C library), see novocipher_cgo.go.
package novocipher

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
)

const (
	BlockSize    = 16
	PaletteSize  = 8
	QGOrder      = 256
	Rounds128    = 16
	Rounds256    = 20
	ShuffleSteps = 10000
	CACells      = 16
	CAStates     = 8
	NonceSize    = 12
)

// ExpandedKey holds all key-derived material.
type ExpandedKey struct {
	Palette        [PaletteSize][QGOrder][QGOrder]uint8 // mul tables
	PaletteDiv     [PaletteSize][QGOrder][QGOrder]uint8 // div tables
	CAInit         [CACells]uint8
	RoundKeys      [][BlockSize]uint8
	RoundConstants []uint8
	NumRounds      int
}

// PRNG is a deterministic SHA-256 counter-mode PRNG.
type prng struct {
	seed    [32]byte
	counter uint64
	buffer  [32]byte
	pos     int
}

func newPRNG(seed []byte) *prng {
	h := sha256.Sum256(seed)
	return &prng{seed: h, pos: 32}
}

func (p *prng) refill() {
	var input [40]byte
	copy(input[:32], p.seed[:])
	binary.LittleEndian.PutUint64(input[32:], p.counter)
	p.buffer = sha256.Sum256(input[:])
	p.counter++
	p.pos = 0
}

func (p *prng) nextByte() uint8 {
	if p.pos >= 32 {
		p.refill()
	}
	val := p.buffer[p.pos]
	p.pos++
	return val
}

func (p *prng) nextInt(upper int) int {
	if upper <= 1 {
		return 0
	}
	bitsNeeded := 0
	tmp := upper - 1
	for tmp > 0 {
		bitsNeeded++
		tmp >>= 1
	}
	byteCount := (bitsNeeded + 7) / 8
	mask := (1 << bitsNeeded) - 1
	for {
		val := 0
		for i := 0; i < byteCount; i++ {
			val = (val << 8) | int(p.nextByte())
		}
		val &= mask
		if val < upper {
			return val
		}
	}
}

// GF(2^8) multiplication
func gfMul(a, b uint8) uint8 {
	var result uint8
	aa, bb := a, b
	for i := 0; i < 8; i++ {
		if bb&1 != 0 {
			result ^= aa
		}
		carry := aa & 0x80
		aa <<= 1
		if carry != 0 {
			aa ^= 0x1B
		}
		bb >>= 1
	}
	return result
}

var gfTable [256][256]uint8
var gfTableInit bool

func initGFTable() {
	if gfTableInit {
		return
	}
	for a := 0; a < 256; a++ {
		for b := 0; b < 256; b++ {
			gfTable[a][b] = gfMul(uint8(a), uint8(b))
		}
	}
	gfTableInit = true
}

func gfMulFast(a, b uint8) uint8 {
	return gfTable[a][b]
}

func gfInv(a uint8) uint8 {
	if a == 0 {
		return 0
	}
	result := uint8(1)
	base := a
	exp := 254
	for exp > 0 {
		if exp&1 != 0 {
			result = gfMulFast(result, base)
		}
		base = gfMulFast(base, base)
		exp >>= 1
	}
	return result
}

var mdsMatrix = [4][4]uint8{
	{2, 3, 1, 7},
	{7, 2, 3, 1},
	{1, 7, 2, 3},
	{3, 1, 7, 2},
}

// ExpandKey expands a master key into round materials.
func ExpandKey(key []byte) (*ExpandedKey, error) {
	initGFTable()

	var numRounds int
	switch len(key) {
	case 16:
		numRounds = Rounds128
	case 32:
		numRounds = Rounds256
	default:
		return nil, fmt.Errorf("key must be 16 or 32 bytes, got %d", len(key))
	}

	ek := &ExpandedKey{NumRounds: numRounds}

	// Generate palette
	for i := 0; i < PaletteSize; i++ {
		seedInput := make([]byte, len(key)+15)
		copy(seedInput, key)
		copy(seedInput[len(key):], []byte("NOVOCIPHER_QG_"))
		seedInput[len(key)+14] = uint8(i)
		seedHash := sha256.Sum256(seedInput)
		p := newPRNG(seedHash[:])
		generateLatinSquare(p, &ek.Palette[i])
		buildDivTable(&ek.Palette[i], &ek.PaletteDiv[i])
	}

	// CA init
	caInput := make([]byte, len(key)+18)
	copy(caInput, key)
	copy(caInput[len(key):], []byte("NOVOCIPHER_CA_INIT"))
	caHash := sha256.Sum256(caInput)
	for i := 0; i < CACells; i++ {
		ek.CAInit[i] = caHash[i] % CAStates
	}

	// Round keys
	ek.RoundKeys = make([][BlockSize]uint8, numRounds+1)
	ek.RoundConstants = make([]uint8, numRounds+1)
	for t := 0; t <= numRounds; t++ {
		rkInput := make([]byte, len(key)+18)
		copy(rkInput, key)
		copy(rkInput[len(key):], []byte("NOVOCIPHER_RK_"))
		binary.BigEndian.PutUint32(rkInput[len(key)+14:], uint32(t))
		rkHash := sha256.Sum256(rkInput)
		copy(ek.RoundKeys[t][:], rkHash[:BlockSize])
		ek.RoundConstants[t] = rkHash[BlockSize]
	}

	return ek, nil
}

func generateLatinSquare(p *prng, table *[QGOrder][QGOrder]uint8) {
	for a := 0; a < QGOrder; a++ {
		for b := 0; b < QGOrder; b++ {
			table[a][b] = uint8((a + b) % QGOrder)
		}
	}
	for step := 0; step < ShuffleSteps; step++ {
		op := p.nextInt(3)
		switch op {
		case 0:
			r1, r2 := p.nextInt(QGOrder), p.nextInt(QGOrder)
			if r1 != r2 {
				table[r1], table[r2] = table[r2], table[r1]
			}
		case 1:
			c1, c2 := p.nextInt(QGOrder), p.nextInt(QGOrder)
			if c1 != c2 {
				for i := range table {
					table[i][c1], table[i][c2] = table[i][c2], table[i][c1]
				}
			}
		default:
			s1, s2 := uint8(p.nextInt(QGOrder)), uint8(p.nextInt(QGOrder))
			if s1 != s2 {
				for i := range table {
					for j := range table[i] {
						if table[i][j] == s1 {
							table[i][j] = s2
						} else if table[i][j] == s2 {
							table[i][j] = s1
						}
					}
				}
			}
		}
	}
}

func buildDivTable(mul, div *[QGOrder][QGOrder]uint8) {
	for a := 0; a < QGOrder; a++ {
		for c := 0; c < QGOrder; c++ {
			b := mul[a][c]
			div[a][b] = uint8(c)
		}
	}
}

func caStep(state *[CACells]uint8, rc uint8) {
	var ns [CACells]uint8
	for i := 0; i < CACells; i++ {
		left := uint16(state[(i+CACells-1)%CACells])
		center := uint16(state[i])
		right := uint16(state[(i+1)%CACells])
		ns[i] = uint8((left*5 + center*3 + right*7 + uint16(rc)) % CAStates)
	}
	*state = ns
}

// EncryptBlock encrypts a single 16-byte block.
func EncryptBlock(ek *ExpandedKey, plaintext [BlockSize]uint8) [BlockSize]uint8 {
	state := plaintext
	ca := ek.CAInit
	r := ek.NumRounds

	for t := 0; t < r-1; t++ {
		qsub(&state, &ek.Palette, &ca, ek.RoundConstants[t])
		shiftRows(&state)
		mixColumns(&state)
		keyAdd(&state, &ek.RoundKeys[t])
		caStep(&ca, ek.RoundKeys[t][0]&0x07)
	}

	qsub(&state, &ek.Palette, &ca, ek.RoundConstants[r-1])
	keyAdd(&state, &ek.RoundKeys[r-1])
	keyAdd(&state, &ek.RoundKeys[r])

	return state
}

// DecryptBlock decrypts a single 16-byte block.
func DecryptBlock(ek *ExpandedKey, ciphertext [BlockSize]uint8) [BlockSize]uint8 {
	r := ek.NumRounds

	caStates := make([][CACells]uint8, r)
	ca := ek.CAInit
	caStates[0] = ca
	for t := 0; t < r-1; t++ {
		caStep(&ca, ek.RoundKeys[t][0]&0x07)
		caStates[t+1] = ca
	}

	state := ciphertext
	keyAdd(&state, &ek.RoundKeys[r])
	keyAdd(&state, &ek.RoundKeys[r-1])
	qsubInv(&state, &ek.PaletteDiv, &caStates[r-1], ek.RoundConstants[r-1])

	for t := r - 2; t >= 0; t-- {
		keyAdd(&state, &ek.RoundKeys[t])
		invMixColumns(&state)
		invShiftRows(&state)
		qsubInv(&state, &ek.PaletteDiv, &caStates[t], ek.RoundConstants[t])
	}

	return state
}

func qsub(s *[16]uint8, pal *[PaletteSize][QGOrder][QGOrder]uint8,
	ca *[CACells]uint8, rc uint8) {
	prev := rc
	for i := 0; i < 16; i++ {
		qg := ca[i]
		s[i] = pal[qg][prev][s[i]]
		prev = s[i]
	}
}

func qsubInv(s *[16]uint8, div *[PaletteSize][QGOrder][QGOrder]uint8,
	ca *[CACells]uint8, rc uint8) {
	for i := 15; i >= 1; i-- {
		qg := ca[i]
		s[i] = div[qg][s[i-1]][s[i]]
	}
	s[0] = div[ca[0]][rc][s[0]]
}

func shiftRows(s *[16]uint8) {
	s[1], s[5], s[9], s[13] = s[5], s[9], s[13], s[1]
	s[2], s[10] = s[10], s[2]
	s[6], s[14] = s[14], s[6]
	s[3], s[7], s[11], s[15] = s[15], s[3], s[7], s[11]
}

func invShiftRows(s *[16]uint8) {
	s[1], s[5], s[9], s[13] = s[13], s[1], s[5], s[9]
	s[2], s[10] = s[10], s[2]
	s[6], s[14] = s[14], s[6]
	s[3], s[7], s[11], s[15] = s[7], s[11], s[15], s[3]
}

func mixColumns(s *[16]uint8) {
	for col := 0; col < 4; col++ {
		base := 4 * col
		a := [4]uint8{s[base], s[base+1], s[base+2], s[base+3]}
		for row := 0; row < 4; row++ {
			s[base+row] = gfMulFast(mdsMatrix[row][0], a[0]) ^
				gfMulFast(mdsMatrix[row][1], a[1]) ^
				gfMulFast(mdsMatrix[row][2], a[2]) ^
				gfMulFast(mdsMatrix[row][3], a[3])
		}
	}
}

var invMDS [4][4]uint8
var invMDSReady bool

func computeInvMDS() {
	var aug [4][8]uint8
	for i := 0; i < 4; i++ {
		for j := 0; j < 4; j++ {
			aug[i][j] = mdsMatrix[i][j]
		}
		aug[i][4+i] = 1
	}
	for col := 0; col < 4; col++ {
		pivot := col
		for pivot < 4 && aug[pivot][col] == 0 {
			pivot++
		}
		if pivot != col {
			aug[col], aug[pivot] = aug[pivot], aug[col]
		}
		inv := gfInv(aug[col][col])
		for j := 0; j < 8; j++ {
			aug[col][j] = gfMulFast(aug[col][j], inv)
		}
		for row := 0; row < 4; row++ {
			if row == col {
				continue
			}
			factor := aug[row][col]
			if factor == 0 {
				continue
			}
			for j := 0; j < 8; j++ {
				aug[row][j] ^= gfMulFast(factor, aug[col][j])
			}
		}
	}
	for i := 0; i < 4; i++ {
		for j := 0; j < 4; j++ {
			invMDS[i][j] = aug[i][4+j]
		}
	}
	invMDSReady = true
}

func invMixColumns(s *[16]uint8) {
	if !invMDSReady {
		computeInvMDS()
	}
	for col := 0; col < 4; col++ {
		base := 4 * col
		a := [4]uint8{s[base], s[base+1], s[base+2], s[base+3]}
		for row := 0; row < 4; row++ {
			s[base+row] = gfMulFast(invMDS[row][0], a[0]) ^
				gfMulFast(invMDS[row][1], a[1]) ^
				gfMulFast(invMDS[row][2], a[2]) ^
				gfMulFast(invMDS[row][3], a[3])
		}
	}
}

func keyAdd(s *[16]uint8, rk *[16]uint8) {
	for i := 0; i < 16; i++ {
		s[i] ^= rk[i]
	}
}

// CtrProcess performs CTR mode encrypt/decrypt.
func CtrProcess(ek *ExpandedKey, nonce [NonceSize]uint8,
	data []byte) ([]byte, error) {
	result := make([]byte, len(data))
	counter := uint32(0)

	for i := 0; i < len(data); i += BlockSize {
		var cb [BlockSize]uint8
		copy(cb[:NonceSize], nonce[:])
		binary.BigEndian.PutUint32(cb[12:], counter)

		ks := EncryptBlock(ek, cb)

		end := i + BlockSize
		if end > len(data) {
			end = len(data)
		}
		for j := i; j < end; j++ {
			result[j] = data[j] ^ ks[j-i]
		}

		counter++
		if counter == 0 {
			return nil, errors.New("CTR counter overflow")
		}
	}

	return result, nil
}
