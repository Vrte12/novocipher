# Round Function

Each round consists of five operations:

## 1. QSub (Quasigroup Substitution)

Nonlinear layer using the E-transformation with CA-selected quasigroups.

For each byte position i, the CA state w[i] selects quasigroup index q:

    state[i] = Qq[leader, state[i]]

The leader value cascades: each output becomes the leader for the next byte.

## 2. ShiftRows

Byte permutation identical to AES ShiftRows (cyclic left shift of rows
in the 4x4 state matrix):

- Row 0: no shift
- Row 1: shift left by 1
- Row 2: shift left by 2
- Row 3: shift left by 3

## 3. MixColumns

Linear diffusion via MDS matrix multiplication in GF(2^8):

    M = [[2,3,1,7],
         [7,2,3,1],
         [1,7,2,3],
         [3,1,7,2]]

Branch number = 5 (optimal for 4x4).

## 4. KeyAdd

XOR with 128-bit round key derived from master key via SHA-256.

## 5. CA Step

The cellular automaton evolves to produce new quasigroup assignments
for the next round.
