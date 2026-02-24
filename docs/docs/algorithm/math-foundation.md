# Mathematical Foundation

## Quasigroups

A quasigroup (Q, *) is a set Q with a binary operation * such that
for any a, b in Q, the equations a*x=b and y*a=b have unique
solutions. The Cayley table is a Latin square.

Key property: quasigroups are **non-associative** and **non-commutative**
(in general), which makes algebraic attacks much harder than on group-based
structures.

## E-Transformation

The E-transformation (Markovski et al., 1997) chains quasigroup operations:

    e0 = rc * b0,  ei = e(i-1) * bi

This creates a cascading dependency: changing one input byte affects
all subsequent output bytes.

## Cellular Automaton

A 1D CA with 16 cells, 8 states, radius 1:

    w'[i] = (5*w[i-1] + 3*w[i] + 7*w[i+1] + rc) mod 8

The CA state determines which quasigroup is applied at each byte position.

## GF(2^8) Arithmetic

Column mixing uses Galois field arithmetic:
GF(2^8) with irreducible polynomial p(x) = x^8 + x^4 + x^3 + x + 1
(0x11B, same as AES).
