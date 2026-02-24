# Algorithm Overview

NovoCipher is a symmetric block cipher with:

- **Block size:** 128 bits (16 bytes)
- **Key sizes:** 128 or 256 bits
- **Rounds:** 16 (NC-128) or 20 (NC-256)
- **Structure:** Substitution-permutation network (SPN)

## What Makes It Novel

Traditional SPN ciphers (like AES) use a fixed S-box — the same
substitution table for every round and every key. This allows precomputation
of differential and linear approximation tables.

NovoCipher uses **8 key-dependent quasigroups** (Latin squares of order 256)
as substitution tables, dynamically selected by a cellular automaton.
The effective S-box **changes every round**.

## Hard Problem

Security is based on the **NovoCipher Hard Problem (NCHP):**

Given pairs (plaintext, ciphertext), recover the quasigroup palette
and CA initial state.

This relates to:
- **Latin Square Completion** — NP-complete (Colbourn, 1984)
- **CA state recovery** — computationally hard for nonlinear rules
