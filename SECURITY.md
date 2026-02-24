# Security Policy

## Important Disclaimer

NovoCipher is a **research project**. It has **NOT** been:
- Peer-reviewed by the cryptographic community
- Formally verified
- Audited by independent security researchers

**DO NOT** use NovoCipher for protecting real data until independent
cryptanalysis has been conducted and published.

## Supported Versions

| Version | Status |
|---------|--------|
| 0.1.x | Research/Development |

## Reporting a Vulnerability

If you discover a cryptographic weakness or implementation bug:

1. **DO NOT** open a public GitHub issue
2. Email: vgcyjira@gmail.com
3. Include:
   - Description of the vulnerability
   - Steps to reproduce
   - Potential impact assessment

### Response Timeline

| Action | Timeline |
|--------|----------|
| Acknowledgment | 72 hours |
| Initial assessment | 7 days |
| Fix development | 30 days |
| Public disclosure | 90 days |

## Threat Model

**What NovoCipher protects against** (design goals):
- Brute force (128/256-bit key space)
- Differential cryptanalysis (dynamic S-boxes)
- Linear cryptanalysis (dynamic S-boxes + MDS diffusion)
- Algebraic attacks (non-associative quasigroups)
- Related-key attacks (SHA-256 key schedule)
- Quantum attacks: Grover (doubled key), Shor (not applicable)

**What NovoCipher does NOT protect against:**
- Side-channel attacks (timing partially mitigated, no DPA masking)
- Implementation bugs in specific language bindings
- Misuse (ECB mode, nonce reuse in CTR, etc.)
- Attacks on the key management layer

## Known Limitations

1. No formal security proof — security argument is heuristic
2. Slow key expansion — ~0.1s per key in C (mitigated by amortization)
3. Large memory footprint — ~1MB for quasigroup palette
4. No AEAD mode — CTR provides confidentiality only, not integrity
5. Latin Square generation — mixing time analysis is empirical
6. No power analysis countermeasures — vulnerable to DPA

## Cryptanalysis Welcome

We actively encourage cryptanalysis. If you find a distinguisher,
attack, or weakness — even theoretical — please report it.
Academic publications are welcome and appreciated.
