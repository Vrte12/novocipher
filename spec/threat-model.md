# Threat Model

## Adversary Capabilities
- Full knowledge of algorithm (Kerckhoffs's principle)
- Chosen-plaintext attack (CPA)
- Polynomial-time classical computation
- Optional: bounded quantum computation (Grover)

## Security Claims
- **NC-128:** 128-bit security (CPA)
- **NC-256:** 256-bit classical, 128-bit post-quantum security

## Out of Scope
- Side-channel attacks (implementation-dependent)
- Related-key attacks beyond CPA model
- Multi-user security
