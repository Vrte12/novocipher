# Threat Model

See also SECURITY.md.

## Adversary Model
- Full knowledge of algorithm (Kerckhoffs's principle)
- Chosen-plaintext attack (CPA) capability
- Polynomial-time classical computation
- Optional: bounded quantum computation (Grover)

## Security Claims
- **NC-128:** 128-bit security against classical CPA
- **NC-256:** 256-bit classical, 128-bit post-quantum security
