# FAQ

## Q: Is NovoCipher safe to use?
A: **No.** It's a research project. Use AES-256 or ChaCha20-Poly1305 for production.

## Q: Why quasigroups?
A: Non-associativity breaks algebraic attack techniques that work against
group-based ciphers. Key-dependent quasigroups prevent precomputed attack tables.

## Q: How fast is it?
A: ~15 MB/s in C (without SIMD). Slower than AES but competitive with
many other ciphers. Key expansion is slow but amortized.

## Q: Is it post-quantum secure?
A: Symmetric ciphers resist quantum attacks except Grover's algorithm,
which halves the effective key length. Use NC-256 for 128-bit post-quantum security.
