# Cryptanalysis

See the whitepaper in `paper/` for detailed analysis.

## Key Observations
1. Dynamic S-boxes prevent precomputed differential/linear tables
2. Non-associative quasigroups resist algebraic attacks
3. CA evolution ensures different effective permutations each round
4. MDS mixing with branch number 5 ensures full diffusion

## Open Questions
1. Tight bounds on differential probability through dynamic QG substitution
2. Formal reduction to Latin Square Completion problem
3. Security margin: minimum safe number of rounds
