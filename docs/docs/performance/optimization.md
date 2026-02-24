# Optimization Notes

- Key expansion is the bottleneck (~0.1s in C, ~40s in Python)
- Block encryption is fast (~1us/block in C)
- SIMD optimization possible for MixColumns
- Pre-expand keys and reuse ExpandedKey objects
- Use CTR mode for streaming data
