# NovoCipher Specification v1.0

## 1. Parameters

| Parameter | Value |
|-----------|-------|
| Block size | 128 bits |
| Key sizes | 128, 256 bits |
| Rounds | 16 (128-bit), 20 (256-bit) |
| Quasigroup order | 256 |
| Palette size | 8 |
| CA cells | 16 |
| CA states | 8 |

## 2. Key Expansion

See algorithm/key-schedule.md in documentation.

## 3. Round Function

1. **QSub:** E-transformation with CA-selected quasigroups
2. **ShiftRows:** Cyclic left shift of rows (same as AES)
3. **MixColumns:** MDS matrix [[2,3,1,7],[7,2,3,1],[1,7,2,3],[3,1,7,2]] over GF(2^8)/0x11B
4. **KeyAdd:** XOR with round key
5. **CA Step:** Evolve CA for next round

Final round omits MixColumns. Post-whitening XOR with extra round key.

## 4. Test Vectors

```text
TV1: Key=00..00          PT=00..00          -> CT=42140ab8f4237832eed6e168c4548315
TV2: Key=ff..ff          PT=ff..ff          -> CT=2cf9e9e48d37dfb5ebb2a1d41695252d
TV3: Key=0100..00        PT=00..00          -> CT=1f5f21c285e425c00e28a6e7c00218c0
TV4: Key=000102..0f      PT=001122..ff      -> CT=3374654fc4f6b6437265b6b8db6d5939
TV5: Key=deadbeef..ef    PT=fedcba..77      -> CT=68227a1d685183aade436ece9893dd85
```
