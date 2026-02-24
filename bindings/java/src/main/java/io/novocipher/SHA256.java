package io.novocipher;

/**
 * Minimal SHA-256 implementation for key schedule.
 * Self-contained — no java.security dependency.
 */
final class SHA256 {

    private static final int[] K = {
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5,
        0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
        0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc,
        0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
        0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3,
        0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5,
        0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
        0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
    };

    static byte[] hash(byte[] data) {
        int[] state = {
            0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
            0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
        };

        long bitLen = (long) data.length * 8;

        // Padding: append 0x80, zeros, then 64-bit big-endian length
        int padLen = 64 - ((data.length + 9) % 64);
        if (padLen == 64) padLen = 0;
        byte[] padded = new byte[data.length + 1 + padLen + 8];
        System.arraycopy(data, 0, padded, 0, data.length);
        padded[data.length] = (byte) 0x80;
        for (int i = 0; i < 8; i++) {
            padded[padded.length - 8 + i] = (byte) (bitLen >>> (56 - 8 * i));
        }

        // Process blocks
        for (int off = 0; off < padded.length; off += 64) {
            int[] w = new int[64];
            for (int i = 0; i < 16; i++) {
                w[i] = ((padded[off + 4*i] & 0xFF) << 24) |
                       ((padded[off + 4*i+1] & 0xFF) << 16) |
                       ((padded[off + 4*i+2] & 0xFF) << 8) |
                        (padded[off + 4*i+3] & 0xFF);
            }
            for (int i = 16; i < 64; i++) {
                w[i] = sig1(w[i-2]) + w[i-7] + sig0(w[i-15]) + w[i-16];
            }

            int a = state[0], b = state[1], c = state[2], d = state[3];
            int e = state[4], f = state[5], g = state[6], h = state[7];

            for (int i = 0; i < 64; i++) {
                int t1 = h + ep1(e) + ch(e, f, g) + K[i] + w[i];
                int t2 = ep0(a) + maj(a, b, c);
                h = g; g = f; f = e; e = d + t1;
                d = c; c = b; b = a; a = t1 + t2;
            }

            state[0] += a; state[1] += b; state[2] += c; state[3] += d;
            state[4] += e; state[5] += f; state[6] += g; state[7] += h;
        }

        byte[] result = new byte[32];
        for (int i = 0; i < 8; i++) {
            result[4*i]   = (byte) (state[i] >>> 24);
            result[4*i+1] = (byte) (state[i] >>> 16);
            result[4*i+2] = (byte) (state[i] >>> 8);
            result[4*i+3] = (byte) state[i];
        }
        return result;
    }

    private static int ch(int x, int y, int z) { return (x & y) ^ (~x & z); }
    private static int maj(int x, int y, int z) { return (x & y) ^ (x & z) ^ (y & z); }
    private static int ep0(int x) { return Integer.rotateRight(x,2) ^ Integer.rotateRight(x,13) ^ Integer.rotateRight(x,22); }
    private static int ep1(int x) { return Integer.rotateRight(x,6) ^ Integer.rotateRight(x,11) ^ Integer.rotateRight(x,25); }
    private static int sig0(int x) { return Integer.rotateRight(x,7) ^ Integer.rotateRight(x,18) ^ (x >>> 3); }
    private static int sig1(int x) { return Integer.rotateRight(x,17) ^ Integer.rotateRight(x,19) ^ (x >>> 10); }

    private SHA256() {}
}
