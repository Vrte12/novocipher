package io.novocipher;

/**
 * GF(2^8) arithmetic with irreducible polynomial x^8+x^4+x^3+x+1 (0x11B).
 * Precomputes full 256x256 multiplication table at class load time.
 */
final class GF256 {

    private static final int POLY = 0x1B; // Low byte of 0x11B
    static final int[][] TABLE = new int[256][256];

    static {
        for (int a = 0; a < 256; a++) {
            for (int b = 0; b < 256; b++) {
                TABLE[a][b] = mulSlow(a, b);
            }
        }
    }

    private static int mulSlow(int a, int b) {
        int result = 0;
        int aa = a & 0xFF;
        int bb = b & 0xFF;
        for (int i = 0; i < 8; i++) {
            if ((bb & 1) != 0) result ^= aa;
            int carry = aa & 0x80;
            aa = (aa << 1) & 0xFF;
            if (carry != 0) aa ^= POLY;
            bb >>= 1;
        }
        return result;
    }

    static int mul(int a, int b) {
        return TABLE[a & 0xFF][b & 0xFF];
    }

    static int inv(int a) {
        if (a == 0) return 0;
        int result = 1;
        int base = a & 0xFF;
        int exp = 254; // Fermat: a^(2^8-2) = a^(-1)
        while (exp > 0) {
            if ((exp & 1) != 0) result = mul(result, base);
            base = mul(base, base);
            exp >>= 1;
        }
        return result;
    }

    private GF256() {} // Prevent instantiation
}
