package io.novocipher;

import static io.novocipher.Constants.*;

/**
 * NovoCipher block cipher — pure Java implementation.
 *
 * <p>Usage:
 * <pre>
 *   NovoCipher cipher = new NovoCipher(keyBytes);
 *   byte[] ct = cipher.encryptBlock(plaintext);
 *   byte[] pt = cipher.decryptBlock(ct);
 *   cipher.destroy();
 * </pre>
 */
public final class NovoCipher {

    public static final String VERSION = "0.1.0";

    private ExpandedKey ek;

    /** Create cipher with given key (16 or 32 bytes). */
    public NovoCipher(byte[] key) {
        this.ek = KeySchedule.expandKey(key);
    }

    /** Create cipher with pre-expanded key. */
    public NovoCipher(ExpandedKey ek) {
        this.ek = ek;
    }

    public static String version() { return VERSION; }

    // ============ Encrypt ============

    public byte[] encryptBlock(byte[] plaintext) {
        if (plaintext.length != BLOCK_SIZE)
            throw new IllegalArgumentException("Plaintext must be 16 bytes");

        int[] state = new int[16];
        for (int i = 0; i < 16; i++) state[i] = plaintext[i] & 0xFF;

        int[] ca = ek.caInit.clone();
        int r = ek.numRounds;

        // Rounds 0 to R-2
        for (int t = 0; t < r - 1; t++) {
            qsub(state, ek.qgMul, ca, ek.roundConstants[t]);
            shiftRows(state);
            mixColumns(state);
            keyAdd(state, ek.roundKeys[t]);
            caStep(ca, ek.roundKeys[t][0] & 0x07);
        }

        // Final round
        qsub(state, ek.qgMul, ca, ek.roundConstants[r - 1]);
        keyAdd(state, ek.roundKeys[r - 1]);
        keyAdd(state, ek.roundKeys[r]);

        byte[] result = new byte[16];
        for (int i = 0; i < 16; i++) result[i] = (byte) state[i];
        return result;
    }

    // ============ Decrypt ============

    public byte[] decryptBlock(byte[] ciphertext) {
        if (ciphertext.length != BLOCK_SIZE)
            throw new IllegalArgumentException("Ciphertext must be 16 bytes");

        int r = ek.numRounds;

        // Precompute CA states
        int[][] caStates = new int[r][CA_CELLS];
        int[] ca = ek.caInit.clone();
        caStates[0] = ca.clone();
        for (int t = 0; t < r - 1; t++) {
            caStep(ca, ek.roundKeys[t][0] & 0x07);
            caStates[t + 1] = ca.clone();
        }

        int[] state = new int[16];
        for (int i = 0; i < 16; i++) state[i] = ciphertext[i] & 0xFF;

        // Undo post-whitening
        keyAdd(state, ek.roundKeys[r]);

        // Undo final round
        keyAdd(state, ek.roundKeys[r - 1]);
        qsubInv(state, ek.qgDiv, caStates[r - 1], ek.roundConstants[r - 1]);

        // Undo rounds R-2 to 0
        for (int t = r - 2; t >= 0; t--) {
            keyAdd(state, ek.roundKeys[t]);
            invMixColumns(state);
            invShiftRows(state);
            qsubInv(state, ek.qgDiv, caStates[t], ek.roundConstants[t]);
        }

        byte[] result = new byte[16];
        for (int i = 0; i < 16; i++) result[i] = (byte) state[i];
        return result;
    }

    // ============ CTR Mode ============

    public byte[] ctrEncrypt(byte[] plaintext, byte[] nonce) {
        if (nonce.length != NONCE_SIZE)
            throw new IllegalArgumentException("Nonce must be 12 bytes");

        byte[] result = new byte[plaintext.length];
        long counter = 0;

        for (int i = 0; i < plaintext.length; i += BLOCK_SIZE) {
            byte[] cb = new byte[BLOCK_SIZE];
            System.arraycopy(nonce, 0, cb, 0, NONCE_SIZE);
            cb[12] = (byte) (counter >>> 24);
            cb[13] = (byte) (counter >>> 16);
            cb[14] = (byte) (counter >>> 8);
            cb[15] = (byte) counter;

            byte[] ks = encryptBlock(cb);

            int end = Math.min(i + BLOCK_SIZE, plaintext.length);
            for (int j = i; j < end; j++) {
                result[j] = (byte) (plaintext[j] ^ ks[j - i]);
            }
            counter++;
        }
        return result;
    }

    public byte[] ctrDecrypt(byte[] ciphertext, byte[] nonce) {
        return ctrEncrypt(ciphertext, nonce); // CTR is symmetric
    }

    /** Securely erase all key material. */
    public void destroy() {
        if (ek != null) { ek.destroy(); ek = null; }
    }

    // ============ Internal operations ============

    private static void qsub(int[] s, int[][][] pal, int[] ca, int rc) {
        int prev = rc & 0xFF;
        for (int i = 0; i < 16; i++) {
            int qg = ca[i];
            s[i] = pal[qg][prev][s[i]];
            prev = s[i];
        }
    }

    private static void qsubInv(int[] s, int[][][] div, int[] ca, int rc) {
        for (int i = 15; i >= 1; i--) {
            s[i] = div[ca[i]][s[i - 1]][s[i]];
        }
        s[0] = div[ca[0]][rc & 0xFF][s[0]];
    }

    private static void shiftRows(int[] s) {
        int tmp;
        // Row 1: left by 1
        tmp = s[1]; s[1] = s[5]; s[5] = s[9]; s[9] = s[13]; s[13] = tmp;
        // Row 2: left by 2
        tmp = s[2]; s[2] = s[10]; s[10] = tmp;
        tmp = s[6]; s[6] = s[14]; s[14] = tmp;
        // Row 3: left by 3
        tmp = s[15]; s[15] = s[11]; s[11] = s[7]; s[7] = s[3]; s[3] = tmp;
    }

    private static void invShiftRows(int[] s) {
        int tmp;
        tmp = s[13]; s[13] = s[9]; s[9] = s[5]; s[5] = s[1]; s[1] = tmp;
        tmp = s[2]; s[2] = s[10]; s[10] = tmp;
        tmp = s[6]; s[6] = s[14]; s[14] = tmp;
        tmp = s[3]; s[3] = s[7]; s[7] = s[11]; s[11] = s[15]; s[15] = tmp;
    }

    private static void mixColumns(int[] s) {
        for (int col = 0; col < 4; col++) {
            int base = 4 * col;
            int a0 = s[base], a1 = s[base+1], a2 = s[base+2], a3 = s[base+3];
            for (int row = 0; row < 4; row++) {
                s[base + row] = GF256.mul(MDS[row][0], a0)
                              ^ GF256.mul(MDS[row][1], a1)
                              ^ GF256.mul(MDS[row][2], a2)
                              ^ GF256.mul(MDS[row][3], a3);
            }
        }
    }

    private static int[][] invMDS;
    private static boolean invMDSReady = false;

    private static synchronized void computeInvMDS() {
        if (invMDSReady) return;
        int[][] aug = new int[4][8];
        for (int i = 0; i < 4; i++) {
            for (int j = 0; j < 4; j++) aug[i][j] = MDS[i][j];
            aug[i][4 + i] = 1;
        }
        for (int col = 0; col < 4; col++) {
            int pivot = col;
            while (pivot < 4 && aug[pivot][col] == 0) pivot++;
            if (pivot != col) { int[] tmp = aug[col]; aug[col] = aug[pivot]; aug[pivot] = tmp; }
            int inv = GF256.inv(aug[col][col]);
            for (int j = 0; j < 8; j++) aug[col][j] = GF256.mul(aug[col][j], inv);
            for (int row = 0; row < 4; row++) {
                if (row == col) continue;
                int factor = aug[row][col];
                if (factor == 0) continue;
                for (int j = 0; j < 8; j++)
                    aug[row][j] ^= GF256.mul(factor, aug[col][j]);
            }
        }
        invMDS = new int[4][4];
        for (int i = 0; i < 4; i++)
            for (int j = 0; j < 4; j++)
                invMDS[i][j] = aug[i][4 + j];
        invMDSReady = true;
    }

    private static void invMixColumns(int[] s) {
        if (!invMDSReady) computeInvMDS();
        for (int col = 0; col < 4; col++) {
            int base = 4 * col;
            int a0 = s[base], a1 = s[base+1], a2 = s[base+2], a3 = s[base+3];
            for (int row = 0; row < 4; row++) {
                s[base + row] = GF256.mul(invMDS[row][0], a0)
                              ^ GF256.mul(invMDS[row][1], a1)
                              ^ GF256.mul(invMDS[row][2], a2)
                              ^ GF256.mul(invMDS[row][3], a3);
            }
        }
    }

    private static void keyAdd(int[] state, byte[] rk) {
        for (int i = 0; i < 16; i++)
            state[i] ^= (rk[i] & 0xFF);
    }

    private static void caStep(int[] state, int rc) {
        int[] ns = new int[CA_CELLS];
        for (int i = 0; i < CA_CELLS; i++) {
            int left   = state[(i + CA_CELLS - 1) % CA_CELLS];
            int center = state[i];
            int right  = state[(i + 1) % CA_CELLS];
            ns[i] = (left * CA_COEFF_L + center * CA_COEFF_C
                     + right * CA_COEFF_R + rc) % CA_STATES;
        }
        System.arraycopy(ns, 0, state, 0, CA_CELLS);
    }
}
