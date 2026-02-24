package io.novocipher;

import static io.novocipher.Constants.*;

/**
 * Key expansion: master key -> round materials.
 */
public final class KeySchedule {

    /**
     * Expand master key.
     *
     * @param key 16 bytes (128-bit) or 32 bytes (256-bit)
     * @return ExpandedKey with all round materials
     * @throws IllegalArgumentException if key length invalid
     */
    public static ExpandedKey expandKey(byte[] key) {
        int numRounds;
        if (key.length == 16) numRounds = ROUNDS_128;
        else if (key.length == 32) numRounds = ROUNDS_256;
        else throw new IllegalArgumentException(
            "Key must be 16 or 32 bytes, got " + key.length);

        // 1. Generate palette
        int[][][] qgMul = new int[PALETTE_SIZE][QG_ORDER][QG_ORDER];
        int[][][] qgDiv = new int[PALETTE_SIZE][QG_ORDER][QG_ORDER];

        for (int i = 0; i < PALETTE_SIZE; i++) {
            byte[] seedInput = new byte[key.length + 15];
            System.arraycopy(key, 0, seedInput, 0, key.length);
            System.arraycopy("NOVOCIPHER_QG_".getBytes(), 0,
                             seedInput, key.length, 14);
            seedInput[key.length + 14] = (byte) i;

            byte[] seedHash = SHA256.hash(seedInput);
            PRNG prng = new PRNG(seedHash);
            generateLatinSquare(prng, qgMul[i]);
            buildDivTable(qgMul[i], qgDiv[i]);
        }

        // 2. CA init
        byte[] caInput = new byte[key.length + 18];
        System.arraycopy(key, 0, caInput, 0, key.length);
        System.arraycopy("NOVOCIPHER_CA_INIT".getBytes(), 0,
                         caInput, key.length, 18);
        byte[] caHash = SHA256.hash(caInput);
        int[] caInit = new int[CA_CELLS];
        for (int i = 0; i < CA_CELLS; i++) {
            caInit[i] = (caHash[i] & 0xFF) % CA_STATES;
        }

        // 3. Round keys
        byte[][] roundKeys = new byte[numRounds + 1][BLOCK_SIZE];
        int[] roundConstants = new int[numRounds + 1];

        for (int t = 0; t <= numRounds; t++) {
            byte[] rkInput = new byte[key.length + 18];
            System.arraycopy(key, 0, rkInput, 0, key.length);
            System.arraycopy("NOVOCIPHER_RK_".getBytes(), 0,
                             rkInput, key.length, 14);
            rkInput[key.length + 14] = (byte) (t >>> 24);
            rkInput[key.length + 15] = (byte) (t >>> 16);
            rkInput[key.length + 16] = (byte) (t >>> 8);
            rkInput[key.length + 17] = (byte) t;

            byte[] rkHash = SHA256.hash(rkInput);
            System.arraycopy(rkHash, 0, roundKeys[t], 0, BLOCK_SIZE);
            roundConstants[t] = rkHash[BLOCK_SIZE] & 0xFF;
        }

        return new ExpandedKey(qgMul, qgDiv, caInit,
                               roundKeys, roundConstants, numRounds);
    }

    private static void generateLatinSquare(PRNG prng, int[][] table) {
        // Cyclic init
        for (int a = 0; a < QG_ORDER; a++)
            for (int b = 0; b < QG_ORDER; b++)
                table[a][b] = (a + b) % QG_ORDER;

        // Shuffle
        for (int step = 0; step < SHUFFLE_STEPS; step++) {
            int op = prng.nextInt(3);
            if (op == 0) {
                int r1 = prng.nextInt(QG_ORDER);
                int r2 = prng.nextInt(QG_ORDER);
                if (r1 != r2) {
                    int[] tmp = table[r1];
                    table[r1] = table[r2];
                    table[r2] = tmp;
                }
            } else if (op == 1) {
                int c1 = prng.nextInt(QG_ORDER);
                int c2 = prng.nextInt(QG_ORDER);
                if (c1 != c2) {
                    for (int[] row : table) {
                        int tmp = row[c1];
                        row[c1] = row[c2];
                        row[c2] = tmp;
                    }
                }
            } else {
                int s1 = prng.nextInt(QG_ORDER);
                int s2 = prng.nextInt(QG_ORDER);
                if (s1 != s2) {
                    for (int[] row : table) {
                        for (int i = 0; i < QG_ORDER; i++) {
                            if (row[i] == s1) row[i] = s2;
                            else if (row[i] == s2) row[i] = s1;
                        }
                    }
                }
            }
        }
    }

    private static void buildDivTable(int[][] mul, int[][] div) {
        for (int a = 0; a < QG_ORDER; a++)
            for (int c = 0; c < QG_ORDER; c++)
                div[a][mul[a][c]] = c;
    }

    private KeySchedule() {}
}
