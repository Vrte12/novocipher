package io.novocipher;

import static io.novocipher.Constants.*;

/**
 * Container for all key-derived material.
 */
public final class ExpandedKey {

    final int[][][] qgMul;   // [PALETTE_SIZE][QG_ORDER][QG_ORDER]
    final int[][][] qgDiv;   // [PALETTE_SIZE][QG_ORDER][QG_ORDER]
    final int[] caInit;      // [CA_CELLS]
    final byte[][] roundKeys; // [numRounds+1][BLOCK_SIZE]
    final int[] roundConstants; // [numRounds+1]
    final int numRounds;

    ExpandedKey(int[][][] qgMul, int[][][] qgDiv, int[] caInit,
                byte[][] roundKeys, int[] roundConstants, int numRounds) {
        this.qgMul = qgMul;
        this.qgDiv = qgDiv;
        this.caInit = caInit;
        this.roundKeys = roundKeys;
        this.roundConstants = roundConstants;
        this.numRounds = numRounds;
    }

    /** Securely erase key material. */
    public void destroy() {
        for (int[][] plane : qgMul)
            for (int[] row : plane) java.util.Arrays.fill(row, 0);
        for (int[][] plane : qgDiv)
            for (int[] row : plane) java.util.Arrays.fill(row, 0);
        java.util.Arrays.fill(caInit, 0);
        for (byte[] rk : roundKeys) java.util.Arrays.fill(rk, (byte) 0);
        java.util.Arrays.fill(roundConstants, 0);
    }
}
