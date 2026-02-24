package io.novocipher;

/**
 * Algorithm constants.
 */
public final class Constants {
    public static final int BLOCK_SIZE = 16;
    public static final int PALETTE_SIZE = 8;
    public static final int QG_ORDER = 256;
    public static final int ROUNDS_128 = 16;
    public static final int ROUNDS_256 = 20;
    public static final int SHUFFLE_STEPS = 10_000;
    public static final int CA_CELLS = 16;
    public static final int CA_STATES = 8;
    public static final int NONCE_SIZE = 12;

    static final int CA_COEFF_L = 5;
    static final int CA_COEFF_C = 3;
    static final int CA_COEFF_R = 7;

    static final int[][] MDS = {
        {2, 3, 1, 7},
        {7, 2, 3, 1},
        {1, 7, 2, 3},
        {3, 1, 7, 2}
    };

    private Constants() {}
}
