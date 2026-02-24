package io.novocipher;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;

/**
 * Deterministic PRNG based on SHA-256 counter mode.
 * Used ONLY for key expansion.
 */
final class PRNG {

    private final byte[] seed;
    private long counter;
    private byte[] buffer;
    private int pos;

    PRNG(byte[] seedInput) {
        this.seed = SHA256.hash(seedInput);
        this.counter = 0;
        this.buffer = new byte[32];
        this.pos = 32; // Force refill
    }

    private void refill() {
        byte[] input = new byte[40];
        System.arraycopy(seed, 0, input, 0, 32);
        ByteBuffer.wrap(input, 32, 8).order(ByteOrder.LITTLE_ENDIAN).putLong(counter);
        buffer = SHA256.hash(input);
        counter++;
        pos = 0;
    }

    int nextByte() {
        if (pos >= 32) refill();
        return buffer[pos++] & 0xFF;
    }

    int nextInt(int upper) {
        if (upper <= 1) return 0;
        int bitsNeeded = 32 - Integer.numberOfLeadingZeros(upper - 1);
        int byteCount = (bitsNeeded + 7) / 8;
        int mask = (1 << bitsNeeded) - 1;
        while (true) {
            int val = 0;
            for (int i = 0; i < byteCount; i++) {
                val = (val << 8) | nextByte();
            }
            val &= mask;
            if (val < upper) return val;
        }
    }
}
