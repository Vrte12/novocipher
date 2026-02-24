package io.novocipher;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.BeforeAll;
import static org.junit.jupiter.api.Assertions.*;

class NovoCipherTest {

    static String bytesToHex(byte[] bytes) {
        StringBuilder sb = new StringBuilder();
        for (byte b : bytes) sb.append(String.format("%02x", b & 0xFF));
        return sb.toString();
    }

    static byte[] hexToBytes(String hex) {
        byte[] bytes = new byte[hex.length() / 2];
        for (int i = 0; i < hex.length(); i += 2)
            bytes[i / 2] = (byte) Integer.parseInt(hex.substring(i, i + 2), 16);
        return bytes;
    }

    // ============ Test Vectors (must match Python/C/Rust/Go) ============

    @Test
    void testTV1_ZeroZero() {
        NovoCipher cipher = new NovoCipher(new byte[16]);
        byte[] ct = cipher.encryptBlock(new byte[16]);
        String ctHex = bytesToHex(ct);
        System.out.println("TV1 CT: " + ctHex);
        assertEquals("42140ab8f4237832eed6e168c4548315", ctHex,
                     "TV1 must match Python/C/Rust/Go");

        byte[] recovered = cipher.decryptBlock(ct);
        assertArrayEquals(new byte[16], recovered, "TV1 roundtrip");
        cipher.destroy();
    }

    @Test
    void testTV2_MaxMax() {
        byte[] key = new byte[16];
        byte[] pt = new byte[16];
        java.util.Arrays.fill(key, (byte) 0xFF);
        java.util.Arrays.fill(pt, (byte) 0xFF);

        NovoCipher cipher = new NovoCipher(key);
        byte[] ct = cipher.encryptBlock(pt);
        String ctHex = bytesToHex(ct);
        System.out.println("TV2 CT: " + ctHex);
        assertEquals("2cf9e9e48d37dfb5ebb2a1d41695252d", ctHex,
                     "TV2 must match");

        assertArrayEquals(pt, cipher.decryptBlock(ct), "TV2 roundtrip");
        cipher.destroy();
    }

    @Test
    void testTV3_SingleBitKey() {
        byte[] key = new byte[16];
        key[0] = 1;

        NovoCipher cipher = new NovoCipher(key);
        byte[] ct = cipher.encryptBlock(new byte[16]);
        String ctHex = bytesToHex(ct);
        System.out.println("TV3 CT: " + ctHex);
        assertEquals("1f5f21c285e425c00e28a6e7c00218c0", ctHex,
                     "TV3 must match");
        cipher.destroy();
    }

    @Test
    void testTV4_Incrementing() {
        byte[] key = hexToBytes("0123456789abcdef0123456789abcdef");
        byte[] pt  = hexToBytes("00112233445566778899aabbccddeeff");

        NovoCipher cipher = new NovoCipher(key);
        byte[] ct = cipher.encryptBlock(pt);
        String ctHex = bytesToHex(ct);
        System.out.println("TV4 CT: " + ctHex);
        assertEquals("3374654fc4f6b6437265b6b8db6d5939", ctHex,
                     "TV4 must match");
        assertArrayEquals(pt, cipher.decryptBlock(ct), "TV4 roundtrip");
        cipher.destroy();
    }

    @Test
    void testTV5_Random() {
        byte[] key = hexToBytes("deadbeefcafebabe1234567890abcdef");
        byte[] pt  = hexToBytes("fedcba9876543210fedcba9876543210");

        NovoCipher cipher = new NovoCipher(key);
        byte[] ct = cipher.encryptBlock(pt);
        String ctHex = bytesToHex(ct);
        System.out.println("TV5 CT: " + ctHex);
        assertEquals("68227a1d685183aade436ece9893dd85", ctHex,
                     "TV5 must match");
        assertArrayEquals(pt, cipher.decryptBlock(ct), "TV5 roundtrip");
        cipher.destroy();
    }

    // ============ Functional Tests ============

    @Test
    void testDeterministic() {
        byte[] key = {0x42,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0};
        NovoCipher cipher = new NovoCipher(key);
        byte[] ct1 = cipher.encryptBlock(new byte[16]);
        byte[] ct2 = cipher.encryptBlock(new byte[16]);
        assertArrayEquals(ct1, ct2, "Must be deterministic");
        cipher.destroy();
    }

    @Test
    void testDifferentPTDifferentCT() {
        byte[] key = {0x42,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0};
        NovoCipher cipher = new NovoCipher(key);
        byte[] ct1 = cipher.encryptBlock(new byte[16]);
        byte[] pt2 = new byte[16]; pt2[0] = 1;
        byte[] ct2 = cipher.encryptBlock(pt2);
        assertFalse(java.util.Arrays.equals(ct1, ct2),
                    "Different PT must give different CT");
        cipher.destroy();
    }

    @Test
    void testCTRMode() {
        byte[] key = {0x42,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0};
        NovoCipher cipher = new NovoCipher(key);
        byte[] nonce = {1,2,3,4,5,6,7,8,9,10,11,12};
        byte[] msg = "Hello Java NovoCipher!".getBytes();

        byte[] enc = cipher.ctrEncrypt(msg, nonce);
        byte[] dec = cipher.ctrDecrypt(enc, nonce);
        assertArrayEquals(msg, dec, "CTR roundtrip");
        cipher.destroy();
    }

    @Test
    void testAvalanche() {
        byte[] key = {0x42,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0};
        NovoCipher cipher = new NovoCipher(key);

        byte[] pt1 = new byte[16];
        byte[] pt2 = new byte[16]; pt2[0] = 1;

        byte[] ct1 = cipher.encryptBlock(pt1);
        byte[] ct2 = cipher.encryptBlock(pt2);

        int diff = 0;
        for (int i = 0; i < 16; i++)
            diff += Integer.bitCount((ct1[i] ^ ct2[i]) & 0xFF);

        System.out.printf("Avalanche: %d/128 bits (%.1f%%)%n", diff, diff/1.28);
        assertTrue(diff >= 40 && diff <= 90,
                   "Avalanche should be ~64 bits, got " + diff);
        cipher.destroy();
    }

    @Test
    void test256BitKey() {
        byte[] key = new byte[32];
        key[0] = (byte) 0xAB;
        NovoCipher cipher = new NovoCipher(key);
        byte[] pt = new byte[16];
        byte[] ct = cipher.encryptBlock(pt);
        byte[] dec = cipher.decryptBlock(ct);
        assertArrayEquals(pt, dec, "256-bit key roundtrip");
        cipher.destroy();
    }

    @Test
    void testInvalidKeyLength() {
        assertThrows(IllegalArgumentException.class, () -> new NovoCipher(new byte[24]));
    }

    @Test
    void testVersion() {
        assertEquals("0.1.0", NovoCipher.version());
    }

    // ============ SHA-256 Test ============

    @Test
    void testSHA256() {
        byte[] hash = SHA256.hash(new byte[0]);
        String hex = bytesToHex(hash);
        assertEquals("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                     hex, "SHA-256 of empty string");
    }
}
