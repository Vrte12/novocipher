package novocipher

import (
	"encoding/hex"
	"testing"
)

func TestRoundtrip(t *testing.T) {
	key := make([]byte, 16)
	ek, err := ExpandKey(key)
	if err != nil {
		t.Fatal(err)
	}

	var pt [BlockSize]uint8
	ct := EncryptBlock(ek, pt)
	if ct == pt {
		t.Fatal("ciphertext equals plaintext")
	}
	recovered := DecryptBlock(ek, ct)
	if recovered != pt {
		t.Fatal("roundtrip failed")
	}
}

func TestTV1(t *testing.T) {
	key := make([]byte, 16)
	ek, _ := ExpandKey(key)
	var pt [16]uint8
	ct := EncryptBlock(ek, pt)
	got := hex.EncodeToString(ct[:])
	expected := "42140ab8f4237832eed6e168c4548315"
	if got != expected {
		t.Fatalf("TV1 mismatch:\n  got:      %s\n  expected: %s", got, expected)
	}
	t.Logf("TV1 OK: %s", got)
}

func TestTV3(t *testing.T) {
	key := make([]byte, 16)
	key[0] = 1
	ek, _ := ExpandKey(key)
	var pt [16]uint8
	ct := EncryptBlock(ek, pt)
	got := hex.EncodeToString(ct[:])
	expected := "1f5f21c285e425c00e28a6e7c00218c0"
	if got != expected {
		t.Fatalf("TV3 mismatch:\n  got:      %s\n  expected: %s", got, expected)
	}
	t.Logf("TV3 OK: %s", got)
}

func TestCTR(t *testing.T) {
	key := make([]byte, 16)
	for i := range key {
		key[i] = 0x42
	}
	ek, _ := ExpandKey(key)

	nonce := [NonceSize]uint8{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12}
	msg := []byte("Hello from Go!")

	enc, err := CtrProcess(ek, nonce, msg)
	if err != nil {
		t.Fatal(err)
	}
	dec, err := CtrProcess(ek, nonce, enc)
	if err != nil {
		t.Fatal(err)
	}
	if string(dec) != string(msg) {
		t.Fatalf("CTR roundtrip failed: got %q", string(dec))
	}
}

func BenchmarkEncrypt(b *testing.B) {
	key := make([]byte, 16)
	key[0] = 0x42
	ek, _ := ExpandKey(key)
	var block [16]uint8

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		block = EncryptBlock(ek, block)
	}
}
