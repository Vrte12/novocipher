package main

import (
	"encoding/hex"
	"fmt"
	"time"

	novocipher "github.com/novocipher/novocipher-go"
)

func main() {
	fmt.Println("NovoCipher Go Example")
	fmt.Println("=====================")

	key := make([]byte, 16)
	fmt.Printf("Key: %s\n", hex.EncodeToString(key))

	t0 := time.Now()
	ek, err := novocipher.ExpandKey(key)
	if err != nil {
		panic(err)
	}
	fmt.Printf("Key expansion: %v\n\n", time.Since(t0))

	var pt [16]byte
	ct := novocipher.EncryptBlock(ek, pt)
	fmt.Printf("PT: %s\n", hex.EncodeToString(pt[:]))
	fmt.Printf("CT: %s\n", hex.EncodeToString(ct[:]))

	dec := novocipher.DecryptBlock(ek, ct)
	fmt.Printf("OK: %v\n", dec == pt)
}
