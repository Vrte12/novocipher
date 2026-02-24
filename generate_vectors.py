#!/usr/bin/env python3
"""
Генерация эталонных тестовых векторов (Test Vectors) для NovoCipher.
Этот JSON файл будет использоваться для проверки реализаций на C и Rust.
"""

import os
import json
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "src"))
from novocipher import encrypt_block

def main():
    vectors = []

    # 1. Zero Key / Zero Plaintext
    k1 = b"\x00" * 16
    p1 = b"\x00" * 16
    vectors.append({
        "name": "Zero Key / Zero PT",
        "key_hex": k1.hex(),
        "plaintext_hex": p1.hex(),
        "ciphertext_hex": encrypt_block(k1, p1).hex()
    })

    # 2. Max Key / Max Plaintext
    k2 = b"\xff" * 16
    p2 = b"\xff" * 16
    vectors.append({
        "name": "Max Key / Max PT",
        "key_hex": k2.hex(),
        "plaintext_hex": p2.hex(),
        "ciphertext_hex": encrypt_block(k2, p2).hex()
    })

    # 3. Single Bit Key
    k3 = b"\x01" + b"\x00" * 15
    p3 = b"\x00" * 16
    vectors.append({
        "name": "Single bit key",
        "key_hex": k3.hex(),
        "plaintext_hex": p3.hex(),
        "ciphertext_hex": encrypt_block(k3, p3).hex()
    })

    # 4. 256-bit Key Example
    k4 = bytes(range(32))
    p4 = bytes(range(16))
    vectors.append({
        "name": "256-bit Key / Incrementing PT",
        "key_hex": k4.hex(),
        "plaintext_hex": p4.hex(),
        "ciphertext_hex": encrypt_block(k4, p4).hex()
    })

    # 5. Pseudo-random vectors
    prng_key = b"NovoCipherVector"
    prng_pt = b"Deterministic!.."
    for i in range(3):
        vectors.append({
            "name": f"Pseudo-random {i+1}",
            "key_hex": prng_key.hex(),
            "plaintext_hex": prng_pt.hex(),
            "ciphertext_hex": encrypt_block(prng_key, prng_pt).hex()
        })
        # Rotate for next iteration
        prng_key = prng_key[1:] + prng_key[:1]
        prng_pt = prng_pt[1:] + prng_pt[:1]

    # Создаем директорию spec, если ее нет
    os.makedirs("spec", exist_ok=True)
    
    # Сохраняем в JSON
    output_path = os.path.join("spec", "test-vectors.json")
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(vectors, f, indent=4)

    print(f"Успешно сгенерировано {len(vectors)} тестовых векторов!")
    print(f"Файл сохранен в: {output_path}")

if __name__ == "__main__":
    main()