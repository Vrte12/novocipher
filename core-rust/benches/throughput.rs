//! Throughput benchmark.
//! Run: cargo bench

use std::time::Instant;

fn main() {
    println!("NovoCipher Rust Benchmark");
    println!("========================\n");

    let key = [0x42u8; 16];

    println!("Key expansion...");
    let t0 = Instant::now();
    let ek = novocipher::expand_key(&key).unwrap();
    let elapsed = t0.elapsed();
    println!("  Time: {:.3}s\n", elapsed.as_secs_f64());

    let n_blocks: usize = 100_000;
    println!("Encrypting {} blocks...", n_blocks);

    let mut block = [0xAAu8; 16];
    let t0 = Instant::now();
    for _ in 0..n_blocks {
        block = novocipher::encrypt_block(&ek, &block);
    }
    let elapsed = t0.elapsed();

    let bytes = n_blocks * 16;
    let secs = elapsed.as_secs_f64();
    let kbs = bytes as f64 / secs / 1024.0;
    let mbs = kbs / 1024.0;

    println!("  Time: {:.3}s", secs);
    println!("  Throughput: {:.1} KB/s ({:.2} MB/s)", kbs, mbs);
    println!("  Per block: {:.3} us", secs / n_blocks as f64 * 1e6);

    // Prevent optimizer from eliminating the loop
    println!("  Final block: {:02x}{:02x}...", block[0], block[1]);
}
