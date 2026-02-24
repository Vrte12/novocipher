use clap::{Parser, Subcommand};
use novocipher::{decrypt_block, encrypt_block, expand_key};

#[derive(Parser)]
#[command(name = "novocipher-cli", about = "NovoCipher encryption tool")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Encrypt a 128-bit block
    Encrypt {
        #[arg(short, long)]
        key: String,
        #[arg(short, long)]
        plaintext: String,
    },
    /// Decrypt a 128-bit block
    Decrypt {
        #[arg(short, long)]
        key: String,
        #[arg(short, long)]
        ciphertext: String,
    },
    /// Verify test vectors
    Test,
}

fn parse16(s: &str) -> [u8; 16] {
    let b = hex::decode(s).expect("Invalid hex");
    assert!(b.len() == 16, "Need 16 bytes");
    let mut a = [0u8; 16];
    a.copy_from_slice(&b);
    a
}

fn main() {
    let cli = Cli::parse();
    match cli.command {
        Commands::Encrypt { key, plaintext } => {
            let ek = expand_key(&parse16(&key));
            let ct = encrypt_block(&ek, &parse16(&plaintext));
            println!("{}", hex::encode(ct));
        }
        Commands::Decrypt { key, ciphertext } => {
            let ek = expand_key(&parse16(&key));
            let pt = decrypt_block(&ek, &parse16(&ciphertext));
            println!("{}", hex::encode(pt));
        }
        Commands::Test => {
            let vectors = [
                ("TV1", "00000000000000000000000000000000",
                 "00000000000000000000000000000000",
                 "42140ab8f4237832eed6e168c4548315"),
                ("TV2", "ffffffffffffffffffffffffffffffff",
                 "ffffffffffffffffffffffffffffffff",
                 "2cf9e9e48d37dfb5ebb2a1d41695252d"),
                ("TV3", "01000000000000000000000000000000",
                 "00000000000000000000000000000000",
                 "1f5f21c285e425c00e28a6e7c00218c0"),
            ];
            for (name, k, p, exp) in &vectors {
                let ek = expand_key(&parse16(k));
                let ct = hex::encode(encrypt_block(&ek, &parse16(p)));
                let ok = ct == *exp;
                println!("  {} {}: {}", if ok { "OK" } else { "FAIL" }, name, ct);
            }
        }
    }
}
