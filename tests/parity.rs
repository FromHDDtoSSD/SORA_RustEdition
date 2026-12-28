//! Compatibility checks do not link OpenSSL into the Rust test or application.
use sha2::{Digest, Sha256};
use sorachan::{
    Network,
    bignum::{from_compact, to_compact, to_vch},
    block, display_hash, parse_hash,
};
use std::{
    fs,
    process::{Command, Output},
};

#[test]
fn openssl_mpi_reference() {
    // Reference digest from OpenSSL 3.5.7 using src/bignum.h SetCompact,
    // GetCompact and getvch. For each possible size and first MPI byte,
    // feed BN_mpi2bn the big-endian length followed by [top,80,01,0...]
    // truncated to size. Concatenate GetCompact LE, 1-byte getvch length,
    // and getvch (reversed BN_bn2mpi payload). This covers negative zero,
    // normalization, leading sign bytes, and the maximum exponent.
    let mut hash = Sha256::new();
    for size in 0..=255u32 {
        for top in 0..=255u32 {
            let n = from_compact((size << 24) | (top << 16) | 0x8001);
            hash.update(to_compact(&n).unwrap().to_le_bytes());
            let bytes = to_vch(&n);
            hash.update([u8::try_from(bytes.len()).unwrap()]);
            hash.update(bytes);
        }
    }
    assert_eq!(
        hash.finalize()
            .iter()
            .map(|v| format!("{v:02x}"))
            .collect::<String>(),
        "112e0faef1096e34d265325d194fcb8a1672b73ed0853a5809753d97b1fbfa3e"
    );
}

fn cli(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_sora"))
        .args(args)
        .output()
        .unwrap()
}

#[test]
fn ordered_disk_records_and_wrong_network() {
    let raw = block::genesis(Network::Test);
    let mut d = Network::Test.magic().to_vec();
    d.extend((raw.len() as u32).to_le_bytes());
    d.extend(raw);
    let path = std::env::temp_dir().join(format!("sora-audit-{}.dat", std::process::id()));
    let name = path.to_str().unwrap();
    use std::io::Write;
    fs::File::create_new(&path).unwrap().write_all(&d).unwrap();
    let out = cli(&["--testnet", "audit", name]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("height=0 tip=00000d7652add675"));
    assert!(!cli(&["audit", name]).status.success());
    fs::OpenOptions::new()
        .append(true)
        .open(&path)
        .unwrap()
        .write_all(&d)
        .unwrap();
    assert!(!cli(&["--testnet", "audit", name]).status.success());
    fs::remove_file(&path).unwrap();
}
#[test]
fn payment_cli() {
    let dest = "SMJ2EsMn4iEfrGr1c7hW9KnykTxwffDZkM";
    let out = cli(&["uri", dest, "1.25", "demo"]);
    assert!(out.status.success());
    assert_eq!(
        String::from_utf8(out.stdout).unwrap().trim(),
        format!("SorachanCoin:{dest}?amount=1.25&label=demo")
    );
    assert!(!cli(&["--testnet", "uri", dest]).status.success());
    assert!(!cli(&["uri", dest, "0.1234567"]).status.success());
}
#[test]
fn hash_byte_order() {
    let bytes = std::array::from_fn(|i| i as u8);
    let text = display_hash(&bytes);
    assert!(text.starts_with("1f1e1d"));
    assert_eq!(parse_hash(&text), Ok(bytes));
    assert!(parse_hash(&"あ".repeat(64)).is_err());
}
