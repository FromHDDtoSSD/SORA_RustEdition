//! SorachanCoin wire formats and client. Platform FFI is confined to the GUI.
#![forbid(unsafe_code)]
pub mod bignum;
pub mod block;
pub mod chain;
#[cfg(any(feature = "gui", feature = "daemon"))]
pub mod local_ai;
#[cfg(feature = "daemon")]
pub mod paiq;
pub mod payment;
#[cfg(feature = "rpc")]
pub mod rpc;
#[cfg(feature = "storage")]
pub mod storage;
pub mod watch;
pub mod wire;

use sha2::{Digest, Sha256};
use sha3::Sha3_256;

pub type Hash = [u8; 32];

#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub enum Network {
    Main,
    Test,
}

/// Initial Mainnet peers for automatic discovery. Custom peers are exclusive.
pub const MAINNET_PEERS: [&str; 2] = ["133.167.96.111:21587", "49.212.13.134:21587"];
impl Network {
    // src/net.h tcp_port::uMainnet and uTestnet, index 0.
    pub fn p2p_port(self) -> u16 {
        match self {
            Self::Main => 21587,
            Self::Test => 31587,
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            Self::Main => "Mainnet",
            Self::Test => "Testnet",
        }
    }
    pub fn magic(self) -> [u8; 4] {
        match self {
            Self::Main => [0xe4, 0xe8, 0xe9, 0xe5],
            Self::Test => [0xcd, 0xf2, 0xc0, 0xef],
        }
    }
    pub fn rpc_port(self) -> u16 {
        match self {
            Self::Main => 21588,
            Self::Test => 31588,
        }
    }
    /// src/hash.h CHash256. The test chain adds SHA3-256 after SHA-256d.
    pub fn hash(self, data: &[u8]) -> Hash {
        let d = Sha256::digest(Sha256::digest(data));
        match self {
            Self::Main => d.into(),
            Self::Test => Sha3_256::digest(d).into(),
        }
    }
}

pub fn display_hash(hash: &Hash) -> String {
    use std::fmt::Write;
    let mut s = String::with_capacity(64);
    for byte in hash.iter().rev() {
        write!(s, "{byte:02x}").unwrap();
    }
    s
}

pub fn parse_hash(s: &str) -> Result<Hash, &'static str> {
    if s.len() != 64 || !s.bytes().all(|c| c.is_ascii_hexdigit()) {
        return Err("expected a 64-digit hexadecimal hash");
    }
    let mut hash = [0; 32];
    for (i, b) in hash.iter_mut().rev().enumerate() {
        *b = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).map_err(|_| "invalid hash")?;
    }
    Ok(hash)
}

#[cfg(feature = "daemon")]
pub mod node;
