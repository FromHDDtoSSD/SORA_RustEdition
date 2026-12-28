//! Header, transaction and disk-block inspection. No UTXO or signature checks.
use crate::{
    Hash, Network,
    bignum::{self, BigUint},
    payment::MAX_MONEY,
};
use std::{
    collections::HashSet,
    io::{self, Error, ErrorKind::InvalidData, Read},
};

pub const MAX_BLOCK: usize = 1_000_000;
type Result<T> = std::result::Result<T, &'static str>;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Header {
    pub version: i32,
    pub previous: Hash,
    pub merkle: Hash,
    pub time: u32,
    pub bits: u32,
    pub nonce: u32,
}

impl Header {
    pub fn encode(&self) -> [u8; 80] {
        let mut buf = [0; 80];
        buf[..4].copy_from_slice(&self.version.to_le_bytes());
        buf[4..36].copy_from_slice(&self.previous);
        buf[36..68].copy_from_slice(&self.merkle);
        buf[68..72].copy_from_slice(&self.time.to_le_bytes());
        buf[72..76].copy_from_slice(&self.bits.to_le_bytes());
        buf[76..].copy_from_slice(&self.nonce.to_le_bytes());
        buf
    }
    pub fn decode(mut bytes: &[u8]) -> Result<Self> {
        let h = Self {
            version: i32::from_le_bytes(fixed(&mut bytes)?),
            previous: fixed(&mut bytes)?,
            merkle: fixed(&mut bytes)?,
            time: u32::from_le_bytes(fixed(&mut bytes)?),
            bits: u32::from_le_bytes(fixed(&mut bytes)?),
            nonce: u32::from_le_bytes(fixed(&mut bytes)?),
        };
        if !bytes.is_empty() {
            return Err("trailing header data");
        }
        Ok(h)
    }
    pub fn hash(&self, net: Network) -> Hash {
        let header = self.encode();
        if net == Network::Test {
            return net.hash(&header);
        }
        let mut out = [0; 32];
        let params = scrypt::Params::new(10, 1, 1).expect("constant scrypt parameters");
        scrypt::scrypt(&header, &header, &params, &mut out).expect("32-byte digest");
        out
    }
    pub fn check_pow(&self, net: Network) -> bool {
        bignum::pow_target(self.bits)
            .is_some_and(|target| BigUint::from_bytes_le(&self.hash(net)) <= target)
    }
}

#[cfg(any(feature = "daemon", feature = "storage"))]
pub(crate) fn disk_height(net: Network, hash: Hash, mut b: &[u8]) -> Result<u32> {
    // CDiskBlockIndex: format version, next, file, position, height,
    // mint, supply, flags, stake modifier, optional stake, header, cache.
    take(&mut b, 4 + 32 + 4 + 4)?;
    let height = i32::from_le_bytes(fixed(&mut b)?);
    take(&mut b, 8 + 8)?;
    let flags = u32::from_le_bytes(fixed(&mut b)?);
    take(&mut b, 8)?;
    if flags & 1 != 0 {
        take(&mut b, 36 + 4 + 32)?;
    }
    let header = Header::decode(take(&mut b, 80)?)?;
    if b.len() != 32 || height < 0 || header.hash(net) != hash {
        return Err("Block index or network mismatch");
    }
    Ok(height as u32)
}

pub(crate) fn take<'a>(bytes: &mut &'a [u8], n: usize) -> Result<&'a [u8]> {
    let (part, tail) = bytes.split_at_checked(n).ok_or("truncated data")?;
    *bytes = tail;
    Ok(part)
}
pub(crate) fn fixed<const N: usize>(b: &mut &[u8]) -> Result<[u8; N]> {
    Ok(take(b, N)?.try_into().unwrap())
}
pub fn compact_size(b: &mut &[u8]) -> Result<usize> {
    let (n, min) = match fixed::<1>(b)?[0] {
        253 => (u16::from_le_bytes(fixed(b)?) as u64, 253),
        254 => (u32::from_le_bytes(fixed(b)?) as u64, 65536),
        255 => (u64::from_le_bytes(fixed(b)?), 1 << 32),
        n => (n as u64, 0),
    };
    if n < min || n > 0x0200_0000 {
        return Err("invalid CompactSize");
    }
    Ok(n as usize)
}
pub(crate) fn vector<'a>(b: &mut &'a [u8]) -> Result<&'a [u8]> {
    let n = compact_size(b)?;
    take(b, n)
}

#[derive(Debug, Copy, Clone, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct OutPoint {
    pub txid: Hash,
    pub index: u32,
}
#[derive(Debug)]
pub struct Output {
    pub amount: u64,
    pub script: Vec<u8>,
}
#[derive(Debug)]
pub struct Transaction {
    pub version: i32,
    pub flags: u8,
    /// CScriptWitness and CScriptQai are separate per-input vectors.
    pub witness: Vec<Vec<Vec<u8>>>,
    pub qai: Vec<Vec<Vec<u8>>>,
    pub scripts: Vec<Vec<u8>>,
    pub sequences: Vec<u32>,
    pub offset: u32,
    pub size: u32,
    pub id: Hash,
    pub time: u32,
    pub inputs: Vec<OutPoint>,
    pub outputs: Vec<Output>,
    pub value: u64,
    pub coinbase: bool,
    pub coinstake: bool,
    empty_first: bool,
    pub lock_time: u32,
    final_sequences: bool,
}
impl Transaction {
    pub fn is_final(&self, height: u32, time: u32) -> bool {
        self.lock_time == 0
            || self.final_sequences
            || self.lock_time
                < if self.lock_time < 500_000_000 {
                    height
                } else {
                    time
                }
    }
    pub fn decode(net: Network, mut b: &[u8]) -> Result<Self> {
        if b.len() > MAX_BLOCK {
            return Err("oversize transaction");
        }
        let tx = Self::read(net, &mut b)?;
        if !b.is_empty() {
            return Err("trailing transaction data");
        }
        Ok(tx)
    }
    pub(crate) fn read(net: Network, b: &mut &[u8]) -> Result<Self> {
        let original = *b;
        let version = i32::from_le_bytes(fixed(b)?);
        let time = u32::from_le_bytes(fixed(b)?);
        let mut inputs = compact_size(b)?;
        let mut flags = 0;
        if inputs == 0 {
            flags = fixed::<1>(b)?[0];
            if !(1..=3).contains(&flags) {
                return Err("unknown transaction flags");
            }
            inputs = compact_size(b)?;
        }
        if inputs == 0 || inputs > b.len() / 41 {
            return Err("invalid input count");
        }
        let mut input_list = Vec::with_capacity(inputs);
        let mut scripts = Vec::with_capacity(inputs);
        let mut sequences = Vec::with_capacity(inputs);
        let mut prevouts = HashSet::new();
        let mut coinbase = false;
        let mut final_sequences = true;
        for _ in 0..inputs {
            let out = take(b, 36)?;
            if !prevouts.insert(out) {
                return Err("duplicate input");
            }
            input_list.push(OutPoint {
                txid: out[..32].try_into().unwrap(),
                index: u32::from_le_bytes(out[32..].try_into().unwrap()),
            });
            let script = vector(b)?;
            if out[..32] == [0; 32] && out[32..] == [255; 4] {
                if inputs != 1 || !(2..=100).contains(&script.len()) {
                    return Err("invalid coinbase input");
                }
                coinbase = true;
            }
            let sequence = u32::from_le_bytes(fixed(b)?);
            final_sequences &= sequence == u32::MAX;
            scripts.push(script.to_vec());
            sequences.push(sequence);
        }
        let outputs = compact_size(b)?;
        if outputs == 0 || outputs > b.len() / 9 {
            return Err("invalid output count");
        }
        let mut output_list = Vec::with_capacity(outputs);
        let mut value = 0u64;
        let mut coinstake = false;
        let mut empty_first = false;
        for i in 0..outputs {
            let amount = u64::from_le_bytes(fixed(b)?);
            let script = vector(b)?;
            value = value
                .checked_add(amount)
                .filter(|v| *v <= MAX_MONEY)
                .ok_or("output value out of range")?;
            output_list.push(Output {
                amount,
                script: script.to_owned(),
            });
            let empty = amount == 0 && script.is_empty();
            if i == 0 {
                empty_first = empty;
                coinstake = !coinbase && outputs >= 2 && empty;
            }
            if empty && !coinbase && !coinstake {
                return Err("empty user output");
            }
        }
        // src/block/witness.h encodes both stack counts as signed int16.
        let mut stacks = |flag: u8| -> Result<Vec<Vec<Vec<u8>>>> {
            let mut group = Vec::new();
            if flags & flag == 0 {
                return Ok(group);
            }
            let mut present = false;
            for _ in 0..inputs {
                let n = i16::from_le_bytes(fixed(b)?);
                if !(0..=1001).contains(&n) || n as usize > b.len() {
                    return Err("invalid extension stack count");
                }
                let mut stack = Vec::with_capacity(n as usize);
                for _ in 0..n {
                    let item = vector(b)?;
                    if item.len() > 10000 {
                        return Err("oversized extension item");
                    }
                    stack.push(item.to_vec());
                }
                present |= !stack.is_empty();
                group.push(stack);
            }
            if !present {
                return Err("superfluous transaction extension");
            }
            Ok(group)
        };
        // The current C++ reader checks HasWitness() after reading bit 2 too.
        if flags == 2 {
            return Err("QAI extension without witness");
        }
        let witness = stacks(1)?;
        let qai = stacks(2)?;
        let lock_time = u32::from_le_bytes(fixed(b)?);
        let id = net.hash(&original[..original.len() - b.len()]);
        Ok(Self {
            version,
            flags,
            witness,
            qai,
            scripts,
            sequences,
            offset: 0,
            size: (original.len() - b.len()) as u32,
            id,
            time,
            inputs: input_list,
            outputs: output_list,
            value,
            coinbase,
            coinstake,
            empty_first,
            lock_time,
            final_sequences,
        })
    }
}

pub fn merkle_root(net: Network, mut hashes: Vec<Hash>) -> Option<Hash> {
    while hashes.len() > 1 {
        let count = hashes.len();
        for i in (0..count).step_by(2) {
            let mut pair = [0; 64];
            pair[..32].copy_from_slice(&hashes[i]);
            pair[32..].copy_from_slice(&hashes[(i + 1).min(count - 1)]);
            hashes[i / 2] = net.hash(&pair);
        }
        hashes.truncate(count.div_ceil(2));
    }
    hashes.pop()
}

#[derive(Debug)]
pub struct Block {
    pub header: Header,
    pub transactions: Vec<Transaction>,
    pub signature: Vec<u8>,
}
impl Block {
    pub fn decode(net: Network, mut b: &[u8]) -> Result<Self> {
        if b.len() > MAX_BLOCK {
            return Err("oversize block");
        }
        let total = b.len();
        let header = Header::decode(take(&mut b, 80)?)?;
        let count = compact_size(&mut b)?;
        if count == 0 || count > b.len() / 64 {
            return Err("invalid transaction count");
        }
        let mut transactions = Vec::with_capacity(count);
        let mut seen = HashSet::new();
        for i in 0..count {
            let offset = (total - b.len()) as u32;
            let mut tx = Transaction::read(net, &mut b)?;
            tx.offset = offset;
            if tx.coinbase != (i == 0) || (tx.coinstake && i != 1) {
                return Err("invalid reward position");
            }
            if tx.coinstake && (header.nonce != 0 || tx.time != header.time) {
                return Err("invalid coinstake time or nonce");
            }
            if !tx.coinbase && tx.time > header.time {
                return Err("transaction after block");
            }
            if !seen.insert(tx.id) {
                return Err("duplicate transaction");
            }
            transactions.push(tx);
        }
        if transactions.get(1).is_some_and(|t| t.coinstake) {
            if transactions[0].outputs.len() != 1 || !transactions[0].empty_first {
                return Err("nonempty stake coinbase");
            }
        } else if transactions[0].time > header.time.saturating_add(7200) {
            return Err("late coinbase");
        }
        let signature = vector(&mut b)?.to_vec();
        if !b.is_empty() {
            return Err("trailing block data");
        }
        if merkle_root(net, transactions.iter().map(|t| t.id).collect()) != Some(header.merkle) {
            return Err("Merkle root mismatch");
        }
        Ok(Self {
            header,
            transactions,
            signature,
        })
    }
    pub fn is_stake(&self) -> bool {
        self.transactions.get(1).is_some_and(|t| t.coinstake)
    }

    /// One record from blkNNNN.dat: magic, little-endian size and CBlock.
    pub fn read_disk(net: Network, r: &mut impl Read) -> io::Result<Option<Self>> {
        let mut prefix = [0; 8];
        if r.read(&mut prefix[..1])? == 0 {
            return Ok(None);
        }
        r.read_exact(&mut prefix[1..])?;
        let n = u32::from_le_bytes(prefix[4..].try_into().unwrap()) as usize;
        if prefix[..4] != net.magic() || !(81..=MAX_BLOCK).contains(&n) {
            return Err(Error::new(InvalidData, "invalid disk block prefix"));
        }
        let mut raw = vec![0; n];
        r.read_exact(&mut raw)?;
        Self::decode(net, &raw)
            .map(Some)
            .map_err(|e| Error::new(InvalidData, e))
    }
}

/// Reconstruct the original transaction, including nTime, OP_0 and CScriptNum(42).
pub fn genesis(net: Network) -> Vec<u8> {
    let (time, nonce, msg): (u32, u32, &str) = match net {
        Network::Main => (
            1533549600,
            1181853,
            "SorachanCoin ... www.junkhdd.com 06-Aug-2018 10:00:00 UTC",
        ),
        Network::Test => (
            1777195800,
            3559558,
            "SHA-256 - cryptocurrency is inscribed — the oracle of Satoshi Nakamoto",
        ),
    };
    let mut tx = 1i32.to_le_bytes().to_vec();
    tx.extend(time.to_le_bytes());
    tx.push(1);
    tx.extend([0; 32]);
    tx.extend([255; 4]);
    tx.extend([msg.len() as u8 + 4, 0, 1, 42, msg.len() as u8]);
    tx.extend(msg.as_bytes());
    tx.extend([255; 4]);
    tx.push(1);
    tx.extend([0; 13]);
    let header = Header {
        version: 1,
        previous: [0; 32],
        merkle: net.hash(&tx),
        time,
        bits: 0x1e0fffff,
        nonce,
    };
    let mut raw = header.encode().to_vec();
    raw.push(1);
    raw.extend(tx);
    raw.push(0);
    raw
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::display_hash;
    #[test]
    fn upstream_genesis_vectors() {
        for (net, root, hash) in [
            (
                Network::Main,
                "56eaf6327efb5ce6ece504d585e7f802f0ed5f65b6b262350ee530e2894dce84",
                "0000030d0ed5a5492e703714059aead5e3800d02de651c1f4079b8d55e6963c7",
            ),
            (
                Network::Test,
                "9b869f9e1067f61193143ac8e9b506f102307c237c74be9945d2547ed615e30c",
                "00000d7652add6753b1f05f5cf9c36c5841368be96441652a7f252d42933d91a",
            ),
        ] {
            let raw = genesis(net);
            let parsed = Block::decode(net, &raw).unwrap();
            assert_eq!(display_hash(&parsed.header.merkle), root);
            assert_eq!(display_hash(&parsed.header.hash(net)), hash);
            assert!(parsed.header.check_pow(net));
            assert!(parsed.transactions[0].coinbase);
            assert!(!parsed.is_stake());
            let mut disk = net.magic().to_vec();
            disk.extend((raw.len() as u32).to_le_bytes());
            disk.extend(raw);
            let mut data = disk.as_slice();
            assert_eq!(
                Block::read_disk(net, &mut data).unwrap().unwrap().header,
                parsed.header
            );
            assert!(Block::read_disk(net, &mut data).unwrap().is_none());
        }
    }
    #[test]
    fn reject_truncated_modified_and_noncanonical() {
        let mut raw = genesis(Network::Main);
        for n in 0..raw.len() {
            assert!(Block::decode(Network::Main, &raw[..n]).is_err());
        }
        raw[100] ^= 1;
        assert!(Block::decode(Network::Main, &raw).is_err());
        for data in [&[253, 252, 0][..], &[254, 255, 255, 0, 0], &[255; 9]] {
            assert!(compact_size(&mut &data[..]).is_err());
        }
    }
    #[test]
    fn merkle_odd_leaf_is_duplicated() {
        let net = Network::Main;
        let leaves = vec![[1; 32], [2; 32], [3; 32]];
        let left = net.hash(&leaves[0..2].concat());
        let right = net.hash(&[3; 64]);
        assert_eq!(
            merkle_root(net, leaves),
            Some(net.hash(&[left, right].concat()))
        );
    }
}
