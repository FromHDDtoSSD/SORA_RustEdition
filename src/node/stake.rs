//! kernel.cpp: modifier selection, time weight and kernel serialization.
use super::{Coin, Result};
use crate::{
    Hash, Network,
    bignum::{BigUint, from_compact},
    payment::COIN,
};

pub const MIN_AGE: u32 = 8 * 3600;
const INTERVAL: u32 = 600;
fn section(round: u32) -> u32 {
    INTERVAL * 63 / (63 + (63 - round) * 2)
}
fn interval() -> u32 {
    (0..64).map(section).sum()
}

pub struct Index {
    pub hash: Hash,
    pub time: u32,
    pub version: i32,
    pub kernel: Option<Hash>,
    pub modifier: u64,
    pub generated: bool,
}

pub fn next(net: Network, chain: &[Index], time: u32) -> Result<(u64, bool)> {
    let Some(parent) = chain.last() else {
        return Ok((0, true));
    };
    let last = chain
        .iter()
        .rev()
        .find(|e| e.generated)
        .ok_or("missing stake modifier")?;
    if last.time / INTERVAL >= parent.time.min(time) / INTERVAL {
        return Ok((last.modifier, false));
    }
    let mut stop = parent.time / INTERVAL * INTERVAL - interval();
    let mut candidates: Vec<_> = chain
        .iter()
        .rev()
        .take_while(|e| e.time >= stop)
        .map(|entry| {
            let mut buf = [0; 40];
            buf[..32].copy_from_slice(&entry.kernel.unwrap_or(entry.hash));
            buf[32..].copy_from_slice(&last.modifier.to_le_bytes());
            let mut score = net.hash(&buf);
            if entry.kernel.is_some() {
                score.copy_within(4.., 0);
                score[28..].fill(0);
            }
            score.reverse();
            (entry, score, false)
        })
        .collect();
    candidates.sort_unstable_by(|a, b| {
        a.0.time
            .cmp(&b.0.time)
            .then_with(|| a.0.hash.iter().rev().cmp(b.0.hash.iter().rev()))
    });
    let mut result = 0;
    for round in 0..candidates.len().min(64) {
        stop += section(round as u32);
        let mut best: Option<usize> = None;
        for (i, (entry, score, used)) in candidates.iter().enumerate() {
            if best.is_some() && entry.time > stop {
                break;
            }
            if !used && best.is_none_or(|j| score < &candidates[j].1) {
                best = Some(i);
            }
        }
        let chosen = &mut candidates[best.ok_or("no stake candidate")?];
        chosen.2 = true;
        result |= u64::from(chosen.0.hash[0] & 1) << round;
    }
    Ok((result, true))
}

// Prepared, public kernel data. The miner may search a time interval
// outside the node lock. Consensus rechecks the winning input from scratch.
pub(super) struct Kernel {
    source: u32,
    time: u32,
    value: u64,
    data: [u8; 28],
}
impl Kernel {
    pub(super) fn new(chain: &[Index], coin: &Coin) -> Result<Self> {
        let source = chain
            .get(coin.height as usize)
            .ok_or("stake source outside active chain")?;
        let span = interval();
        let modifier = chain[coin.height as usize + 1..]
            .iter()
            .find(|e| e.generated && e.time.saturating_sub(source.time) >= span)
            .ok_or("stake modifier not yet generated")?;
        let mut data = [0; 28];
        data[..8].copy_from_slice(&modifier.modifier.to_le_bytes());
        for (dst, val) in data[8..24].as_chunks_mut::<4>().0.iter_mut().zip([
            source.time,
            coin.offset,
            coin.time,
            coin.point.index,
        ]) {
            dst.copy_from_slice(&val.to_le_bytes());
        }
        Ok(Self {
            source: source.time,
            time: coin.time,
            value: coin.value,
            data,
        })
    }
    pub(super) fn proof(&self, net: Network, target: &BigUint, time: u32) -> Option<Hash> {
        if time.saturating_sub(self.source) < MIN_AGE {
            return None;
        }
        let weight = time
            .checked_sub(self.time)?
            .checked_sub(MIN_AGE)?
            .min(90 * 86400);
        let days = u128::from(self.value) * u128::from(weight) / u128::from(COIN) / 86400;
        if days == 0 {
            return None;
        }
        let mut data = self.data;
        data[24..].copy_from_slice(&time.to_le_bytes());
        let proof = net.hash(&data);
        (BigUint::from_bytes_le(&proof) <= target * BigUint::from(days)).then_some(proof)
    }
}
pub fn check(net: Network, chain: &[Index], bits: u32, coin: &Coin, time: u32) -> Result<Hash> {
    if chain
        .get(coin.height as usize)
        .is_some_and(|source| time.saturating_sub(source.time) < MIN_AGE)
    {
        return Err("stake input below minimum age".into());
    }
    Kernel::new(chain, coin)?
        .proof(net, &from_compact(bits).into_parts().1, time)
        .ok_or_else(|| "insufficient proof of stake".into())
}
