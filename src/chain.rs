//! Contextual checks from src/miner/diff.cpp and src/block/block.cpp.
//! Audit of one ordered branch, not an alternative to full node validation.
use crate::{
    Hash, Network,
    bignum::{BigInt, BigUint, from_compact, pow_target, to_compact},
    block::{Block, genesis},
    payment::COIN,
};
use std::collections::VecDeque;

const SWITCH: u32 = 1_533_636_000;
const DAY: i64 = 86400;
const STAKE_SPACING: i64 = 360;
const WORK_SPACING: i64 = 180;

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum Proof {
    Work,
    Stake,
}

fn limit(proof: Proof) -> BigInt {
    let bits = if proof == Proof::Work {
        236usize
    } else {
        229usize
    };
    (BigInt::from(1) << bits) - 1
}

/// GetProofOfWorkReward uses the *parent* height in v3.133.17.
pub fn work_reward(net: Network, parent_height: u32, fees: u64) -> Option<u64> {
    let mint = match net {
        Network::Main => {
            COIN * match parent_height {
                0 => 860_000,
                1..=999 => 1,
                1000..=19999 => 2,
                20000..=99999 => 6,
                100000..=499999 => 2,
                _ => 1,
            }
        }
        Network::Test => {
            if parent_height == 0 {
                0
            } else {
                (3 * COIN) >> (parent_height / 1_000_000).min(4)
            }
        }
    };
    mint.checked_add(fees)
}
pub fn stake_reward(coin_days: u64) -> Option<u64> {
    u64::try_from(u128::from(coin_days) * 30_000 * 33 / (365 * 33 + 8)).ok()
}

/// ComputeMinWork / ComputeMinStake. Reject non-positive targets up front.
pub fn max_bits(proof: Proof, base: u32, seconds: i64, block_time: u32) -> Option<u32> {
    let limit = limit(if block_time > SWITCH {
        proof
    } else {
        Proof::Work
    });
    let n = from_compact(base);
    if n <= BigInt::ZERO {
        return None;
    }
    let days = (seconds.max(0) as u64).div_ceil(DAY as u64).min(236);
    to_compact(&(n << (days as usize + 1)).min(limit))
}

#[derive(Clone, Copy, Debug)]
struct Entry {
    height: u32,
    time: u32,
    bits: u32,
    proof: Proof,
}

#[derive(Clone)]
pub struct Branch {
    net: Network,
    last: Hash,
    recent: VecDeque<Entry>,        // newest first, at most twelve
    pairs: [[Option<Entry>; 2]; 2], // newest two non-genesis entries of each type
    trust: BigUint,
    last_score: BigUint,
}
impl Branch {
    pub fn new(net: Network) -> Self {
        Self {
            net,
            last: [0; 32],
            recent: VecDeque::new(),
            pairs: [[None; 2]; 2],
            trust: BigUint::ZERO,
            last_score: BigUint::ZERO,
        }
    }
    pub fn tip(&self) -> Option<(u32, Hash)> {
        self.recent.front().map(|e| (e.height, self.last))
    }
    pub fn trust(&self) -> &BigUint {
        &self.trust
    }

    pub fn next_bits(&self, proof: Proof) -> Option<u32> {
        let cap = limit(proof);
        let [Some(prev), Some(older)] = self.pairs[proof as usize] else {
            return to_compact(&cap);
        };
        let last = self.recent.front()?;
        let actual = i64::from(prev.time) - i64::from(older.time);
        let spacing = if proof == Proof::Stake {
            STAKE_SPACING
        } else {
            let max = WORK_SPACING * if last.time < SWITCH { 3 } else { 2 };
            max.min(STAKE_SPACING * (1 + i64::from(last.height - prev.height)))
        };
        let interval = 7 * DAY / spacing;
        let n = from_compact(prev.bits) * ((interval - 1) * spacing + actual * 2)
            / ((interval + 1) * spacing);
        to_compact(&n.min(cap))
    }

    fn score(&self, e: Entry) -> BigUint {
        if e.height <= 12 {
            return BigUint::from(1u8);
        }
        let denominator = from_compact(e.bits).into_parts().1 + 1u32;
        let stake_count = self
            .recent
            .iter()
            .filter(|p| p.proof == Proof::Stake)
            .count();
        let parent = self.recent[0];
        match e.proof {
            Proof::Stake => {
                let stake = (BigUint::from(1u8) << 256usize) / denominator;
                if parent.proof != Proof::Work || stake_count > 9 {
                    stake / 3u32
                } else {
                    stake
                }
            }
            Proof::Work => {
                let base = from_compact(0x1d00ffff).into_parts().1;
                let work = (base / denominator).max(BigUint::from(1u8));
                if parent.proof == Proof::Stake
                    && self.recent[1].proof == Proof::Stake
                    && stake_count >= 7
                {
                    work + (BigUint::from(1u8) << 256usize)
                        / (from_compact(parent.bits).into_parts().1 + 1u32)
                } else {
                    work + &self.last_score * 2u32 / 3u32
                }
            }
        }
    }
    pub(crate) fn check_time(&self, time: u32) -> bool {
        let Some(parent) = self.recent.front() else {
            return true;
        };
        let mut times: Vec<_> = self.recent.iter().take(11).map(|e| e.time).collect();
        times.sort_unstable();
        let median = times[times.len() / 2];
        let hours = if self.net == Network::Test || parent.time < 1556668800 {
            75040
        } else {
            96
        };
        time > median
            && time.saturating_add(7200) >= parent.time
            && (parent.height <= 1 || time <= median.saturating_add(hours * 3600))
    }

    /// The block is already decoded and Merkle-checked. Commit only after
    /// all contextual checks succeed so a bad record cannot advance the tip.
    pub fn append(&mut self, block: &Block) -> Result<(), &'static str> {
        self.append_hashed(block, block.header.hash(self.net))
    }
    pub(crate) fn append_hashed(&mut self, block: &Block, hash: Hash) -> Result<(), &'static str> {
        let h = &block.header;
        let height = match self.recent.front() {
            Some(last) => last.height.checked_add(1).ok_or("height overflow")?,
            None => 0,
        };
        let proof = if block.is_stake() {
            Proof::Stake
        } else {
            Proof::Work
        };
        if h.previous != self.last {
            return Err("parent mismatch or fork");
        }
        if height == 0 && h.encode() != genesis(self.net)[..80] {
            return Err("unexpected genesis header");
        }
        if self.next_bits(proof) != Some(h.bits) || from_compact(h.bits) <= BigInt::ZERO {
            return Err("unexpected target");
        }
        if !self.check_time(h.time) {
            return Err("timestamp outside branch limits");
        }
        if block
            .transactions
            .iter()
            .any(|t| !t.is_final(height, h.time))
        {
            return Err("non-final transaction");
        }

        if proof == Proof::Work
            && !pow_target(h.bits).is_some_and(|target| BigUint::from_bytes_le(&hash) <= target)
        {
            return Err("insufficient proof of work");
        }
        self.record(hash, height, h.time, h.bits, proof);
        Ok(())
    }
    // Restore rolling state from the locally validated, atomic chain index.
    pub(crate) fn record(&mut self, hash: Hash, height: u32, time: u32, bits: u32, proof: Proof) {
        let entry = Entry {
            height,
            time,
            bits,
            proof,
        };
        let mask = (BigUint::from(1u8) << 256usize) - 1u32;
        self.last_score = self.score(entry) & &mask;
        self.trust = (&self.trust + &self.last_score) & mask;
        self.last = hash;
        if height != 0 {
            let pair = &mut self.pairs[proof as usize];
            *pair = [Some(entry), pair[0]];
        }
        self.recent.push_front(entry);
        self.recent.truncate(12);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rewards_and_caps() {
        for (height, coins) in [
            (0, 860000),
            (999, 1),
            (1000, 2),
            (20000, 6),
            (100000, 2),
            (500000, 1),
        ] {
            assert_eq!(
                work_reward(Network::Main, height, 13),
                Some(coins * COIN + 13)
            );
        }
        assert_eq!(work_reward(Network::Test, 0, 0), Some(0));
        assert_eq!(work_reward(Network::Test, 4_000_000, 0), Some(187500));
        assert_eq!(stake_reward(365 * 33 + 8), Some(30_000 * 33));
        assert_eq!(max_bits(Proof::Work, 0x03010000, DAY, 0), Some(0x03040000));
        assert_eq!(
            max_bits(Proof::Stake, 0x1e0fffff, i64::MAX, SWITCH + 1),
            Some(0x1d1fffff)
        );
        assert_eq!(max_bits(Proof::Stake, 0, i64::MAX, 0), None);
    }
    #[test]
    fn retarget_exact_and_delayed() {
        let mut b = Branch::new(Network::Main);
        let e = Entry {
            height: 2,
            time: SWITCH + 360,
            bits: 0x1d00ffff,
            proof: Proof::Work,
        };
        b.recent.push_front(e);
        let old = Entry {
            height: 1,
            time: SWITCH,
            ..e
        };
        b.pairs[0] = [Some(e), Some(old)];
        assert_eq!(b.next_bits(Proof::Work), Some(e.bits));
        assert_eq!(b.next_bits(Proof::Stake), Some(0x1d1fffff));
        b.pairs[0][0] = Some(Entry {
            time: SWITCH + 720,
            ..e
        });
        assert!(b.next_bits(Proof::Work).unwrap() > e.bits);
    }
    #[test]
    fn ordered_branch() {
        for net in [Network::Main, Network::Test] {
            let mut branch = Branch::new(net);
            let b = Block::decode(net, &genesis(net)).unwrap();
            branch.append(&b).unwrap();
            assert!(branch.append(&b).is_err());
            assert_eq!(branch.tip(), Some((0, b.header.hash(net))));
            assert_eq!(branch.trust(), &BigUint::from(1u8));
        }
    }
}
