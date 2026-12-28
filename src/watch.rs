//! Offline watch-only tracking for one script on an already ordered branch.
//! The resulting total includes immature and locked outputs.
use crate::{
    block::{OutPoint, Transaction},
    payment::{Address, MAX_MONEY},
};
use std::collections::BTreeMap;

pub struct Watch {
    script: Vec<u8>,
    pub unspent: BTreeMap<OutPoint, u64>,
}
impl Watch {
    pub fn new(address: Address) -> Self {
        Self {
            script: address.script_pubkey(),
            unspent: BTreeMap::new(),
        }
    }
    pub fn observe(&mut self, tx: &Transaction) {
        for prev in &tx.inputs {
            self.unspent.remove(prev);
        }
        for (i, out) in tx.outputs.iter().enumerate() {
            if out.script == self.script {
                self.unspent.insert(
                    OutPoint {
                        txid: tx.id,
                        index: i as u32,
                    },
                    out.amount,
                );
            }
        }
    }
    pub fn total(&self) -> Option<u64> {
        self.unspent
            .values()
            .try_fold(0u64, |a, b| a.checked_add(*b).filter(|n| *n <= MAX_MONEY))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Network;
    fn raw(input: [u8; 32], addr: Address, amount: u64) -> Vec<u8> {
        let mut tx = vec![1, 0, 0, 0, 8, 0, 0, 0, 1];
        tx.extend(input);
        tx.extend([0; 9]); // index 0, empty script, sequence 0
        tx.push(1);
        tx.extend(amount.to_le_bytes());
        let script = addr.script_pubkey();
        tx.push(script.len() as u8);
        tx.extend(script);
        tx.extend(10u32.to_le_bytes());
        tx
    }
    #[test]
    fn spend_and_change() {
        let dest = Address::Key([7; 20]);
        let mut wallet = Watch::new(dest);
        let first = Transaction::decode(Network::Main, &raw([8; 32], dest, 100)).unwrap();
        assert!(!first.is_final(10, 9));
        assert!(first.is_final(11, 9));
        wallet.observe(&first);
        assert_eq!(wallet.total(), Some(100));
        let second = Transaction::decode(Network::Main, &raw(first.id, dest, 30)).unwrap();
        wallet.observe(&second);
        assert_eq!(wallet.total(), Some(30));
        let third =
            Transaction::decode(Network::Main, &raw(second.id, Address::Script([7; 20]), 10))
                .unwrap();
        wallet.observe(&third);
        assert_eq!(wallet.total(), Some(0));
    }
    #[test]
    fn witness_stack_counts_and_money_bound() {
        let mut b = raw([3; 32], Address::Key([1; 20]), MAX_MONEY);
        b.splice(8..8, [0, 3]);
        let n = b.len() - 4;
        b.splice(n..n, [1, 0, 2, 10, 11, 1, 0, 1, 22]);
        assert!(Transaction::decode(Network::Main, &b).is_ok());
        b[n..n + 2].fill(255);
        assert!(Transaction::decode(Network::Main, &b).is_err());
        assert!(
            Transaction::decode(
                Network::Main,
                &raw([3; 32], Address::Key([1; 20]), MAX_MONEY + 1)
            )
            .is_err()
        );
    }
}
