//! Rebuild the isolated PoW test chain on stdout. This fixed test key is
//! intentionally public. The generated blocks are for offline tests only.
use secp256k1::{Secp256k1, SecretKey};
use sorachan::{Network, block::*, chain::*};
use std::io::Write;
fn main() {
    let mut out = std::io::stdout().lock();
    let net = Network::Test;
    let mut branch = Branch::new(net);
    branch
        .append(&Block::decode(net, &genesis(net)).unwrap())
        .unwrap();
    let key = SecretKey::from_byte_array([1; 32])
        .unwrap()
        .public_key(&Secp256k1::new())
        .serialize();
    for height in 1..=19u32 {
        let time = 1777195800u32 + height * 3600;
        let mut tx = 1u32.to_le_bytes().to_vec();
        tx.extend(time.to_le_bytes());
        tx.push(1);
        tx.extend([0; 32]);
        tx.extend([255; 4]);
        if height <= 16 {
            tx.extend([2, 80 + height as u8, 0]);
        } else {
            tx.extend([2, 1, height as u8]);
        }
        tx.extend([255; 4]);
        tx.push(1);
        tx.extend(work_reward(net, height - 1, 0).unwrap().to_le_bytes());
        tx.extend([35, 33]);
        tx.extend(key);
        tx.extend([172, 0, 0, 0, 0]);
        let mut h = Header {
            version: 6,
            previous: branch.tip().unwrap().1,
            merkle: net.hash(&tx),
            time,
            bits: branch.next_bits(Proof::Work).unwrap(),
            nonce: 0,
        };
        loop {
            let d = h.hash(net);
            if d[31] == 0 && d[30] == 0 && d[29] < 16 && h.check_pow(net) {
                break;
            }
            h.nonce += 1;
        }
        eprintln!("{height}: {}", h.nonce);
        let mut raw = h.encode().to_vec();
        raw.push(1);
        raw.extend(tx);
        raw.push(0);
        branch.append(&Block::decode(net, &raw).unwrap()).unwrap();
        out.write_all(&net.magic()).unwrap();
        out.write_all(&(raw.len() as u32).to_le_bytes()).unwrap();
        out.write_all(&raw).unwrap();
    }
}
