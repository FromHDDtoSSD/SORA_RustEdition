//! SORA serializes signed int16 stack counts and commits to the entire
//! transaction. Its witness-v0 reference digest in script/interpreter.cpp
//! follows BIP143 (unlike the legacy digest, nTime is not serialized).
use super::{Result, script};
use crate::{Hash, Network, block::Transaction, payment::Address};
use secp256k1::Message;
use sha2::{Digest, Sha256};

pub(super) fn sighash(
    net: Network,
    tx: &Transaction,
    i: usize,
    code: &[u8],
    amount: u64,
    kind: u8,
) -> Result<Message> {
    let mode = kind & 31;
    if !(1..=3).contains(&mode) || kind & 0x60 != 0 {
        return Err("unknown witness sighash".into());
    }
    let anyone = kind & 128 != 0;
    let mut prevouts = [0; 32];
    let mut sequences = [0; 32];
    let mut outputs = [0; 32];
    let mut buf = Vec::new();
    if !anyone {
        for point in &tx.inputs {
            buf.extend(point.txid);
            buf.extend(point.index.to_le_bytes());
        }
        prevouts = net.hash(&buf);
        buf.clear();
        if mode == 1 {
            for seq in &tx.sequences {
                buf.extend(seq.to_le_bytes());
            }
            sequences = net.hash(&buf);
            buf.clear();
        }
    }
    if mode == 1 {
        for out in &tx.outputs {
            script::output(&mut buf, out);
        }
        outputs = net.hash(&buf);
    } else if mode == 3
        && let Some(out) = tx.outputs.get(i)
    {
        script::output(&mut buf, out);
        outputs = net.hash(&buf);
    }
    buf.clear();
    buf.extend(tx.version.to_le_bytes());
    buf.extend(prevouts);
    buf.extend(sequences);
    buf.extend(tx.inputs[i].txid);
    buf.extend(tx.inputs[i].index.to_le_bytes());
    script::compact(&mut buf, code.len());
    buf.extend(code);
    buf.extend(amount.to_le_bytes());
    buf.extend(tx.sequences[i].to_le_bytes());
    buf.extend(outputs);
    buf.extend(tx.lock_time.to_le_bytes());
    buf.extend(u32::from(kind).to_le_bytes());
    Ok(Message::from_digest(net.hash(&buf)))
}
pub(super) fn program(script: &[u8]) -> bool {
    (4..=42).contains(&script.len())
        && matches!(script[0], 0 | 81..=96)
        && script[1] as usize + 2 == script.len()
}
pub(super) fn unpack<'a>(program: &[u8], items: &'a [Vec<u8>]) -> Result<(Vec<u8>, Vec<&'a [u8]>)> {
    let (code, args) = match program {
        [0, 20, id @ ..] if id.len() == 20 && items.len() == 2 => {
            (Address::Key(id.try_into()?).script_pubkey(), items)
        }
        [0, 32, id @ ..] if id.len() == 32 => {
            let (code, args) = items.split_last().ok_or("missing witness script")?;
            let hash: Hash = Sha256::digest(code).into();
            if code.len() > 10000 || hash != id {
                return Err("bad witness script commitment".into());
            }
            (code.clone(), args)
        }
        _ => return Err("unsupported witness program or wrong stack length".into()),
    };
    if args.len() > 1000 || args.iter().any(|a| a.len() > 520) {
        return Err("witness stack limit".into());
    }
    Ok((code, args.iter().map(Vec::as_slice).collect()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        block::{OutPoint, Output},
        parse_hash,
    };
    use secp256k1::{Secp256k1, SecretKey};
    const NET: Network = Network::Main;
    fn unsigned() -> Vec<u8> {
        script::encode(
            1234,
            &[
                OutPoint {
                    txid: [5; 32],
                    index: 3,
                },
                OutPoint {
                    txid: [6; 32],
                    index: 4,
                },
            ],
            &[vec![], vec![]],
            &[
                Output {
                    amount: 101,
                    script: vec![81],
                },
                Output {
                    amount: 102,
                    script: vec![82],
                },
            ],
        )
    }
    fn extended(mut tx: Vec<u8>, flag: u8, data: &[u8]) -> Vec<u8> {
        tx.splice(8..8, [0, flag]);
        let n = tx.len() - 4;
        tx.splice(n..n, data.iter().copied());
        tx
    }
    #[test]
    fn stack_framing() -> Result<()> {
        let raw = extended(unsigned(), 3, &[1, 0, 2, 10, 11, 0, 0, 0, 0, 1, 0, 1, 22]);
        let tx = Transaction::decode(NET, &raw)?;
        assert_eq!(tx.id, NET.hash(&raw));
        assert_eq!(tx.witness, [vec![vec![10, 11]], vec![]]);
        assert_eq!(tx.qai, [vec![], vec![vec![22]]]);
        for (flag, stack) in [
            (1, &[255, 255, 0, 0][..]),
            (1, &[0, 0, 0, 0]),
            (1, &[1, 0, 253, 1, 0, 0, 0, 0]),
            (1, &[234, 3, 0, 0]),
            (2, &[1, 0, 1, 22, 0, 0]),
            (3, &[1, 0, 1, 22, 0, 0, 0, 0, 0, 0]),
            (4, &[1, 0, 1, 22, 0, 0]),
            (3, &[1, 0, 1, 22, 0, 0]),
        ] {
            assert!(Transaction::decode(NET, &extended(unsigned(), flag, stack)).is_err());
        }
        Ok(())
    }
    #[test]
    fn v0_vectors() -> Result<()> {
        // Independent SHA256d preimages including prevout #1 and its amount.
        let tx = Transaction::decode(NET, &unsigned())?;
        for (kind, expected) in [
            (
                1,
                "46996b42b7a68557ea99bbad8fac88b4f23be163fa5253f3c6e9a888f5623fa2",
            ),
            (
                2,
                "67299f1be835a8798ae467108bc53e66f7f214ae2bc97d9b206c0c839067c336",
            ),
            (
                3,
                "f520f66e5510f785021677d5541a7c5c1f7c76c8adea90515a8ecd88b1726e08",
            ),
            (
                129,
                "798bd6ba007bf52389ca7a5fde692d79fb7e7a86a5650d05fd4f2bd59c35d98c",
            ),
            (
                130,
                "781166dc15ddec3fee404488586407c5be24b142d2e91f1015c02b359e87b5d0",
            ),
            (
                131,
                "e00b6e4e98029289c0197c8246e75d939e78877ab1bbd66dcb3d388558fb233b",
            ),
        ] {
            assert_eq!(
                sighash(NET, &tx, 1, &[81], 999, kind)?,
                Message::from_digest(parse_hash(expected)?)
            );
        }
        Ok(())
    }

    #[test]
    fn signed_native_and_p2sh_programs() -> Result<()> {
        let ctx = Secp256k1::new();
        let verify = Secp256k1::verification_only();
        let sk = SecretKey::from_byte_array([7; 32]).unwrap();
        let pk = sk.public_key(&ctx).serialize();
        let id = script::hash160(&pk);
        for wsh in [false, true] {
            let (code, program, last) = if wsh {
                let code = script::p2pk(&pk);
                let mut program = vec![0, 32];
                program.extend(Sha256::digest(&code));
                (code.clone(), program, code)
            } else {
                let mut program = vec![0, 20];
                program.extend(id);
                (Address::Key(id).script_pubkey(), program, pk.to_vec())
            };
            for wrap in [false, true] {
                let prev = if wrap {
                    Address::Script(script::hash160(&program)).script_pubkey()
                } else {
                    program.clone()
                };
                let mut tx = Transaction::decode(NET, &unsigned())?;
                if wrap {
                    tx.scripts[1].push(program.len() as u8);
                    tx.scripts[1].extend_from_slice(&program);
                }
                let msg = sighash(NET, &tx, 1, &code, 999, 1)?;
                let sig = ctx.sign_ecdsa(msg, &sk).serialize_der();
                let mut stack = vec![0, 0, 2, 0, (sig.len() + 1) as u8];
                stack.extend(sig.as_ref());
                stack.extend([1, last.len() as u8]);
                stack.extend(&last);
                let raw = script::encode(tx.time, &tx.inputs, &tx.scripts, &tx.outputs);
                let mut tx = Transaction::decode(NET, &extended(raw, 1, &stack))?;
                let spend = |tx: &Transaction, prev: &[u8], value| {
                    script::spend(&verify, NET, tx, 1, prev, value)
                };
                spend(&tx, &prev, 999)?;
                assert!(spend(&tx, &prev, 998).is_err());
                assert!(spend(&tx, &code, 999).is_err());
                tx.witness[1][0][7] ^= 1;
                assert!(spend(&tx, &prev, 999).is_err());
                tx.witness[1][0][7] ^= 1;
                tx.witness[1][1][3] ^= 1;
                assert!(spend(&tx, &prev, 999).is_err());
                tx.witness[1][1][3] ^= 1;
                tx.witness[1].insert(0, vec![]);
                assert!(spend(&tx, &prev, 999).is_err());
                tx.witness[1].remove(0);
                tx.scripts[1].insert(0, 0);
                assert!(spend(&tx, &prev, 999).is_err());
            }
        }
        Ok(())
    }
}
