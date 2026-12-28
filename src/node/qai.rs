//! SORA CHECKMULTISIG variants (src/script/script.cpp). The three fields in
//! the redeem script are one ECDSA key and two *commitments*, not three keys.
use super::{
    Result,
    script::{self, hash160},
};
use crate::{
    Hash, Network,
    block::{Transaction, compact_size, fixed, vector},
};
use blake2::Blake2s256;
use ml_dsa::{MlDsa44, Signature, VerifyingKey};
use secp256k1::{Parity, PublicKey, Scalar, Secp256k1, VerifyOnly, XOnlyPublicKey, constants};
use sha2::{Digest, Sha256};
use sha3::Sha3_256;

pub(super) fn marker(field: &[u8]) -> bool {
    field.len() == 33 && field[21..] == [0; 12]
}
pub(super) fn matches(code: &[u8]) -> bool {
    code.len() == 105
        && code[..2] == [81, 33]
        && code[35] == 33
        && code[69] == 33
        && code[103..] == [83, 174]
        && marker(&code[36..69])
}

pub(super) fn push(script: &mut Vec<u8>, data: &[u8]) {
    match data.len() {
        0..=75 => script.push(data.len() as u8),
        76..=255 => script.extend([76, data.len() as u8]),
        _ => {
            script.push(77);
            script.extend((data.len() as u16).to_le_bytes());
        }
    }
    script.extend(data);
}
fn number(script: &mut Vec<u8>, n: u8) {
    match n {
        0 => script.push(0),
        1..=16 => script.push(80 + n),
        17..=127 => push(script, &[n]),
        _ => push(script, &[n, 0]),
    }
}

// CSignature::VerifyQai uses the on-chain compact Lamport representation.
pub(super) fn lamport(message: &Hash, public: &[u8], signature: &[u8]) -> Result<()> {
    if public.len() != 256 || signature.len() != 128 {
        return Err("wrong QAI key or signature size".into());
    }
    let digest = Blake2s256::digest(message);
    for (i, chunk) in signature.as_chunks::<32>().0.iter().enumerate() {
        let at = 64 * i + if digest[0] & (1 << i) != 0 { 0 } else { 32 };
        if Blake2s256::digest(chunk)[..] != public[at..at + 32] {
            return Err("invalid QAI signature".into());
        }
    }
    Ok(())
}

fn mldsa(message: &Hash, public: &[u8], sig: &[u8]) -> Result<()> {
    let encoded = public
        .try_into()
        .map_err(|_| "wrong ML-DSA-44 public key length")?;
    let vk = VerifyingKey::<MlDsa44>::decode(encoded);
    let signature =
        Signature::<MlDsa44>::try_from(sig).map_err(|_| "bad ML-DSA-44 signature encoding")?;
    if !vk.verify_with_context(message, &[], &signature) {
        return Err("invalid ML-DSA-44 signature".into());
    }
    Ok(())
}

pub(super) fn challenge(net: Network, rx: &[u8], pk: &[u8], message: &Hash) -> Scalar {
    let challenge: Hash = match net {
        Network::Main => {
            let tag = Sha256::digest(b"BIP0340/challenge");
            Sha256::new()
                .chain_update(tag)
                .chain_update(tag)
                .chain_update(rx)
                .chain_update(pk)
                .chain_update(message)
                .finalize()
                .into()
        }
        Network::Test => {
            let tag = b"BIP0340/challenge\0\0\0";
            Sha3_256::new()
                .chain_update(tag)
                .chain_update(tag)
                .chain_update(rx)
                .chain_update(pk)
                .chain_update(message)
                .finalize()
                .into()
        }
    };
    Scalar::from_be_bytes(challenge).unwrap_or_else(|_| {
        use crate::bignum::BigUint;
        let reduced = (BigUint::from_bytes_be(&challenge)
            - BigUint::from_bytes_be(&constants::CURVE_ORDER))
        .to_bytes_be();
        let mut bytes = [0; 32];
        bytes[32 - reduced.len()..].copy_from_slice(&reduced);
        Scalar::from_be_bytes(bytes).expect("reduced challenge")
    })
}

// SORA's XOnlyPubKey::VerifySchnorr compares the x coordinate of R with
// the signature. All group operations use the linked libsecp256k1.
pub(super) fn schnorr(
    ctx: &Secp256k1<VerifyOnly>,
    net: Network,
    message: &Hash,
    pk: &[u8],
    sig: &[u8],
) -> Result<()> {
    let sig: &[u8; 64] = sig
        .try_into()
        .map_err(|_| "wrong Schnorr signature length")?;
    let point = XOnlyPublicKey::from_byte_array(pk.try_into()?)
        .map_err(|_| "invalid x-only key")?
        .public_key(Parity::Even);
    let e = challenge(net, &sig[..32], pk, message);
    let s =
        Scalar::from_be_bytes(sig[32..].try_into()?).map_err(|_| "Schnorr scalar out of range")?;
    let generator = XOnlyPublicKey::from_byte_array(constants::GENERATOR_X)
        .expect("generator")
        .public_key(Parity::Even);
    let mul = |p: PublicKey, scalar: &Scalar| {
        p.mul_tweak(ctx, scalar)
            .map_err(|_| "invalid Schnorr point")
    };
    let r = match (s == Scalar::ZERO, e == Scalar::ZERO) {
        (true, true) => return Err("identity Schnorr point".into()),
        (false, true) => mul(generator, &s)?,
        (true, false) => mul(point, &e)?.negate(ctx),
        (false, false) => mul(generator, &s)?
            .combine(&mul(point, &e)?.negate(ctx))
            .map_err(|_| "identity Schnorr point")?,
    };
    if r.x_only_public_key().0.serialize() != sig[..32] {
        return Err("invalid SORA Schnorr signature".into());
    }
    Ok(())
}

// sorara/aitx.cpp promotes an odd final branch unchanged. No message
// decryption or access to wallet secrets is needed to validate a spend.
pub(super) struct Ai {
    pub root: [u8; 20],
    pub script: Vec<u8>,
    pub tokens: Vec<Vec<u8>>,
    pub time: i64,
}

pub(super) fn ai_commitment(chunks: &[&[u8]], key: [u8; 20]) -> Result<Ai> {
    if chunks.len() != 13 || chunks.iter().any(|c| c.len() > 520) {
        return Err("invalid AI chunk size".into());
    }
    let mut tokens = vec![];
    let mut script = Vec::new();
    let mut data = Vec::new();
    let mut padding = false;
    for chunk in chunks {
        if chunk.is_empty() {
            padding = true;
        } else if padding {
            return Err("invalid AI padding".into());
        }
        push(&mut script, chunk);
        data.extend_from_slice(chunk);
    }
    if script.len() > 13 * 520 {
        return Err("AI script too large".into());
    }
    let b = &mut data.as_slice();
    let count = compact_size(b)?;
    if count == 0 || count > b.len() / 20 {
        return Err("bad AI token count".into());
    }
    let mut level = Vec::with_capacity(count + 1);
    for _ in 0..count {
        let token = vector(b)?;
        if token.is_empty() {
            return Err("empty AI token".into());
        }
        level.push(hash160(token));
        tokens.push(token.to_vec());
    }
    let version = fixed::<1>(b)?;
    let time = i64::from_le_bytes(fixed(b)?);
    if version != [3]
        || time == 0
        || fixed::<20>(b)? != key
        || key == [0; 20]
        || compact_size(b)? != count
    {
        return Err("invalid AI metadata".into());
    }
    for expected in &level {
        if fixed::<20>(b)? != *expected {
            return Err("AI token hash mismatch".into());
        }
    }
    if !b.is_empty() {
        return Err("trailing AI data".into());
    }
    level.push(key);
    while level.len() > 1 {
        for i in (0..level.len()).step_by(2) {
            level[i / 2] = if i + 1 == level.len() {
                level[i]
            } else {
                hash160(&[level[i], level[i + 1]].concat())
            };
        }
        level.truncate(level.len().div_ceil(2));
    }
    Ok(Ai {
        root: level[0],
        script,
        tokens,
        time,
    })
}

/// Digest of the QAI stream, shared by the verifier and wallet. The
/// CompactSize prefix and trailing script numbers are part of the message.
pub(super) fn signing_hash(
    net: Network,
    code: &[u8],
    ecdsa: &[u8],
    ehash: &[u8],
    qkind: u8,
    ai: &[u8],
) -> Hash {
    let key = &code[2..35];
    let commitment = &code[36..69];
    let rand = &code[70..103];
    let version = rand[1];
    let mut stream = Vec::new();
    for part in [ecdsa, key, commitment, rand, ehash] {
        push(&mut stream, part);
    }
    number(&mut stream, version);
    number(&mut stream, qkind);
    stream.extend_from_slice(ai);
    let mut encoded = vec![];
    script::compact(&mut encoded, stream.len());
    encoded.extend(stream);
    net.hash(&encoded)
}

pub(super) fn verify(
    ctx: &Secp256k1<VerifyOnly>,
    net: Network,
    tx: &Transaction,
    i: usize,
    code: &[u8],
    stack: &[&[u8]],
) -> Result<()> {
    let key = &code[2..35];
    let commitment = &code[36..69];
    let rand = &code[70..103];
    let version = rand[1];
    let fields = match version {
        1 => 5,
        2 => 7,
        3 => 20,
        4 => 11,
        _ => return Err("unknown QAI version".into()),
    };
    if stack.len() != fields
        || !stack[fields - 2].is_empty()
        || rand[0] != 2
        || rand[22..] != [255; 11]
        || commitment[0] != 2
    {
        return Err("invalid QAI stack or marker".into());
    }
    let ecdsa = stack[fields - 1];
    let (&kind, der) = ecdsa.split_last().ok_or("missing QAI ECDSA signature")?;
    let digest = script::sighash(net, tx, i, code, kind)?;
    script::verify(ctx, digest, der, key)?;
    let payload = &stack[..fields - 2];
    let mut ai = vec![];
    if matches!(version, 2 | 3) {
        let id = hash160(payload[payload.len() - 4]);
        let value = if version == 3 {
            let parsed = ai_commitment(&payload[..13], id)?;
            ai = parsed.script;
            parsed.root
        } else {
            id
        };
        if rand[2..22] != value {
            return Err("Schnorr or AI commitment mismatch".into());
        }
    }
    let (signature, stored, public) = if version == 4 {
        (payload[..5].concat(), payload[5], payload[6..].concat())
    } else {
        let n = payload.len();
        (
            payload[n - 3].to_vec(),
            payload[n - 2],
            payload[n - 1].to_vec(),
        )
    };
    if hash160(&public) != commitment[1..21] {
        return Err("QAI public key hash mismatch".into());
    }
    let (&qkind, sig) = signature.split_last().ok_or("missing QAI signature")?;
    let ehash = if matches!(version, 1 | 4) {
        if stored.len() != 32 || stored != digest.as_ref() {
            return Err("QAI ECDSA digest mismatch".into());
        }
        stored
    } else {
        if !stored.is_empty() {
            return Err("nonempty reserved field".into());
        }
        digest.as_ref()
    };
    let message = signing_hash(net, code, ecdsa, ehash, qkind, &ai);
    if version == 4 {
        return mldsa(&message, &public, sig);
    }
    lamport(&message, &public, sig)?;
    if version >= 2 {
        let n = payload.len();
        schnorr(ctx, net, &message, payload[n - 4], payload[n - 5])?;
    }
    Ok(())
}

// OP_CHECKQAISIGVERIFY (0xb3) in the historical P2PKH scriptSig.
pub(super) fn legacy(net: Network, stack: &[&[u8]]) -> Result<()> {
    if stack.len() != 20 {
        return Err("invalid legacy QAI stack".into());
    }
    let mut data = Vec::new();
    push(&mut data, stack[18]);
    push(&mut data, stack[19]);
    let digest = Blake2s256::digest(net.hash(&data));
    let public = [stack[17], stack[16]].concat();
    let sig = stack[..16]
        .iter()
        .rev()
        .copied()
        .collect::<Vec<_>>()
        .concat();
    if public.len() != 1024 || sig.len() != 8193 || sig[8192] != 1 {
        return Err("legacy QAI size or hash type".into());
    }
    for (i, item) in sig[..8192].as_chunks::<32>().0.iter().enumerate() {
        let at = i * 4
            + if digest[i / 8] & (1 << (i % 8)) != 0 {
                0
            } else {
                2
            };
        if Blake2s256::digest(item)[..2] != public[at..at + 2] {
            return Err("legacy QAI signature mismatch".into());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{block::Block, payment::Address};

    #[test]
    fn historical_spends() -> Result<()> {
        let ctx = Secp256k1::verification_only();
        for (version, raw) in [
            (1, &include_bytes!("../../tests/data/qai1.bin")[..]),
            (2, &include_bytes!("../../tests/data/qai2.bin")[..]),
            (3, &include_bytes!("../../tests/data/qai3.bin")[..]),
            (4, &include_bytes!("../../tests/data/qai4.bin")[..]),
        ] {
            let mut block = Block::decode(Network::Main, raw)?;
            let mut found = 0;
            for tx in &mut block.transactions {
                for i in 0..tx.inputs.len() {
                    let script = &tx.scripts[i];
                    if script.len() < 105 {
                        continue;
                    }
                    let redeem = &script[script.len() - 105..];
                    if !matches(redeem) {
                        continue;
                    }
                    assert_eq!(redeem[71], version);
                    let prev = Address::Script(hash160(redeem)).script_pubkey();
                    if version == 4 {
                        assert_eq!(
                            crate::display_hash(&tx.id),
                            "8389bef6b58823970a9c0b98fa8eadde152f2650a001011d5cd5208e3de1d171"
                        );
                        assert_eq!(
                            crate::display_hash(&tx.inputs[i].txid),
                            "0f09da6faad4d7b991243964f8f13a70900e0848fa1f889fcc7ba5d9de276247"
                        );
                        assert_eq!(tx.inputs[i].index, 1);
                        assert_eq!(
                            prev,
                            [
                                0xa9, 0x14, 0xac, 0x95, 0x79, 0x55, 0x4f, 0x12, 0x00, 0x6e, 0x77,
                                0x00, 0x3d, 0xbb, 0xb9, 0x76, 0x48, 0x9d, 0x7b, 0xe1, 0x78, 0x78,
                                0x87
                            ]
                        );
                        assert_eq!(tx.value, 14_950_000);
                    }
                    script::spend(&ctx, Network::Main, tx, i, &prev, 15_000_000)
                        .map_err(|e| format!("QAI v{version}: {e}"))?;
                    let pos = if version == 3 { 55 } else { 10 };
                    tx.scripts[i][pos] ^= 1;
                    assert!(script::spend(&ctx, Network::Main, tx, i, &prev, 0).is_err());
                    tx.scripts[i][pos] ^= 1;
                    found += 1;
                }
            }
            assert!(found > 0);
        }
        Ok(())
    }

    #[test]
    fn reference_mldsa_spend() -> Result<()> {
        let net = Network::Main;
        let ctx = Secp256k1::verification_only();
        let mut tx = Transaction::decode(net, include_bytes!("../../tests/data/qai4.tx"))?;
        let script = &tx.scripts[0];
        let redeem = &script[script.len() - 105..];
        assert!(matches(redeem));
        assert_eq!(redeem[71], 4);
        let prev = Address::Script(hash160(redeem)).script_pubkey();
        let spend = |tx: &Transaction| script::spend(&ctx, net, tx, 0, &prev, 120_000);
        spend(&tx)?;
        // Beginning and end of ML-DSA signature, digest, public key, ECDSA.
        for pos in [3, 2434, 2437, 2472, 3795] {
            tx.scripts[0][pos] ^= 1;
            assert!(spend(&tx).is_err(), "mutation at {pos}");
            tx.scripts[0][pos] ^= 1;
        }
        tx.time += 1;
        assert!(spend(&tx).is_err());
        assert!(mldsa(&[0; 32], &[0; 1311], &[0; 2420]).is_err());
        assert!(mldsa(&[0; 32], &[0; 1312], &[0; 2419]).is_err());
        Ok(())
    }

    #[test]
    fn legacy_stack_order_and_ecdsa() -> Result<()> {
        use crate::block::{OutPoint, Output};
        let net = Network::Main;
        let ctx = Secp256k1::new();
        let verify = Secp256k1::verification_only();
        let sk = secp256k1::SecretKey::from_byte_array([12; 32]).unwrap();
        let pk = sk.public_key(&ctx).serialize();
        let prev = Address::Key(hash160(&pk)).script_pubkey();
        let raw = script::encode(
            100,
            &[OutPoint {
                txid: [13; 32],
                index: 1,
            }],
            &[vec![]],
            &[Output {
                amount: 42,
                script: prev.clone(),
            }],
        );
        let mut tx = Transaction::decode(net, &raw)?;
        let digest = script::sighash(net, &tx, 0, &prev, 1)?;
        let mut der = ctx.sign_ecdsa(digest, &sk).serialize_der().to_vec();
        der.push(1);
        let mut ecdsa = vec![];
        push(&mut ecdsa, &der);
        push(&mut ecdsa, &pk);
        let hash = Blake2s256::digest(net.hash(&ecdsa));
        let mut public = vec![];
        let mut signature = vec![];
        for (i, byte) in hash.iter().enumerate() {
            for bit in 0..8 {
                let pair = [(i * 8 + bit) as u8; 32];
                let other = Blake2s256::digest(pair);
                public.extend(&Blake2s256::digest(pair)[..2]);
                public.extend(&Blake2s256::digest(other)[..2]);
                if byte & (1 << bit) != 0 {
                    signature.extend(pair);
                } else {
                    signature.extend(other);
                }
            }
        }
        signature.push(1);
        for part in signature.chunks(520).rev().chain(public.chunks(520).rev()) {
            push(&mut tx.scripts[0], part);
        }
        tx.scripts[0].extend(ecdsa);
        tx.scripts[0].push(0xb3);
        let check = |tx: &Transaction| script::spend(&verify, net, tx, 0, &prev, 100);
        check(&tx)?;
        tx.scripts[0][20] ^= 1;
        assert!(check(&tx).is_err());
        tx.scripts[0][20] ^= 1;
        tx.outputs[0].amount += 1;
        assert!(check(&tx).is_err());
        Ok(())
    }
}
