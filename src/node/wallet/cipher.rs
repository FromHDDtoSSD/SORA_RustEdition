//! CAITransaction03 wire compatibility. The legacy token has a public
//! plaintext checksum, not a MAC. Only open tokens from verified inputs.
use super::{Key, Private, Result, aggregate, decrypt, random, seal, signer};
use crate::{
    Hash, Network,
    node::{qai, script},
};
use aes::{
    Aes256,
    cipher::{BlockCipherDecrypt, BlockCipherEncrypt, KeyInit},
};
use bech32::{Bech32, Hrp, primitives::decode::CheckedHrpstring};
use rusqlite::{Connection, OptionalExtension, params};
use secp256k1::{Parity, SecretKey, XOnlyPublicKey, constants, ecdh};
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};
use zeroize::Zeroizing;

fn hrp(net: Network) -> &'static str {
    match net {
        Network::Main => "cipher",
        Network::Test => "ciphertest",
    }
}
pub(super) fn encode(net: Network, pk: &Hash) -> String {
    bech32::encode::<Bech32>(Hrp::parse(hrp(net)).unwrap(), pk).unwrap()
}
pub(super) fn decode(net: Network, text: &str) -> Result<Hash> {
    let bad = "invalid cipher address or network";
    if text.len() != hrp(net).len() + 59 {
        return Err(bad.into());
    }
    let pk: Hash = CheckedHrpstring::new::<Bech32>(text)
        .map_err(|_| bad)?
        .byte_iter()
        .collect::<Vec<_>>()
        .try_into()
        .map_err(|_| bad)?;
    if encode(net, &pk) != text || XOnlyPublicKey::from_byte_array(pk).is_err() {
        return Err(bad.into());
    }
    Ok(pk)
}

fn bind(net: Network, pk: &Hash) -> Vec<u8> {
    [b"SORA cipher identity v1".as_slice(), &net.magic(), pk].concat()
}
pub(super) fn identity(
    db: &Connection,
    net: Network,
    master: &Key,
    create: bool,
) -> Result<(Hash, Private)> {
    let ctx = signer()?;
    if let Some((pk, blob)) = db
        .query_row(
            "SELECT public,sealed FROM cipher_identity WHERE id=1",
            [],
            |r| Ok((r.get::<_, Hash>(0)?, r.get::<_, Vec<u8>>(1)?)),
        )
        .optional()?
    {
        let secret = decrypt(master, &bind(net, &pk), &blob)?;
        let key = Private(
            SecretKey::from_byte_array(secret.as_slice().try_into()?)
                .map_err(|_| "invalid cipher key")?,
        );
        if aggregate::public(&ctx, &key) != pk {
            return Err("cipher identity mismatch".into());
        }
        return Ok((pk, key));
    }
    if !create {
        return Err("create a cipher address first".into());
    }
    let key = aggregate::generate(aggregate::DEFAULT)?;
    store_identity(db, net, master, key)
}
pub(super) fn store_identity(
    db: &Connection,
    net: Network,
    master: &Key,
    key: Private,
) -> Result<(Hash, Private)> {
    let pk = aggregate::public(&signer()?, &key);
    let bytes = Zeroizing::new(key.0.secret_bytes());
    let blob = seal(master, &bind(net, &pk), &bytes[..])?;
    db.execute(
        "INSERT INTO cipher_identity VALUES(1,?,?)",
        params![pk, blob],
    )?;
    Ok((pk, key))
}

// SymmetricKey::secp256k1_symmetrickey_save uses two little-endian
// 32-byte field elements, always choosing the even Y representative.
fn shared(net: Network, key: &Private, peer: Hash) -> Result<Key> {
    let point = XOnlyPublicKey::from_byte_array(peer)
        .map_err(|_| "bad cipher public key")?
        .public_key(Parity::Even);
    let mut xy = Zeroizing::new(ecdh::shared_secret_point(&point, &key.0));
    xy[..32].reverse();
    xy[32..].reverse();
    let odd = Choice::from(xy[32] & 1);
    let mut borrow = 0u16;
    for (y, p) in xy[32..].iter_mut().zip(constants::FIELD_SIZE.iter().rev()) {
        let sub = (*p as u16).wrapping_sub(*y as u16 + borrow);
        borrow = sub >> 15;
        *y = u8::conditional_select(y, &(sub as u8), odd);
    }
    Ok(Zeroizing::new(net.hash(&xy[..])))
}

fn encrypt(net: Network, key: &Key, mut data: Zeroizing<Vec<u8>>, iv: [u8; 16]) -> Vec<u8> {
    let padding = 16 - data.len() % 16;
    data.extend(std::iter::repeat_n(padding as u8, padding));
    let checksum = net.hash(&data);
    let aes = Aes256::new((&**key).into());
    let mut prev = iv;
    for bytes in data.as_chunks_mut::<16>().0.iter_mut() {
        for (v, x) in bytes.iter_mut().zip(prev) {
            *v ^= x;
        }
        aes.encrypt_block(bytes.into());
        prev.copy_from_slice(bytes);
    }
    [data.as_slice(), &checksum, &iv].concat()
}

fn open(net: Network, key: &Key, token: &[u8]) -> Option<(String, Option<String>)> {
    if token.len() < 64 || !token.len().is_multiple_of(16) {
        return None;
    }
    let (cipher, tail) = token.split_at(token.len() - 48);
    let (checksum, iv) = tail.split_at(32);
    let mut data = Zeroizing::new(cipher.to_vec());
    let aes = Aes256::new((&**key).into());
    let mut prev = iv;
    for (block, current) in data
        .as_chunks_mut::<16>()
        .0
        .iter_mut()
        .zip(cipher.as_chunks::<16>().0)
    {
        aes.decrypt_block(block.into());
        for (v, x) in block.iter_mut().zip(prev) {
            *v ^= x;
        }
        prev = current;
    }
    if !bool::from(net.hash(&data).ct_eq(checksum)) {
        return None;
    }
    let n = *data.last()? as usize;
    if !(1..=16).contains(&n) || !data[data.len() - n..].iter().all(|x| *x == n as u8) {
        return None;
    }
    let body = &data[..data.len() - n];
    let (text, reply) = if let Some(text) = body.strip_suffix(b"[]") {
        (text, None)
    } else {
        let (text, suffix) = body.split_at_checked(body.len().checked_sub(66)?)?;
        if suffix[0] != b'[' || suffix[65] != b']' {
            return None;
        }
        let mut pk = crate::parse_hash(std::str::from_utf8(&suffix[1..65]).ok()?).ok()?;
        pk.reverse();
        XOnlyPublicKey::from_byte_array(pk).ok()?;
        (text, Some(encode(net, &pk)))
    };
    Some((std::str::from_utf8(text).ok()?.to_owned(), reply))
}

pub(super) struct Draft<'a> {
    pub recipient: Hash,
    pub text: &'a str,
    pub reply: Option<Hash>,
    pub time: u32,
}
impl Draft<'_> {
    pub(super) fn build(&self, net: Network, secret: &Private, pk: &Hash) -> Result<qai::Ai> {
        if self.text.is_empty() || self.text.len() > 6760 || self.text.contains('\0') {
            return Err("invalid cipher message length or NUL character".into());
        }
        let mut data = Zeroizing::new(Vec::with_capacity(self.text.len() + 82));
        data.extend(self.text.as_bytes());
        data.push(b'[');
        if let Some(mut reply) = self.reply {
            reply.reverse();
            data.extend(crate::display_hash(&reply).as_bytes());
        }
        data.push(b']');
        let token = encrypt(net, &shared(net, secret, self.recipient)?, data, random()?);
        let id = script::hash160(pk);
        let mut wire = vec![1];
        script::compact(&mut wire, token.len());
        wire.extend(&token);
        wire.push(3);
        wire.extend(i64::from(self.time).to_le_bytes());
        wire.extend(id);
        wire.push(1);
        wire.extend(script::hash160(&token));
        let mut chunks: Vec<&[u8]> = wire.chunks(520).collect();
        if chunks.len() > 13 {
            return Err("AI message too large".into());
        }
        chunks.resize(13, &[]);
        qai::ai_commitment(&chunks, id)
    }
}

pub(super) fn parse(mut script_bytes: &[u8], pk: &Hash) -> Result<qai::Ai> {
    let bytes = script_bytes;
    let mut chunks = vec![];
    for _ in 0..13 {
        let (op, data) = script::next(&mut script_bytes)?;
        if op > 78 {
            return Err("invalid AI push".into());
        }
        chunks.push(data);
    }
    let ai = qai::ai_commitment(&chunks, script::hash160(pk))?;
    if ai.script != bytes {
        return Err("inconsistent AI script".into());
    }
    Ok(ai)
}

use super::{CENT, Node, Spend, hybrid, now};
use crate::{
    block::{Block, Transaction},
    display_hash,
    node::batch,
    payment::{Address, format_units},
};
use serde_json::{Value, json};

// Only consider verified v3 spends. The marker in the raw block is just
// a fast prefilter. Do not interpret arbitrary data pushes as messages.
fn message_input(
    node: &Node,
    tx: &Transaction,
    index: usize,
) -> Result<Option<(Hash, qai::Ai, String)>> {
    let mut input = &tx.scripts[index][..];
    if input.len() < 105 {
        return Ok(None);
    }
    let code = &input[input.len() - 105..];
    if !qai::matches(code) || code[71] != hybrid::CIPHER {
        return Ok(None);
    }
    let mut stack = vec![];
    while !input.is_empty() {
        let Ok((op, data)) = script::next(&mut input) else {
            return Ok(None);
        };
        if op > 78 || data.len() > 520 || stack.len() >= 21 {
            return Ok(None);
        }
        stack.push(data);
    }
    if stack.len() != 21 || stack.pop() != Some(code) {
        return Ok(None);
    }
    let addr = Address::Qai(script::hash160(code));
    let point = &tx.inputs[index];
    if !node
        .db
        .prepare("SELECT 1 FROM coins WHERE txid=? AND n=? AND spender=? AND script=?")?
        .exists(params![
            point.txid,
            point.index,
            tx.id,
            addr.script_pubkey()
        ])?
    {
        return Ok(None);
    }
    qai::verify(&node.verifier, node.net, tx, index, code, &stack)?;
    let peer: Hash = stack[14].try_into()?;
    Ok(Some((
        peer,
        qai::ai_commitment(&stack[..13], script::hash160(&peer))?,
        addr.encode(node.net),
    )))
}

fn sent_secret(
    db: &Connection,
    net: Network,
    master: &Key,
    addr: &str,
    pk: Hash,
) -> Result<Option<Private>> {
    let row=db.query_row("SELECT pub,sealed,change_address FROM keys JOIN qai_keys USING(address) WHERE version=3 AND address=?",
        [addr],|r|Ok((r.get::<_,Vec<u8>>(0)?,r.get::<_,Vec<u8>>(1)?,r.get::<_,String>(2)?))).optional()?;
    let Some((code, blob, change)) = row else {
        return Ok(None);
    };
    let bytes = decrypt(master, &hybrid::binding(net, &code, Some(&change)), &blob)?;
    let key = hybrid::aggregate_key(bytes.get(32..).ok_or("truncated cipher key")?)?;
    if aggregate::public(&signer()?, &key) != pk {
        return Err("cipher signing key mismatch".into());
    }
    Ok(Some(key))
}

impl Node {
    /// No plaintext cache. Scan only the active chain, including after reorg
    /// or restoration from a backup taken before the message was mined.
    pub fn cipher_messages(
        &mut self,
        recipient: Option<&str>,
        hours: u32,
        mut skip: u32,
    ) -> Result<Value> {
        let net = self.net;
        let recipient = recipient.map(|s| decode(net, s)).transpose()?;
        let master = self.wallet.key()?.clone();
        let inbox = if recipient.is_none() {
            Some(identity(&self.db, net, &master, false)?.1)
        } else {
            None
        };
        let cutoff = if hours == 0 {
            0
        } else {
            now()?.saturating_sub(hours.saturating_mul(3600))
        };
        let mut result = vec![];
        let mut stmt=self.db.prepare("SELECT height,raw FROM blocks WHERE time>=? AND instr(raw,x'ffffffffffffffffffffff53ae')>0 ORDER BY height DESC")?;
        let mut rows = stmt.query([cutoff])?;
        while let Some(row) = rows.next()? {
            let height: u32 = row.get(0)?;
            let block = Block::decode(net, row.get_ref(1)?.as_blob()?)?;
            for tx in &block.transactions {
                let combined = if tx.version == batch::VERSION {
                    let mut prev = vec![];
                    let mut get = self.db.prepare(
                        "SELECT value,script FROM coins WHERE txid=? AND n=? AND spender=?",
                    )?;
                    for pt in &tx.inputs {
                        let (value, script): (i64, Vec<u8>) = get
                            .query_row(params![pt.txid, pt.index, tx.id], |r| {
                                Ok((r.get(0)?, r.get(1)?))
                            })?;
                        prev.extend(value.to_le_bytes());
                        prev.extend(script);
                    }
                    Some(batch::verify(&self.verifier, net, tx, &prev)?)
                } else {
                    None
                };
                for i in 0..tx.inputs.len() {
                    let decoded = if let Some(all) = &combined {
                        let proof = &all.proofs[i];
                        if proof.code[71] != hybrid::CIPHER {
                            continue;
                        }
                        let (peer, ai) = proof.message()?;
                        Some((
                            peer,
                            ai,
                            Address::Qai(script::hash160(&proof.code)).encode(net),
                        ))
                    } else {
                        message_input(self, tx, i)?
                    };
                    let Some((peer, ai, address)) = decoded else {
                        continue;
                    };
                    let key = match (&inbox, recipient) {
                        (Some(key), _) => shared(net, key, peer)?,
                        (_, Some(target)) => {
                            let Some(secret) = sent_secret(&self.db, net, &master, &address, peer)?
                            else {
                                continue;
                            };
                            shared(net, &secret, target)?
                        }
                        _ => unreachable!(),
                    };
                    for (n, token) in ai.tokens.iter().enumerate() {
                        let Some((text, reply)) = open(net, &key, token) else {
                            continue;
                        };
                        if skip > 0 {
                            skip -= 1;
                            continue;
                        }
                        result.push(json!({"height":height,"txid":display_hash(&tx.id),"input":i,"token":n,"time":ai.time,"address":address,"reply":reply,"message":text}));
                        if result.len() == 40 {
                            return Ok(Value::Array(result));
                        }
                    }
                }
            }
        }
        Ok(Value::Array(result))
    }

    /// Publish a funded draft by returning its value, less the normal
    /// single-input fee, to the v4 key created with it.
    pub fn send_cipher_message(&mut self, source: &str) -> Result<Hash> {
        self.publish_at(source, now()?)
    }
    pub(in crate::node) fn publish_at(&mut self, source: &str, time: u32) -> Result<Hash> {
        let (value,change,size):(i64,String,u32)=self.db.query_row(
            "SELECT value,change_address,ai_size FROM wallet_coins WHERE version=3 AND usable AND address=?",
            [source],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).optional()?.ok_or("no funded message for this address")?;
        let fee = Spend::fee(90 + Spend::schnorr_size(size as usize), false);
        if value < (fee + CENT) as i64 {
            return Err("message requires its fee plus at least 0.01 SORA".into());
        }
        self.pay_at(
            Some(source),
            &change,
            format_units(value - fee as i64).parse()?,
            time,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_sora_ctaes_tokens() -> Result<()> {
        let key = |value: u32| {
            let mut b = [0; 32];
            b[28..].copy_from_slice(&value.to_be_bytes());
            Private(SecretKey::from_byte_array(b).unwrap())
        };
        let ctx = signer()?;
        for (net, token) in [
            (
                Network::Main,
                include_bytes!("../../../tests/data/qai3-main.token"),
            ),
            (
                Network::Test,
                include_bytes!("../../../tests/data/qai3-test.token"),
            ),
        ] {
            let sender = key(1234);
            let reader = key(5678);
            let pk = aggregate::public(&ctx, &key(4321));
            let reply = encode(net, &pk);
            assert_eq!(decode(net, &reply)?, pk);
            assert!(
                decode(
                    if net == Network::Main {
                        Network::Test
                    } else {
                        Network::Main
                    },
                    &reply
                )
                .is_err()
            );
            let read_key = shared(net, &reader, aggregate::public(&ctx, &sender))?;
            let write_key = shared(net, &sender, aggregate::public(&ctx, &reader))?;
            let (text, from) =
                open(net, &read_key, token).ok_or("reference token did not decrypt")?;
            assert_eq!(text, "SORA テスト ");
            assert_eq!(from, Some(reply));
            let mut reverse = pk;
            reverse.reverse();
            let data = Zeroizing::new(format!("{text}[{}]", display_hash(&reverse)).into_bytes());
            let iv = std::array::from_fn(|i| i as u8);
            assert_eq!(encrypt(net, &write_key, data, iv), token);
            for pos in [0, 100, 143] {
                let mut altered = *token;
                altered[pos] ^= 1;
                assert!(open(net, &read_key, &altered).is_none());
            }
        }
        Ok(())
    }
}
