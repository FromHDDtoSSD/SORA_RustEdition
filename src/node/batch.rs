//! SQM1 consensus. One authorization of a complete, ordered set of inputs.
//! Both daemons use this verifier. It never opens a database or a wallet.
use super::{CENT, Result, qai, script};
use crate::{
    Hash, Network,
    block::{MAX_BLOCK, OutPoint, Output, Transaction},
    payment::{Address, MAX_MONEY},
};
use secp256k1::{Message, PublicKey, Secp256k1, VerifyOnly, ecdsa::Signature};

pub const VERSION: i32 = i32::from_le_bytes(*b"SQM1");
pub const MAX_INPUTS: usize = 500;
pub const MAX_BYTES: usize = MAX_BLOCK / 2;
pub const ANCHOR_HEIGHT: u32 = 20;
const FIXTURE: &str = "8cbcdae6ca45e29fbae350624811863ee900a24e212a516895f59ba0f74e10dd";
// No public activation until a coordinated hard fork. No RPC/CLI override.
const MAIN_HEIGHT: Option<u32> = None;
const TEST_HEIGHT: Option<u32> = None;

pub fn active(net: Network, height: u32, anchor: Option<Hash>) -> bool {
    let scheduled = match net {
        Network::Main => MAIN_HEIGHT,
        Network::Test => TEST_HEIGHT,
    };
    scheduled.is_some_and(|h| height >= h)
        || (net == Network::Test
            && height > ANCHOR_HEIGHT
            && anchor.is_some_and(|h| crate::display_hash(&h) == FIXTURE))
}

pub(super) struct Proof {
    pub code: Vec<u8>,
    pub ai: Vec<u8>,
    pub aggregate: Option<Hash>,
    pub schnorr: [u8; 64],
    pub ec: [u8; 64],
}
pub(super) struct Batch {
    pub public: Vec<u8>,
    pub signature: [u8; 128],
    pub dest: Vec<u8>,
    pub proofs: Vec<Proof>,
}

pub(super) fn fee(size: usize) -> u64 {
    CENT * (1 + (size / 1000) as u64)
}
fn template(code: &[u8]) -> Result<PublicKey> {
    if !qai::matches(code) || code[36] != 2 || code[70] != 2 || code[92..103] != [255; 11] {
        return Err("noncanonical QAI program".into());
    }
    Ok(PublicKey::from_slice(&code[2..35]).map_err(|_| "invalid QAI EC key")?)
}
fn p2sh(code: &[u8]) -> Vec<u8> {
    Address::Qai(script::hash160(code)).script_pubkey()
}

fn item<'a>(rest: &mut &'a [u8]) -> Result<&'a [u8]> {
    let (op, data) = script::next(rest)?;
    if op > 77 || data.len() > 520 {
        return Err("invalid SQM1 push".into());
    }
    Ok(data)
}
impl Proof {
    pub(super) fn message(&self) -> Result<(Hash, qai::Ai)> {
        let pk = self.aggregate.ok_or("missing message key")?;
        let mut body = &self.ai[..];
        let mut chunks = Vec::with_capacity(13);
        for _ in 0..13 {
            chunks.push(item(&mut body)?);
        }
        let ai = qai::ai_commitment(&chunks, script::hash160(&pk))?;
        if !body.is_empty() || ai.script != self.ai || ai.root != self.code[72..92] {
            return Err("bad SQM1 message".into());
        }
        Ok((pk, ai))
    }
    fn read(mut b: &[u8]) -> Result<Self> {
        let code = b
            .get(b.len().checked_sub(105).ok_or("short SQM1 input")?..)
            .ok_or("missing source program")?;
        template(code)?;
        if !matches!(code[71], 1..=3) {
            return Err("wrong SQM1 source".into());
        }
        let start = b;
        if code[71] == 3 {
            for _ in 0..13 {
                item(&mut b)?;
            }
        }
        let ai = start[..start.len() - b.len()].to_vec();
        let (schnorr, aggregate) = if code[71] >= 2 {
            (item(&mut b)?.try_into()?, Some(item(&mut b)?.try_into()?))
        } else {
            ([0; 64], None)
        };
        let ec = item(&mut b)?.try_into()?;
        if item(&mut b)? != code || !b.is_empty() {
            return Err("unexpected SQM1 data".into());
        }
        Ok(Self {
            code: code.to_vec(),
            ai,
            aggregate,
            schnorr,
            ec,
        })
    }
}

impl Batch {
    pub(super) fn read(tx: &Transaction) -> Result<Self> {
        if tx.version != VERSION
            || !(2..=MAX_INPUTS).contains(&tx.inputs.len())
            || tx.size as usize >= MAX_BYTES
            || tx.flags != 0
            || tx.coinbase
            || tx.coinstake
            || tx.lock_time != 0
            || tx.sequences.iter().any(|s| *s != u32::MAX)
            || tx.outputs.len() != 1
            || tx.value < CENT
            || tx.inputs.windows(2).any(|p| p[0] >= p[1])
        {
            return Err("invalid SQM1 transaction shape or input order".into());
        }
        let mut first = tx.scripts[0].as_slice();
        let signature = item(&mut first)?.try_into()?;
        let public = item(&mut first)?.to_vec();
        let dest = item(&mut first)?.to_vec();
        template(&dest)?;
        if public.len() != 256 || dest[71] != 4 || p2sh(&dest) != tx.outputs[0].script {
            return Err("expected a Lamport public key and a v4 output".into());
        }
        let mut proofs = vec![Proof::read(first)?];
        for s in &tx.scripts[1..] {
            proofs.push(Proof::read(s)?);
        }
        let batch = Self {
            public,
            signature,
            dest,
            proofs,
        };
        if batch.scripts(false) != tx.scripts {
            return Err("noncanonical SQM1 encoding".into());
        }
        Ok(batch)
    }

    // Exactly one Lamport proof, on input zero. Fixed-width signatures make
    // fee estimation exact and the unsigned template unambiguous.
    fn scripts(&self, unsigned: bool) -> Vec<Vec<u8>> {
        let mut scripts = Vec::with_capacity(self.proofs.len());
        for (i, p) in self.proofs.iter().enumerate() {
            let mut b = vec![];
            if i == 0 {
                qai::push(&mut b, if unsigned { &[0; 128] } else { &self.signature });
                qai::push(&mut b, &self.public);
                qai::push(&mut b, &self.dest);
            }
            b.extend_from_slice(&p.ai);
            if let Some(pk) = p.aggregate {
                qai::push(&mut b, if unsigned { &[0; 64] } else { &p.schnorr });
                qai::push(&mut b, &pk);
            }
            qai::push(&mut b, if unsigned { &[0; 64] } else { &p.ec });
            qai::push(&mut b, &p.code);
            scripts.push(b);
        }
        scripts
    }
    pub(super) fn encode(
        &self,
        time: u32,
        inputs: &[OutPoint],
        value: u64,
        unsigned: bool,
    ) -> Vec<u8> {
        let output = Output {
            amount: value,
            script: p2sh(&self.dest),
        };
        let mut raw = script::encode(time, inputs, &self.scripts(unsigned), &[output]);
        raw[..4].copy_from_slice(&VERSION.to_le_bytes());
        raw
    }
    pub(super) fn commitment(
        &self,
        net: Network,
        time: u32,
        inputs: &[OutPoint],
        value: u64,
        amounts: &[u64],
    ) -> Hash {
        let mut bytes = b"SORA/SQM1/transaction".to_vec();
        bytes.extend(net.magic());
        bytes.extend(self.encode(time, inputs, value, true));
        for n in amounts {
            bytes.extend(n.to_le_bytes());
        }
        net.hash(&bytes)
    }
    pub(super) fn authorization(&self, net: Network, commitment: Hash) -> Hash {
        let mut bytes = b"SORA/SQM1/Lamport".to_vec();
        bytes.extend(commitment);
        for p in &self.proofs {
            bytes.extend(p.ec);
            if p.aggregate.is_some() {
                bytes.extend(p.schnorr);
            }
        }
        net.hash(&bytes)
    }
}
pub(super) fn ec_message(net: Network, commitment: Hash, i: usize) -> Message {
    Message::from_digest(
        net.hash(
            &[
                &b"SORA/SQM1/ECDSA"[..],
                &commitment,
                &(i as u32).to_le_bytes(),
            ]
            .concat(),
        ),
    )
}
pub(super) fn schnorr_message(net: Network, commitment: Hash, i: usize, ec: &[u8; 64]) -> Hash {
    net.hash(
        &[
            &b"SORA/SQM1/Schnorr"[..],
            &commitment,
            &(i as u32).to_le_bytes(),
            ec,
        ]
        .concat(),
    )
}

// prev is the ordered UTXO set supplied by the calling chain engine.
// Each entry is LE64(value) || its exact 23-byte P2SH script.
pub(super) fn verify(
    ctx: &Secp256k1<VerifyOnly>,
    net: Network,
    tx: &Transaction,
    prev: &[u8],
) -> Result<Batch> {
    let batch = Batch::read(tx)?;
    if prev.len() != tx.inputs.len() * 31 {
        return Err("wrong SQM1 prevout count".into());
    }
    let family = script::hash160(&batch.public);
    let mut amounts = vec![];
    let mut total = 0u64;
    for (p, coin) in batch.proofs.iter().zip(prev.as_chunks::<31>().0) {
        if p.code[37..57] != family || p2sh(&p.code) != coin[8..] {
            return Err("wrong SQM1 family or prevout".into());
        }
        let value = u64::from_le_bytes(coin[..8].try_into()?);
        total = total
            .checked_add(value)
            .filter(|x| *x <= MAX_MONEY)
            .ok_or("SQM1 input range")?;
        amounts.push(value);
        if let Some(pk) = p.aggregate {
            if p.code[71] == 3 {
                p.message()?;
            } else if p.code[72..92] != script::hash160(&pk) {
                return Err("wrong SQM1 aggregate key".into());
            }
        }
    }
    if total.checked_sub(tx.value) != Some(fee(tx.size as usize)) {
        return Err("SQM1 must migrate the full amount less the standard fee".into());
    }
    let digest = batch.commitment(net, tx.time, &tx.inputs, tx.value, &amounts);
    for (i, p) in batch.proofs.iter().enumerate() {
        let signature = Signature::from_compact(&p.ec).map_err(|_| "bad SQM1 EC signature")?;
        ctx.verify_ecdsa(ec_message(net, digest, i), &signature, &template(&p.code)?)
            .map_err(|_| "invalid SQM1 EC signature")?;
        if let Some(pk) = p.aggregate {
            qai::schnorr(
                ctx,
                net,
                &schnorr_message(net, digest, i, &p.ec),
                &pk,
                &p.schnorr,
            )?;
        }
    }
    qai::lamport(
        &batch.authorization(net, digest),
        &batch.public,
        &batch.signature,
    )?;
    Ok(batch)
}

/// Same checked entry point used by the C++ transaction validator.
pub fn validate(
    net: Network,
    height: u32,
    anchor: Option<Hash>,
    raw: &[u8],
    prev: &[u8],
) -> Result<()> {
    if !active(net, height, anchor) {
        return Err("SQM1 inactive".into());
    }
    let tx = Transaction::decode(net, raw)?;
    verify(&Secp256k1::verification_only(), net, &tx, prev)?;
    Ok(())
}
