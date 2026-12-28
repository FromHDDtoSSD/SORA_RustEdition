//! SORA P2SH hybrid addresses. Public records contain the 105-byte redeem
//! script. The encrypted payload is an independent secp256k1 key followed by
//! compact Lamport secrets (v1–3) or a FIPS 204 seed (v4). For v2–3
//! append the aggregate secret and, for v3, the complete AI script.
use super::{
    Address, Key, Network, Node, Private, Result, Transaction, params, script, seal, signer,
};
use super::{aggregate, cipher, now};
use crate::node::qai::{self, push};
use blake2::{Blake2s256, Digest};
use ml_dsa::{Keypair, MlDsa44, Seed, SigningKey};
use rusqlite::Connection;
use secp256k1::{All, Secp256k1, SecretKey};
use zeroize::Zeroizing;

pub(super) const LAMPORT: u8 = 1;
pub(super) const SCHNORR: u8 = 2;
pub(super) const CIPHER: u8 = 3;
pub(super) fn one_time(version: u8) -> bool {
    matches!(version, LAMPORT | SCHNORR | CIPHER)
}
pub(super) const ML_DSA: u8 = 4;

pub(super) enum SigningMaterial<'a> {
    Lamport(&'a [u8; 256]),
    MlDsa(Box<SigningKey<MlDsa44>>),
}
impl<'a> SigningMaterial<'a> {
    pub(super) fn new(version: u8, data: &'a [u8]) -> Result<Self> {
        match version {
            LAMPORT | SCHNORR | CIPHER => Ok(Self::Lamport(data.try_into()?)),
            ML_DSA => {
                let seed: &Seed = data.try_into().map_err(|_| "invalid ML-DSA seed length")?;
                Ok(Self::MlDsa(Box::new(SigningKey::from_seed(seed))))
            }
            _ => Err("unsupported wallet QAI version".into()),
        }
    }
    pub(super) fn public(&self) -> Vec<u8> {
        match self {
            Self::Lamport(parts) => parts
                .as_chunks::<32>()
                .0
                .iter()
                .flat_map(Blake2s256::digest)
                .collect(),
            Self::MlDsa(key) => key.verifying_key().encode().to_vec(),
        }
    }
    pub(super) fn sign(&self, message: &[u8; 32]) -> Result<Vec<u8>> {
        match self {
            Self::Lamport(parts) => {
                let bits = Blake2s256::digest(message)[0];
                let mut sig = Vec::with_capacity(129);
                for (i, pair) in parts.as_chunks::<64>().0.iter().enumerate() {
                    let at = if bits & (1 << i) != 0 { 0 } else { 32 };
                    sig.extend_from_slice(&pair[at..at + 32]);
                }
                Ok(sig)
            }
            Self::MlDsa(key) => Ok(key
                .expanded_key()
                .sign_deterministic(message, &[])
                .map_err(|_| "ML-DSA-44 signing failed")?
                .encode()
                .to_vec()),
        }
    }
}

pub(super) fn redeem(ec: &[u8; 33], public: &[u8], version: u8, id: Option<[u8; 20]>) -> Vec<u8> {
    let mut commitment = [0; 33];
    commitment[0] = 2;
    commitment[1..21].copy_from_slice(&script::hash160(public));
    // Match CqPubKey::GetRandHash and CqPubKey_fips204::GetRandHash.
    let mut tag = [0xff; 33];
    tag[0] = 2;
    tag[1] = version;
    if let Some(id) = id {
        tag[2..22].copy_from_slice(&id);
    }
    let mut code = vec![81];
    push(&mut code, ec);
    push(&mut code, &commitment);
    push(&mut code, &tag);
    code.extend([83, 174]);
    code
}

pub(super) fn binding(net: Network, code: &[u8], change: Option<&str>) -> Vec<u8> {
    [
        b"SORA hybrid wallet v1".as_slice(),
        &net.magic(),
        code,
        change.unwrap_or_default().as_bytes(),
    ]
    .concat()
}

enum Kind<'a> {
    V1,
    Schnorr(u32),
    Cipher(cipher::Draft<'a>),
    MlDsa,
}
fn store(db: &Connection, net: Network, master: &Key, kind: Kind<'_>) -> Result<String> {
    let (version, count) = match kind {
        Kind::V1 => (LAMPORT, 0),
        Kind::Schnorr(n) => (SCHNORR, n),
        Kind::Cipher(_) => (CIPHER, aggregate::DEFAULT),
        Kind::MlDsa => (ML_DSA, 0),
    };
    let ctx = signer()?;
    // Do not reallocate a buffer that already contains key material.
    let mut payload = Zeroizing::new(Vec::with_capacity(320 + 6760));
    payload.resize(if version == ML_DSA { 64 } else { 288 }, 0);
    getrandom::fill(&mut payload).map_err(|_| "OS randomness unavailable")?;
    let ec = Private(
        SecretKey::from_byte_array(payload[..32].try_into()?)
            .map_err(|_| "invalid ECDSA secret")?,
    );
    let public = SigningMaterial::new(version, &payload[32..])?.public();
    let mut ai_size = 0;
    let id = if matches!(version, SCHNORR | CIPHER) {
        let key = aggregate::generate(count)?;
        let pk = aggregate::public(&ctx, &key);
        payload.extend_from_slice(&key.0[..]);
        if let Kind::Cipher(draft) = kind {
            let ai = draft.build(net, &key, &pk)?;
            ai_size = ai.script.len();
            payload.extend(ai.script);
            Some(ai.root)
        } else {
            Some(script::hash160(&pk))
        }
    } else {
        None
    };
    let code = redeem(&ec.0.public_key(&ctx).serialize(), &public, version, id);
    insert(db, net, master, &code, &payload, count, ai_size)
}
pub(super) fn insert(
    db: &Connection,
    net: Network,
    master: &Key,
    code: &[u8],
    payload: &[u8],
    count: u32,
    ai_size: usize,
) -> Result<String> {
    let version = code[71];
    let change = if one_time(version) {
        Some(store(db, net, master, Kind::MlDsa)?)
    } else {
        None
    };
    let dest = Address::Qai(script::hash160(code));
    let text = dest.encode(net);
    let blob = seal(master, &binding(net, code, change.as_deref()), payload)?;
    db.execute(
        "INSERT INTO keys(address,pub,sealed) VALUES(?,?,?)",
        params![text, code, blob],
    )?;
    db.execute(
        "INSERT INTO owned(script,address) VALUES(?,?)",
        params![dest.script_pubkey(), text],
    )?;
    db.execute(
        "INSERT INTO qai_keys(address,version,change_address,agg_size,ai_size) VALUES(?,?,?,?,?)",
        params![text, version, change, count, ai_size as u32],
    )?;
    Ok(text)
}

impl Node {
    fn issue(&mut self, kind: Kind<'_>) -> Result<String> {
        let master = self.wallet.key()?;
        let db = self.db.transaction()?;
        let address = store(&db, self.net, master, kind)?;
        db.commit()?;
        Ok(address)
    }
    pub fn new_qai_address(&mut self) -> Result<String> {
        self.issue(Kind::V1)
    }
    pub fn new_fips204_address(&mut self) -> Result<String> {
        self.issue(Kind::MlDsa)
    }
    pub fn new_schnorr_address(&mut self, count: u32) -> Result<String> {
        self.issue(Kind::Schnorr(count))
    }
    pub fn cipher_address(&mut self) -> Result<String> {
        let master = self.wallet.key()?;
        Ok(cipher::encode(
            self.net,
            &cipher::identity(&self.db, self.net, master, true)?.0,
        ))
    }
    pub fn new_message_address(
        &mut self,
        recipient: &str,
        text: &str,
        stealth: bool,
    ) -> Result<String> {
        let recipient = cipher::decode(self.net, recipient)?;
        let master = self.wallet.key()?;
        let db = self.db.transaction()?;
        let reply = if stealth {
            None
        } else {
            Some(cipher::identity(&db, self.net, master, true)?.0)
        };
        let draft = cipher::Draft {
            recipient,
            text,
            reply,
            time: now()?,
        };
        let address = store(&db, self.net, master, Kind::Cipher(draft))?;
        db.commit()?;
        Ok(address)
    }
}

pub(super) fn aggregate_key(data: &[u8]) -> Result<Private> {
    let secret = data.get(256..288).ok_or("truncated aggregate key")?;
    Ok(Private(
        SecretKey::from_byte_array(secret.try_into()?).map_err(|_| "invalid aggregate secret")?,
    ))
}

pub(super) fn sign(
    ctx: &Secp256k1<All>,
    net: Network,
    tx: &Transaction,
    i: usize,
    code: &[u8],
    ec: &Private,
    payload: &[u8],
) -> Result<Vec<u8>> {
    if !qai::matches(code) {
        return Err("invalid wallet redeem script".into());
    }
    let version = code[71];
    let mut ai = &[][..];
    let mut aggregate = None;
    let (material, id) = if matches!(version, SCHNORR | CIPHER) {
        let secret = aggregate_key(payload)?;
        let pk = aggregate::public(ctx, &secret);
        aggregate = Some((secret, pk));
        ai = &payload[288..];
        let id = if version == CIPHER {
            cipher::parse(ai, &pk)?.root
        } else {
            if !ai.is_empty() {
                return Err("unexpected AI data".into());
            }
            script::hash160(&pk)
        };
        (&payload[..256], Some(id))
    } else {
        (payload, Some(code[72..92].try_into()?))
    };
    let pq = SigningMaterial::new(version, material)?;
    let public = pq.public();
    if redeem(&ec.0.public_key(ctx).serialize(), &public, version, id) != code {
        return Err("wallet QAI key mismatch".into());
    }
    let digest = script::sighash(net, tx, i, code, 1)?;
    let mut der = ctx.sign_ecdsa(digest, &ec.0).serialize_der().to_vec();
    der.push(1);
    let message = qai::signing_hash(net, code, &der, digest.as_ref(), 1, ai);
    let mut signature = pq.sign(&message)?;
    signature.push(1);
    let mut out = ai.to_vec();
    if let Some((secret, pk)) = aggregate {
        push(&mut out, &aggregate::sign(ctx, net, &secret, &message)?);
        push(&mut out, &pk);
    }
    for part in signature.chunks(520) {
        push(&mut out, part);
    }
    if matches!(version, SCHNORR | CIPHER) {
        push(&mut out, &[])
    } else {
        push(&mut out, digest.as_ref())
    }
    for part in public.chunks(520) {
        push(&mut out, part);
    }
    push(&mut out, &[]);
    push(&mut out, &der);
    push(&mut out, code);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wallet_matches_fips204_reference() -> Result<()> {
        // Public, reproducible test inputs generated by tests/reference/qai4.py.
        let net = Network::Main;
        let reference = include_bytes!("../../../tests/data/qai4-wallet.tx");
        let mut tx = Transaction::decode(net, reference)?;
        let mut bytes = [0; 32];
        bytes[30..].copy_from_slice(&1234u16.to_be_bytes());
        let ec = Private(SecretKey::from_byte_array(bytes).unwrap());
        let ctx = signer()?;
        let seed = [0; 32];
        let public = SigningMaterial::new(ML_DSA, &seed)?.public();
        assert_eq!(public.len(), 1312);
        let code = redeem(&ec.0.public_key(&ctx).serialize(), &public, ML_DSA, None);
        let address = Address::Qai(script::hash160(&code));
        assert_eq!(net.address(&address.encode(net))?, address);
        tx.scripts[0].clear();
        let signature = sign(&ctx, net, &tx, 0, &code, &ec, &seed)?;
        let raw = script::encode(tx.time, &tx.inputs, &[signature], &tx.outputs);
        assert!(
            raw == reference,
            "serialized payment differs from reference C++ signature"
        );
        Ok(())
    }
}
