//! SFP4. The immutable model, identities, transactions, nonce and parent
//! determine the entire inference. No externally chosen activation is a proof.
//! Only fixed-size commitments travel in public blocks. All validators replay.
use super::*;
use crate::local_ai::chat::transformer as net;
use gguf::{Device, Profile};
use sha2::{Digest, Sha256};
use std::{fs::File, io::Read, path::Path, sync::Arc};

const BRIDGE: u8 = 6;
const FINAL: u8 = 7;
pub(crate) const META: usize = 128;
const RESULT: usize = 36; // hash of normalized input to the LM head and token ID
const RECEIPT: usize = 64 + PROOF; // cumulative layer trace, shard hash, PAIQ proof
pub(crate) const SIZE: usize = META + RESULT + 2 * RECEIPT;
const FILES: [(u64, Hash); 2] = [
    (
        105454432,
        [
            46, 128, 64, 206, 174, 120, 21, 171, 224, 220, 179, 84, 11, 153, 149, 234, 161, 250,
            13, 44, 169, 231, 151, 208, 166, 53, 174, 68, 51, 198, 140, 45,
        ],
    ),
    (
        491400032,
        [
            116, 164, 218, 140, 159, 219, 205, 21, 189, 31, 109, 1, 214, 33, 65, 13, 49, 198, 252,
            0, 152, 111, 94, 182, 135, 130, 78, 123, 147, 215, 169, 219,
        ],
    ),
];
impl Profile {
    pub fn layers(self) -> usize {
        if self.cols == 576 { 30 } else { 24 }
    }
    pub fn full_credit(self) -> u128 {
        let (kv, ff) = if self.cols == 576 {
            (192, 1536)
        } else {
            (128, 4864)
        };
        let d = self.cols as u128;
        let per = 2 * d * d + 2 * d * kv + 3 * d * ff;
        (net::N as u128 * self.layers() as u128 * per + d * self.rows as u128) / 384
    }
    pub(crate) fn file(self) -> Hash {
        FILES[usize::from(self.cols == 896)].1
    }
}
pub(crate) fn parse(proof: &[u8]) -> Result<Profile> {
    gguf::PROFILES
        .into_iter()
        .find(|p| proof.starts_with(&p.file()))
        .ok_or(Error::Model)
}
pub(super) struct Decoder {
    pub(super) profile: Profile,
    model: net::Model,
}
impl Projection {
    /// Accept only the two published files, before parsing the GGUF directory.
    /// Reading through a single immutable snapshot prevents path replacement.
    pub fn load_transformer(path: &Path, budget: u64, stop: &AtomicBool) -> Result<Self> {
        check(stop)?;
        let mut f = File::open(path).map_err(|_| Io)?;
        let meta = f.metadata().map_err(|_| Io)?;
        let len = meta.len();
        let i = FILES
            .iter()
            .position(|(n, _)| meta.is_file() && len == *n)
            .ok_or(Error::Model)?;
        if len + 256 * chat::MIB > budget {
            return Err(Limit);
        }
        let mut bytes = Vec::new();
        bytes.try_reserve_exact(len as usize).map_err(|_| Limit)?;
        let mut sha = Sha256::new();
        while bytes.len() < len as usize {
            check(stop)?;
            let at = bytes.len();
            bytes.resize((at + 1024 * 1024).min(len as usize), 0);
            f.read_exact(&mut bytes[at..]).map_err(|_| Io)?;
            sha.update(&bytes[at..]);
        }
        if Hash::from(sha.finalize()) != FILES[i].1 {
            return Err(Error::Model);
        }
        let profile = gguf::PROFILES[i];
        let (model, head) = net::Model::decode(bytes, budget, stop)?;
        let mut h = Self::new(&head, profile.cols, stop)?;
        if h.rows != profile.rows {
            return Err(Error::Model);
        }
        h.fingerprint = tx::hash(&[b"SORA/PAIQ/SFP4/offer\0", &profile.file(), &h.fingerprint]);
        h.transformer = Some(Arc::new(Decoder { profile, model }));
        Ok(h)
    }
    pub fn is_transformer(&self) -> bool {
        self.transformer.is_some()
    }
    fn best(&self, side: usize, y: &[u8], best: &mut (f32, usize)) -> Result<()> {
        if y.len() != 2 * self.rows {
            return Err(Integrity);
        }
        for (j, b) in y.as_chunks::<4>().0.iter().enumerate() {
            let id = j + side * (self.rows / 2);
            let score = i32::from_le_bytes(*b);
            if score.unsigned_abs() as usize > self.cols * 127 * 127 {
                return Err(Integrity);
            }
            let s = score as f32 * self.scales[id];
            if !s.is_finite() {
                return Err(Integrity);
            }
            if s > best.0 {
                *best = (s, id)
            }
        }
        Ok(())
    }
    fn shard_weights(&self, side: usize) -> &[i8] {
        let half = self.weights.len() / 2;
        &self.weights[side * half..(side + 1) * half]
    }
}
fn context(p: Profile, roles: [Address; 3]) -> Vec<u8> {
    let mut b = p.file().to_vec();
    for key in roles {
        b.extend(key.0)
    }
    b
}
fn start(win: &Hash, meta: &[u8]) -> Hash {
    tx::hash(&[b"SORA/PAIQ/SFP4/input\0", win, meta])
}
fn vector(x: &[i8]) -> Hash {
    tx::hash(&[
        b"SORA/PAIQ/SFP4/norm\0",
        &x.iter().map(|&v| v as u8).collect::<Vec<_>>(),
    ])
}
fn scores(y: &[u8]) -> Hash {
    tx::hash(&[b"SORA/PAIQ/SFP4/logits\0", y])
}
fn digest(seed: &Hash, side: usize, x: &Hash, part: &[u8]) -> Hash {
    tx::hash(&[
        b"SORA/PAIQ/SFP4/result\0",
        seed,
        &[side as u8],
        x,
        &part[..64],
    ])
}
fn receipt(
    net: Network,
    who: Address,
    seed: &Hash,
    side: usize,
    x: &Hash,
    part: &[u8],
) -> Result<Hash> {
    let d = digest(seed, side, x, part);
    if !who.verify(net, &d, &part[64..]) {
        return Err(Consent);
    }
    Ok(d)
}
impl Participant {
    pub(super) fn transform(
        &self,
        head: &Projection,
        request: &[u8],
        link: &mut Channel,
        driver: &mut Device,
        guard: &Guard<'_>,
    ) -> Result<()> {
        let worker = head.transformer.as_ref().ok_or(Configuration)?;
        let win: Hash = request[..32].try_into().unwrap();
        if request[32..].iter().any(|&a| a != 0) {
            return Err(Integrity);
        }
        let side = self.role - 1;
        let seed = start(&win, &context(worker.profile, self.roster));
        let (mut state, prior) = if side == 0 {
            (worker.model.inputs(&win, &head.weights, &head.scales), seed)
        } else {
            let b = link.recv(BRIDGE, 32 + net::N * 4 * head.cols, guard)?;
            (
                net::bridge(&b[32..], head.cols)?,
                b[..32].try_into().unwrap(),
            )
        };
        let trace = worker
            .model
            .stage(side, &mut state, prior, Some(driver), guard.stop)?;
        guard.check()?;
        let x = if side == 0 {
            let mut bridge = trace.to_vec();
            bridge.extend(net::encode(&state));
            link.write(BRIDGE, &bridge)?;
            let b = link.recv(FINAL, head.cols, guard)?;
            if b.contains(&128) {
                return Err(Integrity);
            }
            b.iter().map(|&v| v as i8).collect()
        } else {
            let x = worker.model.final_vector(&state)?;
            link.write(FINAL, &x.iter().map(|&v| v as u8).collect::<Vec<_>>())?;
            x
        };
        let input: Vec<_> = x.iter().map(|&a| [f32::from(a), 0., 0., 0.]).collect();
        let y = gguf::multiply(driver, head.shard_weights(side), &input, guard.stop)?;
        let mut out = Vec::with_capacity(head.rows * 2 + RECEIPT);
        for a in y {
            out.extend((a[0] as i32).to_le_bytes())
        }
        let mut part = trace.to_vec();
        part.extend(scores(&out));
        guard.check()?;
        part.extend(self.sign(&digest(&seed, side, &vector(&x), &part))?);
        out.extend(part);
        guard.check()?;
        link.write(OUTPUT, &out)
    }
}

impl Session {
    pub(crate) fn full_metadata(&self) -> Result<Vec<u8>> {
        let profile = self.head.transformer.as_ref().ok_or(Configuration)?.profile;
        Ok(context(profile, self.roles))
    }
    pub(crate) fn complete_layers(
        &mut self,
        win: &Hash,
        stop: &AtomicBool,
    ) -> Result<(Vec<u8>, usize)> {
        self.ready(stop)?;
        let seed = start(win, &self.full_metadata()?);
        let mut links = self.links.take().ok_or(Limit)?;
        let guard = Guard {
            deadline: self.deadline.min(Instant::now() + Duration::from_secs(90)),
            stop,
            wallet: &self.wallet,
            shutdown: self.shutdown.as_deref(),
        };
        let mut request = vec![3];
        request.extend(win);
        request.resize(1 + 4 * self.head.cols, 0);
        for link in &mut links {
            guard.check()?;
            link.write(WORK, &request)?
        }
        let bridge = links[0].recv(BRIDGE, 32 + net::N * 4 * self.head.cols, &guard)?;
        links[1].write(BRIDGE, &bridge)?;
        let x = links[1].recv(FINAL, self.head.cols, &guard)?;
        links[0].write(FINAL, &x)?;
        let norm = vector(&x.iter().map(|&v| v as i8).collect::<Vec<_>>());
        let mut out = norm.to_vec();
        out.extend([0u8; 4]);
        let mut best = (f32::NEG_INFINITY, 0);
        for (side, link) in links.iter_mut().enumerate() {
            let reply = link.recv(OUTPUT, self.head.rows * 2 + RECEIPT, &guard)?;
            let (raw, part) = reply.split_at(self.head.rows * 2);
            if scores(raw) != part[32..64] || (side == 0 && part[..32] != bridge[..32]) {
                return Err(Integrity);
            }
            receipt(self.net, self.roles[side + 1], &seed, side, &norm, part)?;
            self.head.best(side, raw, &mut best)?;
            out.extend(part);
        }
        guard.check()?;
        out[32..36].copy_from_slice(&(best.1 as u32).to_le_bytes());
        self.completed += 1;
        self.links = Some(links);
        // The generator subsequently runs the same full verifier as all peers
        // before accepting, crediting, persisting or advertising the block.
        Ok((out, best.1))
    }
}

/// Validate the small envelope before requesting a model or replaying layers.
pub(crate) fn authenticate(net: Network, win: &Hash, p: &[u8]) -> Result<Hash> {
    if p.len() != SIZE {
        return Err(Integrity);
    }
    let profile = parse(p)?;
    let keys = p[32..META].as_chunks::<32>().0;
    if keys.contains(&[0; 32]) || keys[0] == keys[1] || keys[0] == keys[2] || keys[1] == keys[2] {
        return Err(Consent);
    }
    let seed = start(win, &p[..META]);
    let x: Hash = p[META..META + 32].try_into().unwrap();
    let token = &p[META + 32..META + RESULT];
    if u32::from_le_bytes(token.try_into().unwrap()) as usize >= profile.rows {
        return Err(Integrity);
    }
    let mut receipts = [[0; 32]; 2];
    for (i, part) in p[META + RESULT..]
        .as_chunks::<RECEIPT>()
        .0
        .iter()
        .enumerate()
    {
        receipts[i] = receipt(net, Address(keys[i + 1]), &seed, i, &x, part)?;
    }
    Ok(tx::hash(&[
        b"SORA/PAIQ/SFP4/block\0",
        &seed,
        token,
        &receipts[0],
        &receipts[1],
    ]))
}
/// Compute the only valid ID without reading the peers' outputs or token.
/// The win already binds the metadata and transactions before nonce search.
pub(crate) fn replay(head: &Projection, win: &Hash, meta: &[u8]) -> Result<Hash> {
    let worker = head.transformer.as_ref().ok_or(Configuration)?;
    if meta.len() != META || parse(meta)? != worker.profile {
        return Err(Integrity);
    }
    let mut state = worker.model.inputs(win, &head.weights, &head.scales);
    let seed = start(win, meta);
    let mut trace = seed;
    let stop = AtomicBool::new(false);
    let mut parts = [[0u8; 64]; 2];
    for (side, part) in parts.iter_mut().enumerate() {
        trace = worker.model.stage(side, &mut state, trace, None, &stop)?;
        part[..32].copy_from_slice(&trace);
    }
    let x = worker.model.final_vector(&state)?;
    let norm = vector(&x);
    let mut best = (f32::NEG_INFINITY, 0);
    let mut receipts = [[0; 32]; 2];
    for (side, part) in parts.iter_mut().enumerate() {
        let mut y = Vec::with_capacity(head.rows * 2);
        for row in head.shard_weights(side).chunks_exact(head.cols) {
            let a: i32 = row
                .iter()
                .zip(&x)
                .map(|(&w, &v)| i32::from(w) * i32::from(v))
                .sum();
            y.extend(a.to_le_bytes());
        }
        part[32..].copy_from_slice(&scores(&y));
        receipts[side] = digest(&seed, side, &norm, part);
        head.best(side, &y, &mut best)?;
    }
    Ok(tx::hash(&[
        b"SORA/PAIQ/SFP4/block\0",
        &seed,
        &(best.1 as u32).to_le_bytes(),
        &receipts[0],
        &receipts[1],
    ]))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::paiq::compute::tests::trio;
    const NET: Network = Network::Test;
    // Public Testnet blocks from two distinct CPU / OpenGL sessions.
    // Each entry is the winning v2 digest, block ID and SFP4 body.
    const VECTORS: &[u8; 2 * (64 + SIZE)] = include_bytes!("../../../tests/data/public-sfp4.dat");
    fn sample(i: usize) -> (Hash, Hash, &'static [u8]) {
        let b = &VECTORS.as_chunks::<{ 64 + SIZE }>().0[i];
        (
            b[..32].try_into().unwrap(),
            b[32..64].try_into().unwrap(),
            &b[64..],
        )
    }

    #[test]
    fn sfp4_envelopes() {
        for (i, m) in gguf::PROFILES.into_iter().enumerate() {
            let (win, id, body) = sample(i);
            assert_eq!(m.full_credit(), [1_179_648, 4_081_877][i]);
            assert_eq!(parse(body), Ok(m));
            assert_eq!(authenticate(NET, &win, body), Ok(id));
            assert!(authenticate(Network::Main, &win, body).is_err());
            assert!(authenticate(NET, &[0; 32], body).is_err());
            assert!(authenticate(NET, &win, &body[..SIZE - 1]).is_err());
            for offset in [
                0,
                32,
                64,
                96,
                META,
                META + RESULT,
                META + RESULT + 32,
                SIZE - RECEIPT - 1,
                SIZE - RECEIPT,
                SIZE - RECEIPT + 32,
                SIZE - 1,
            ] {
                let mut bad = body.to_vec();
                bad[offset] ^= 1;
                assert!(
                    authenticate(NET, &win, &bad).is_err(),
                    "accepted byte {offset}"
                );
            }
            let mut bad = body.to_vec();
            bad.copy_within(32..64, 64);
            assert_eq!(authenticate(NET, &win, &bad), Err(Consent));
            bad.copy_from_slice(body);
            bad[META + 32..META + RESULT].fill(255);
            assert_eq!(authenticate(NET, &win, &bad), Err(Integrity));
        }
    }

    #[test]
    #[ignore = "SORA_GGUF must be a registered GGUF"]
    fn sfp4_replay() {
        let go = AtomicBool::new(false);
        let path = std::env::var_os("SORA_GGUF").unwrap();
        let head = Projection::load_transformer(Path::new(&path), 4 * chat::GIB, &go).unwrap();
        let profile = head.profile().unwrap();
        let i = usize::from(profile.cols == 896);
        let (win, id, body) = sample(i);
        let expected = replay(&head, &win, &body[..META]).unwrap();
        assert_eq!(expected, id);
        assert!(replay(&head, &win, &sample(1 - i).2[..META]).is_err());
        // An in-range substituted token preserves both valid signatures but
        // changes the ID and therefore cannot be credited.
        let mut bad = body.to_vec();
        bad[META + 32] ^= 1;
        assert_ne!(authenticate(NET, &win, &bad).unwrap(), expected);
        // Two consenting providers signing arbitrary traces and logits.
        let (_nodes, participants) = trio();
        let mut data = context(profile, participants[0].roster);
        let expected = replay(&head, &win, &data).unwrap();
        let seed = start(&win, &data);
        let norm = [1; 32];
        data.extend(norm);
        data.extend(1u32.to_le_bytes());
        for (side, worker) in participants[1..].iter().enumerate() {
            let part = [3; 64];
            data.extend(part);
            data.extend(worker.sign(&digest(&seed, side, &norm, &part)).unwrap());
        }
        assert_ne!(authenticate(NET, &win, &data).unwrap(), expected);
    }
}
