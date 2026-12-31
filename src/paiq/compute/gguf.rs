//! Optional public GGUF projection. Private additive shares never enter this
//! protocol. Only the exact rows independently replayed by validators earn work.
use super::*;
use crate::paiq::transaction as tx;
use std::sync::Arc;
const PAGE: usize = 32;
const PROBES: usize = 8;
const SCORES: usize = PAGE * (1 + PROBES) * 4;
pub(crate) const META: usize = 32 + 3 * 32;
pub(crate) const MAX_EXTRA: usize = META + 896 + 2 * (32 * 896 + 13 * 32 + SCORES + PROOF);
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Profile {
    pub name: &'static str,
    pub cols: usize,
    pub rows: usize,
    pub root: Hash,
}
pub const PROFILES: [Profile; 2] = [
    Profile {
        name: "SmolLM2-135M-Instruct Q4_K_M",
        cols: 576,
        rows: 49152,
        root: [
            153, 51, 123, 211, 234, 77, 84, 7, 72, 49, 10, 183, 87, 165, 92, 108, 11, 30, 132, 19,
            171, 153, 200, 20, 212, 238, 93, 226, 124, 63, 110, 121,
        ],
    },
    Profile {
        name: "Qwen2.5-0.5B-Instruct Q4_K_M",
        cols: 896,
        rows: 151936,
        root: [
            193, 8, 163, 38, 213, 242, 131, 18, 102, 147, 108, 172, 249, 179, 54, 22, 68, 171, 59,
            190, 184, 199, 153, 21, 115, 214, 225, 55, 1, 148, 6, 75,
        ],
    },
];
fn leaf(page: &[u8]) -> Hash {
    tx::hash(&[b"SORA/PAIQ/GGUF/page/v1\0", page])
}
fn node(a: &Hash, b: &Hash) -> Hash {
    tx::hash(&[b"SORA/PAIQ/GGUF/node/v1\0", a, b])
}

pub(super) struct Tree {
    profile: Profile,
    levels: Vec<Vec<Hash>>,
}
impl Tree {
    fn path(&self, mut i: usize, out: &mut Vec<u8>) {
        for level in &self.levels[..self.levels.len() - 1] {
            out.extend(level.get(i ^ 1).unwrap_or(&level[i]));
            i /= 2;
        }
    }
}
impl Projection {
    /// Public and private offers have different fingerprints and opcodes.
    pub fn for_work(mut self, stop: &AtomicBool) -> Result<Self> {
        if self.is_transformer() {
            return Err(Model);
        }
        let profile = PROFILES
            .iter()
            .find(|p| p.cols == self.cols && p.rows == self.rows)
            .copied()
            .ok_or(Model)?;
        let mut leaves = Vec::new();
        for page in self.weights.chunks_exact(self.cols * PAGE) {
            check(stop)?;
            leaves.push(leaf(&page.iter().map(|&a| a as u8).collect::<Vec<_>>()));
        }
        let mut levels = vec![leaves];
        while levels.last().unwrap().len() > 1 {
            let next = levels
                .last()
                .unwrap()
                .chunks(2)
                .map(|s| node(&s[0], s.last().unwrap()))
                .collect();
            levels.push(next);
        }
        if levels.last().unwrap()[0] != profile.root {
            return Err(Model);
        }
        self.fingerprint = tx::hash(&[
            b"SORA/PAIQ/GGUF/offer/v1\0",
            &profile.root,
            &self.fingerprint,
        ]);
        self.public = Some(Arc::new(Tree { profile, levels }));
        Ok(self)
    }
    pub fn with_device(mut self, gpu: Option<work::Factory>) -> Self {
        self.gpu = gpu;
        self
    }
    pub fn profile(&self) -> Option<Profile> {
        self.transformer
            .as_ref()
            .map(|m| m.profile)
            .or_else(|| self.public.as_ref().map(|t| t.profile))
    }
}
impl Profile {
    pub(crate) fn parse(p: &[u8]) -> Result<Self> {
        PROFILES
            .into_iter()
            .find(|x| p.starts_with(&x.root))
            .ok_or(Model)
    }
    fn half(self) -> usize {
        self.rows / 2
    }
    fn depth(self) -> usize {
        (self.rows / PAGE).next_power_of_two().ilog2() as usize
    }
    fn page(self, seed: &Hash, side: usize) -> usize {
        // Bytes 0..8 have already passed the target comparison. Use the
        // remaining digest so difficulty never restricts the selectable rows.
        let j = 8 + 4 * side;
        let i = u32::from_le_bytes(seed[j..j + 4].try_into().unwrap()) as usize;
        let pages = self.half() / PAGE;
        side * pages + i % pages
    }
    pub(crate) fn meta(self) -> usize {
        META + self.cols
    }
    fn part(self) -> usize {
        PAGE * self.cols + 32 * self.depth() + SCORES + PROOF
    }
    pub(crate) fn len(self) -> usize {
        self.meta() + 2 * self.part()
    }
    /// Each old unit stands for 384 MACs. Only the additional probes on
    /// authenticated rows count, never a worker, a signature or a full model.
    pub fn credit(self) -> u128 {
        (2 * PAGE * PROBES * self.cols / 384) as u128
    }
    fn check_page(self, mut index: usize, part: &[u8]) -> Result<()> {
        let mut digest = leaf(&part[..PAGE * self.cols]);
        let path = &part[PAGE * self.cols..][..32 * self.depth()];
        for sibling in path.as_chunks::<32>().0 {
            digest = if index & 1 == 0 {
                node(&digest, sibling)
            } else {
                node(sibling, &digest)
            };
            index /= 2;
        }
        if digest != self.root {
            return Err(Integrity);
        }
        Ok(())
    }
}
fn valid(x: &[u8]) -> bool {
    x.iter().any(|&v| v == 127 || v == 129) && !x.contains(&128)
}
fn context(p: Profile, roles: [Address; 3], x: &[u8]) -> Vec<u8> {
    let mut data = p.root.to_vec();
    for key in roles {
        data.extend(key.0)
    }
    data.extend(x);
    data
}
fn attest(win: &Hash, side: usize, scores: &[u8], metadata: &[u8]) -> Hash {
    tx::hash(&[
        b"SORA/PAIQ/GGUF/shard/v1\0",
        win,
        &[side as u8],
        metadata,
        scores,
    ])
}
/// Eight dense, bounded challenges. Inputs and weights have magnitude <=127.
/// Even 896*127*127 = 14,451,584 is less than 2^24.
fn probes(win: &Hash, x: &[u8]) -> Vec<[i8; 4]> {
    let mut data = vec![[0i8; 4]; 2 * x.len()];
    for (i, chunk) in data.chunks_mut(8).enumerate() {
        let bits = tx::hash(&[b"SORA/PAIQ/GGUF/probe/v1\0", win, &(i as u32).to_le_bytes()]);
        for (j, row) in chunk.iter_mut().enumerate() {
            let a = x[(8 * i + j) % x.len()] as i8 as i16;
            for k in 0..4 {
                row[k] = (a + i16::from(bits[j * 4 + k]) - 128).clamp(-127, 127) as i8;
            }
        }
    }
    data
}
fn exact(row: &[i8], x: &[u8]) -> i32 {
    row.iter()
        .zip(x)
        .map(|(&v, &a)| i32::from(v) * i32::from(a as i8))
        .sum()
}
fn reference(w: &[i8], x: &[u8], win: &Hash) -> Vec<u8> {
    let mut out = Vec::with_capacity(SCORES);
    let variants = probes(win, x);
    for row in w.chunks_exact(x.len()) {
        out.extend(exact(row, x).to_le_bytes());
        for batch in variants.chunks_exact(x.len()) {
            let mut y = [0i32; 4];
            for (&v, features) in row.iter().zip(batch) {
                for j in 0..4 {
                    y[j] += i32::from(v) * features[j] as i32;
                }
            }
            for v in y {
                out.extend(v.to_le_bytes())
            }
        }
    }
    out
}
/// Pure verification. No user's model files, driver or floating-point
/// comparisons, and no trust in the coordinator's private checks.
pub(crate) fn verify(net: Network, win: &Hash, proof: &[u8]) -> Result<Hash> {
    let p = Profile::parse(proof)?;
    if proof.len() != p.len() {
        return Err(Integrity);
    }
    let keys = proof[32..META].as_chunks::<32>().0;
    if keys.contains(&[0; 32]) || keys[0] == keys[1] || keys[0] == keys[2] || keys[1] == keys[2] {
        return Err(Consent);
    }
    let x = &proof[META..p.meta()];
    if !valid(x) {
        return Err(Integrity);
    }
    let mut digests = [[0u8; 32]; 2];
    for (side, part) in proof[p.meta()..].chunks_exact(p.part()).enumerate() {
        p.check_page(p.page(win, side), part)?;
        let (content, signature) = part.split_at(part.len() - PROOF);
        let scores = &content[content.len() - SCORES..];
        if reference(
            &content[..PAGE * p.cols]
                .iter()
                .map(|&a| a as i8)
                .collect::<Vec<_>>(),
            x,
            win,
        ) != scores
        {
            return Err(Integrity);
        }
        digests[side] = attest(win, side, scores, &proof[..p.meta()]);
        if !Address(keys[side + 1]).verify(net, &digests[side], signature) {
            return Err(Consent);
        }
    }
    // Randomized signature bytes are not an additional nonce.
    Ok(tx::hash(&[
        b"SORA/PAIQ/GGUF/block/v1\0",
        win,
        &digests[0],
        &digests[1],
    ]))
}

pub(crate) type Device = Option<Box<dyn work::Accelerator>>;
pub(super) fn device(factory: Option<work::Factory>) -> Result<Device> {
    let Some(create) = factory else {
        return Ok(None);
    };
    let mut gpu = create().ok_or(Configuration)?;
    if !self_test(gpu.as_mut()) {
        return Err(Integrity);
    }
    Ok(Some(gpu))
}
pub fn self_test(gpu: &mut dyn work::Accelerator) -> bool {
    for (cols, limit) in [(256, 255), (576, 127), (896, 127)] {
        let w: Vec<_> = (0..cols * 32)
            .map(|i| {
                if i < cols {
                    127.
                } else {
                    (i % 255) as f32 - 127.
                }
            })
            .collect();
        let x: Vec<_> = (0..cols)
            .map(|i| [limit as f32, -1., (i % limit) as f32, 0.])
            .collect();
        let mut y = [[f32::NAN; 4]; 32];
        if !gpu.dense(&x, &w, &mut y) {
            return false;
        }
        for (r, row) in w.chunks_exact(cols).enumerate() {
            for j in 0..4 {
                let s: i32 = row
                    .iter()
                    .zip(&x)
                    .map(|(&a, b)| a as i32 * b[j] as i32)
                    .sum();
                if y[r][j] != s as f32 {
                    return false;
                }
            }
        }
    }
    true
}
/// For public rows and (separately) the four limbs of a private share.
pub(crate) fn multiply(
    device: &mut Device,
    weights: &[i8],
    input: &[[f32; 4]],
    stop: &AtomicBool,
) -> Result<Vec<[f32; 4]>> {
    let mut output = vec![[f32::NAN; 4]; weights.len() / input.len()];
    for (w, y) in weights
        .chunks(2048 * input.len())
        .zip(output.chunks_mut(2048))
    {
        check(stop)?;
        if let Some(driver) = device {
            // The original 450-element PoW network has a reserved GL shape.
            if w.len() == 450 {
                return Err(Model);
            }
            let values: Vec<_> = w.iter().copied().map(f32::from).collect();
            if !driver.dense(input, &values, y)
                || y.iter()
                    .flatten()
                    .any(|v| v.abs() >= 16_777_216. || v.fract() != 0.)
            {
                return Err(Integrity);
            }
        } else {
            for (row, dest) in w.chunks_exact(input.len()).zip(y) {
                let mut total = [0.; 4];
                for (&a, x) in row.iter().zip(input) {
                    for i in 0..4 {
                        total[i] += f32::from(a) * x[i]
                    }
                }
                *dest = total;
            }
        }
    }
    Ok(output)
}

impl Participant {
    pub(super) fn shard(
        &self,
        head: &Projection,
        request: &[u8],
        driver: &mut Device,
        stop: &AtomicBool,
    ) -> Result<Vec<u8>> {
        let p = head.profile().ok_or(Model)?;
        let win: Hash = request[..32].try_into().unwrap();
        let x = &request[32..32 + p.cols];
        if !valid(x) || request[32 + p.cols..].iter().any(|&v| v != 0) {
            return Err(Integrity);
        }
        let side = self.role - 1;
        let first = p.half() * side;
        let w = &head.weights[first * p.cols..(first + p.half()) * p.cols];
        let input: Vec<_> = x
            .iter()
            .map(|&v| [f32::from(v as i8), 0., 0., 0.])
            .collect();
        let base = multiply(driver, w, &input, stop)?;
        let index = p.page(&win, side) * PAGE - first;
        let rows = &w[index * p.cols..(index + PAGE) * p.cols];
        let challenge: Vec<_> = probes(&win, x)
            .into_iter()
            .map(|a| a.map(f32::from))
            .collect();
        let a = multiply(driver, rows, &challenge[..p.cols], stop)?;
        let b = multiply(driver, rows, &challenge[p.cols..], stop)?;
        let mut scores = Vec::with_capacity(SCORES);
        for r in 0..PAGE {
            scores.extend((base[index + r][0] as i32).to_le_bytes());
            for z in a[r].into_iter().chain(b[r]) {
                scores.extend((z as i32).to_le_bytes())
            }
        }
        if scores != reference(rows, x, &win) {
            return Err(Integrity);
        }
        check(stop)?;
        let mut out = Vec::with_capacity(4 * p.half() + SCORES + PROOF);
        for v in base {
            out.extend((v[0] as i32).to_le_bytes())
        }
        out.extend(&scores);
        out.extend(self.sign(&attest(&win, side, &scores, &context(p, self.roster, x)))?);
        Ok(out)
    }
}

impl Session {
    pub(crate) fn metadata(&self, x: &[u8]) -> Result<Vec<u8>> {
        let p = self.head.profile().ok_or(Model)?;
        if x.len() != p.cols || !valid(x) {
            return Err(Model);
        }
        Ok(context(p, self.roles, x))
    }
    /// Both requests go out before either reply is read. The coordinator
    /// checks the entire vocabulary, including every row not paid on chain.
    pub(crate) fn complete_work(
        &mut self,
        win: &Hash,
        x: &[u8],
        stop: &AtomicBool,
    ) -> Result<(Vec<u8>, usize)> {
        self.ready(stop)?;
        let mut links = self.links.take().ok_or(Limit)?;
        let p = self.head.profile().ok_or(Model)?;
        let tree = self.head.public.as_ref().ok_or(Model)?;
        let mut request = vec![2];
        request.extend(win);
        request.extend(x);
        request.resize(1 + 4 * p.cols, 0);
        let guard = Guard {
            deadline: self.deadline.min(Instant::now() + Duration::from_secs(60)),
            stop,
            wallet: &self.wallet,
            shutdown: self.shutdown.as_deref(),
        };
        for link in &mut links {
            guard.check()?;
            link.write(WORK, &request)?
        }
        let mut witness = Vec::new();
        let mut best = (f32::NEG_INFINITY, 0);
        for (side, link) in links.iter_mut().enumerate() {
            let bytes = link.recv(OUTPUT, 4 * p.half() + SCORES + PROOF, &guard)?;
            let (raw, part) = bytes.split_at(4 * p.half());
            let first = p.half() * side;
            for (offset, b) in raw.as_chunks::<4>().0.iter().enumerate() {
                let i = first + offset;
                if i % 1024 == 0 {
                    guard.check()?
                }
                let row = &self.head.weights[i * p.cols..(i + 1) * p.cols];
                let y = i32::from_le_bytes(*b);
                if y != exact(row, x) {
                    return Err(Integrity);
                }
                let score = y as f32 * self.head.scales[i];
                if !score.is_finite() {
                    return Err(Model);
                }
                if score > best.0 {
                    best = (score, i)
                }
            }
            let page = p.page(win, side);
            let w = &self.head.weights[page * PAGE * p.cols..(page + 1) * PAGE * p.cols];
            let (scores, sig) = part.split_at(SCORES);
            if scores != reference(w, x, win)
                || !self.roles[side + 1].verify(
                    self.net,
                    &attest(win, side, scores, &context(p, self.roles, x)),
                    sig,
                )
            {
                return Err(Integrity);
            }
            witness.extend(w.iter().map(|&a| a as u8));
            tree.path(page, &mut witness);
            witness.extend(part);
        }
        guard.check()?;
        self.completed += 1;
        self.links = Some(links);
        Ok((witness, best.1))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn both_shards_can_select_every_page_at_any_difficulty() {
        for p in PROFILES {
            let pages = p.half() / PAGE;
            for i in 0..pages {
                let mut seed = [0u8; 32];
                seed[8..12].copy_from_slice(&(i as u32).to_le_bytes());
                seed[12..16].copy_from_slice(&((pages - i - 1) as u32).to_le_bytes());
                assert_eq!(p.page(&seed, 0), i);
                assert_eq!(p.page(&seed, 1), 2 * pages - i - 1);
            }
        }
    }
}
