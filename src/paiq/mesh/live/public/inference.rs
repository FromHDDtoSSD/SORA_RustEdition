//! Public PoW v2 through v4. A parent commits to the complete interval history. Work
//! challenges never depend on the receiver's clock, GL driver or local L1 tip.
use super::*;
use crate::paiq::compute::work as fp;

pub(super) const TAG: &[u8; 4] = b"SFP\x02"; // impossible v1 release length
pub(super) const OUTPUT: usize = HEADER + 4 + 32;
pub(super) const START: usize = OUTPUT + fp::RESULT;
pub(super) fn is_ai(packet: &[u8]) -> bool {
    let t = packet.get(HEADER..HEADER + 4);
    t == Some(TAG) || t == Some(GGUF) || t == Some(FULL)
}
const FULL: &[u8; 4] = b"SFP\x04";
pub(super) fn full(p: &[u8]) -> bool {
    p.get(HEADER..HEADER + 4) == Some(FULL)
}
pub(super) fn extra_len(p: &[u8]) -> Result<usize> {
    Ok(profile(p)?.map_or(0, |m| if full(p) { transformer::SIZE } else { m.len() }))
}
pub(super) fn token(p: &[u8]) -> Result<u32> {
    let at = START + transformer::META + 32;
    Ok(u32::from_le_bytes(array(
        p.get(at..at + 4).ok_or(Error::Invalid)?,
    )?))
}
const GGUF: &[u8; 4] = b"SFP\x03";
pub(super) fn profile(p: &[u8]) -> Result<Option<gguf::Profile>> {
    if full(p) {
        let data = p
            .get(START..START + transformer::SIZE)
            .ok_or(Error::Invalid)?;
        return transformer::parse(data)
            .map(Some)
            .map_err(|_| Error::Invalid);
    }
    if p.get(HEADER..HEADER + 4) != Some(GGUF) {
        return Ok(None);
    }
    let extra = p.get(START..).ok_or(Error::Invalid)?;
    let info = gguf::Profile::parse(extra).map_err(|_| Error::Invalid)?;
    if extra.len() < info.len() {
        return Err(Error::Invalid);
    }
    Ok(Some(info))
}

#[derive(Clone, Copy)]
pub(super) struct Features {
    pub base: fp::Input,
    pub mean_ms: u64,
}
impl Features {
    fn encode(self) -> [u8; 8] {
        let mut bytes = [0; 8];
        for (v, b) in self
            .base
            .iter()
            .zip(bytes.as_chunks_mut::<2>().0.iter_mut())
        {
            b.copy_from_slice(&v.to_le_bytes());
        }
        bytes
    }
}

impl Book {
    /// Most recent 72 completed intervals on the proposed parent branch.
    /// Scale the trained baseline to this network's interval. The bounded
    /// approximation 2(a-b)/(a+b) and integer sqrt are deterministic.
    pub(super) fn features(&self, mut id: Hash) -> Features {
        let nominal = interval(self.net);
        let mut times = [nominal; 72];
        for value in &mut times {
            let h = &self.headers[&id];
            if h.height < 2 {
                break;
            }
            id = h.parent;
            *value = (h.time - self.headers[&id].time).min(64 * nominal);
        }
        let sum = times.iter().sum::<u64>();
        let sum2 = times.iter().map(|t| t * t).sum::<u64>();
        let ratio = |a: u64, b: u64| (512 * (a as i64 - b as i64) / (a + b) as i64) as i16;
        let cv = ((u128::from(72 * sum2 - sum * sum) << 16).isqrt() / u128::from(sum)).min(1024);
        Features {
            mean_ms: (sum + 36) / 72,
            base: [
                ratio(sum, 72 * nominal),
                ratio(3 * times[..24].iter().sum::<u64>(), sum),
                ratio(72 * times[0], sum),
                cv as i16 - 256,
            ],
        }
    }
    pub(super) fn checked_proof(
        &self,
        p: &[u8],
        parent: Hash,
        target: u64,
    ) -> Result<(Hash, Option<fp::Output>)> {
        let genesis = self.best[0];
        let nonce = &p[40..HEADER];
        if !is_ai(p) {
            if self.headers[&parent].ai_count != 0 {
                return Err(Error::Invalid);
            }
            let id = proof(&template(genesis, p, target), nonce);
            if number(&id) > target || id == ZERO {
                return Err(Error::Invalid);
            }
            return Ok((id, None));
        }
        if p.len() < START || p[HEADER + 4..OUTPUT] != fp::fingerprint() {
            return Err(Error::Invalid);
        }
        let features = self.features(parent);
        let model = profile(p)?;
        let prefix = challenge(genesis, p, target, features, model);
        let result = &p[OUTPUT..START];
        let id = digest(&prefix, nonce, result);
        // Reject insufficient work before evaluating neural layers. Only the
        // integer verifier can admit a proof, even for our own GPU.
        if number(&id) > target
            || id == ZERO
            || fp::expected(&prefix, u64::from_le_bytes(array(nonce)?), features.base) != result
        {
            return Err(Error::Invalid);
        }
        let id = if full(p) {
            let profile = model.ok_or(Error::Invalid)?;
            let body = &p[START..START + transformer::SIZE];
            let block =
                transformer::authenticate(self.net, &id, body).map_err(|_| Error::Invalid)?;
            // The authenticated ID commits to both traces, both full
            // projections and the token. Re-serving an already validated ID
            // need not run the decoder again. Startup starts with no such IDs.
            if !self.headers.contains_key(&block) {
                // Replaying the same signed job with a forged token must not
                // trigger a full decode for every variant. Cache *only* IDs
                // independently computed here, scoped to this ledger.
                let mut cache = lock(&self.replays)?;
                let expected = if let Some((_, expected)) = cache.iter().find(|(win, _)| *win == id)
                {
                    *expected
                } else {
                    let head = lock(&self.models)?.get(profile)?;
                    let expected = transformer::replay(&head, &id, &body[..transformer::META])
                        .map_err(|_| Error::Invalid)?;
                    if cache.len() == 16 {
                        cache.pop_front();
                    }
                    cache.push_back((id, expected));
                    expected
                };
                if expected != block {
                    return Err(Error::Invalid);
                }
            }
            block
        } else if let Some(model) = model {
            gguf::verify(self.net, &id, &p[START..START + model.len()])
                .map_err(|_| Error::Invalid)?
        } else {
            id
        };
        if id == ZERO {
            return Err(Error::Invalid);
        }
        Ok((
            id,
            Some([
                i32::from_le_bytes(array(&result[..4])?),
                i32::from_le_bytes(array(&result[4..8])?),
            ]),
        ))
    }

    pub(super) fn ai_status(&self, control: Control) -> AiWork {
        let tip = &self.headers[&self.tip()];
        let (base_ms, logits) = match tip.prediction {
            Some(y) => (self.features(tip.parent).mean_ms, Some(y)),
            None => (0, None),
        };
        AiWork {
            transformer_blocks: tip.transformer_count,
            transformer_work: tip.transformer_work,
            transformer_token: tip.token,
            blocks: tip.ai_count as u64,
            distributed: control.distributed,
            gguf_blocks: tip.gguf_count,
            gguf_work: tip.gguf_work,
            tip_profile: tip.profile,
            logits,
            base_ms,
            gpu: control.gpu.is_some(),
            software: control.software,
            failed: control.failed,
        }
    }
}

fn challenge(
    genesis: Hash,
    p: &[u8],
    target: u64,
    f: Features,
    model: Option<gguf::Profile>,
) -> Hash {
    // Before nonce search commit to the public vector, all identities and
    // the pinned head. Witnesses are functions of this winning challenge.
    let payload = match model {
        Some(_) if full(p) => hash(&[
            &p[START..START + transformer::META],
            &p[START + transformer::SIZE..],
        ]),
        Some(m) => hash(&[&p[START..START + m.meta()], &p[START + m.len()..]]),
        None => hash(&[&p[START..]]),
    };
    hash(&[
        b"SORA/PAIQ/public/header/v2\0",
        &genesis,
        &p[..40],
        &target.to_le_bytes(),
        &p[HEADER..OUTPUT],
        &f.encode(),
        &payload,
    ])
}
pub(super) fn digest(prefix: &Hash, nonce: &[u8], result: &[u8]) -> Hash {
    hash(&[b"SORA/PAIQ/public/work/v2\0", prefix, nonce, result])
}
pub(super) struct Candidate {
    pub packet: Vec<u8>,
    pub prefix: Hash,
    pub target: u64,
    features: Features,
    nonce: u64,
}
impl Candidate {
    pub fn new(
        genesis: Hash,
        mut packet: Vec<u8>,
        target: u64,
        features: Features,
        nonce: u64,
    ) -> Self {
        packet.splice(
            HEADER..HEADER,
            TAG.iter()
                .copied()
                .chain(fp::fingerprint())
                .chain([0; fp::RESULT]),
        );
        let prefix = challenge(genesis, &packet, target, features, None);
        Self {
            packet,
            prefix,
            target,
            features,
            nonce,
        }
    }
    pub fn bind(&mut self, genesis: Hash, model: gguf::Profile, mut metadata: Vec<u8>) {
        let full = metadata.len() == transformer::META;
        self.packet[HEADER..HEADER + 4].copy_from_slice(if full { FULL } else { GGUF });
        metadata.resize(if full { transformer::SIZE } else { model.len() }, 0);
        self.packet.splice(START..START, metadata);
        self.prefix = challenge(
            genesis,
            &self.packet,
            self.target,
            self.features,
            Some(model),
        );
    }
    pub fn win(&self) -> Hash {
        digest(
            &self.prefix,
            &self.packet[40..HEADER],
            &self.packet[OUTPUT..START],
        )
    }
    pub fn search(&mut self, engine: &mut fp::Engine) -> Result<bool> {
        let results = engine
            .evaluate(&self.prefix, self.nonce, self.features.base)
            .ok_or(Error::Invalid)?;
        for result in results {
            let nonce = self.nonce.to_le_bytes();
            self.nonce = self.nonce.wrapping_add(1);
            let id = digest(&self.prefix, &nonce, result);
            if number(&id) <= self.target && id != ZERO {
                self.packet[40..HEADER].copy_from_slice(&nonce);
                self.packet[OUTPUT..START].copy_from_slice(result);
                return Ok(true);
            }
        }
        Ok(false)
    }
}

/// The driver never moves between threads. A generation prevents a stale
/// job from committing across stop/start or a device change.
#[derive(Default, Copy, Clone)]
pub(super) struct Control {
    pub(super) generation: u64,
    pub distributed: bool,
    pub enabled: bool,
    pub gpu: Option<fp::Factory>,
    pub software: Option<bool>,
    pub failed: bool,
}
impl Open {
    pub(crate) fn configure(&self, enabled: bool, gpu: Option<fp::Factory>) -> Result<()> {
        let mut command = lock(&self.control)?;
        if enabled && command.distributed {
            return Err(Error::Config);
        }
        *command = Control {
            distributed: false,
            generation: command.generation.wrapping_add(1),
            enabled,
            gpu,
            software: None,
            failed: false,
        };
        Ok(())
    }
}
pub(in crate::paiq::mesh::live) fn miner(n: Arc<Node>) {
    let Some(s) = &n.public else { return };
    let mut poll = Instant::now();
    let mut engine = None;
    let mut last = 0;
    while !n.stopped() {
        if Instant::now() >= poll {
            if let Err(e) = lock(&s.book).and_then(|mut b| b.refresh(&n.room)) {
                let _ = s.configure(false, None);
                n.fail(e);
            }
            poll = Instant::now() + Duration::from_secs(1);
        }
        let Ok(cmd) = lock(&s.control).map(|c| *c) else {
            n.fail(Error::Storage);
            return;
        };
        if !cmd.enabled || n.room.models.lock().is_ok_and(|m| m.needed().is_some()) {
            engine = None;
            thread::sleep(Duration::from_millis(100));
            continue;
        }
        let mut calculate = || -> Result<()> {
            if last != cmd.generation || engine.is_none() {
                // A GL context must be destroyed before the next becomes current.
                drop(engine.take());
                engine = match cmd.gpu {
                    Some(create) => {
                        let mut next = fp::Engine::gpu(create).ok_or(Error::Config)?;
                        let soft = next.check_device().ok_or(Error::Invalid)?;
                        let mut current = lock(&s.control)?;
                        if current.generation != cmd.generation {
                            return Ok(());
                        }
                        current.software = Some(soft);
                        Some(next)
                    }
                    None => Some(fp::Engine::default()),
                };
                last = cmd.generation;
            }
            let engine = engine.as_mut().ok_or(Error::Config)?;
            let mut job =
                lock(&s.book)?.candidate(&n.room, u64::from_le_bytes(*channel::random::<8>()?))?;
            let start = Instant::now();
            while !n.stopped() && start.elapsed() < Duration::from_millis(400) {
                let found = job.search(engine)?;
                let mut b = lock(&s.book)?;
                let current = lock(&s.control)?;
                if current.generation != cmd.generation || b.tip() != job.packet[..32] {
                    break;
                }
                if found {
                    if !n.stopped() {
                        b.block(&n.room, &job.packet, false)?;
                    }
                    break;
                }
                drop(current);
                drop(b);
                thread::yield_now()
            }
            Ok(())
        };
        if let Err(e) = calculate() {
            if let Ok(mut state) = lock(&s.control)
                && state.generation == cmd.generation
            {
                state.enabled = false;
                state.failed = cmd.gpu.is_some();
            }
            n.fail(e);
        }
    }
}
