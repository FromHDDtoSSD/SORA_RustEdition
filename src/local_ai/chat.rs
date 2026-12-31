//! Local dense causal decoder for ChatML GGUFs. No callbacks into the wallet,
//! network, file tools, model code, or system prompt interpolation.
mod bpe;
#[cfg(test)]
mod fixture;
mod gguf;
mod quant;
#[cfg(feature = "daemon")]
pub(crate) mod transformer;
use Error::*;
use bpe::Bpe;
use std::{
    path::Path,
    sync::atomic::{AtomicBool, Ordering},
};

pub const MIB: u64 = 1 << 20;
pub const GIB: u64 = 1 << 30;
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Error {
    Invalid,
    Unsupported,
    Memory,
    Context,
    Cancelled,
    NoAnswer,
    Io,
    Compute,
}
type Result<T> = std::result::Result<T, Error>;
fn check(stop: &AtomicBool) -> Result<()> {
    if stop.load(Ordering::Relaxed) {
        Err(Cancelled)
    } else {
        Ok(())
    }
}

fn required_bytes(params: u64, cache: u64) -> u64 {
    params
        .saturating_mul(4)
        .saturating_add(cache.saturating_mul(8))
        .saturating_add(256 * MIB)
}
/// Leave room for the OS, chain database and network processing.
pub fn ram_budget(available: u64) -> u64 {
    available.saturating_sub(GIB.max(available / 4))
}
/// Rough planning estimate for a dense FP32 model at five tokens/sec.
/// An arithmetic ceiling, not a measured generation rate. Reserve 512 MiB
/// for KV state/workspace; GPU mode also retains a complete host copy.
pub fn suggested_millions(ram: u64, vram: Option<u64>, gflops: f64) -> Option<u32> {
    [12_000, 7000, 3000, 1500, 500, 135].into_iter().find(|&m| {
        let weights = u64::from(m) * 4_000_000;
        weights + 768 * MIB <= ram_budget(ram)
            && vram.is_none_or(|v| weights + 128 * MIB <= v / 4 * 3)
            && gflops >= f64::from(m) * 0.01
    })
}

struct Config {
    d: usize,
    ff: usize,
    head: usize,
    heads: usize,
    kv: usize,
    layers: usize,
    vocab: usize,
    eps: f32,
    rope: f32,
    ctx: usize,
    params: u64,
    ram: u64,
    qwen: bool,
}
struct Tensor {
    id: usize,
    data: Vec<f32>,
    cols: usize,
}

/// A private accelerator instance is paired with one loaded model. Inputs are
/// always dense, row-major FP32. Small vector operations remain on the CPU.
pub trait Backend {
    fn project(&mut self, id: usize, matrix: &[f32], input: &[f32], out: &mut [f32]) -> Result<()>;
    fn output(&mut self, id: usize, matrix: &[f32], input: &[f32], out: &mut [f32]) -> Result<()> {
        self.project(id, matrix, input, out)
    }
}
pub struct Cpu;
impl Backend for Cpu {
    fn project(&mut self, _: usize, matrix: &[f32], input: &[f32], out: &mut [f32]) -> Result<()> {
        if input.is_empty() || input.len().checked_mul(out.len()) != Some(matrix.len()) {
            return Err(Compute);
        }
        for (row, v) in matrix.chunks_exact(input.len()).zip(out) {
            *v = dot(row, input);
        }
        Ok(())
    }
}
#[inline]
fn dot(xs: &[f32], ys: &[f32]) -> f32 {
    let (x, xt) = xs.as_chunks::<16>();
    let (y, yt) = ys.as_chunks::<16>();
    let mut sums = [0f32; 16];
    for (a, b) in x.iter().zip(y) {
        for i in 0..16 {
            sums[i] += a[i] * b[i];
        }
    }
    sums.iter().sum::<f32>() + xt.iter().zip(yt).map(|(a, b)| a * b).sum::<f32>()
}
impl Tensor {
    fn linear(&self, backend: &mut dyn Backend, x: &[f32]) -> Result<Vec<f32>> {
        let mut y = vec![0.; self.data.len() / self.cols];
        backend.project(self.id, &self.data, x, &mut y)?;
        Ok(y)
    }
    fn norm(&self, x: &[f32], eps: f32) -> Vec<f32> {
        let scale = (dot(x, x) / x.len() as f32 + eps).sqrt().recip();
        x.iter()
            .zip(&self.data)
            .map(|(a, w)| a * scale * w)
            .collect()
    }
}
fn add(a: &mut [f32], b: &[f32]) {
    for (x, y) in a.iter_mut().zip(b) {
        *x += y;
    }
}

struct Layer {
    attn_norm: Tensor,
    qkv: [Tensor; 3],
    bias: Option<[Tensor; 3]>,
    proj: Tensor,
    ffn_norm: Tensor,
    gate: Tensor,
    up: Tensor,
    down: Tensor,
    keys: Vec<f32>,
    values: Vec<f32>,
}
impl Layer {
    fn load(w: &mut gguf::Weights<'_>, c: &Config, i: usize) -> Result<Self> {
        let mut take = |name: &str, shape: &[usize]| w.tensor(&format!("blk.{i}.{name}"), shape);
        let (d, k, f) = (c.d, c.kv * c.head, c.ff);
        let cache = || {
            let mut v = vec![];
            v.try_reserve_exact(k * c.ctx).map_err(|_| Memory)?;
            Ok(v)
        };
        Ok(Self {
            attn_norm: take("attn_norm.weight", &[d])?,
            qkv: [
                take("attn_q.weight", &[d, d])?,
                take("attn_k.weight", &[d, k])?,
                take("attn_v.weight", &[d, k])?,
            ],
            bias: if c.qwen {
                Some([
                    take("attn_q.bias", &[d])?,
                    take("attn_k.bias", &[k])?,
                    take("attn_v.bias", &[k])?,
                ])
            } else {
                None
            },
            proj: take("attn_output.weight", &[d, d])?,
            ffn_norm: take("ffn_norm.weight", &[d])?,
            gate: take("ffn_gate.weight", &[d, f])?,
            up: take("ffn_up.weight", &[d, f])?,
            down: take("ffn_down.weight", &[f, d])?,
            keys: cache()?,
            values: cache()?,
        })
    }

    fn apply(
        &mut self,
        c: &Config,
        x: &mut [f32],
        angles: &[(f32, f32)],
        backend: &mut dyn Backend,
    ) -> Result<()> {
        let input = self.attn_norm.norm(x, c.eps);
        let project = |i: usize, backend: &mut dyn Backend| -> Result<Vec<f32>> {
            let mut y = self.qkv[i].linear(backend, &input)?;
            if let Some(bias) = &self.bias {
                add(&mut y, &bias[i].data)
            }
            Ok(y)
        };
        let mut q = project(0, backend)?;
        let mut k = project(1, backend)?;
        let v = project(2, backend)?;
        for head in q.chunks_exact_mut(c.head).chain(k.chunks_exact_mut(c.head)) {
            // Qwen2 GGUF uses split-half (NeoX) RoPE. Llama GGUF has
            // already permuted Q/K projections to adjacent pairs.
            for (i, &(sin, cos)) in angles.iter().enumerate() {
                let (l, r) = if c.qwen {
                    (i, i + c.head / 2)
                } else {
                    (2 * i, 2 * i + 1)
                };
                let (a, b) = (head[l], head[r]);
                head[l] = a * cos - b * sin;
                head[r] = a * sin + b * cos;
            }
        }
        self.keys.extend(&k);
        self.values.extend(&v);
        let width = c.kv * c.head;
        let scale = (c.head as f32).sqrt().recip();
        let mut scores = vec![0.; self.keys.len() / width];
        for (i, head) in q.chunks_exact_mut(c.head).enumerate() {
            let start = i / (c.heads / c.kv) * c.head;
            let span = start..start + c.head;
            let mut max = f32::NEG_INFINITY;
            for (row, score) in self.keys.chunks_exact(width).zip(&mut scores) {
                *score = dot(head, &row[span.clone()]) * scale;
                max = max.max(*score);
            }
            head.fill(0.);
            let mut sum = 0.;
            for (row, &score) in self.values.chunks_exact(width).zip(&scores) {
                let mass = (score - max).exp();
                sum += mass;
                for (a, b) in head.iter_mut().zip(&row[span.clone()]) {
                    *a += mass * b;
                }
            }
            for v in head {
                *v /= sum;
            }
        }
        add(x, &self.proj.linear(backend, &q)?);
        let input = self.ffn_norm.norm(x, c.eps);
        let mut gate = self.gate.linear(backend, &input)?;
        let up = self.up.linear(backend, &input)?;
        for (a, b) in gate.iter_mut().zip(up) {
            *a = *a / (1. + (-*a).exp()) * b;
        }
        add(x, &self.down.linear(backend, &gate)?);
        if x.iter().any(|a| !a.is_finite()) {
            return Err(Compute);
        }
        Ok(())
    }
}

pub struct Chat {
    c: Config,
    tokens: Bpe,
    embedding: Tensor,
    output: Option<Tensor>,
    norm: Tensor,
    blocks: Vec<Layer>,
    pos: usize,
}
impl Chat {
    #[cfg(feature = "daemon")]
    pub(crate) fn public_head(&self) -> (&[f32], usize) {
        let head = self.output.as_ref().unwrap_or(&self.embedding);
        (&head.data, head.cols)
    }
    pub fn load(path: &Path, budget: u64, stop: &AtomicBool) -> Result<Self> {
        let (mut w, c, tokens) = gguf::read(path, budget, stop)?;
        let embedding = w.tensor("token_embd.weight", &[c.d, c.vocab])?;
        let output = if w.contains("output.weight") {
            Some(w.tensor("output.weight", &[c.d, c.vocab])?)
        } else {
            None
        };
        let norm = w.tensor("output_norm.weight", &[c.d])?;
        let blocks = (0..c.layers)
            .map(|i| Layer::load(&mut w, &c, i))
            .collect::<Result<_>>()?;
        w.finish()?;
        Ok(Self {
            c,
            tokens,
            embedding,
            output,
            norm,
            blocks,
            pos: 0,
        })
    }
    pub fn params(&self) -> u64 {
        self.c.params
    }
    pub fn ram(&self) -> u64 {
        self.c.ram
    }
    pub fn used(&self) -> usize {
        self.pos
    }
    pub fn context(&self) -> usize {
        self.c.ctx
    }
    pub fn reset(&mut self) {
        self.rewind(0)
    }
    fn rewind(&mut self, pos: usize) {
        self.pos = pos;
        for block in &mut self.blocks {
            for buf in [&mut block.keys, &mut block.values] {
                let n = pos * self.c.kv * self.c.head;
                buf[n..].fill(0.);
                buf.truncate(n);
            }
        }
    }
    fn hidden(
        &mut self,
        id: usize,
        backend: &mut dyn Backend,
        stop: &AtomicBool,
    ) -> Result<Vec<f32>> {
        let c = &self.c;
        if self.pos >= c.ctx {
            return Err(Context);
        }
        let mut x = self.embedding.data[id * c.d..(id + 1) * c.d].to_vec();
        let angles = (0..c.head / 2)
            .map(|i| (self.pos as f32 * c.rope.powf(-((2 * i) as f32) / c.head as f32)).sin_cos())
            .collect::<Vec<_>>();
        for layer in &mut self.blocks {
            check(stop)?;
            layer.apply(c, &mut x, &angles, backend)?;
        }
        self.pos += 1;
        Ok(x)
    }
    /// Fresh, public context only. The private conversation and its KV
    /// cache must not be reused for proof of work.
    #[cfg(feature = "daemon")]
    pub(crate) fn work_input(&mut self, parent: &[u8; 32], stop: &AtomicBool) -> Result<Vec<u8>> {
        self.reset();
        let question = format!(
            "What is {} plus {}? Answer with digits only.",
            parent[0], parent[1]
        );
        let tokens = self.tokens.prompt(&question, true);
        let mut x = Vec::new();
        for token in tokens {
            if token >= self.c.vocab {
                return Err(Unsupported);
            }
            x = self.hidden(token, &mut Cpu, stop)?;
        }
        let v = self.norm.norm(&x, self.c.eps);
        self.reset();
        let peak = v.iter().map(|a| a.abs()).fold(0f32, f32::max);
        if !peak.is_normal() || v.iter().any(|a| !a.is_finite()) {
            return Err(Compute);
        }
        Ok(v.iter()
            .map(|a| (a / peak * 127.).round().clamp(-127., 127.) as i8 as u8)
            .collect())
    }
    fn step(
        &mut self,
        id: usize,
        predict: Option<&[usize]>,
        backend: &mut dyn Backend,
        stop: &AtomicBool,
    ) -> Result<usize> {
        let x = self.hidden(id, backend, stop)?;
        let c = &self.c;
        let Some(recent) = predict else { return Ok(0) };
        let out = self.output.as_ref().unwrap_or(&self.embedding);
        let mut logits = vec![0.; out.data.len() / out.cols];
        backend.output(out.id, &out.data, &self.norm.norm(&x, c.eps), &mut logits)?;
        if logits.iter().any(|v| !v.is_finite()) {
            return Err(Compute);
        }
        discourage_repeats(&mut logits, recent);
        logits
            .iter()
            .enumerate()
            .max_by(|a, b| a.1.total_cmp(b.1))
            .map(|(i, _)| i)
            .ok_or(Compute)
    }
    /// Keep the KV cache across turns. On stop, error, or overflow discard
    /// the entire incomplete turn, even if only some layers have advanced.
    pub fn answer(
        &mut self,
        text: &str,
        limit: usize,
        backend: &mut dyn Backend,
        stop: &AtomicBool,
        mut show: impl FnMut(&str),
    ) -> Result<usize> {
        check(stop)?;
        if text.trim().is_empty() || text.len() > 4096 || limit == 0 {
            return Err(Context);
        }
        let saved = self.pos;
        let prompt = self.tokens.prompt(text, saved == 0);
        if prompt.contains(&usize::MAX) {
            return Err(Unsupported);
        }
        let available = self.c.ctx.saturating_sub(saved + prompt.len() + 1);
        if available == 0 {
            return Err(Context);
        }
        let result = (|| {
            let mut next = 0;
            for (i, &token) in prompt.iter().enumerate() {
                next = self.step(
                    token,
                    (i + 1 == prompt.len()).then_some(&[][..]),
                    backend,
                    stop,
                )?;
            }
            let mut bytes = vec![];
            let mut count = 0;
            let mut generated = Vec::new();
            let max = limit.min(available).min(256);
            while count < max {
                check(stop)?;
                let fragment = self.tokens.fragment(next);
                if fragment.is_empty() {
                    break;
                }
                bytes.extend_from_slice(fragment);
                if let Ok(s) = std::str::from_utf8(&bytes) {
                    show(s);
                }
                count += 1;
                generated.push(next);
                next = self.step(next, (count < max).then_some(&generated[..]), backend, stop)?;
            }
            check(stop)?;
            if bytes.iter().all(u8::is_ascii_whitespace) {
                return Err(NoAnswer);
            }
            self.step(self.tokens.end(), None, backend, stop)?;
            check(stop)?;
            show(&String::from_utf8_lossy(&bytes));
            Ok(count)
        })();
        if result.is_err() {
            self.rewind(saved)
        }
        result
    }
}

/// Penalize only the current response, never the user's vocabulary or earlier
/// turns. Block continuations of long, exact cycles in small greedy models.
fn discourage_repeats(logits: &mut [f32], generated: &[usize]) {
    let tail = &generated[generated.len().saturating_sub(64)..];
    for (i, &id) in tail.iter().enumerate() {
        if !tail[..i].contains(&id) {
            let x = logits[id];
            logits[id] = if x < 0. { x * 1.12 } else { x / 1.12 };
        }
    }
    for size in 1..=tail.len() / 3 {
        let triple = &tail[tail.len() - 3 * size..];
        if triple[size..] == triple[..2 * size] && triple.len() >= 6 {
            logits[triple[0]] = f32::NEG_INFINITY;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn repetition_penalty() {
        let mut logits = [-3., 2., 10., 9., 8.];
        discourage_repeats(&mut logits, &[0, 1, 2, 3, 2, 3, 2, 3]);
        assert!(logits[0] < -3. && logits[1] < 2.);
        assert_eq!(logits[2], f32::NEG_INFINITY);
        assert_eq!(logits[3], 9. / 1.12);
        assert_eq!(logits[4], 8.);
    }
    #[test]
    fn plan_checks_both_budgets() {
        assert_eq!(suggested_millions(16 * GIB, None, 6.), Some(500));
        assert_eq!(suggested_millions(12 * GIB, None, 50.), Some(1500));
        assert_eq!(suggested_millions(32 * GIB, Some(4 * GIB), 100.), Some(500));
        assert_eq!(suggested_millions(2 * GIB, None, 100.), None);
        assert_eq!(suggested_millions(32 * GIB, Some(0), 200.), None);
    }
    #[test]
    #[ignore = "requires local SORA_GGUF ChatML model"]
    fn chatml() {
        let stop = AtomicBool::new(false);
        let path = std::env::var_os("SORA_GGUF").unwrap();
        assert!(matches!(
            Chat::load(path.as_ref(), 256 * MIB, &stop),
            Err(Memory)
        ));
        let mut model = Chat::load(path.as_ref(), 8 * GIB, &stop).unwrap();
        eprintln!("{} params, {} bytes", model.params(), model.ram());
        let initial = "What is the capital of France?";
        for question in [
            initial,
            "Which country is that city in?",
            "日本の首都はどこですか？",
        ] {
            let t = std::time::Instant::now();
            let mut answer = String::new();
            let n = model
                .answer(question, 32, &mut Cpu, &stop, |s| answer = s.into())
                .unwrap();
            eprintln!("{question} -> {answer} ({n} tokens, {:?})", t.elapsed());
            assert!(!answer.trim().is_empty());
            if question == initial {
                assert!(answer.to_lowercase().contains("paris"));
            }
        }
        let before = model.used();
        assert_eq!(
            model.answer("Count from 1 to 9", 8, &mut Cpu, &stop, |_| stop
                .store(true, Ordering::Relaxed)),
            Err(Cancelled)
        );
        assert_eq!(before, model.used());
        stop.store(false, Ordering::Relaxed);
        model.reset();
        assert_eq!(model.used(), 0);
        if model.c.qwen {
            for text in [
                "日本の首都はどこですか？",
                "では、フランスの首都はどこですか？",
            ] {
                let mut reply = String::new();
                model
                    .answer(text, 64, &mut Cpu, &stop, |s| reply = s.into())
                    .unwrap();
                eprintln!("{text} -> {reply}");
                let chars: Vec<_> = reply.chars().collect();
                // Catch an extended loop even if BPE boundaries differ.
                for n in 3..=chars.len() / 5 {
                    assert!(!chars.windows(n * 5).any(|s| s[n..] == s[..4 * n]));
                }
            }
        }
    }
}
