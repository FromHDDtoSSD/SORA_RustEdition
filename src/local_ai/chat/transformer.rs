//! Public decoder for SFP4. The input is four token IDs fixed by the
//! winning challenge. No Chat state, token cache or user text enters it.
//! Providers use exact FP32 dot products. Validators multiply integers.
use super::{Config, Layer, MIB, Tensor, gguf};
use crate::{
    Hash,
    paiq::compute::{
        self, Error, Result,
        gguf::{Device, multiply},
    },
};
use sha3::{Digest, Sha3_256};
use std::{
    io::Cursor,
    sync::atomic::{AtomicBool, Ordering},
};

pub(crate) const N: usize = 4;
pub(crate) type State = [Vec<f32>; N];
struct Matrix {
    cols: usize,
    weights: Vec<i8>,
    scales: Vec<f32>,
}
struct Block {
    norm: Tensor,
    qkv: [Matrix; 3],
    bias: Option<[Tensor; 3]>,
    proj: Matrix,
    ffn_norm: Tensor,
    gate: Matrix,
    up: Matrix,
    down: Matrix,
}
pub(crate) struct Model {
    c: Config,
    embedding: Option<Matrix>,
    blocks: Vec<Block>,
    norm: Tensor,
}
fn check(stop: &AtomicBool) -> Result<()> {
    if stop.load(Ordering::Relaxed) {
        Err(Error::Cancelled)
    } else {
        Ok(())
    }
}
fn scale(x: &[f32]) -> Result<f32> {
    let mut peak = 0f32;
    for &a in x {
        if !a.is_finite() {
            return Err(Error::Integrity);
        }
        peak = peak.max(a.abs());
    }
    Ok(if peak == 0. {
        1.
    } else {
        (peak / 127.).max(f32::MIN_POSITIVE)
    })
}
fn quant(v: f32, s: f32) -> i8 {
    (v / s).round().clamp(-127., 127.) as i8
}

impl Matrix {
    fn from(t: Tensor, stop: &AtomicBool) -> Result<Self> {
        let mut weights = Vec::new();
        weights
            .try_reserve_exact(t.data.len())
            .map_err(|_| Error::Limit)?;
        let mut scales = Vec::with_capacity(t.data.len() / t.cols);
        for (i, row) in t.data.chunks_exact(t.cols).enumerate() {
            if i % 256 == 0 {
                check(stop)?
            }
            let s = scale(row)?;
            scales.push(s);
            weights.extend(row.iter().map(|&v| quant(v, s)));
        }
        Ok(Self {
            cols: t.cols,
            weights,
            scales,
        })
    }
    fn linear(&self, x: &State, run: &mut Run<'_>) -> Result<State> {
        check(run.stop)?;
        let mut inputs = vec![[0i8; N]; self.cols];
        let mut factors = [0.; N];
        for (j, v) in x.iter().enumerate() {
            if v.len() != self.cols {
                return Err(Error::Model);
            }
            let s = scale(v)?;
            factors[j] = s;
            for (row, &a) in inputs.iter_mut().zip(v) {
                row[j] = quant(a, s)
            }
        }
        let mut sums = vec![[0i32; N]; self.scales.len()];
        if let Some(driver) = run.provider.as_deref_mut() {
            // FP32 is exact per tile. The longer FFN rows must be summed
            // in i32, not in the shader's binary32 accumulator.
            for (i, part) in inputs.chunks(896).enumerate() {
                let data: Vec<_> = part.iter().map(|a| a.map(f32::from)).collect();
                let mut packed = Vec::new();
                let weights = if self.cols == part.len() {
                    &self.weights[..]
                } else {
                    packed.reserve_exact(self.scales.len() * part.len());
                    for row in self.weights.chunks_exact(self.cols) {
                        packed.extend_from_slice(&row[i * 896..i * 896 + part.len()]);
                    }
                    &packed[..]
                };
                let y = multiply(driver, weights, &data, run.stop)?;
                for (sum, block) in sums.iter_mut().zip(y) {
                    for (a, b) in sum.iter_mut().zip(block) {
                        *a += b as i32
                    }
                }
            }
        } else {
            // The largest row is 4864 * 127^2, safely within signed i32.
            for (row, total) in self.weights.chunks_exact(self.cols).zip(&mut sums) {
                for (&w, v) in row.iter().zip(&inputs) {
                    for (out, &a) in total.iter_mut().zip(v) {
                        *out = out.wrapping_add(i32::from(w) * i32::from(a));
                    }
                }
            }
        }
        Ok(std::array::from_fn(|t| {
            sums.iter()
                .zip(&self.scales)
                .map(|(v, &s)| v[t] as f32 * s * factors[t])
                .collect()
        }))
    }
}

struct Run<'a> {
    provider: Option<&'a mut Device>,
    stop: &'a AtomicBool,
}

// Exact bit patterns for 100000^(-1/32) and 1000000^(-1/32).
// For four positions every angle is in [0,3]. Fixed polynomials avoid
// platform-specific powf, sin, cos and exp implementations.
fn rotations(qwen: bool) -> [[(f32, f32); 32]; N] {
    let ratio = f64::from_bits(if qwen {
        0x3fe4c7bbfcc7c63c
    } else {
        0x3fe654a0ce83e4cb
    });
    std::array::from_fn(|p| {
        let mut x = p as f64;
        std::array::from_fn(|_| {
            let (mut a, mut b) = (x, 1.);
            let (mut sin, mut cos) = (a, b);
            for k in 1..=14 {
                let n = f64::from(2 * k);
                a *= -x * x / (n * (n + 1.));
                b *= -x * x / (n * (n - 1.));
                sin += a;
                cos += b;
            }
            x *= ratio;
            (sin as f32, cos as f32)
        })
    })
}
fn exp_neg(v: f32) -> f32 {
    if v <= -80. {
        return 0.;
    }
    let x = f64::from(v.min(0.)) / 256.;
    let mut y = 1.;
    for n in (1..=12).rev() {
        y = 1. + x * y / f64::from(n)
    }
    for _ in 0..8 {
        y *= y
    }
    y as f32
}
fn normalize(t: &Tensor, x: &State, eps: f32) -> State {
    std::array::from_fn(|i| t.norm(&x[i], eps))
}
impl Block {
    fn apply(
        &self,
        c: &Config,
        x: &mut State,
        angles: &[[(f32, f32); 32]; N],
        run: &mut Run<'_>,
    ) -> Result<()> {
        let input = normalize(&self.norm, x, c.eps);
        let mut q = self.qkv[0].linear(&input, run)?;
        let mut k = self.qkv[1].linear(&input, run)?;
        let mut v = self.qkv[2].linear(&input, run)?;
        for p in 0..N {
            if let Some(b) = &self.bias {
                super::add(&mut q[p], &b[0].data);
                super::add(&mut k[p], &b[1].data);
                super::add(&mut v[p], &b[2].data);
            }
            for head in q[p]
                .as_chunks_mut::<64>()
                .0
                .iter_mut()
                .chain(k[p].as_chunks_mut::<64>().0.iter_mut())
            {
                for (i, &(sin, cos)) in angles[p].iter().enumerate() {
                    let (a, b) = if c.qwen {
                        (i, 32 + i)
                    } else {
                        (2 * i, 2 * i + 1)
                    };
                    let (u, w) = (head[a], head[b]);
                    head[a] = u * cos - w * sin;
                    head[b] = u * sin + w * cos;
                }
            }
            for (h, head) in q[p].as_chunks_mut::<64>().0.iter_mut().enumerate() {
                let start = h / (c.heads / c.kv) * 64;
                let mut scores = [0.; N];
                let mut peak = f32::NEG_INFINITY;
                for t in 0..=p {
                    scores[t] = super::dot(head, &k[t][start..start + 64]) * 0.125;
                    peak = peak.max(scores[t]);
                }
                head.fill(0.);
                let mut sum = 0.;
                for t in 0..=p {
                    let mass = exp_neg(scores[t] - peak);
                    sum += mass;
                    for (a, &w) in head.iter_mut().zip(&v[t][start..start + 64]) {
                        *a += mass * w;
                    }
                }
                for a in head {
                    *a /= sum
                }
            }
        }
        for (a, b) in x.iter_mut().zip(self.proj.linear(&q, run)?) {
            super::add(a, &b)
        }
        let input = normalize(&self.ffn_norm, x, c.eps);
        let mut gate = self.gate.linear(&input, run)?;
        let up = self.up.linear(&input, run)?;
        for (a, b) in gate.iter_mut().flatten().zip(up.iter().flatten()) {
            let e = exp_neg(-a.abs());
            let s = if *a < 0. { e / (1. + e) } else { 1. / (1. + e) };
            *a = *a * s * b;
        }
        for (a, b) in x.iter_mut().zip(self.down.linear(&gate, run)?) {
            super::add(a, &b)
        }
        if x.iter().flatten().any(|a| !a.is_finite() || a.abs() > 1e8) {
            return Err(Error::Integrity);
        }
        Ok(())
    }
}

impl Model {
    // Parse the exact immutable bytes already authenticated by the caller.
    // Only one decoder layer at a time is expanded to full FP32.
    pub(crate) fn decode(
        data: Vec<u8>,
        budget: u64,
        stop: &AtomicBool,
    ) -> Result<(Self, Vec<f32>)> {
        let len = data.len() as u64;
        if len + 256 * MIB > budget {
            return Err(Error::Limit);
        }
        let (mut w, c, tokens) = gguf::parse(Box::new(Cursor::new(data)), len, budget, stop)
            .map_err(|_| Error::Model)?;
        drop(tokens);
        if c.head != 64
            || !matches!(
                (c.d, c.ff, c.kv, c.layers, c.vocab, c.qwen),
                (576, 1536, 3, 30, 49152, false) | (896, 4864, 2, 24, 151936, true)
            )
        {
            return Err(Error::Model);
        }
        let embed = w
            .tensor("token_embd.weight", &[c.d, c.vocab])
            .map_err(|_| Error::Model)?;
        let (embedding, head) = if w.contains("output.weight") {
            (
                Some(Matrix::from(embed, stop)?),
                w.tensor("output.weight", &[c.d, c.vocab])
                    .map_err(|_| Error::Model)?
                    .data,
            )
        } else {
            (None, embed.data)
        };
        let norm = w
            .tensor("output_norm.weight", &[c.d])
            .map_err(|_| Error::Model)?;
        let mut blocks = Vec::with_capacity(c.layers);
        let matrix = |t| Matrix::from(t, stop);
        for i in 0..c.layers {
            check(stop)?;
            let layer = Layer::load(&mut w, &c, i).map_err(|_| Error::Model)?;
            let [q, k, v] = layer.qkv;
            blocks.push(Block {
                norm: layer.attn_norm,
                qkv: [matrix(q)?, matrix(k)?, matrix(v)?],
                bias: layer.bias,
                proj: matrix(layer.proj)?,
                ffn_norm: layer.ffn_norm,
                gate: matrix(layer.gate)?,
                up: matrix(layer.up)?,
                down: matrix(layer.down)?,
            });
        }
        w.finish().map_err(|_| Error::Model)?;
        Ok((
            Self {
                c,
                embedding,
                blocks,
                norm,
            },
            head,
        ))
    }
    pub(crate) fn inputs(&self, win: &Hash, weights: &[i8], scales: &[f32]) -> State {
        let (w, s) = if let Some(e) = &self.embedding {
            (&e.weights[..], &e.scales[..])
        } else {
            (weights, scales)
        };
        std::array::from_fn(|t| {
            let start = 8 + t * 4;
            let token = u32::from_le_bytes(win[start..start + 4].try_into().unwrap()) as usize
                % self.c.vocab;
            w[token * self.c.d..(token + 1) * self.c.d]
                .iter()
                .map(|&a| f32::from(a) * s[token])
                .collect()
        })
    }
    pub(crate) fn stage(
        &self,
        side: usize,
        x: &mut State,
        mut trace: Hash,
        provider: Option<&mut Device>,
        stop: &AtomicBool,
    ) -> Result<Hash> {
        let angles = rotations(self.c.qwen);
        let mut run = Run { provider, stop };
        let half = self.c.layers / 2;
        for i in side * half..(side + 1) * half {
            self.blocks[i].apply(&self.c, x, &angles, &mut run)?;
            let mut h = Sha3_256::new();
            h.update(b"SORA/PAIQ/SFP4/layer\0");
            h.update(trace);
            h.update((i as u32).to_le_bytes());
            h.update(encode(x));
            trace = h.finalize().into();
        }
        Ok(trace)
    }
    pub(crate) fn final_vector(&self, x: &State) -> Result<Vec<i8>> {
        let v = self.norm.norm(&x[N - 1], self.c.eps);
        let s = scale(&v)?;
        Ok(v.iter().map(|&a| quant(a, s)).collect())
    }
}
pub(crate) fn encode(x: &State) -> Vec<u8> {
    x.iter().flatten().flat_map(|a| a.to_le_bytes()).collect()
}
pub(crate) fn bridge(bytes: &[u8], d: usize) -> compute::Result<State> {
    if bytes.len() != 4 * N * d {
        return Err(Error::Integrity);
    }
    let x: State = std::array::from_fn(|t| {
        bytes[t * d * 4..(t + 1) * d * 4]
            .as_chunks::<4>()
            .0
            .iter()
            .map(|v| f32::from_le_bytes(*v))
            .collect()
    });
    if x.iter().flatten().any(|a| !a.is_finite() || a.abs() > 1e8) {
        return Err(Error::Integrity);
    }
    Ok(x)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn math_and_bridge() {
        for qwen in [false, true] {
            let rope = if qwen { 1_000_000f64 } else { 100_000f64 };
            for (p, v) in rotations(qwen).iter().enumerate() {
                for (j, &pair) in v.iter().enumerate() {
                    let (s, c) = (p as f64 * rope.powf(-(j as f64) / 32.)).sin_cos();
                    assert_eq!(pair, (s as f32, c as f32));
                }
            }
        }
        for i in 0..800 {
            let x = -(i as f32) / 10.;
            assert!((exp_neg(x) - x.exp()).abs() <= x.exp() * 2e-7);
        }
        for f in [f32::NAN, f32::INFINITY, 1e10] {
            assert!(bridge(&f.to_le_bytes().repeat(4), 1).is_err());
        }
        assert!(bridge(&[0; 15], 1).is_err());
    }
}
