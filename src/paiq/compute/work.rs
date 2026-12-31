//! Reproducible, public FP32 inference for PAIQ proof of work.
//! A local model, private GGUF share, timing or device report is never a vote.
//! Peers reconstruct every output with an independent integer implementation.
use crate::Hash;
use sha3::{Digest, Sha3_512};
use std::sync::OnceLock;

const BYTES: &[u8; 900] = include_bytes!("../../../weights/pow-72-q6.le");
pub const SHADER: &str = include_str!("work.comp");
pub const WIDTH: usize = 64;
pub const SCENARIOS: usize = 8;
pub const ROWS: usize = 1 + SCENARIOS;
pub const RESULT: usize = ROWS * 8;
pub const BATCH: usize = 256;
pub const MAX_ROWS: usize = BATCH * ROWS;
pub type Input = [i16; 4];
pub type Output = [i32; 2];

/// Fixed column order: W1, b1, W2, b2. No runtime parsing or float conversion
/// of a file supplied by a miner. Inputs Q8, weights Q6, biases Q14 / Q12.
const fn weights() -> [i16; 450] {
    let mut out = [0; 450];
    let mut i = 0;
    while i < out.len() {
        out[i] = i16::from_le_bytes([BYTES[2 * i], BYTES[2 * i + 1]]);
        i += 1;
    }
    out
}
const W: [i16; 450] = weights();
pub fn fingerprint() -> Hash {
    static ID: OnceLock<Hash> = OnceLock::new();
    *ID.get_or_init(|| super::tx::hash(&[b"SORA/PAIQ/FP32/pow72/q6/v1\0", BYTES]))
}
pub fn parameters() -> &'static [f32; 450] {
    static PARAMS: OnceLock<[f32; 450]> = OnceLock::new();
    PARAMS.get_or_init(|| W.map(f32::from))
}

pub fn software_renderer(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    [
        "llvmpipe",
        "softpipe",
        "swrast",
        "software",
        "swiftshader",
        "basic render",
        "gdi generic",
        "lavapipe",
        "warp",
    ]
    .iter()
    .any(|s| name.contains(s))
}

/// Construct the accelerator on the mining thread. The driver and context
/// need not be Send. Only bounded, public FP32 feature vectors cross the API.
pub trait Accelerator {
    fn software(&self) -> bool {
        false
    }
    fn run(&mut self, inputs: &[[f32; 4]], outputs: &mut [[f32; 2]]) -> bool;
    /// Four exact FP32 matrix-vector products with the same row-major matrix.
    fn dense(&mut self, _x: &[[f32; 4]], _weights: &[f32], _out: &mut [[f32; 4]]) -> bool {
        false
    }
}
pub type Factory = fn() -> Option<Box<dyn Accelerator>>;

/// Same two dense layers on CPU and compute shader. Every possible partial
/// sum is exact: 4*768*127+32768 < 2^24, 64*255*127+32768 < 2^24.
fn cpu(input: [f32; 4]) -> [f32; 2] {
    let weights = parameters();
    let mut hidden = [0.0; WIDTH];
    hidden.copy_from_slice(&weights[256..320]);
    for (x, row) in input.into_iter().zip(weights[..256].as_chunks::<WIDTH>().0) {
        for (y, &w) in hidden.iter_mut().zip(row) {
            *y += x * w;
        }
    }
    // Exact power-of-two rescaling and saturating, nonnegative ReLU.
    let mut out = [weights[448], weights[449]];
    for (h, w) in hidden.into_iter().zip(weights[320..448].as_chunks::<2>().0) {
        let y = ((h + 128.) * (1.0 / 256.)).floor().clamp(0., 255.);
        out[0] += y * w[0];
        out[1] += y * w[1];
    }
    out
}

pub(crate) fn reference(x: Input) -> Output {
    let mut out = [i32::from(W[448]), i32::from(W[449])];
    for j in 0..WIDTH {
        let mut h = i32::from(W[256 + j]);
        for i in 0..4 {
            h += i32::from(x[i]) * i32::from(W[i * WIDTH + j]);
        }
        let y = ((h + 128) >> 8).clamp(0, 255);
        for k in 0..2 {
            out[k] += y * i32::from(W[320 + 2 * j + k]);
        }
    }
    out
}
/// One unperturbed estimate and eight stress scenarios derived from *all*
/// template fields and a unique nonce. No user prompt or local sample.
pub(crate) fn inputs(prefix: &Hash, nonce: u64, base: Input) -> [Input; ROWS] {
    let seed = Sha3_512::new()
        .chain_update(b"SORA/PAIQ/FP32/scenarios/v1\0")
        .chain_update(prefix)
        .chain_update(nonce.to_le_bytes())
        .finalize();
    let mut inputs = [base; ROWS];
    for (row, chunk) in inputs[1..].iter_mut().zip(seed.as_chunks::<8>().0) {
        for j in 0..4 {
            let v = u16::from_le_bytes([chunk[2 * j], chunk[2 * j + 1]]);
            let delta = (v & 1023) as i16 - 512;
            row[j] = (base[j] + delta).clamp(if j == 3 { -256 } else { -768 }, 768);
        }
    }
    inputs
}
pub(crate) fn encode(values: &[Output; ROWS]) -> [u8; RESULT] {
    let mut out = [0; RESULT];
    for (b, v) in out
        .as_chunks_mut::<4>()
        .0
        .iter_mut()
        .zip(values.iter().flatten())
    {
        b.copy_from_slice(&v.to_le_bytes());
    }
    out
}
pub(crate) fn expected(prefix: &Hash, nonce: u64, base: Input) -> [u8; RESULT] {
    encode(&inputs(prefix, nonce, base).map(reference))
}

/// The miner may batch independent nonces. A verifier needs only nine rows.
/// The first batch is checked in full, later batches have a moving sample
/// check, and *every* winning proof is always checked by the block validator.
#[derive(Default)]
pub(crate) struct Engine {
    gpu: Option<Box<dyn Accelerator>>,
    batch: usize,
    x: Vec<[f32; 4]>,
    y: Vec<[f32; 2]>,
    results: Vec<[u8; RESULT]>,
}
impl Engine {
    pub fn gpu(factory: Factory) -> Option<Self> {
        Some(Self {
            gpu: Some(factory()?),
            ..Self::default()
        })
    }
    pub fn check_device(&mut self) -> Option<bool> {
        let gpu = self.gpu.as_mut()?;
        self_test(gpu.as_mut()).then(|| gpu.software())
    }
    pub fn evaluate(&mut self, prefix: &Hash, nonce: u64, base: Input) -> Option<&[[u8; RESULT]]> {
        let count = if self.gpu.is_some() { BATCH } else { 32 };
        self.x.clear();
        for n in 0..count {
            self.x.extend(
                inputs(prefix, nonce.wrapping_add(n as u64), base).map(|r| r.map(f32::from)),
            );
        }
        self.y.resize(self.x.len(), [0.; 2]);
        if let Some(gpu) = self.gpu.as_mut() {
            self.y.fill([f32::NAN; 2]);
            if !gpu.run(&self.x, &mut self.y) {
                return None;
            }
        } else {
            for (row, x) in self.y.iter_mut().zip(&self.x) {
                *row = cpu(*x);
            }
        }
        self.results.clear();
        for (i, rows) in self.y.as_chunks::<ROWS>().0.iter().enumerate() {
            if !rows
                .iter()
                .flatten()
                .all(|v| v.abs() < 16_777_216. && v.fract() == 0.)
            {
                return None;
            }
            let result = encode(&rows.map(|row| row.map(|x| x as i32)));
            if self.gpu.is_some()
                && (self.batch == 0 || self.batch % count == i)
                && result != expected(prefix, nonce.wrapping_add(i as u64), base)
            {
                return None;
            }
            self.results.push(result);
        }
        self.batch = self.batch.wrapping_add(1);
        Some(&self.results)
    }
}

/// Validate a driver against extreme activations and a full deterministic batch.
pub fn self_test(gpu: &mut dyn Accelerator) -> bool {
    let mut x = Vec::new();
    for n in 0..BATCH {
        x.extend(inputs(&fingerprint(), n as u64, [0; 4]));
    }
    x[..4].copy_from_slice(&[
        [768; 4],
        [-768, -768, -768, -256],
        [0; 4],
        [768, -768, 1, -1],
    ]);
    let mut y = vec![[f32::NAN; 2]; x.len()];
    gpu.run(
        &x.iter().map(|r| r.map(f32::from)).collect::<Vec<_>>(),
        &mut y,
    ) && x
        .into_iter()
        .zip(y)
        .all(|(a, b)| reference(a).map(|v| v as f32) == b)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn frozen_open_weights_and_exact_fp32() {
        let m =
            crate::local_ai::Model::parse(include_bytes!("../../../weights/pow-72.json")).unwrap();
        let mut w = vec![];
        for (data, scale) in [
            (&m.hidden.weights, 64.),
            (&m.hidden.bias, 16384.),
            (&m.output.weights, 64.),
            (&m.output.bias, 4096.),
        ] {
            w.extend(data.iter().map(|v| (*v * scale).round() as i16));
        }
        assert_eq!(w, W);
        assert!(
            W[..256]
                .iter()
                .chain(&W[320..448])
                .all(|x| x.unsigned_abs() <= 127)
        );
        for n in 0..2048 {
            for row in inputs(&[71; 32], n, [256, -512, 730, 0]) {
                assert_eq!(cpu(row.map(f32::from)), reference(row).map(|v| v as f32))
            }
        }
    }
    struct Fault;
    impl Accelerator for Fault {
        fn run(&mut self, x: &[[f32; 4]], y: &mut [[f32; 2]]) -> bool {
            for (a, b) in x.iter().zip(y.iter_mut()) {
                *b = cpu(*a);
            }
            y[17][1] += 1.;
            true
        }
    }
    #[test]
    fn corrupt_accelerator_is_rejected() {
        assert!(!self_test(&mut Fault));
        assert!(
            Engine::gpu(|| Some(Box::new(Fault)))
                .unwrap()
                .evaluate(&[42; 32], 9, [0; 4])
                .is_none()
        );
    }
}
