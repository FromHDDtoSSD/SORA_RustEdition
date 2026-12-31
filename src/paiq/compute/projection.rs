//! Split only the vocabulary projection. Fixed-point encoding permits
//! uniformly random additive shares; a floating-point mask would leak scale.
//! 31-bit prime, d <= 4096, |w| <= 127, |x| <= 1023. Thus |Wx| < p/2.
//! A worker uses FP32 on 8-bit limbs and accumulates chunks exactly.
use super::{Error::*, Result, check};
use crate::{Hash, local_ai::chat::Chat};
use sha3::{Digest, Sha3_256};
use std::sync::atomic::AtomicBool;
use zeroize::Zeroizing;

const P: i64 = 2_147_483_647;
fn field(x: i64) -> u32 {
    x.rem_euclid(P) as u32
}
fn center(x: u32) -> i64 {
    let x = i64::from(x);
    if x > P / 2 { x - P } else { x }
}
type Secret = Zeroizing<Vec<u32>>;
fn random(n: usize) -> Result<Secret> {
    let mut bytes = Zeroizing::new(vec![0; 4 * n]);
    getrandom::fill(&mut bytes).map_err(|_| Crypto)?;
    let mut out = Zeroizing::new(Vec::with_capacity(n));
    for word in bytes.as_chunks::<4>().0 {
        let mut x = u32::from_le_bytes(*word) & 0x7fff_ffff;
        while x == P as u32 {
            let mut buf = [0; 4];
            getrandom::fill(&mut buf).map_err(|_| Crypto)?;
            x = u32::from_le_bytes(buf) & 0x7fff_ffff;
        }
        out.push(x);
    }
    Ok(out)
}
fn read(bytes: &[u8]) -> Result<Secret> {
    let mut values = Zeroizing::new(Vec::with_capacity(bytes.len() / 4));
    for b in bytes.as_chunks::<4>().0 {
        let x = u32::from_le_bytes(*b);
        if x >= P as u32 {
            return Err(Integrity);
        }
        values.push(x)
    }
    Ok(values)
}
fn encode(values: &[u32]) -> Zeroizing<Vec<u8>> {
    Zeroizing::new(values.iter().flat_map(|x| x.to_le_bytes()).collect())
}
fn scale(v: &[f32], limit: f32) -> Result<f32> {
    if v.iter().any(|x| !x.is_finite()) {
        return Err(Model);
    }
    let peak = v.iter().map(|x| x.abs()).fold(0f32, f32::max);
    Ok(if peak == 0. {
        1.
    } else {
        (peak / limit).max(f32::MIN_POSITIVE)
    })
}

/// Only public model weights are held by a provider.
#[derive(Clone)]
pub struct Projection {
    pub(crate) fingerprint: Hash,
    pub(super) cols: usize,
    pub(super) rows: usize,
    pub(super) weights: std::sync::Arc<[i8]>,
    pub(super) gpu: Option<super::work::Factory>,
    pub(super) transformer: Option<std::sync::Arc<super::transformer::Decoder>>,
    pub(super) public: Option<std::sync::Arc<super::gguf::Tree>>,
    pub(super) scales: std::sync::Arc<[f32]>,
}
impl Projection {
    pub fn from_chat(model: &Chat, stop: &AtomicBool) -> Result<Self> {
        let (data, cols) = model.public_head();
        Self::new(data, cols, stop)
    }
    pub(crate) fn new(data: &[f32], cols: usize, stop: &AtomicBool) -> Result<Self> {
        if !(1..=4096).contains(&cols)
            || !data.len().is_multiple_of(cols)
            || data.is_empty()
            || data.len() > 512 * 1024 * 1024
            || data.len() / cols > 320000
        {
            return Err(Model);
        }
        let rows = data.len() / cols;
        let mut weights = Vec::new();
        weights.try_reserve_exact(data.len()).map_err(|_| Model)?;
        let mut scales = Vec::with_capacity(rows);
        let mut hash = Sha3_256::new()
            .chain_update(b"SORA/PAIQ/fp32/head/v1\0")
            .chain_update((cols as u32).to_le_bytes())
            .chain_update((rows as u32).to_le_bytes());
        let mut buf = Vec::with_capacity(cols);
        for row in data.chunks_exact(cols) {
            check(stop)?;
            let s = scale(row, 127.)?;
            scales.push(s);
            buf.clear();
            for w in row {
                let q = (w / s).round().clamp(-127., 127.) as i8;
                weights.push(q);
                buf.push(q as u8);
            }
            hash.update(s.to_le_bytes());
            hash.update(&buf);
        }
        Ok(Self {
            fingerprint: hash.finalize().into(),
            cols,
            rows,
            weights: weights.into(),
            gpu: None,
            transformer: None,
            public: None,
            scales: scales.into(),
        })
    }
    #[cfg(test)]
    pub(super) fn evaluate(&self, bytes: &[u8], stop: &AtomicBool) -> Result<Zeroizing<Vec<u8>>> {
        self.evaluate_with(bytes, stop, &mut None)
    }
    pub(super) fn evaluate_with(
        &self,
        bytes: &[u8],
        stop: &AtomicBool,
        driver: &mut super::gguf::Device,
    ) -> Result<Zeroizing<Vec<u8>>> {
        if bytes.len() != self.cols * 4 {
            return Err(Integrity);
        }
        let input = read(bytes)?;
        let mut limbs = Zeroizing::new(vec![[0f32; 4]; self.cols]);
        for (dst, v) in limbs.iter_mut().zip(input.iter()) {
            *dst = v.to_le_bytes().map(f32::from);
        }
        let mut out = Zeroizing::new(Vec::with_capacity(self.rows * 4));
        if driver.is_some() {
            // Preserve the private field arithmetic. No complete share is
            // converted to f32; four byte limbs are multiplied independently.
            for rows in self.weights.chunks(2048 * self.cols) {
                let mut total = Zeroizing::new(vec![0i64; rows.len() / self.cols]);
                for (i, x) in limbs.chunks(256).enumerate() {
                    let mut w = Vec::with_capacity(total.len() * x.len());
                    for r in rows.chunks_exact(self.cols) {
                        w.extend_from_slice(&r[i * 256..i * 256 + x.len()]);
                    }
                    let y = Zeroizing::new(super::gguf::multiply(driver, &w, x, stop)?);
                    for (sum, v) in total.iter_mut().zip(y.iter()) {
                        for (j, &a) in v.iter().enumerate() {
                            *sum += (a as i64) << (j * 8)
                        }
                    }
                }
                for &v in total.iter() {
                    out.extend(field(v).to_le_bytes())
                }
            }
            return Ok(out);
        }
        for (idx, row) in self.weights.chunks_exact(self.cols).enumerate() {
            if idx % 128 == 0 {
                check(stop)?
            }
            let mut sum = 0i64;
            for (w, x) in row.chunks(256).zip(limbs.chunks(256)) {
                // 256*255*127 < 2^24 so the partial sums are exact in FP32.
                let mut lanes = [0f32; 4];
                for (&a, b) in w.iter().zip(x) {
                    for j in 0..4 {
                        lanes[j] += f32::from(a) * b[j];
                    }
                }
                for (j, s) in lanes.iter().enumerate() {
                    sum += (*s as i64) << (j * 8);
                }
            }
            out.extend(field(sum).to_le_bytes());
        }
        Ok(out)
    }
    pub(super) fn split(&self, input: &[f32]) -> Result<Shares> {
        if input.len() != self.cols {
            return Err(Model);
        }
        let s = scale(input, 1023.)?;
        let a = random(input.len())?;
        let mut x = Zeroizing::new(vec![0u32; input.len()]);
        let mut b = Zeroizing::new(vec![0u32; input.len()]);
        for (i, &v) in input.iter().enumerate() {
            x[i] = field((v / s).round().clamp(-1023., 1023.) as i64);
            b[i] = field(i64::from(x[i]) - i64::from(a[i]));
        }
        Ok(Shares {
            a: encode(&a),
            b: encode(&b),
            x,
            scale: s,
        })
    }
    pub(super) fn join(
        &self,
        shares: Shares,
        a: &[u8],
        b: &[u8],
        checks: &Checks,
        out: &mut [f32],
    ) -> Result<()> {
        if out.len() != self.rows || a.len() != self.rows * 4 || a.len() != b.len() {
            return Err(Integrity);
        }
        let mut y = read(a)?;
        for (v, &t) in y.iter_mut().zip(read(b)?.iter()) {
            *v = field(i64::from(*v) + i64::from(t));
        }
        for (r, rtw) in checks {
            if inner(r, &y) != inner(rtw, &shares.x) {
                return Err(Integrity);
            }
        }
        for ((v, &n), &s) in out.iter_mut().zip(y.iter()).zip(self.scales.iter()) {
            let signed = center(n);
            if signed.abs() > self.cols as i64 * 127 * 1023 {
                return Err(Integrity);
            }
            *v = signed as f32 * s * shares.scale;
            if !v.is_finite() {
                return Err(Integrity);
            }
        }
        Ok(())
    }
    /// Two private random projections. The first failed equality permanently
    /// closes the session. Nothing derived from these challenges goes on wire.
    pub(super) fn checks(&self, stop: &AtomicBool) -> Result<Checks> {
        let (a, b) = (random(self.rows)?, random(self.rows)?);
        let mut x = Zeroizing::new(vec![0i64; self.cols]);
        let mut y = Zeroizing::new(vec![0i64; self.cols]);
        for (i, row) in self.weights.chunks_exact(self.cols).enumerate() {
            check(stop)?;
            for ((u, v), &w) in x.iter_mut().zip(y.iter_mut()).zip(row) {
                *u += i64::from(w) * i64::from(a[i]);
                *v += i64::from(w) * i64::from(b[i]);
            }
        }
        let reduce = |s: &[i64]| Zeroizing::new(s.iter().copied().map(field).collect());
        Ok([(a, reduce(&x)), (b, reduce(&y))])
    }
}
fn inner(a: &[u32], b: &[u32]) -> u32 {
    (a.iter()
        .zip(b)
        .map(|(&x, &y)| u128::from(x) * u128::from(y))
        .sum::<u128>()
        % P as u128) as u32
}
pub(super) type Checks = [(Secret, Secret); 2];
pub(super) struct Shares {
    pub a: Zeroizing<Vec<u8>>,
    pub b: Zeroizing<Vec<u8>>,
    x: Secret,
    scale: f32,
}

#[test]
fn split_fp32_and_faults() {
    let stop = AtomicBool::new(false);
    for cols in [1, 576, 896, 4096] {
        let input = (0..cols)
            .map(|i| ((i % 2047) as f32 - 1023.) / 512.)
            .collect::<Vec<_>>();
        let weights = (0..7 * cols)
            .map(|i| ((i % 255) as f32 - 127.) / 64.)
            .collect::<Vec<_>>();
        let h = Projection::new(&weights, cols, &stop).unwrap();
        let shares = h.split(&input).unwrap();
        assert_ne!(shares.a, h.split(&input).unwrap().a);
        let a = h.evaluate(&shares.a, &stop).unwrap();
        let b = h.evaluate(&shares.b, &stop).unwrap();
        let checks = h.checks(&stop).unwrap();
        let mut out = vec![0.; 7];
        h.join(shares, &a, &b, &checks, &mut out).unwrap();
        for (j, row) in h.weights.chunks_exact(cols).enumerate() {
            let dot = row
                .iter()
                .zip(&input)
                .map(|(&w, &x)| i64::from(w) * (x * 512.) as i64)
                .sum::<i64>();
            assert_eq!(out[j], dot as f32 * h.scales[j] / 512.);
        }
        let mut corrupt = a.to_vec();
        corrupt[0] ^= 1;
        assert!(
            h.join(h.split(&input).unwrap(), &corrupt, &b, &checks, &mut out)
                .is_err()
        );
        assert!(h.evaluate(&vec![255; cols * 4], &stop).is_err());
    }
}

#[test]
fn private_share_accelerator_tiles_match_cpu() {
    use super::{gguf, work};
    struct ExactDevice;
    impl work::Accelerator for ExactDevice {
        fn run(&mut self, _: &[[f32; 4]], _: &mut [[f32; 2]]) -> bool {
            unreachable!()
        }
        fn dense(&mut self, x: &[[f32; 4]], w: &[f32], y: &mut [[f32; 4]]) -> bool {
            assert_eq!(w.len(), x.len() * y.len());
            assert!(x.len() <= 256 && y.len() <= 2048);
            for (out, row) in y.iter_mut().zip(w.chunks_exact(x.len())) {
                for lane in 0..4 {
                    out[lane] = row
                        .iter()
                        .zip(x)
                        .map(|(&a, v)| a as i32 * v[lane] as i32)
                        .sum::<i32>() as f32;
                }
            }
            true
        }
    }
    let mut device: gguf::Device = Some(Box::new(ExactDevice));
    let stop = AtomicBool::new(false);
    for cols in [576, 896] {
        let weights = (0..2055 * cols)
            .map(|i| ((13 * i) % 255) as f32 - 127.)
            .collect::<Vec<_>>();
        let h = Projection::new(&weights, cols, &stop).unwrap();
        let shares = h.split(&vec![-1.; cols]).unwrap();
        let cpu = h.evaluate(&shares.a, &stop).unwrap();
        let gpu = h.evaluate_with(&shares.a, &stop, &mut device).unwrap();
        assert_eq!(cpu, gpu);
    }
}
