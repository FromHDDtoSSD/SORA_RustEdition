//! Local estimates and chat are private. Public L2 work uses a fresh model
//! context and a separate protocol under paiq::compute::gguf.
pub mod chat;
use crate::bignum::pow_target;
use serde_json::Value;

pub const WINDOWS: [usize; 3] = [12, 36, 72];

#[derive(Debug, Copy, Clone)]
pub struct Work {
    pub time: u32,
    pub hashes: f64,
}

impl Work {
    pub fn new(time: u32, bits: u32) -> Option<Self> {
        // SORA accepts hash <= target. Use the entire target rather than
        // Bitcoin's rounded difficulty constant. Convert only the final ratio.
        let denominator = (pow_target(bits)? + 1u32)
            .to_bytes_be()
            .iter()
            .fold(0., |n, &b| n * 256. + f64::from(b));
        Some(Self {
            time,
            hashes: 2f64.powi(256) / denominator,
        })
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Features {
    pub rate: f64,
    pub baseline: f64,
    pub input: [f32; 4],
}

/// Newest first. N intervals need N+1 PoW blocks, excluding genesis.
/// A manual rate describes a stationary network, not the local CPU/GPU.
pub fn features(next: f64, blocks: &[Work], n: usize, manual: Option<f64>) -> Option<Features> {
    if !next.is_finite() || next <= 0. || !WINDOWS.contains(&n) {
        return None;
    }
    let mut x = [0.; 4];
    let rate = match manual {
        Some(h) if (1e-6..=1e18).contains(&h) => h,
        Some(_) => return None,
        None => {
            let b = blocks.get(..=n)?;
            let duration = |i: usize| f64::from(b[0].time) - f64::from(b[i].time);
            let total = duration(n);
            let sum = |i: usize| b[..i].iter().map(|p| p.hashes).sum::<f64>();
            let work = sum(n);
            if total <= 0. || b.iter().any(|p| !p.hashes.is_finite() || p.hashes <= 0.) {
                return None;
            }
            // Timestamp inversions affect the short trend, but do not inflate
            // total elapsed time. Only log inputs require a positive floor.
            for (j, k) in [n / 3, 1].into_iter().enumerate() {
                x[j + 1] = (duration(k).max(1.) / total * (work / sum(k)))
                    .ln()
                    .clamp(-3., 3.) as f32;
            }
            let square = b
                .windows(2)
                .map(|p| {
                    let dt = f64::from(p[0].time) - f64::from(p[1].time);
                    (dt / total).powi(2)
                })
                .sum::<f64>();
            x[3] = ((n as f64 * square - 1.).max(0.).sqrt() - 1.).clamp(-1., 3.) as f32;
            work / total
        }
    };
    let baseline = next / rate;
    if !(baseline.is_finite() && baseline > 0. && rate.is_finite() && rate > 0.) {
        return None;
    }
    x[0] = (baseline / 360.).ln().clamp(-3., 3.) as f32;
    Some(Features {
        rate,
        baseline,
        input: x,
    })
}

/// Output quantiles in seconds. Monotone rearrangement handles crossings.
pub fn seconds(baseline: f64, logits: [f32; 2]) -> Option<[f64; 2]> {
    let mut times = logits.map(|v| baseline * f64::from(v).exp());
    if !times.iter().all(|t| t.is_finite() && *t > 0.) {
        return None;
    }
    times.sort_by(f64::total_cmp);
    Some(times)
}

/// Row-major FP32 dense layer. Rows of weights are input channels, which
/// also permits the compiler to vectorize the inner loop over output channels.
#[derive(Debug)]
pub struct Dense {
    pub inputs: usize,
    pub weights: Vec<f32>,
    pub bias: Vec<f32>,
}

impl Dense {
    pub fn run(&self, x: &[f32], y: &mut [f32], relu: bool) {
        let width = self.bias.len();
        assert_eq!(self.weights.len(), self.inputs * width);
        assert_eq!(x.len(), self.inputs);
        y.copy_from_slice(&self.bias);
        for (&v, row) in x.iter().zip(self.weights.chunks_exact(width)) {
            for (out, &w) in y.iter_mut().zip(row) {
                *out += w * v;
            }
        }
        if relu {
            for out in y {
                *out = out.max(0.);
            }
        }
    }
}

pub struct Model {
    pub window: usize,
    pub hidden: Dense,
    pub output: Dense,
}

impl Model {
    /// A data-only format. No custom operators, external references or code.
    pub fn parse(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > 65536 {
            return None;
        }
        let v: Value = serde_json::from_slice(bytes).ok()?;
        if v["format"] != "sora-pow-1" {
            return None;
        }
        let window = usize::try_from(v["window"].as_u64()?).ok()?;
        let width = usize::try_from(v["width"].as_u64()?).ok()?;
        if !WINDOWS.contains(&window) || !(1..=256).contains(&width) {
            return None;
        }
        let read = |key: &str, size: usize| {
            let a = v[key].as_array()?;
            if a.len() != size {
                return None;
            }
            a.iter()
                .map(|e| {
                    let f = e.as_f64()?;
                    (f.abs() <= 16.).then_some(f as f32)
                })
                .collect::<Option<Vec<_>>>()
        };
        Some(Self {
            window,
            hidden: Dense {
                inputs: 4,
                weights: read("w1", 4 * width)?,
                bias: read("b1", width)?,
            },
            output: Dense {
                inputs: width,
                weights: read("w2", width * 2)?,
                bias: read("b2", 2)?,
            },
        })
    }
    pub fn predict(&self, input: &[f32; 4]) -> [f32; 2] {
        let mut scratch = [0f32; 256];
        let y = &mut scratch[..self.output.inputs];
        let mut z = [0.; 2];
        self.hidden.run(input, y, true);
        self.output.run(y, &mut z, false);
        z
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn known_target_and_rates() {
        let w = Work::new(0, 0x1e0fffff).unwrap();
        assert!((w.hashes - 1048577.).abs() < 0.001);
        assert!(Work::new(0, 0).is_none());
        let history: Vec<_> = (0..73)
            .map(|i| Work {
                time: 360 * (72 - i),
                ..w
            })
            .collect();
        for n in WINDOWS {
            let f = features(w.hashes, &history, n, None).unwrap();
            assert!((f.baseline - 360.).abs() < 1e-8);
            assert!(
                (features(w.hashes, &[], n, Some(f.rate * 2.))
                    .unwrap()
                    .baseline
                    - 180.)
                    .abs()
                    < 1e-8
            );
            assert!(features(w.hashes, &history[..n], n, None).is_none());
        }
        assert!(features(w.hashes, &[w; 73], 72, None).is_none());
        for h in [0., -1., f64::NAN, f64::INFINITY] {
            assert!(features(w.hashes, &[], 12, Some(h)).is_none());
        }
    }
    #[test]
    fn fp32_dense_bias_and_relu() {
        let layer = Dense {
            inputs: 2,
            weights: vec![3., -2., -1., 1.],
            bias: vec![2., -1.],
        };
        let mut y = [0.; 2];
        layer.run(&[3., 5.], &mut y, false);
        assert_eq!(y, [6., -2.]);
        layer.run(&[3., 5.], &mut y, true);
        assert_eq!(y, [6., 0.]);
    }
    #[test]
    fn only_bounded_numeric_weights() {
        let data = include_bytes!("../weights/pow-36.json");
        let mut v: Value = serde_json::from_slice(data).unwrap();
        for (name, val) in [
            ("width", serde_json::json!(257)),
            ("window", serde_json::json!(0)),
            ("format", Value::Null),
        ] {
            let mut f = v.clone();
            f[name] = val;
            assert!(Model::parse(f.to_string().as_bytes()).is_none());
        }
        v["w1"][0] = serde_json::json!(1e33);
        assert!(Model::parse(v.to_string().as_bytes()).is_none());
        v["w1"] = serde_json::json!([]);
        assert!(Model::parse(v.to_string().as_bytes()).is_none());
        assert!(Model::parse(&[0; 65537]).is_none());
        assert!(seconds(1., [f32::NAN, 1.]).is_none());
    }
}
