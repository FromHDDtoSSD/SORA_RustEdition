//! Offline, deterministic training for weights/pow-*.json. No wallet, network,
//! BLAS, external ML library or RNG. See LOCAL-AI.md for the data split.
use rusqlite::{Connection, OpenFlags};
use serde_json::json;
use sorachan::local_ai::{Model, Work, features, seconds};
use std::{env, fs, path::Path};

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u32 {
        self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1);
        (self.0 >> 32) as u32
    }
}
#[derive(Clone, Copy)]
struct Case {
    x: [f32; 4],
    y: f32,
    seconds: f64,
    baseline: f64,
}

// One hidden ReLU layer with two linear log-quantile heads.
// The pinball loss uses no target labels from the holdout period.
fn train(n: usize, h: usize, data: &mut [Case]) -> Vec<u8> {
    let mut rng = Rng(2026 + n as u64);
    let mut p = vec![0f32; 7 * h + 2];
    for v in &mut p[..4 * h] {
        *v = rng.next() as f32 / u32::MAX as f32 - 0.5;
    }
    p[7 * h] = std::f32::consts::LN_2.ln();
    p[7 * h + 1] = std::f32::consts::LN_10.ln();
    let mut m = vec![0f32; p.len()];
    let mut v = m.clone();
    let mut grad = m.clone();
    for epoch in 0..8 {
        for i in (1..data.len()).rev() {
            data.swap(i, rng.next() as usize % (i + 1));
        }
        for batch in data.chunks(256) {
            grad.fill(0.);
            for case in batch {
                let mut a = [0f32; 64];
                let mut z = [p[7 * h], p[7 * h + 1]];
                for j in 0..h {
                    let mut sum = p[4 * h + j];
                    for k in 0..4 {
                        sum += case.x[k] * p[k * h + j];
                    }
                    a[j] = sum.max(0.);
                    for q in 0..2 {
                        z[q] += a[j] * p[5 * h + 2 * j + q];
                    }
                }
                let d = [0, 1].map(|q| f32::from(z[q] > case.y) - [0.5, 0.9][q]);
                for q in 0..2 {
                    grad[7 * h + q] += d[q];
                }
                for j in 0..h {
                    if a[j] == 0. {
                        continue;
                    }
                    let mut slope = 0.;
                    for (q, &delta) in d.iter().enumerate() {
                        let o = 5 * h + 2 * j + q;
                        grad[o] += delta * a[j];
                        slope += delta * p[o];
                    }
                    grad[4 * h + j] += slope;
                    for k in 0..4 {
                        grad[k * h + j] += slope * case.x[k];
                    }
                }
            }
            let lr = 0.003 / (1. + epoch as f32);
            for j in 0..p.len() {
                let g = grad[j] / batch.len() as f32;
                m[j] = 0.9 * m[j] + 0.1 * g;
                v[j] = 0.999 * v[j] + 0.001 * g * g;
                p[j] -= lr * m[j] / (v[j].sqrt() + 1e-7);
            }
        }
    }
    let mut bytes = serde_json::to_vec_pretty(&json!({
        "format":"sora-pow-1","license":"MIT","window":n,"width":h,
        "w1":&p[..4*h],"b1":&p[4*h..5*h],"w2":&p[5*h..7*h],"b2":&p[7*h..]
    }))
    .unwrap();
    bytes.push(b'\n');
    bytes
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let conn = Connection::open_with_flags(
        env::args_os().nth(1).ok_or("snapshot DB")?,
        OpenFlags::SQLITE_OPEN_READ_ONLY,
    )?;
    let out = env::args_os().nth(2).ok_or("output directory")?;
    let mut query = conn.prepare("SELECT height,time,bits FROM blocks WHERE kernel IS NULL AND height BETWEEN 800000 AND 1385118 ORDER BY height DESC")?;
    let rows = query.query_map([], |r| {
        Ok((
            r.get::<_, u32>(0)?,
            r.get::<_, u32>(1)?,
            r.get::<_, u32>(2)?,
        ))
    })?;
    let mut heights = Vec::new();
    let mut history = Vec::new();
    for item in rows {
        let (height, time, bits) = item?;
        heights.push(height);
        history.push(Work::new(time, bits).ok_or("invalid target")?);
    }
    if history.len() < 100_000 || heights[0] < 1_385_000 {
        return Err("snapshot too short".into());
    }
    for (n, h) in [(12, 16), (36, 32), (72, 64)] {
        let (mut fit, mut test) = (Vec::new(), Vec::new());
        for (i, b) in history.windows(n + 2).enumerate() {
            // At these heights the PoW target is determined by the two
            // previous PoW blocks. No future solve time enters the features.
            if let Some(f) = features(b[0].hashes, &b[1..], n, None) {
                let dt = b[0].time.saturating_sub(b[1].time).max(1) as f64;
                let sample = Case {
                    x: f.input,
                    y: (dt / f.baseline).ln() as f32,
                    seconds: dt,
                    baseline: f.baseline,
                };
                if heights[i] <= 1_300_000 {
                    fit.push(sample);
                } else {
                    test.push(sample);
                }
            }
        }
        let bytes = train(n, h, &mut fit);
        let model = Model::parse(&bytes).ok_or("bad weights")?;
        let mut coverage = [0usize; 2];
        let mut ae = [0.; 2];
        for case in &test {
            let q = seconds(case.baseline, model.predict(&case.x)).ok_or("failed")?;
            for i in 0..2 {
                coverage[i] += usize::from(case.seconds <= q[i]);
            }
            ae[0] += (q[0] - case.seconds).abs();
            ae[1] += (case.baseline * std::f64::consts::LN_2 - case.seconds).abs();
        }
        let len = test.len() as f64;
        println!(
            "window {n} train {} holdout {} p50 {:.3}% p90 {:.3}% median MAE {:.2}s stationary MAE {:.2}s",
            fit.len(),
            test.len(),
            100. * coverage[0] as f64 / len,
            100. * coverage[1] as f64 / len,
            ae[0] / len,
            ae[1] / len
        );
        fs::write(Path::new(&out).join(format!("pow-{n}.json")), bytes)?;
    }
    Ok(())
}
