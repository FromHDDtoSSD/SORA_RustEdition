//! Public PoW snapshot and benchmarks. The separate chat thread receives only
//! a selected GGUF file and typed text. Neither tool relays anything to peers.
use serde_json::Value;
use sorachan::local_ai::{Dense, Features, Model, Work, features, seconds};
use std::{
    fs,
    hint::black_box,
    io::{self, Read, Write},
    path::Path,
    time::Instant,
};

#[cfg(windows)]
pub(super) mod gpu;
pub(super) const WEIGHTS: [&[u8]; 3] = [
    include_bytes!("../../../weights/pow-12.json"),
    include_bytes!("../../../weights/pow-36.json"),
    include_bytes!("../../../weights/pow-72.json"),
];
pub(super) struct Snapshot {
    pub height: u32,
    pub hash: String,
    pub ready: bool,
    pub bits: u32,
    next: f64,
    blocks: Vec<Work>,
}
impl Snapshot {
    pub fn parse(v: &Value) -> Option<Self> {
        let list = v["history"].as_array()?;
        if list.len() > 73 {
            return None;
        }
        let mut blocks = Vec::new();
        let num = |v: &Value| u32::try_from(v.as_u64()?).ok();
        for t in list {
            blocks.push(Work::new(num(&t[0])?, num(&t[1])?)?);
        }
        let bits = num(&v["next"])?;
        let hash = v["hash"].as_str()?;
        sorachan::parse_hash(hash).ok()?;
        Some(Self {
            height: num(&v["height"])?,
            hash: hash.to_owned(),
            ready: v["ready"].as_bool()?,
            bits,
            next: Work::new(0, bits)?.hashes,
            blocks,
        })
    }
    pub fn estimate(&self, model: &Model, input: &str) -> Option<Features> {
        let manual = if input.trim().is_empty() {
            None
        } else {
            Some(input.trim().replace(',', ".").parse::<f64>().ok()? * 1e6)
        };
        features(self.next, &self.blocks, model.window, manual)
    }
}

pub(super) struct Settings {
    pub choice: usize,
    pub gpu: bool,
    pub custom: Vec<u8>,
}
impl Settings {
    pub fn load(home: &Path) -> Self {
        let mut prefs = Self {
            choice: 1,
            gpu: false,
            custom: vec![],
        };
        if let Ok(data) = read_file(&home.join("local-ai-v1"), 65538)
            && let [pick, device, rest @ ..] = data.as_slice()
            && *device <= 1
            && ((*pick < 3 && rest.is_empty()) || (*pick == 3 && Model::parse(rest).is_some()))
        {
            prefs = Self {
                choice: *pick as usize,
                gpu: *device == 1,
                custom: rest.to_vec(),
            };
        }
        prefs
    }
    pub fn model(&self) -> Option<Model> {
        Model::parse(WEIGHTS.get(self.choice).copied().unwrap_or(&self.custom))
    }
    pub fn load_weights(&mut self, path: &Path) -> Option<()> {
        let bytes = read_file(path, 65536).ok()?;
        Model::parse(&bytes)?;
        self.choice = 3;
        self.custom = bytes;
        Some(())
    }
    pub fn save(&self, home: &Path) -> io::Result<()> {
        let tmp = home.join(format!(".ai-{}", std::process::id()));
        let mut file = fs::File::create_new(&tmp)?;
        let written = (|| {
            file.write_all(&[self.choice as u8, self.gpu as u8])?;
            if self.choice == 3 {
                file.write_all(&self.custom)?;
            }
            file.sync_all()?;
            drop(file);
            fs::rename(&tmp, home.join("local-ai-v1"))
        })();
        if written.is_err() {
            let _ = fs::remove_file(tmp);
        }
        written
    }
}
fn read_file(path: &Path, limit: u64) -> io::Result<Vec<u8>> {
    let file = fs::File::open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.len() > limit {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut data = Vec::new();
    file.take(limit + 1).read_to_end(&mut data)?;
    if data.len() as u64 > limit {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(data)
}

const SIDE: usize = 256;
pub(super) fn threads() -> usize {
    std::thread::available_parallelism()
        .map_or(1, usize::from)
        .min(8)
}

struct Matrix {
    layer: Dense,
    x: Vec<f32>,
}
impl Matrix {
    fn new() -> Self {
        // Dyadic fractions make the reference exact for FP32 at this shape.
        let fill = |k: usize| {
            (0..SIDE * SIDE)
                .map(|i| (((i * k + i / SIDE) % 29) as f32 - 14.) / 16.)
                .collect()
        };
        Self {
            layer: Dense {
                inputs: SIDE,
                bias: vec![0.; SIDE],
                weights: fill(3),
            },
            x: fill(7),
        }
    }
    fn cpu(&self, out: &mut [f32], count: usize) -> Result<(), &'static str> {
        let chunk = SIDE.div_ceil(count) * SIDE;
        std::thread::scope(|s| {
            for (x, y) in self.x.chunks(chunk).zip(out.chunks_mut(chunk)) {
                let layer = &self.layer;
                std::thread::Builder::new()
                    .spawn_scoped(s, move || {
                        for (a, b) in x
                            .as_chunks::<SIDE>()
                            .0
                            .iter()
                            .zip(y.as_chunks_mut::<SIDE>().0)
                        {
                            layer.run(a, b, false);
                        }
                    })
                    .map_err(|_| "threads")?;
            }
            Ok(())
        })
    }
}

#[derive(Clone, Copy)]
pub(super) struct Score {
    pub gflops: f64,
    pub per_sec: f64,
}

// Warm up first. Include worker dispatch, synchronization and GPU transfers
// in the elapsed time. Limit both wall time and the number of small calls.
fn throughput(
    mut run: impl FnMut() -> Result<(), &'static str>,
    ms: u128,
    burst: u32,
) -> Result<f64, &'static str> {
    run()?;
    let start = Instant::now();
    let mut count = 0;
    loop {
        for _ in 0..burst {
            run()?;
            count += 1;
        }
        if start.elapsed().as_millis() >= ms || count >= 2_000_000 {
            break;
        }
    }
    let wall = start.elapsed().as_secs_f64();
    if wall <= 0. {
        return Err("timer");
    }
    Ok(f64::from(count) / wall)
}
fn check(a: [f32; 2], b: [f32; 2]) -> Result<(), &'static str> {
    if (0..2).all(|i| a[i].is_finite() && (a[i] - b[i]).abs() <= 0.0001 * (1. + b[i].abs())) {
        Ok(())
    } else {
        Err("FP32")
    }
}
fn score(
    matrix: &Matrix,
    reference: &[f32],
    mut run: impl FnMut(&Matrix, &mut [f32]) -> Result<(), &'static str>,
    predict: impl FnMut() -> Result<(), &'static str>,
    burst: u32,
) -> Result<Score, &'static str> {
    let mut result = vec![0.; SIDE * SIDE];
    let rate = throughput(|| run(black_box(matrix), black_box(&mut result)), 180, 1)?;
    if result != reference {
        return Err("FP32");
    }
    // 256 cubed multiply-accumulates, two FLOPs each, starting from bias.
    let gflops = rate * (2 * SIDE.pow(3)) as f64 / 1e9;
    let per_sec = throughput(predict, 80, burst)?;
    Ok(Score { gflops, per_sec })
}

pub(super) struct Output {
    pub times: Option<[f64; 2]>,
    pub used_gpu: bool,
    pub cpu: Option<Score>,
    pub gpu: Option<Score>,
    pub vram: Option<(u64, Option<u64>)>,
    pub name: String,
    pub problem: Option<&'static str>,
}

pub(super) fn calculate(
    model: Model,
    f: Option<Features>,
    prefer_gpu: bool,
    bench: bool,
) -> Result<Output, &'static str> {
    // No fake block estimate on an empty chain. Hardware tests can run with
    // a fixed public input even before the first block has been received.
    let x = f.map_or([0.3, -0.5, 0.1, 0.75], |v| v.input);
    let cpu = model.predict(&x);
    let mut out = Output {
        times: None,
        used_gpu: false,
        cpu: None,
        gpu: None,
        vram: None,
        name: String::new(),
        problem: None,
    };
    let count = threads();
    let mut reference = Vec::new();
    let test = if bench {
        reference.resize(SIDE * SIDE, 0.);
        let matrix = Matrix::new();
        matrix.cpu(&mut reference, 1)?;
        out.cpu = Some(score(
            &matrix,
            &reference,
            |m, y| m.cpu(y, count),
            || check(black_box(model.predict(black_box(&x))), cpu),
            128,
        )?);
        Some(matrix)
    } else {
        None
    };
    #[cfg_attr(not(windows), allow(unused_mut))]
    let mut logits = cpu;
    if prefer_gpu || bench {
        #[cfg(windows)]
        {
            let mut try_gpu = || -> Result<(), &'static str> {
                let mut driver = gpu::Gpu::open()?;
                out.name = driver.name.clone();
                let result = driver.infer(&model, &x)?;
                check(result, cpu)?;
                // Still verify the compute path under Wine/Mesa. Do not
                // report software rasterization as GPU capability or speed.
                if driver.software() {
                    if let Some(m) = &test {
                        let mut y = vec![0.; SIDE * SIDE];
                        driver.matrix(&m.layer, &m.x, &mut y)?;
                        if y != reference {
                            return Err("FP32");
                        }
                    }
                    return Err("software");
                }
                out.vram = driver.vram();
                if let Some(m) = &test {
                    let engine = std::cell::RefCell::new(&mut driver);
                    out.gpu = Some(score(
                        m,
                        &reference,
                        |a, y| engine.borrow_mut().matrix(&a.layer, &a.x, y),
                        || check(engine.borrow_mut().infer(&model, &x)?, cpu),
                        1,
                    )?);
                }
                if prefer_gpu {
                    logits = result;
                    out.used_gpu = true;
                }
                Ok(())
            };
            out.problem = try_gpu().err();
        }
        #[cfg(not(windows))]
        {
            let _ = test;
            out.problem = Some("WGL");
        }
    }
    if let Some(f) = f {
        out.times = Some(
            seconds(f.baseline, logits)
                .filter(|t| t[1] / f.baseline <= 100. && t[0] / f.baseline >= 0.001)
                .ok_or("output")?,
        );
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    fn fixture() -> Snapshot {
        let pairs: Vec<_> = (0..73).map(|i| [100000 - 360 * i, 0x1e0fffffu32]).collect();
        Snapshot::parse(&json!({"height":109,"ready":true,"hash":"ab".repeat(32),"history":pairs,"next":0x1e0fffffu32})).unwrap()
    }
    #[test]
    fn embedded_models_and_manual_rate() {
        let s = fixture();
        assert!(s.ready);
        assert_eq!(s.height, 109);
        for (i, bytes) in WEIGHTS.iter().enumerate() {
            let model = Model::parse(bytes).unwrap();
            assert_eq!(model.window, [12, 36, 72][i]);
            assert_eq!(model.output.inputs, 16 << i);
            let f = s.estimate(&model, "").unwrap();
            let fast = s.estimate(&model, "0,02").unwrap();
            let slow = s.estimate(&model, "0.01").unwrap();
            assert_eq!(fast.rate, 20000.);
            assert_eq!(fast.baseline * 2., slow.baseline);
            let t = |a: Features| seconds(a.baseline, model.predict(&a.input)).unwrap();
            assert!(t(f)[1] > t(f)[0]);
            assert!(t(slow)[0] > t(fast)[0]);
            assert!(t(slow)[1] > t(fast)[1]);
            for bad in ["0", "Infinity", "-123", "1.2,3", "1e500", "NaN", "1 MH/s"] {
                assert!(s.estimate(&model, bad).is_none());
            }
        }
    }
    #[test]
    fn short_history_and_corrupt_snapshot() {
        let mut data = fixture();
        data.blocks.truncate(12);
        let model = Model::parse(WEIGHTS[0]).unwrap();
        assert!(data.estimate(&model, "").is_none());
        assert!(data.estimate(&model, "0.025").is_some());
        assert!(
            Snapshot::parse(
                &json!({"height":0,"hash":"00".repeat(32),"ready":false,"next":0,"history":[]})
            )
            .is_none()
        );
        assert!(Snapshot::parse(&json!({"height":0,"hash":"00".repeat(32),"ready":false,"next":0x1e0fffffu32,"history":vec![[1,2];74]})).is_none());
    }
    #[test]
    fn local_settings_import_and_reload() -> io::Result<()> {
        let dir = std::env::temp_dir().join(format!("sora-ai-{}", std::process::id()));
        fs::create_dir(&dir)?;
        let mut settings = Settings::load(&dir);
        assert_eq!(settings.choice, 1);
        let input = dir.join("local.json");
        fs::write(&input, WEIGHTS[2])?;
        settings.load_weights(&input).unwrap();
        settings.gpu = true;
        settings.save(&dir)?;
        fs::write(&input, [b'X'; 65537])?;
        assert!(settings.load_weights(&input).is_none());
        let saved = Settings::load(&dir);
        assert!(saved.gpu && saved.choice == 3);
        assert_eq!(saved.model().unwrap().window, 72);
        let broken = dir.join("local-ai-v1");
        fs::write(&broken, [8, 1])?;
        assert_eq!(Settings::load(&dir).choice, 1);
        fs::remove_file(input)?;
        fs::remove_file(broken)?;
        fs::remove_dir(dir)
    }
    #[test]
    fn fp32_reference_and_speed() {
        let m = Model::parse(WEIGHTS[1]).unwrap();
        let f = fixture().estimate(&m, "").unwrap();
        let out = calculate(m, Some(f), false, true).unwrap();
        let stats = out.cpu.unwrap();
        assert!(stats.gflops > 0. && stats.per_sec > 0.);
        assert!(!out.used_gpu);
        assert!(out.times.unwrap()[1] > 0.);
        assert!(check([f32::NAN, 0.], [0.; 2]).is_err());
        assert!(check([1., 1.], [0., 1.]).is_err());
        eprintln!(
            "CPU {} threads {:.2} GFLOP/s {:.1} predictions/s",
            threads(),
            stats.gflops,
            stats.per_sec
        );
    }
}
