//! Bounded GGUF v3 parser. Check the complete directory (including optional
//! tensors) and the working-set budget before allocating weight storage.
use super::{Error::*, *};
use std::{
    collections::HashMap,
    fs::File,
    io::{BufReader, Read, Seek, SeekFrom},
    path::Path,
};

struct Reader<R>(R);
impl<R: Read> Reader<R> {
    fn read<const N: usize>(&mut self) -> Result<[u8; N]> {
        let mut b = [0; N];
        self.0.read_exact(&mut b).map_err(|_| Invalid)?;
        Ok(b)
    }
    fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_le_bytes(self.read()?))
    }
    fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_le_bytes(self.read()?))
    }
    fn count(&mut self, max: usize) -> Result<usize> {
        let n = self.u64()?;
        if n > max as u64 {
            return Err(Invalid);
        }
        Ok(n as usize)
    }
    fn string(&mut self, max: usize) -> Result<String> {
        let mut b = vec![0; self.count(max)?];
        self.0.read_exact(&mut b).map_err(|_| Invalid)?;
        String::from_utf8(b).map_err(|_| Invalid)
    }
    fn field(&mut self, kind: u32, key: &str) -> Result<Value> {
        Ok(match kind {
            0 | 1 | 7 => {
                self.read::<1>()?;
                Value::Other
            }
            2 | 3 => {
                self.read::<2>()?;
                Value::Other
            }
            4 => Value::Num(self.u32()? as usize),
            5 => {
                self.read::<4>()?;
                Value::Other
            }
            6 => Value::Real(f32::from_le_bytes(self.read()?)),
            8 => Value::Text(self.string(1024 * 1024)?),
            9 => {
                let t = self.u32()?;
                let n = self.count(320000)?;
                match (key, t) {
                    ("tokenizer.ggml.tokens" | "tokenizer.ggml.merges", 8) => {
                        Value::Strings((0..n).map(|_| self.string(4096)).collect::<Result<_>>()?)
                    }
                    ("tokenizer.ggml.token_type", 5) => Value::Types(
                        (0..n)
                            .map(|_| self.u32().map(|x| x as i32))
                            .collect::<Result<_>>()?,
                    ),
                    (_, 9) => return Err(Unsupported),
                    _ => {
                        for _ in 0..n {
                            self.field(t, "")?;
                        }
                        Value::Other
                    }
                }
            }
            10..=12 => {
                self.read::<8>()?;
                Value::Other
            }
            _ => return Err(Invalid),
        })
    }
}

enum Value {
    Num(usize),
    Real(f32),
    Text(String),
    Strings(Vec<String>),
    Types(Vec<i32>),
    Other,
}
struct Span {
    shape: Vec<usize>,
    kind: u32,
    offset: u64,
    size: usize,
    len: usize,
}
pub(super) trait Source: Read + Seek {}
impl<T: Read + Seek> Source for T {}
pub(super) struct Weights<'a> {
    file: BufReader<Box<dyn Source>>,
    dir: HashMap<String, Span>,
    base: u64,
    stop: &'a AtomicBool,
    next: usize,
}
impl Weights<'_> {
    pub fn contains(&self, key: &str) -> bool {
        self.dir.contains_key(key)
    }
    pub fn finish(self) -> Result<()> {
        if self.dir.is_empty() {
            Ok(())
        } else {
            Err(Unsupported)
        }
    }
    pub fn tensor(&mut self, key: &str, shape: &[usize]) -> Result<Tensor> {
        let span = self.dir.remove(key).ok_or(Invalid)?;
        if span.shape != shape {
            return Err(Invalid);
        }
        check(self.stop)?;
        self.file
            .seek(SeekFrom::Start(self.base + span.offset))
            .map_err(|_| Io)?;
        let mut data = Vec::new();
        data.try_reserve_exact(span.len).map_err(|_| Memory)?;
        let (w, b) = quant::block(span.kind).ok_or(Unsupported)?;
        let mut bytes = vec![0; (1048576 / b * b).min(span.size)];
        let mut left = span.size;
        while left != 0 {
            check(self.stop)?;
            let size = left.min(bytes.len());
            self.file.read_exact(&mut bytes[..size]).map_err(|_| Io)?;
            let start = data.len();
            data.resize(start + size / b * w, 0.);
            quant::decode(span.kind, &bytes[..size], &mut data[start..]);
            if data[start..].iter().any(|x| !x.is_finite()) {
                return Err(Invalid);
            }
            left -= size;
        }
        self.next += 1;
        Ok(Tensor {
            id: self.next,
            data,
            cols: shape[0],
        })
    }
}

pub(super) fn read<'a>(
    path: &Path,
    budget: u64,
    stop: &'a AtomicBool,
) -> Result<(Weights<'a>, Config, Bpe)> {
    check(stop)?;
    let input = File::open(path).map_err(|_| Io)?;
    let meta = input.metadata().map_err(|_| Io)?;
    let len = meta.len();
    if !meta.is_file() || len > 64 * GIB {
        return Err(Invalid);
    }
    parse(Box::new(input), len, budget, stop)
}

pub(super) fn parse(
    input: Box<dyn Source>,
    len: u64,
    budget: u64,
    stop: &AtomicBool,
) -> Result<(Weights<'_>, Config, Bpe)> {
    if budget < 256 * MIB {
        return Err(Memory);
    }
    const HEADER: u64 = 48 * MIB;
    let mut r = Reader(BufReader::new(input).take(HEADER));
    if &r.read::<4>()? != b"GGUF" || r.u32()? != 3 {
        return Err(Unsupported);
    }
    let nt = r.count(4096)?;
    let nk = r.count(4096)?;
    let mut fields = HashMap::new();
    for _ in 0..nk {
        check(stop)?;
        let key = r.string(1024)?;
        let kind = r.u32()?;
        let value = r.field(kind, &key)?;
        if fields.insert(key, value).is_some() {
            return Err(Invalid);
        }
    }
    let num = |key: &str, default: Option<usize>| match fields.get(key) {
        Some(Value::Num(n)) => Ok(*n),
        None => default.ok_or(Invalid),
        _ => Err(Invalid),
    };
    let text = |key: &str| match fields.get(key) {
        Some(Value::Text(t)) => Ok(t.as_str()),
        _ => Err(Unsupported),
    };
    let arch = text("general.architecture")?;
    let qwen = match (arch, text("tokenizer.ggml.pre")?) {
        ("llama", "smollm" | "gpt-2") => false,
        ("qwen2", "qwen2") => true,
        _ => return Err(Unsupported),
    };
    if text("tokenizer.ggml.model")? != "gpt2"
        || fields.contains_key(&format!("{arch}.rope.scaling.type"))
    {
        return Err(Unsupported);
    }
    let positive = |k: &str, max: usize| {
        let n = num(&format!("{arch}.{k}"), None)?;
        if (1..=max).contains(&n) {
            Ok(n)
        } else {
            Err(Invalid)
        }
    };
    let real = |k: &str, default: f32| read_float(fields.get(&format!("{arch}.{k}")), default);
    let layers = positive("block_count", 128)?;
    let d = positive("embedding_length", 16384)?;
    let ff = positive("feed_forward_length", 65536)?;
    let heads = positive("attention.head_count", 256)?;
    let kv = num(&format!("{arch}.attention.head_count_kv"), Some(heads))?;
    let rope = real("rope.freq_base", 10000.)?;
    let eps = real("attention.layer_norm_rms_epsilon", 1e-5)?;
    let ctx = positive("context_length", 16_777_216)?.min(2048);
    let head = d / heads;
    if ctx < 64
        || head == 0
        || head > 512
        || head % 2 != 0
        || head * heads != d
        || kv == 0
        || kv > heads
        || heads % kv != 0
        || num(&format!("{arch}.rope.dimension_count"), Some(head))? != head
        || !(1.0..=1e10).contains(&rope)
        || !(1e-12..=1.).contains(&eps)
    {
        return Err(Unsupported);
    }
    let align = num("general.alignment", Some(32))? as u64;
    if !align.is_power_of_two() || !(8..=4096).contains(&align) {
        return Err(Invalid);
    }
    let eos = num("tokenizer.ggml.eos_token_id", None)?;
    let mut strings = |key: &str| match fields.remove(key) {
        Some(Value::Strings(t)) => Ok(t),
        _ => Err(Invalid),
    };
    let tokens = strings("tokenizer.ggml.tokens")?;
    let vocab = tokens.len();
    let merges = strings("tokenizer.ggml.merges")?;
    let Some(Value::Types(types)) = fields.remove("tokenizer.ggml.token_type") else {
        return Err(Unsupported);
    };
    drop(fields);
    let mut spans = vec![];
    let mut dir = HashMap::new();
    let mut params = 0u64;
    for _ in 0..nt {
        let name = r.string(256)?;
        let rank = r.u32()?;
        if !(1..=2).contains(&rank) {
            return Err(Unsupported);
        }
        let mut shape = vec![];
        for _ in 0..rank {
            shape.push(r.count(320000)?)
        }
        let kind = r.u32()?;
        let offset = r.u64()?;
        let (w, b) = quant::block(kind).ok_or(Unsupported)?;
        let len = shape
            .iter()
            .try_fold(1usize, |n, x| n.checked_mul(*x))
            .ok_or(Invalid)?;
        if len == 0 || shape[0] % w != 0 || offset % align != 0 {
            return Err(Invalid);
        }
        let size = (len / w).checked_mul(b).ok_or(Invalid)?;
        spans.push((offset, offset.checked_add(size as u64).ok_or(Invalid)?));
        params = params.checked_add(len as u64).ok_or(Invalid)?;
        if dir
            .insert(
                name,
                Span {
                    shape,
                    kind,
                    offset,
                    len,
                    size,
                },
            )
            .is_some()
        {
            return Err(Invalid);
        }
    }
    let base = (HEADER - r.0.limit()).next_multiple_of(align);
    spans.sort_unstable();
    if spans.windows(2).any(|v| v[0].1 > v[1].0)
        || spans.last().ok_or(Invalid)?.1 > len.saturating_sub(base)
    {
        return Err(Invalid);
    }
    let ram = required_bytes(params, (layers * head * kv * ctx) as u64);
    if ram > budget || params > 12_000_000_000 {
        return Err(Memory);
    }
    let tokenizer = Bpe::new(tokens, merges, types, qwen, eos)?;
    Ok((
        Weights {
            file: r.0.into_inner(),
            dir,
            base,
            stop,
            next: 0,
        },
        Config {
            d,
            ff,
            head,
            heads,
            kv,
            eps,
            rope,
            ctx,
            layers,
            vocab,
            params,
            ram,
            qwen,
        },
        tokenizer,
    ))
}
fn read_float(value: Option<&Value>, default: f32) -> Result<f32> {
    match value {
        Some(Value::Real(x)) => Ok(*x),
        None => Ok(default),
        _ => Err(Invalid),
    }
}
