//! Dedicated, unattended public L2 process. Does not create a Core, open an
//! L1 datadir, listen for RPC, or read any user's wallet credentials.
use super::Result;
use crate::{
    Network, display_hash,
    local_ai::chat::{Chat, GIB},
    node::Layer2,
    paiq::{
        compute::{self, Projection},
        mesh::{self, Mesh, Settings},
    },
};
use serde_json::{Value, json};
use std::{
    fs::{self, File, OpenOptions},
    io::{ErrorKind, Read, Write},
    net::{IpAddr, SocketAddr},
    os::unix::{
        fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt},
        net::{UnixListener, UnixStream},
    },
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    thread,
    time::{Duration, Instant},
};
use zeroize::Zeroizing;
const HELP: &str = "soracoind --l2-seed --datadir DIR [--testnet] [--l2-bind IP:PORT]
    [--l2-chain /path/to/node.sqlite] [--l2-announce PUBLIC_IP] [--l2-peer IP:PORT ...] [--l2-pow | --l2-pow-gpu]
    [--l2-fp32 FILE | --l2-gguf-mine FILE | --l2-gguf-share FILE]
    [--l2-gguf-verify FILE ...] [--l2-provider-gpu] [--l2-memory-mib 4096]
soracoind --l2-status --datadir DIR [--testnet]
soracoind --l2-stop --datadir DIR [--testnet]
Foreground, L2 only. The default TCP port is 41590 (41591 on Testnet).
Leave peers unset for automatic DNS and LAN discovery. No L1 node or wallet.
--l2-chain follows a local validated Rust L1 database read-only.
Without it, this relay cannot declare any L2 records final.
--l2-pow runs verifiable public FP32 inference on one CPU thread.
--l2-pow-gpu needs the optional EGL/OpenGL 4.3 build. No rewards.
--l2-gguf-mine coordinates two providers for every Transformer layer and head.
--l2-gguf-share permits signed public Transformer work, one half per provider.
--l2-gguf-verify FILE loads a pinned SFP4 model for validation only. Repeat for
both models. Mining and sharing also register their own model for validation.
Missing models stop progress at the first SFP4 block requiring them.
--l2-provider-gpu enables OpenGL on either type of provider.
Private chat is separate. --l2-fp32 continuously
offers the specified model's output projection to public requesters.";
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    Serve,
    Status,
    Stop,
}
struct Options {
    mode: Mode,
    net: Network,
    dir: PathBuf,
    bind: Option<SocketAddr>,
    advertise: Option<IpAddr>,
    peers: Vec<SocketAddr>,
    pow: bool,
    gpu: bool,
    chain: Option<PathBuf>,
    model: Option<PathBuf>,
    verify: Vec<PathBuf>,
    coordinate: bool,
    share: bool,
    provider_gpu: bool,
    budget: u64,
}
impl Options {
    fn parse(mut args: impl Iterator<Item = String>) -> Result<Self> {
        let (mut mode, mut root, mut bind, mut advertise, mut model, mut mem) =
            (None, None, None, None, None, None);
        let mut chain = None;
        let mut verify = Vec::new();
        let mut gpu = false;
        let (mut coordinate, mut share, mut provider_gpu) = (false, false, false);
        let (mut net, mut peers, mut pow) = (Network::Main, Vec::new(), false);
        while let Some(arg) = args.next() {
            let mut next = || {
                args.next()
                    .filter(|s| !s.is_empty() && !s.starts_with("--"))
                    .ok_or("missing option value")
            };
            match arg.as_str() {
                "--l2-seed" if mode.is_none() => mode = Some(Mode::Serve),
                "--l2-status" if mode.is_none() => mode = Some(Mode::Status),
                "--l2-stop" if mode.is_none() => mode = Some(Mode::Stop),
                "--testnet" if net == Network::Main => net = Network::Test,
                "--datadir" if root.is_none() => root = Some(PathBuf::from(next()?)),
                "--l2-bind" if bind.is_none() => bind = Some(next()?.parse::<SocketAddr>()?),
                "--l2-announce" if advertise.is_none() => {
                    advertise = Some(next()?.parse::<IpAddr>()?)
                }
                "--l2-peer" if peers.len() < 11 => peers.push(next()?.parse::<SocketAddr>()?),
                "--l2-pow" if !pow => pow = true,
                "--l2-pow-gpu" if !pow => {
                    pow = true;
                    gpu = true;
                }
                "--l2-chain" if chain.is_none() => chain = Some(PathBuf::from(next()?)),
                "--l2-gguf-verify" if verify.len() < 2 => verify.push(PathBuf::from(next()?)),
                "--l2-gguf-mine" if model.is_none() => {
                    model = Some(PathBuf::from(next()?));
                    coordinate = true;
                }
                "--l2-gguf-share" if model.is_none() => {
                    model = Some(PathBuf::from(next()?));
                    share = true;
                }
                "--l2-provider-gpu" if !provider_gpu => provider_gpu = true,
                "--l2-fp32" if model.is_none() => model = Some(PathBuf::from(next()?)),
                "--l2-memory-mib" if mem.is_none() => mem = Some(next()?.parse::<u64>()?),
                _ => return Err("invalid or duplicate L2 option, see --l2-seed --help".into()),
            }
        }
        let mode = mode.ok_or("missing --l2-seed, --l2-status or --l2-stop")?;
        if mode != Mode::Serve
            && (pow
                || chain.is_some()
                || model.is_some()
                || !verify.is_empty()
                || !peers.is_empty()
                || bind.is_some()
                || advertise.is_some())
            || (coordinate && pow)
            || (provider_gpu && (model.is_none() || coordinate))
            || mem.is_some_and(|m| {
                (model.is_none() && verify.is_empty()) || !(128..=65536).contains(&m)
            })
        {
            return Err("invalid seed mode or memory budget".into());
        }
        let dir = root
            .ok_or("provide --datadir DIR for the dedicated L2 state")?
            .join(match net {
                Network::Main => "l2-mainnet",
                Network::Test => "l2-testnet",
            });
        Ok(Self {
            mode,
            net,
            dir,
            bind,
            advertise,
            peers,
            pow,
            gpu,
            chain,
            model,
            verify,
            coordinate,
            share,
            provider_gpu,
            budget: mem.map_or(4 * GIB, |m| m << 20),
        })
    }
}
fn private_dir(dir: &Path, create: bool) -> Result<()> {
    if create {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)?;
    }
    let meta = dir.symlink_metadata()?;
    if !meta.is_dir() || meta.mode() & 0o077 != 0 || meta.uid() != fs::metadata("/proc/self")?.uid()
    {
        return Err("L2 directory must be owned by this user, mode 0700, not a symlink".into());
    }
    Ok(())
}
fn lock_directory(dir: &Path) -> Result<File> {
    let f = File::open(dir)?;
    f.try_lock()
        .map_err(|_| "L2 directory in use or filesystem locking unavailable")?;
    Ok(f)
}
fn identity(dir: &Path, net: Network, chain: Option<PathBuf>) -> Result<Layer2> {
    let path = dir.join("relay.key");
    let mut bytes = Zeroizing::new([0u8; 64]);
    let meta = match path.symlink_metadata() {
        Ok(m) => m,
        Err(e) if e.kind() == ErrorKind::NotFound => {
            if dir
                .join(format!("paiq-public-{}.sqlite", net.name()))
                .try_exists()?
            {
                return Err(
                    "missing relay.key for existing L2 ledger, restore the original key".into(),
                );
            }
            getrandom::fill(&mut bytes[..]).map_err(|_| "system entropy unavailable")?;
            let mut f = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&path)?;
            f.write_all(&bytes[..])?;
            f.sync_all()?;
            File::open(dir)?.sync_all()?;
            f.metadata()?
        }
        Err(e) => return Err(e.into()),
    };
    if !meta.is_file()
        || meta.len() != 64
        || meta.mode() & 0o077 != 0
        || meta.nlink() != 1
        || meta.uid() != dir.metadata()?.uid()
    {
        return Err("unsafe or invalid relay.key, check owner and mode 0600".into());
    }
    File::open(path)?.read_exact(&mut bytes[..])?;
    if bytes.iter().all(|b| *b == 0) {
        return Err("empty relay identity".into());
    }
    Layer2::seed(net, &bytes, chain)
}

#[derive(Default)]
struct Activity {
    stop: AtomicBool,
    ready: AtomicBool,
    active: AtomicBool,
    sessions: AtomicU64,
    projections: AtomicU64,
    token: AtomicU64,
}
struct Job {
    head: Projection,
    coordinator: bool,
    device: &'static str,
}
fn provider(m: Mesh, job: Job, a: Arc<Activity>) {
    while !a.stop.load(Ordering::Acquire) {
        a.ready.store(true, Ordering::Release);
        let progress = |_: crate::Hash, count: u32| {
            a.active.store(true, Ordering::Release);
            if count > 0 {
                a.projections.fetch_add(1, Ordering::Relaxed);
            }
        };
        let res = if job.coordinator {
            m.transformer_work(job.head.clone(), &a.stop, |id, count, token| {
                progress(id, count);
                if let Some(token) = token {
                    a.token.store((token + 1) as u64, Ordering::Relaxed);
                }
            })
        } else if job.head.profile().is_some() {
            m.share_work(job.head.clone(), &a.stop, progress)
        } else {
            m.provide(job.head.clone(), &a.stop, progress)
        };
        a.active.store(false, Ordering::Release);
        a.ready.store(false, Ordering::Release);
        if a.stop.load(Ordering::Acquire) {
            break;
        }
        match res {
            Ok(n) => {
                a.sessions.fetch_add(1, Ordering::Relaxed);
                eprintln!("L2 FP32 projections={n}");
            }
            Err(compute::Error::Limit) => {}
            Err(e) => {
                eprintln!("L2 FP32 session ended ({e:?}), offering again");
            }
        }
        thread::sleep(Duration::from_millis(500));
    }
}

fn status(opt: &Options, m: &Mesh, a: &Activity, device: &str) -> Result<Value> {
    let s = m.status().map_err(|_| "seed state unavailable")?;
    let d = m.discovery().map_err(|_| "seed discovery unavailable")?;
    if !d.online || matches!(s.fault, Some(mesh::Error::Storage | mesh::Error::Conflict)) {
        return Err("L2 worker or storage failed".into());
    }
    let f = s.finality.ok_or("missing L2 finality")?;
    let ai = s.ai.ok_or("missing AI PoW state")?;
    let receipt = |r: crate::node::anchor::Receipt| {
        json!({
        "l2_height":r.point.height,"root":display_hash(&r.point.root),
        "height":r.height,"block":display_hash(&r.block),"txid":display_hash(&r.txid),
        "confirmations":r.depth(f.chain.map_or(0,|t|t.0))})
    };
    Ok(json!({
        "l1":{"configured":opt.chain.is_some(),"height":f.chain.map(|t|t.0),"tip":f.chain.map(|t|display_hash(&t.1)),
              "required":s.required,"anchor":f.anchor.map(receipt),"waiting":f.waiting.map(receipt)},
        "final_height":f.through,"awaiting_l1":f.eligible,
        "version":env!("CARGO_PKG_VERSION"),"network":opt.net.name(),"bind":s.bind.to_string(),
        "announce":SocketAddr::new(opt.advertise.unwrap_or(s.bind.ip()),s.bind.port()).to_string(),
        "identity":s.own.encode(opt.net),"dns_candidates":d.dns,"resolving":d.resolving,"fallback":d.fallback,
        "connected":s.connected,"known":s.known,"height":s.height,"tip":display_hash(&s.root),
        "required_model":m.required_model().map(|p|p.name),
        "verified_models":m.verified_models().into_iter().zip(compute::gguf::PROFILES).filter_map(|(v,p)|v.then_some(p.name)).collect::<Vec<_>>(),
        "ai_pow":{"version":if ai.transformer_token.is_some(){4}else if ai.tip_profile.is_some(){3}else{2},
                  "transformer_blocks":ai.transformer_blocks,"transformer_work":ai.transformer_work.to_string(),
                  "transformer_token":ai.transformer_token,
                  "transformer_layers":ai.tip_profile.filter(|_|ai.transformer_token.is_some()).map(|p|p.layers()),
                  "gguf_blocks":ai.gguf_blocks,"gguf_work":ai.gguf_work.to_string(),
                  "gguf_model":ai.tip_profile.map(|p|p.name),
                  "gguf_credit":ai.tip_profile.map(|p|if ai.transformer_token.is_some(){p.full_credit() as u64}else{p.credit() as u64}),"blocks":ai.blocks,"device":if s.mining || ai.failed {ai.device()}else{"OFF"},
                  "model":display_hash(&compute::work::fingerprint()),"scenarios":compute::work::SCENARIOS,
                  "logits_q12":ai.logits,"baseline_ms":ai.base_ms,"forecast_ms":ai.forecast_ms(),
                  "expected_scenarios":if ai.blocks==0{"0".to_string()}else{(s.work-ai.gguf_work).to_string()}},
        "work":s.work.to_string(),"pow":s.mining,"committed":s.committed,"pending":s.pending,
        "reorgs":s.reorgs,"last_error":s.fault.map(|e|format!("{e:?}")),
        "providers":s.providers,"remote_providers":s.remote_providers,
        "fp32":{"enabled":opt.model.is_some(),"device":device,
            "role":if opt.coordinate{"coordinator"}else if opt.share{"public"}else if opt.model.is_some(){"chat"}else{"off"},
            "local_next_token":a.token.load(Ordering::Relaxed).checked_sub(1),"ready":a.ready.load(Ordering::Acquire),
            "active":a.active.load(Ordering::Acquire),"sessions":a.sessions.load(Ordering::Relaxed),
            "projections":a.projections.load(Ordering::Relaxed)}
    }))
}
const GET: u8 = 1;
const STOP: u8 = 2;
fn request(socket: &Path, mode: Mode) -> Result<()> {
    let mut client = UnixStream::connect(socket)?;
    client.set_read_timeout(Some(Duration::from_secs(45)))?;
    client.write_all(&[if mode == Mode::Stop { STOP } else { GET }])?;
    let mut s = String::new();
    client.take(8192).read_to_string(&mut s)?;
    let v: Value = serde_json::from_str(&s)?;
    if mode == Mode::Stop && v["stopped"] != true {
        return Err("stop failed".into());
    }
    println!("{v}");
    Ok(())
}
fn control(socket: &Path) -> Result<UnixListener> {
    if let Ok(meta) = socket.symlink_metadata() {
        if !meta.file_type().is_socket() {
            return Err("unsafe control socket".into());
        }
        // The exclusive directory lock is already held by this process.
        fs::remove_file(socket)?;
    }
    let listener = UnixListener::bind(socket)?;
    listener.set_nonblocking(true)?;
    Ok(listener)
}
fn serve(opt: &Options, m: &Mesh, listener: UnixListener, head: Option<Job>) -> Result<()> {
    let activity = Arc::new(Activity::default());
    let device = head.as_ref().map_or("OFF", |j| j.device);
    let worker = if let Some(head) = head {
        let (m, a) = (m.clone(), activity.clone());
        Some(
            thread::Builder::new()
                .name("l2-fp32".into())
                .stack_size(8 << 20)
                .spawn(move || provider(m, head, a))?,
        )
    } else {
        None
    };
    let result = (|| -> Result<UnixStream> {
        let mut report = Instant::now();
        loop {
            if worker.as_ref().is_some_and(|t| t.is_finished()) {
                return Err("FP32 provider exited".into());
            }
            if Instant::now() >= report {
                let v = status(opt, m, &activity, device)?;
                if opt.pow && v["pow"] != true {
                    return Err("PoW worker stopped".into());
                }
                if opt.gpu && v["ai_pow"]["device"] == "GL..." {
                    // Don't report a ready miner until the driver self-test completes.
                    report = Instant::now() + Duration::from_millis(100);
                } else {
                    println!("{v}");
                    report = Instant::now() + Duration::from_secs(60);
                }
            }
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let limit = Some(Duration::from_millis(500));
                    stream.set_read_timeout(limit)?;
                    stream.set_write_timeout(limit)?;
                    let mut command = [0u8; 1];
                    if stream.read_exact(&mut command).is_err() {
                        continue;
                    }
                    match command[0] {
                        GET => {
                            let _ = writeln!(stream, "{}", status(opt, m, &activity, device)?);
                        }
                        STOP => return Ok(stream),
                        _ => {}
                    }
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(100))
                }
                Err(e) => return Err(e.into()),
            }
        }
    })();
    activity.stop.store(true, Ordering::Release);
    m.stop();
    if let Some(t) = worker {
        t.join().map_err(|_| "FP32 worker panicked")?;
    }
    let _ = writeln!(result?, "{}", json!({"stopped":true}));
    Ok(())
}
pub(super) fn run(args: Vec<String>, driver: Option<compute::work::Factory>) -> Result<()> {
    if args.iter().any(|s| matches!(s.as_str(), "-h" | "--help")) {
        println!("{HELP}");
        return Ok(());
    }
    let opt = Options::parse(args.into_iter())?;
    if (opt.gpu || opt.provider_gpu) && driver.is_none() {
        return Err("GPU work requires soracoind-gpu with OpenGL 4.3".into());
    }
    private_dir(&opt.dir, opt.mode == Mode::Serve)?;
    let socket = opt.dir.join("control.sock");
    if opt.mode != Mode::Serve {
        return request(&socket, opt.mode);
    }
    let _lock = lock_directory(&opt.dir)?;
    let bind = match opt.bind {
        Some(v) => v,
        None => mesh::public_bind(opt.net).parse()?,
    };
    if bind.ip().is_unspecified()
        || bind.ip().is_multicast()
        || bind.port() == 0
        || (opt.bind.is_none() && bind.ip().is_loopback())
    {
        return Err("specify --l2-bind with a local interface IP and a nonzero TCP port".into());
    }
    if let Some(path) = &opt.chain {
        crate::node::anchor::read_chain(path, opt.net, None)?;
    }
    let cancel = AtomicBool::new(false);
    let load = |path: &Path| {
        Projection::load_transformer(path,opt.budget,&cancel)
        .map_err(|e|format!("Cannot load SFP4 GGUF ({e:?}). Check the file SHA-256 in LOCAL-AI.md and memory budget."))
    };
    let mut verified = Vec::new();
    for path in &opt.verify {
        let head = load(path)?;
        if verified
            .iter()
            .any(|v: &Projection| v.profile() == head.profile())
        {
            return Err("duplicate verification model".into());
        }
        verified.push(head);
    }
    let head = if let Some(path) = &opt.model {
        let mut head = if opt.coordinate || opt.share {
            let value = load(path)?;
            if verified.iter().any(|v| v.profile() == value.profile()) {
                return Err("the worker model is already verified".into());
            }
            verified.push(value.clone());
            value
        } else {
            let model = Chat::load(path, opt.budget, &cancel)
                .map_err(|e| format!("cannot load GGUF: {e:?}"))?;
            Projection::from_chat(&model, &cancel)
                .map_err(|e| format!("invalid projection: {e:?}"))?
        };
        let device = if opt.provider_gpu {
            let create = driver.ok_or("OpenGL unavailable")?;
            let mut gl = create().ok_or("OpenGL unavailable")?;
            if !compute::gguf::self_test(gl.as_mut()) {
                return Err("OpenGL matrix verification failed".into());
            }
            head = head.with_device(Some(create));
            if gl.software() { "GL (CPU)" } else { "GPU" }
        } else {
            "CPU"
        };
        Some(Job {
            head,
            coordinator: opt.coordinate,
            device,
        })
    } else {
        None
    };
    let m = Mesh::new(
        opt.net,
        opt.dir.clone(),
        identity(&opt.dir, opt.net, opt.chain.clone())?,
    );
    for projection in verified {
        m.register_transformer(&projection)
            .map_err(|_| "invalid verifier")?;
    }
    let cfg = Settings {
        account: 0,
        bind: bind.to_string(),
        members: mesh::PUBLIC.into(),
        peers: opt
            .peers
            .iter()
            .map(SocketAddr::to_string)
            .collect::<Vec<_>>()
            .join(","),
    };
    m.start_advertised(cfg, opt.advertise)
        .map_err(|e| match e {
            mesh::Error::Weights(p) => {
                format!("L2 history needs {}. Supply --l2-gguf-verify FILE", p.name)
            }
            _ => format!("L2 startup on {bind}: {e:?}"),
        })?;
    if opt.gpu {
        m.mine_gpu(driver.ok_or("OpenGL unavailable")?)
            .map_err(|_| "GPU mining unavailable")?;
    } else if opt.pow {
        m.mine(true).map_err(|_| "PoW unavailable")?;
    }
    let listener = control(&socket)?;
    let result = serve(&opt, &m, listener, head);
    let _ = fs::remove_file(socket);
    result
}
