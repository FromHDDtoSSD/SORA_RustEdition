//! Independent PAIQ overlays. No L1 network or wallet-spending capability.
//! Validators endorse only transactions their author has released to THIS
//! group. A certified message extends one ordered sender/recipient stream.
mod discovery;
mod ledger;
mod live;
mod settlement;
pub fn l1_depth(net: Network) -> u32 {
    if net == Network::Main { 12 } else { 6 }
}
#[cfg(test)]
mod tests;
mod transport;

use super::{
    Hash, Network,
    compute::{self, channel},
    transaction::{self as tx, Address},
};
use crate::node::Layer2;
use ledger::Ledger;
use std::{
    collections::BTreeMap,
    fs,
    io::Write,
    net::{SocketAddr, TcpListener},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Config,
    Locked,
    Storage,
    Io,
    Invalid,
    Conflict,
    Order,
    Offline,
    Missing,
    Weights(compute::gguf::Profile),
    Limit,
}
pub type Result<T> = std::result::Result<T, Error>;
impl From<rusqlite::Error> for Error {
    fn from(_: rusqlite::Error) -> Self {
        Error::Storage
    }
}
impl From<std::io::Error> for Error {
    fn from(_: std::io::Error) -> Self {
        Error::Io
    }
}
impl From<compute::Error> for Error {
    fn from(e: compute::Error) -> Self {
        match e {
            compute::Error::Locked => Self::Locked,
            compute::Error::Io | compute::Error::Cancelled | compute::Error::Limit => Self::Io,
            _ => Self::Invalid,
        }
    }
}
fn lock<T>(v: &Mutex<T>) -> Result<MutexGuard<'_, T>> {
    v.lock().map_err(|_| Error::Storage)
}
const MAX_MEMBERS: usize = 12;
/// A separate, permissionless network. Empty still means a new PRIVATE room.
pub const PUBLIC: &str = "public";
pub const fn public_port(net: Network) -> u16 {
    match net {
        Network::Main => 41590,
        Network::Test => 41591,
    }
}
pub fn public_bind(net: Network) -> String {
    live::automatic_bind(net).to_string()
}
/// Local observations only. DNS answers are untrusted and carry no voting weight.
#[derive(Debug, Copy, Clone, Default)]
pub struct Discovery {
    pub dns: usize,
    pub resolving: bool,
    pub fallback: bool,
    pub online: bool,
}
const CONFIG: &str = "paiq-peers.txt";
#[derive(Clone, Debug)]
pub struct Settings {
    pub account: u32,
    pub bind: String,
    pub peers: String,
    pub members: String,
}
impl Default for Settings {
    fn default() -> Self {
        Self {
            account: 0,
            bind: "127.0.0.1:41580".into(),
            peers: String::new(),
            members: String::new(),
        }
    }
}
fn words(s: &str) -> impl Iterator<Item = &str> {
    s.split(|c: char| c.is_whitespace() || c == ',')
        .filter(|s| !s.is_empty())
}
impl Settings {
    fn endpoints(&self) -> Result<(SocketAddr, Vec<SocketAddr>)> {
        let parse = |s: &str| {
            s.parse::<SocketAddr>()
                .ok()
                .filter(|a| !a.ip().is_multicast())
                .ok_or(Error::Config)
        };
        let bind = parse(self.bind.trim())?;
        let mut peers = Vec::new();
        for p in words(&self.peers) {
            let addr = parse(p)?;
            if peers.len() >= MAX_MEMBERS - 1
                || addr.port() == 0
                || addr.ip().is_unspecified()
                || addr == bind
                || peers.contains(&addr)
            {
                return Err(Error::Config);
            }
            peers.push(addr)
        }
        Ok((bind, peers))
    }
    fn save(&self, dir: &Path) -> Result<()> {
        let path = dir.join(CONFIG);
        if path.is_symlink() {
            return Err(Error::Storage);
        }
        // Preferences never enable a listener or voting at startup.
        let mut f = fs::File::create(path)?;
        writeln!(
            f,
            "{}\n{}\n{}\n{}",
            self.account,
            self.bind.trim(),
            words(&self.peers).collect::<Vec<_>>().join(","),
            words(&self.members).collect::<Vec<_>>().join(",")
        )?;
        f.sync_all()?;
        Ok(())
    }
    fn load(dir: &Path) -> Option<Self> {
        let path = dir.join(CONFIG);
        if path.is_symlink() || fs::metadata(&path).ok()?.len() > 4096 {
            return None;
        }
        let text = fs::read_to_string(path).ok()?;
        let mut rows = text.lines();
        Some(Self {
            account: rows.next()?.parse().ok()?,
            bind: rows.next()?.into(),
            peers: rows.next()?.into(),
            members: rows.next()?.replace(',', "\r\n"),
        })
    }
}
struct Group {
    wallet: Layer2,
    account: u32,
    net: Network,
    members: Vec<Address>,
    id: Hash,
    me: u8,
}
impl Group {
    fn new(net: Network, wallet: Layer2, c: &Settings) -> Result<Self> {
        let mut members = words(&c.members)
            .map(|a| Address::parse(net, a).map_err(|_| Error::Config))
            .collect::<Result<Vec<_>>>()?;
        if !(2..=MAX_MEMBERS).contains(&members.len()) || c.account >= 1 << 31 {
            return Err(Error::Config);
        }
        let own = wallet.account(c.account).map_err(|_| Error::Locked)?;
        if !members.contains(&own) {
            members.push(own)
        }
        members.sort_by_key(|a| a.0);
        if !(3..=MAX_MEMBERS).contains(&members.len()) || members.windows(2).any(|w| w[0] == w[1]) {
            return Err(Error::Config);
        }
        let me = members
            .iter()
            .position(|a| *a == own)
            .ok_or(Error::Config)? as u8;
        let keys = members.iter().flat_map(|x| x.0).collect::<Vec<u8>>();
        let id = tx::hash(&[b"SORA/PAIQ/committee/v1\0", &net.magic(), &keys]);
        Ok(Self {
            net,
            wallet,
            members,
            id,
            me,
            account: c.account,
        })
    }
    fn own(&self) -> Address {
        self.members[self.me as usize]
    }
    fn threshold(&self) -> u32 {
        (self.members.len() as u32 * 2) / 3 + 1
    }
    fn sign(&self, digest: &Hash) -> Result<Vec<u8>> {
        self.wallet
            .consent(self.net, self.account, self.own(), digest)
            .map_err(|_| Error::Locked)
    }
}
#[derive(Debug)]
pub struct Record {
    pub id: Hash,
    pub required: u32,
    pub l1: u32,
    pub l1_required: u32,
    pub votes: u32,
    pub raw: Vec<u8>,
}
impl Record {
    pub fn finalized(&self) -> bool {
        self.votes >= self.required && self.l1 >= self.l1_required && self.l1_required > 0
    }
}
/// Current quorum members, distinct from transport peers and applicants.
pub struct Member {
    pub address: Address,
    pub hops: Option<usize>,
    pub offering: bool,
}
/// Tip observed in a local L1 snapshot. The final height may decrease on reorg.
#[derive(Clone, Copy, Debug, Default)]
pub struct Finality {
    pub chain: Option<(u32, Hash)>,
    pub through: u64,
    pub anchor: Option<crate::node::anchor::Receipt>,
    pub waiting: Option<crate::node::anchor::Receipt>,
    pub eligible: usize,
}
#[derive(Clone, Copy, Debug)]
pub struct AiWork {
    pub transformer_blocks: u64,
    pub transformer_work: u128,
    pub transformer_token: Option<u32>,
    pub distributed: bool,
    pub gguf_blocks: u64,
    pub gguf_work: u128,
    pub tip_profile: Option<compute::gguf::Profile>,
    pub blocks: u64,
    pub logits: Option<compute::work::Output>,
    pub base_ms: u64,
    pub gpu: bool,
    pub software: Option<bool>,
    pub failed: bool,
}
impl AiWork {
    pub fn device(self) -> &'static str {
        if self.distributed {
            "GGUF A+B"
        } else if !self.gpu {
            "CPU"
        } else if self.failed {
            "GL ERROR"
        } else {
            match self.software {
                Some(true) => "GL (CPU)",
                Some(false) => "GPU",
                None => "GL...",
            }
        }
    }
    /// Display only. exp(), sorting and the wall clock never affect consensus.
    pub fn forecast_ms(self) -> Option<[u64; 2]> {
        let times =
            crate::local_ai::seconds(self.base_ms as f64, self.logits?.map(|v| v as f32 / 4096.))?;
        Some(times.map(|v| v.round() as u64))
    }
}
pub struct Status {
    pub ai: Option<AiWork>,
    pub finality: Option<Finality>,
    /// Public mode reports chain depth instead of counting identities.
    pub public: bool,
    pub mining: bool,
    pub work: u128,
    pub reorgs: u64,
    /// None keeps the fixed v4.8 committee and its original ledger private.
    pub height: Option<u64>,
    pub active: bool,
    pub leaving: bool,
    pub known: usize,
    pub remote_providers: usize,
    pub round: u32,
    pub group: Hash,
    pub root: Hash,
    pub bind: SocketAddr,
    pub account: u32,
    pub own: Address,
    pub members: usize,
    pub required: u32,
    pub connected: usize,
    pub providers: usize,
    pub committed: usize,
    pub pending: usize,
    pub fault: Option<Error>,
    pub unlocked: bool,
}
struct Peer {
    link: Hash,
    addr: SocketAddr,
    preferred: bool,
    last: Instant,
    offer: [u8; 64],
}
impl Peer {
    fn available(&self) -> bool {
        self.offer != [0; 64] && self.last.elapsed() < Duration::from_secs(12)
    }
}
struct State {
    group: Group,
    bind: SocketAddr,
    ledger: Mutex<Ledger>,
    peers: Mutex<BTreeMap<u8, Peer>>,
    provider: Mutex<Option<discovery::Provider>>,
    fault: Mutex<Option<Error>>,
    stop: Arc<AtomicBool>,
}
impl State {
    fn stopped(&self) -> bool {
        self.stop.load(Ordering::Acquire)
    }
    fn fail(&self, e: Error) {
        if let Ok(mut err) = self.fault.lock() {
            *err = Some(e)
        }
    }
    fn status(&self) -> Result<Status> {
        let mut db = lock(&self.ledger)?;
        let (certified, pending, root) = db.counts();
        let f = db.coverage(&self.group).state;
        let committed = certified - f.eligible;
        let pending = pending + f.eligible;
        drop(db);
        let peers = lock(&self.peers)?;
        let g = &self.group;
        Ok(Status {
            finality: Some(f),
            public: false,
            mining: false,
            ai: None,
            work: 0,
            reorgs: 0,
            height: None,
            active: true,
            leaving: false,
            known: peers.len(),
            remote_providers: 0,
            round: 0,
            group: g.id,
            root,
            bind: self.bind,
            account: g.account,
            own: g.own(),
            members: g.members.len(),
            required: g.threshold(),
            connected: peers.len(),
            providers: peers.values().filter(|p| p.available()).count(),
            committed,
            pending,
            fault: *lock(&self.fault)?,
            unlocked: g.wallet.authorized(),
        })
    }
}
struct Fixed {
    state: Arc<State>,
    join: Option<thread::JoinHandle<()>>,
}
impl Drop for Fixed {
    fn drop(&mut self) {
        self.state.stop.store(true, Ordering::Release);
        if let Some(handle) = self.join.take() {
            let _ = handle.join();
        }
    }
}
enum Service {
    Fixed(Fixed),
    Live(live::Run),
}
// Model state is per L2 instance. A chat-only offer can never populate it.
// Persist only locally chosen paths, never remote content or model code.
#[derive(Default)]
struct Models {
    loaded: [Option<compute::Projection>; 2],
    missing: [bool; 2],
}
impl Models {
    fn get(&mut self, p: compute::gguf::Profile) -> Result<compute::Projection> {
        let i = usize::from(p.cols == 896);
        if let Some(head) = &self.loaded[i] {
            return Ok(head.clone());
        }
        self.missing[i] = true;
        Err(Error::Weights(p))
    }
    fn needed(&self) -> Option<compute::gguf::Profile> {
        self.missing
            .iter()
            .position(|&flag| flag)
            .map(|i| compute::gguf::PROFILES[i])
    }
}
struct Owner {
    models: Arc<Mutex<Models>>,
    net: Network,
    dir: PathBuf,
    wallet: Layer2,
    service: Mutex<Option<Service>>,
}
#[derive(Clone)]
pub struct Mesh(Arc<Owner>);
impl Mesh {
    pub(crate) fn new(net: Network, dir: PathBuf, wallet: Layer2) -> Self {
        Self(Arc::new(Owner {
            models: Arc::default(),
            net,
            dir,
            wallet,
            service: Mutex::new(None),
        }))
    }
    pub fn register_transformer(&self, head: &compute::Projection) -> Result<()> {
        if !head.is_transformer() {
            return Err(Error::Config);
        }
        let p = head.profile().ok_or(Error::Config)?;
        let i = usize::from(p.cols == 896);
        let mut models = lock(&self.0.models)?;
        models.loaded[i] = Some(head.clone().with_device(None));
        models.missing[i] = false;
        Ok(())
    }
    pub fn required_model(&self) -> Option<compute::gguf::Profile> {
        self.0.models.lock().ok()?.needed()
    }
    pub fn verified_models(&self) -> [bool; 2] {
        self.0.models.lock().map_or([false; 2], |models| {
            models.loaded.each_ref().map(Option::is_some)
        })
    }
    /// Per-network GUI preference. Only the local file dialog supplies a
    /// path. A restored model still has to pass the complete SHA-256 check.
    #[cfg(feature = "gui")]
    pub fn transformer_preference(&self, profile: compute::gguf::Profile) -> PathBuf {
        self.0.dir.join(format!("paiq-sfp4-{}.path", profile.cols))
    }
    pub fn settings(&self) -> Settings {
        Settings::load(&self.0.dir).unwrap_or_default()
    }
    pub fn start(&self, c: Settings) -> Result<SocketAddr> {
        self.start_advertised(c, None)
    }
    pub(crate) fn start_advertised(
        &self,
        c: Settings,
        advertise: Option<std::net::IpAddr>,
    ) -> Result<SocketAddr> {
        if c.members.trim() != PUBLIC && (self.0.wallet.is_seed() || advertise.is_some()) {
            return Err(Error::Config);
        }
        let mut guard = lock(&self.0.service)?;
        if guard.is_some() {
            return Err(Error::Config);
        }
        let (bind, seeds) = c.endpoints()?;
        if live::dynamic(&c.members) {
            let run = live::Run::start(&self.0, c, bind, seeds, advertise)?;
            let addr = run.node.bind;
            *guard = Some(Service::Live(run));
            return Ok(addr);
        }
        let group = Group::new(self.0.net, self.0.wallet.clone(), &c)?;
        let ledger = Ledger::open(&self.0.dir, &group)?;
        let listener = TcpListener::bind(bind)?;
        listener.set_nonblocking(true)?;
        let bind = listener.local_addr()?;
        c.save(&self.0.dir)?;
        let state = Arc::new(State {
            group,
            bind,
            ledger: Mutex::new(ledger),
            peers: Mutex::new(BTreeMap::new()),
            provider: Mutex::new(None),
            fault: Mutex::new(None),
            stop: Arc::new(AtomicBool::new(false)),
        });
        let worker = state.clone();
        let join = thread::Builder::new()
            .name("paiq-mesh".into())
            .stack_size(8 << 20)
            .spawn(move || transport::run(worker, listener, seeds))?;
        *guard = Some(Service::Fixed(Fixed {
            state,
            join: Some(join),
        }));
        Ok(bind)
    }
    pub fn stop(&self) {
        let mut running = self.0.service.lock().unwrap_or_else(|e| e.into_inner());
        drop(running.take())
    }
    fn state(&self) -> Result<Arc<State>> {
        lock(&self.0.service)?
            .as_ref()
            .and_then(|s| {
                if let Service::Fixed(f) = s {
                    Some(f.state.clone())
                } else {
                    None
                }
            })
            .ok_or(Error::Offline)
    }
    fn live(&self) -> Result<Option<Arc<live::Node>>> {
        Ok(match lock(&self.0.service)?.as_ref() {
            Some(Service::Live(run)) => Some(run.node.clone()),
            _ => None,
        })
    }
    /// Share out of band. Possession grants admission to the dynamic group.
    pub fn invitation(&self) -> Result<zeroize::Zeroizing<String>> {
        self.live()?.ok_or(Error::Offline)?.invitation()
    }
    pub fn discovery(&self) -> Result<Discovery> {
        self.live()?.ok_or(Error::Offline)?.discovery()
    }
    pub fn participants(&self) -> Result<Vec<Member>> {
        if let Some(n) = self.live()? {
            return n.participants();
        }
        let s = self.state()?;
        let links = lock(&s.peers)?;
        Ok(s.group
            .members
            .iter()
            .enumerate()
            .map(|(i, &address)| {
                let peer = links.get(&(i as u8));
                Member {
                    address,
                    hops: if address == s.group.own() {
                        Some(0)
                    } else {
                        peer.map(|_| 1)
                    },
                    offering: peer.is_some_and(Peer::available),
                }
            })
            .collect())
    }
    /// CPU participation is local, opt-in and never stored by the wallet.
    pub fn mine(&self, enabled: bool) -> Result<()> {
        self.live()?.ok_or(Error::Offline)?.mine(enabled, None)
    }
    pub fn mine_gpu(&self, create: compute::work::Factory) -> Result<()> {
        self.live()?.ok_or(Error::Offline)?.mine(true, Some(create))
    }
    pub fn leave(&self) -> Result<()> {
        self.live()?.ok_or(Error::Offline)?.leave()
    }
    pub fn status(&self) -> Result<Status> {
        if let Some(n) = self.live()? {
            return n.status();
        }
        self.state()?.status()
    }
    /// No message is released by wallet signing or history retrieval.
    pub fn publish(&self, raw: &[u8]) -> Result<Hash> {
        let running = lock(&self.0.service)?;
        let s = match running.as_ref().ok_or(Error::Offline)? {
            Service::Live(run) => return run.node.publish(raw),
            Service::Fixed(f) => &f.state,
        };
        lock(&s.ledger)?.publish(&s.group, raw)
    }
    pub fn record(&self, id: Hash) -> Result<Record> {
        if let Some(n) = self.live()? {
            return n.record(Some(id), 0);
        }
        let s = self.state()?;
        lock(&s.ledger)?.checked(&s.group, Some(id), 0)
    }
    pub fn confirmed(&self, offset: usize) -> Result<Record> {
        if let Some(n) = self.live()? {
            return n.record(None, offset);
        }
        let s = self.state()?;
        lock(&s.ledger)?.checked(&s.group, None, offset)
    }
}
