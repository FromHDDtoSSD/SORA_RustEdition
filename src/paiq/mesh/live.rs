//! An invitation pins a genesis identity and authenticates access. It does
//! not name the voters. Only the signed history defines the current voters.
mod chain;
mod public;
mod search;
pub(super) use search::automatic_bind;
mod net;
mod route;
use super::*;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use bech32::{Bech32m, Hrp, primitives::decode::CheckedHrpstring};
use std::{
    collections::BTreeSet,
    sync::mpsc,
    time::{SystemTime, UNIX_EPOCH},
};
use zeroize::{Zeroize, Zeroizing};

const MAX_VOTERS: usize = 16;
const MAX_LINKS: usize = 24;
const PATH_LIMIT: usize = 8;
const FRESH: u64 = 20000;
const ZERO: Hash = [0; 32];
const PREFIX: &str = "soral2";
const TEST: &str = "tsoral2";
fn clock() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}
fn hash(parts: &[&[u8]]) -> Hash {
    tx::hash(parts)
}
fn array<const N: usize>(buf: &[u8]) -> Result<[u8; N]> {
    buf.try_into().map_err(|_| Error::Invalid)
}
pub(super) fn dynamic(s: &str) -> bool {
    let s = s.trim();
    s == PUBLIC
        || s.is_empty()
        || s.starts_with('@')
        || s.starts_with(PREFIX)
        || s.starts_with(TEST)
}
struct Room {
    models: Arc<Mutex<Models>>,
    id: Hash,
    own: Hash,
    founder: Hash,
    token: Zeroizing<Hash>,
    wallet: Layer2,
    account: u32,
    net: Network,
}
fn prefix(net: Network) -> &'static str {
    if net == Network::Main { PREFIX } else { TEST }
}
impl Room {
    fn from(owner: &Owner, c: &mut Settings) -> Result<Self> {
        let net = owner.net;
        let wallet = owner.wallet.clone();
        let account = c.account;
        let own = wallet.account(account).map_err(|_| Error::Locked)?.0;
        let value = c.members.trim();
        if value == PUBLIC {
            return Ok(Self {
                models: owner.models.clone(),
                id: public::genesis(net),
                own,
                founder: ZERO,
                token: Zeroizing::new(ZERO),
                wallet,
                account,
                net,
            });
        }
        let data = if value.is_empty() {
            if !c.peers.trim().is_empty() {
                return Err(Error::Config);
            }
            let mut data = Zeroizing::new(own.to_vec());
            data.extend_from_slice(&*channel::random::<32>()?);
            data
        } else if let Some(code) = value.strip_prefix('@') {
            let sealed = URL_SAFE_NO_PAD.decode(code).map_err(|_| Error::Config)?;
            wallet
                .mesh_code(account, &sealed, true)
                .map_err(|_| Error::Config)?
        } else {
            let parsed = CheckedHrpstring::new::<Bech32m>(value).map_err(|_| Error::Config)?;
            if parsed.hrp() != Hrp::parse(prefix(net)).map_err(|_| Error::Config)? {
                return Err(Error::Config);
            }
            Zeroizing::new(parsed.byte_iter().collect::<Vec<_>>())
        };
        if data.len() != 64 {
            return Err(Error::Config);
        }
        let founder = array(&data[..32])?;
        let token = Zeroizing::new(array(&data[32..])?);
        if founder == ZERO || *token == ZERO {
            return Err(Error::Config);
        }
        let id = hash(&[b"SORA/PAIQ/room/v1\0", &net.magic(), &data]);
        let sealed = wallet
            .mesh_code(account, &data, false)
            .map_err(|_| Error::Storage)?;
        c.members.zeroize();
        c.members = format!("@{}", URL_SAFE_NO_PAD.encode(&*sealed));
        Ok(Self {
            models: owner.models.clone(),
            id,
            own,
            founder,
            token,
            wallet,
            account,
            net,
        })
    }
    fn sign(&self, d: &Hash) -> Result<Vec<u8>> {
        self.wallet
            .consent(self.net, self.account, Address(self.own), d)
            .map_err(|_| Error::Locked)
    }
    fn verify(&self, addr: Hash, d: &Hash, proof: &[u8]) -> Result<()> {
        if Address(addr).verify(self.net, d, proof) {
            Ok(())
        } else {
            Err(Error::Invalid)
        }
    }
}
struct Link {
    addr: SocketAddr,
    id: Hash,
    preferred: bool,
    height: u64,
    sender: mpsc::SyncSender<Vec<u8>>,
}
struct Beacon {
    stamp: u64,
    addr: SocketAddr,
    bytes: Arc<Vec<u8>>,
    offer: [u8; 64],
    // From this node's next hop to the signer, inclusive.
    path: Vec<Hash>,
}
impl Beacon {
    fn fresh(&self) -> bool {
        self.stamp.abs_diff(clock()) < FRESH
    }
}
pub(super) struct Node {
    room: Room,
    pub(super) bind: SocketAddr,
    advertised: SocketAddr,
    discovery: Mutex<Discovery>,
    log: Option<Mutex<chain::Book>>,
    public: Option<public::Open>,
    referrals: Mutex<net::Referrals>,
    links: Mutex<BTreeMap<Hash, Link>>,
    beacons: Mutex<BTreeMap<Hash, Beacon>>,
    jobs: Mutex<route::Jobs>,
    stop: Arc<AtomicBool>,
    leaving: AtomicBool,
    fault: Mutex<Option<Error>>,
}
impl Node {
    fn private(&self) -> Result<MutexGuard<'_, chain::Book>> {
        lock(self.log.as_ref().ok_or(Error::Config)?)
    }
    fn enrolled(&self, ids: &[Hash]) -> Result<bool> {
        if self.public.is_some() {
            return Ok(ids.iter().all(|h| *h != ZERO));
        }
        let b = self.private()?;
        Ok(ids.iter().all(|v| b.member(v)))
    }
    pub(super) fn discovery(&self) -> Result<Discovery> {
        Ok(*lock(&self.discovery)?)
    }
    pub(super) fn mine(&self, enabled: bool, gpu: Option<compute::work::Factory>) -> Result<()> {
        let s = self.public.as_ref().ok_or(Error::Config)?;
        s.configure(enabled, gpu)
    }
    fn stopped(&self) -> bool {
        self.stop.load(Ordering::Acquire)
    }
    fn fail(&self, e: Error) {
        if !matches!(e, Error::Offline | Error::Locked)
            && let Ok(mut f) = self.fault.lock()
            && !matches!(*f, Some(Error::Storage | Error::Conflict))
        {
            *f = Some(e)
        }
    }
    pub(super) fn invitation(&self) -> Result<Zeroizing<String>> {
        if !self.room.wallet.authorized() {
            return Err(Error::Locked);
        }
        if !self.private()?.member(&self.room.own) {
            return Err(Error::Config);
        }
        let mut data = Zeroizing::new(self.room.founder.to_vec());
        data.extend_from_slice(&*self.room.token);
        bech32::encode::<Bech32m>(
            Hrp::parse(prefix(self.room.net)).map_err(|_| Error::Config)?,
            &data,
        )
        .map(Zeroizing::new)
        .map_err(|_| Error::Config)
    }
    pub(super) fn participants(&self) -> Result<Vec<Member>> {
        let members = if self.public.is_some() {
            let mut list = BTreeSet::from([self.room.own]);
            let links = lock(&self.links)?;
            list.extend(lock(&self.beacons)?.iter().filter_map(|(&h, b)| {
                (b.fresh() && b.path.first().is_some_and(|hop| links.contains_key(hop)))
                    .then_some(h)
            }));
            list
        } else {
            self.private()?.members.clone()
        };
        let links = lock(&self.links)?;
        let beacons = lock(&self.beacons)?;
        Ok(members
            .iter()
            .map(|&id| {
                let b = beacons.get(&id).filter(|b| {
                    b.fresh() && b.path.first().is_some_and(|hop| links.contains_key(hop))
                });
                Member {
                    address: Address(id),
                    hops: if id == self.room.own {
                        Some(0)
                    } else {
                        b.map(|v| v.path.len())
                    },
                    offering: b.is_some_and(|v| v.offer != [0; 64]),
                }
            })
            .collect())
    }
    pub(super) fn status(&self) -> Result<Status> {
        if let Some(s) = &self.public {
            return s.status(self);
        }
        let mut log = self.private()?;
        let f = log.coverage(&self.room).state;
        let links = lock(&self.links)?;
        let beacons = lock(&self.beacons)?;
        let g = &self.room;
        let mut providers = 0;
        let mut remote_providers = 0;
        let mut known = 0;
        for (id, b) in beacons.iter() {
            if *id == g.own || !b.fresh() || b.path.first().is_none_or(|v| !links.contains_key(v)) {
                continue;
            }
            known += 1;
            if log.member(id) && b.offer != [0; 64] {
                providers += 1;
                remote_providers += usize::from(b.path.len() > 1)
            }
        }
        Ok(Status {
            finality: Some(f),
            public: false,
            mining: false,
            ai: None,
            work: 0,
            reorgs: 0,
            group: g.id,
            root: log.tip,
            bind: self.bind,
            account: g.account,
            own: Address(g.own),
            height: Some(log.height),
            active: log.member(&g.own),
            leaving: self.leaving.load(Ordering::Acquire),
            known,
            remote_providers,
            round: log.round,
            members: log.members.len(),
            required: log.quorum(),
            connected: links.len(),
            providers,
            committed: log.count() - f.eligible,
            pending: log.pending() + f.eligible,
            fault: *lock(&self.fault)?,
            unlocked: g.wallet.authorized(),
        })
    }
    pub(super) fn leave(&self) -> Result<()> {
        let mut db = self.private()?;
        if !db.member(&self.room.own) || db.members.len() <= 1 {
            return Err(Error::Config);
        }
        db.request(&self.room, true)?;
        self.leaving.store(true, Ordering::Release);
        Ok(())
    }
    pub(super) fn publish(&self, raw: &[u8]) -> Result<Hash> {
        if self.leaving.load(Ordering::Acquire) {
            return Err(Error::Offline);
        }
        if let Some(s) = &self.public {
            return s.publish(&self.room, raw);
        }
        self.private()?.publish(&self.room, raw)
    }
    pub(super) fn record(&self, id: Option<Hash>, offset: usize) -> Result<Record> {
        if let Some(s) = &self.public {
            return s.record(&self.room, id, offset);
        }
        self.private()?.checked(&self.room, id, offset)
    }
}
pub(super) struct Run {
    pub(super) node: Arc<Node>,
    join: Option<thread::JoinHandle<()>>,
}
impl Run {
    pub(super) fn start(
        owner: &Owner,
        mut cfg: Settings,
        bind: SocketAddr,
        seeds: Vec<SocketAddr>,
        advertise: Option<std::net::IpAddr>,
    ) -> Result<Self> {
        if bind.ip().is_unspecified()
            || advertise.is_some_and(|ip| {
                !search::global(ip) || bind.ip().is_loopback() || bind.is_ipv4() != ip.is_ipv4()
            })
        {
            return Err(Error::Config);
        }
        let room = Room::from(owner, &mut cfg)?;
        let (log, public) = if room.founder == ZERO {
            (None, Some(public::Open::start(&owner.dir, &room)?))
        } else {
            let book = chain::Book::open(&owner.dir, &room)?;
            if room.founder != room.own && seeds.is_empty() && book.height == 0 {
                return Err(Error::Config);
            }
            (Some(Mutex::new(book)), None)
        };
        let listener = TcpListener::bind(bind)?;
        listener.set_nonblocking(true)?;
        let bind = listener.local_addr()?;
        if public.is_some() {
            cfg.bind = bind.to_string();
        }
        if !owner.wallet.is_seed() {
            cfg.save(&owner.dir)?;
        }
        let advertised = SocketAddr::new(advertise.unwrap_or(bind.ip()), bind.port());
        let node = Arc::new(Node {
            room,
            bind,
            advertised,
            discovery: Mutex::new(Discovery {
                online: true,
                ..Discovery::default()
            }),
            log,
            public,
            referrals: Mutex::new(net::Referrals::default()),
            links: Mutex::new(BTreeMap::new()),
            beacons: Mutex::new(BTreeMap::new()),
            jobs: Mutex::new(route::Jobs::default()),
            stop: Arc::new(AtomicBool::new(false)),
            leaving: AtomicBool::new(false),
            fault: Mutex::new(None),
        });
        let worker = node.clone();
        let join = thread::Builder::new()
            .name("paiq-live".into())
            .stack_size(8 << 20)
            .spawn(move || {
                // Publish worker termination even on an unexpected return.
                struct Running(Arc<Node>);
                impl Drop for Running {
                    fn drop(&mut self) {
                        if let Ok(mut v) = self.0.discovery.lock() {
                            v.online = false;
                        }
                    }
                }
                let _running = Running(worker.clone());
                net::run(worker, listener, seeds)
            })?;
        Ok(Self {
            node,
            join: Some(join),
        })
    }
}
impl Drop for Run {
    fn drop(&mut self) {
        self.node.stop.store(true, Ordering::Release);
        if let Some(t) = self.join.take() {
            let _ = t.join();
        }
    }
}
