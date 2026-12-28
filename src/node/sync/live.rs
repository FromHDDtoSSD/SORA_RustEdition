//! Persistent P2P service. A supervisor owns the listener and every session.
//! Network I/O is done outside the chain lock. Only one peer at a time may
//! stage a bulk download/fork, but other sessions continue to relay and serve.
mod session;

use super::*;
use crate::node::{discovery, now, wallet};
use serde_json::{Value, json};
use std::{
    collections::{HashMap, HashSet},
    net::{IpAddr, Shutdown, TcpListener, ToSocketAddrs},
    sync::mpsc,
    thread::{self, JoinHandle},
};

const OUTBOUND: usize = 16;
const INBOUND: usize = 32;
const PER_IP: usize = 4;
const TICK: Duration = Duration::from_millis(200);

struct Link {
    inbound: bool,
    socket: Option<TcpStream>,
    remote: Option<wire::Peer>,
    since: Instant,
    verified: Option<(Hash, Instant)>,
}

struct Proposal {
    parent: Hash,
    hash: Hash,
    raw: Arc<Vec<u8>>,
}

#[derive(Default)]
pub(in crate::node) struct Hub {
    links: HashMap<SocketAddr, Link>,
    leader: Option<SocketAddr>,
    listening: Option<SocketAddr>,
    bind_error: bool,
    pub(in crate::node) disabled: bool,
    proposal: Option<Proposal>,
    tx_sent: u64,
    blocks_sent: u64,
}

impl Node {
    // The proposal can stay sealed for a later retry, but neither its
    // announcement nor getdata bypasses the live outbound quorum.
    fn can_relay_stake(&self) -> bool {
        self.wallet.minter.active()
            && self.ready()
            && !self.network.stopped
            && self
                .network
                .live
                .matched(self.tip().1)
                .map(|(a, _)| a.ip().to_canonical())
                .collect::<HashSet<_>>()
                .len()
                >= wallet::mint::quorum(self.net)
    }
}

impl Hub {
    pub(in crate::node) fn info(&self) -> Value {
        let (mut inbound, mut outbound) = (0, 0);
        for l in self.links.values().filter(|l| l.remote.is_some()) {
            if l.inbound {
                inbound += 1;
            } else {
                outbound += 1;
            }
        }
        json!({"disabled":self.disabled,"listen":self.listening,"binderror":self.bind_error,"inbound":inbound,"outbound":outbound,"txsent":self.tx_sent,"blockssent":self.blocks_sent})
    }
    pub(in crate::node) fn peers(&self) -> Value {
        Value::Array(self.links.iter().filter_map(|(addr,l)|{
            let p=l.remote.as_ref()?;
            Some(json!({"addr":addr,"inbound":l.inbound,"version":p.protocol,"services":p.services,"subver":p.agent,"startingheight":p.height,"seconds":l.since.elapsed().as_secs()}))
        }).collect())
    }
    fn matched(&self, tip: Hash) -> impl Iterator<Item = (SocketAddr, Instant)> + '_ {
        self.links.iter().filter_map(move |(addr, link)| {
            let (id, at) = link.verified?;
            (!link.inbound && id == tip && at.elapsed() <= CHECK_TTL).then_some((*addr, at))
        })
    }
    fn close(&self) {
        for link in self.links.values() {
            if let Some(s) = &link.socket {
                let _ = s.shutdown(Shutdown::Both);
            }
        }
    }
}

pub(in crate::node) enum Binding {
    Auto,
    Off,
    At(SocketAddr),
}
impl Binding {
    pub(in crate::node) fn options(addr: Option<SocketAddr>, disabled: bool) -> Self {
        match addr {
            Some(a) => Self::At(a),
            None if disabled => Self::Off,
            None => Self::Auto,
        }
    }
}

pub(in crate::node) struct Service {
    node: Shared,
    supervisor: Option<JoinHandle<()>>,
}
impl Service {
    pub(in crate::node) fn start(
        node: &Shared,
        targets: Vec<String>,
        binding: Binding,
        offline: bool,
    ) -> Result<Self> {
        let mut service = Self {
            node: node.clone(),
            supervisor: None,
        };
        if offline && matches!(binding, Binding::Off) {
            return Ok(service);
        }
        let net = {
            let n = lock(node)?;
            if n.net == Network::Test && n.batch_active() {
                return Err("isolated test chain".into());
            }
            n.net
        };
        if targets.len() > OUTBOUND {
            return Err("too many explicit peers".into());
        }
        let automatic = matches!(binding, Binding::Auto) && !offline;
        let mut listener = match binding {
            Binding::Off | Binding::Auto => None,
            Binding::At(addr) => {
                if offline && !addr.ip().is_loopback() {
                    return Err("offline listener must be local".into());
                }
                Some(TcpListener::bind(addr)?)
            }
        };
        if let Some(ref l) = listener {
            l.set_nonblocking(true)?;
            lock(node)?.network.live.listening = Some(l.local_addr()?);
        }
        let nonce = wallet::random::<8>()?;
        let shared = node.clone();
        service.supervisor = Some(thread::Builder::new().name("sora-p2p".into()).spawn(
            move || {
                let mut manager = Manager {
                    node: shared,
                    nonce,
                    workers: HashMap::new(),
                    due: HashMap::new(),
                    targets: Targets::new(targets),
                    offline,
                };
                let mut next = Instant::now();
                let mut retry = Instant::now();
                loop {
                    if !lock(&manager.node).is_ok_and(|n| !n.network.stopped) {
                        break;
                    }
                    if automatic && let Ok(mut n) = lock(&manager.node) {
                        let hub = &mut n.network.live;
                        if hub.disabled {
                            listener = None;
                            hub.listening = None;
                            hub.bind_error = false;
                            retry = Instant::now();
                            for l in hub.links.values().filter(|l| l.inbound) {
                                if let Some(s) = &l.socket {
                                    let _ = s.shutdown(Shutdown::Both);
                                }
                            }
                        } else if listener.is_none() && Instant::now() >= retry {
                            let addr = SocketAddr::from(([0, 0, 0, 0], net.p2p_port()));
                            match TcpListener::bind(addr).and_then(|s| {
                                s.set_nonblocking(true)?;
                                Ok(s)
                            }) {
                                Ok(s) => {
                                    listener = Some(s);
                                    hub.listening = Some(addr);
                                    hub.bind_error = false;
                                }
                                Err(e) => {
                                    eprintln!("P2P listen failed: {e}");
                                    hub.bind_error = true;
                                    retry = Instant::now() + Duration::from_secs(60);
                                }
                            }
                        }
                    }
                    if let Err(e) = manager.poll(listener.as_ref()) {
                        eprintln!("P2P supervisor: {e}");
                    }
                    if !offline && Instant::now() >= next {
                        if let Err(e) = manager.wallet_tick() {
                            eprintln!("P2P wallet: {e}");
                        }
                        next = Instant::now() + Duration::from_secs(1);
                    }
                    thread::park_timeout(TICK);
                }
                for (_, handle) in manager.workers.drain() {
                    let _ = handle.join();
                }
            },
        )?);
        Ok(service)
    }
    pub(in crate::node) fn stop(&mut self) {
        if let Some(h) = self.supervisor.take() {
            {
                let mut n = self.node.lock().unwrap_or_else(|e| e.into_inner());
                n.network.stopped = true;
                n.network.live.close();
            }
            h.thread().unpark();
            let _ = h.join();
            let mut n = self.node.lock().unwrap_or_else(|e| e.into_inner());
            n.network.live = Hub::default();
            n.connections = 0;
            n.network.checked = None;
        }
    }
}
impl Drop for Service {
    fn drop(&mut self) {
        self.stop();
    }
}

// Resolve explicit hostnames without retaining a wallet or delaying shutdown.
struct Targets {
    hosts: Vec<String>,
    addresses: Vec<SocketAddr>,
    pending: Option<mpsc::Receiver<Vec<SocketAddr>>>,
    refresh: Instant,
}
impl Targets {
    fn new(hosts: Vec<String>) -> Self {
        Self {
            hosts,
            addresses: vec![],
            pending: None,
            refresh: Instant::now(),
        }
    }
    fn update(&mut self) -> Result<()> {
        if let Some(rx) = &self.pending {
            match rx.try_recv() {
                Ok(v) => self.addresses = v,
                Err(mpsc::TryRecvError::Empty) => return Ok(()),
                Err(_) => self.addresses.clear(),
            }
            self.pending = None;
            self.refresh = Instant::now()
                + Duration::from_secs(if self.addresses.is_empty() { 15 } else { 600 });
        }
        if !self.hosts.is_empty() && Instant::now() >= self.refresh {
            let (tx, rx) = mpsc::channel();
            let hosts = self.hosts.clone();
            thread::Builder::new()
                .name("sora-resolver".into())
                .spawn(move || {
                    let mut peers = vec![];
                    for host in hosts {
                        if let Ok(items) = host.to_socket_addrs() {
                            for addr in items.take(4) {
                                if !addr.ip().is_unspecified()
                                    && !addr.ip().is_multicast()
                                    && addr.port() != 0
                                    && !peers.contains(&addr)
                                {
                                    peers.push(addr)
                                }
                            }
                        }
                    }
                    let _ = tx.send(peers);
                })?;
            self.pending = Some(rx);
        }
        Ok(())
    }
}

struct Manager {
    node: Shared,
    nonce: [u8; 8],
    workers: HashMap<SocketAddr, JoinHandle<Result<()>>>,
    due: HashMap<SocketAddr, Instant>,
    targets: Targets,
    offline: bool,
}
impl Manager {
    fn poll(&mut self, listener: Option<&TcpListener>) -> Result<()> {
        let done: Vec<_> = self
            .workers
            .iter()
            .filter_map(|(&a, h)| h.is_finished().then_some(a))
            .collect();
        for addr in done {
            let end = self
                .workers
                .remove(&addr)
                .unwrap()
                .join()
                .unwrap_or_else(|_| Err("peer worker stopped".into()));
            let mut n = lock(&self.node)?;
            let Some(link) = n.network.live.links.remove(&addr) else {
                continue;
            };
            if link.remote.is_some() {
                n.connections -= 1;
            }
            if n.network.live.leader == Some(addr) {
                n.network.live.leader = None;
            }
            if !link.inbound {
                self.due.insert(
                    addr,
                    Instant::now()
                        + Duration::from_secs(if link.verified.is_some() { 3 } else { 15 }),
                );
                if let Some(b) = &mut n.network.book {
                    b.finish(addr, false, now()?);
                }
                let (h, id) = n.tip();
                let remaining = n.network.live.matched(id).max_by_key(|(_, t)| *t);
                n.network.checked = remaining.map(|(a, t)| (id, a, t));
                if remaining.is_none() && n.network.live.leader.is_none() {
                    n.sync_result = Some(false);
                    n.network.active = Some(addr);
                    n.network
                        .failed(end.as_ref().err().map_or("closed", |e| problem(&**e)), h);
                }
            }
        }
        if let Some(l) = listener {
            for _ in 0..16 {
                match l.accept() {
                    Ok((s, addr)) => self.spawn(addr, Some(s))?,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                    Err(e) => return Err(e.into()),
                }
            }
        }
        if self.offline {
            return Ok(());
        }
        self.targets.update()?;
        self.due.retain(|_, t| *t > Instant::now());
        let mut avoid: HashSet<_> = self
            .workers
            .keys()
            .chain(self.due.keys())
            .copied()
            .collect();
        let (dial, cache) = {
            let mut n = lock(&self.node)?;
            let room = OUTBOUND
                .saturating_sub(n.network.live.links.values().filter(|l| !l.inbound).count());
            let mut dial = vec![];
            let mut cache = None;
            if let Some(b) = &mut n.network.book {
                b.refresh(now()?);
                for _ in 0..room.min(4) {
                    let Some(addr) = b.next(&avoid, false) else {
                        break;
                    };
                    avoid.insert(addr);
                    dial.push(addr);
                }
                cache = b.cache();
            } else {
                dial.extend(
                    self.targets
                        .addresses
                        .iter()
                        .filter(|a| !avoid.contains(a))
                        .copied()
                        .take(room),
                );
                if self.targets.addresses.is_empty()
                    && !self.targets.hosts.is_empty()
                    && n.connections == 0
                {
                    if self.targets.pending.is_some() {
                        n.network.stage("dns");
                    } else if n.network.phase != "retry" {
                        let h = n.tip().0;
                        n.network.failed("dns", h);
                    }
                }
            }
            (dial, cache)
        };
        if let Some((path, text)) = cache
            && let Err(e) = discovery::persist(&path, &text)
        {
            eprintln!("Peer cache: {e}");
        }
        for addr in dial {
            self.spawn(addr, None)?;
        }
        Ok(())
    }

    fn spawn(&mut self, addr: SocketAddr, stream: Option<TcpStream>) -> Result<()> {
        let inbound = stream.is_some();
        let mut n = lock(&self.node)?;
        if n.network.stopped || (inbound && n.network.live.disabled) {
            return Ok(());
        }
        let links = &mut n.network.live.links;
        if links.contains_key(&addr)
            || (inbound
                && (links.values().filter(|p| p.inbound).count() >= INBOUND
                    || links
                        .iter()
                        .filter(|(a, p)| {
                            p.inbound && a.ip().to_canonical() == addr.ip().to_canonical()
                        })
                        .count()
                        >= PER_IP))
        {
            return Ok(());
        }
        let node = self.node.clone();
        let nonce = self.nonce;
        let offline = self.offline;
        let handle = thread::Builder::new()
            .name("sora-peer".into())
            .spawn(move || session::run(node, addr, stream, nonce, offline))?;
        links.insert(
            addr,
            Link {
                inbound,
                socket: None,
                remote: None,
                since: Instant::now(),
                verified: None,
            },
        );
        if !inbound && n.network.live.leader.is_none() && n.network.checked.is_none() {
            n.network.active = Some(addr);
            n.network.stage("tcp");
        }
        self.workers.insert(addr, handle);
        Ok(())
    }

    fn wallet_tick(&self) -> Result<()> {
        let ips = {
            let mut n = lock(&self.node)?;
            n.expire_pool();
            n.wallet.expire();
            let tip = n.tip().1;
            let ips: HashSet<IpAddr> = n
                .network
                .live
                .matched(tip)
                .map(|(addr, _)| addr.ip().to_canonical())
                .collect();
            n.wallet.minter.retain_peers(&ips);
            if !n.ready() || !n.wallet.minter.active() || ips.is_empty() {
                n.network.live.proposal = None;
            }
            if !n.ready() || ips.is_empty() || n.network.stopped {
                return Ok(());
            }
            // Revalidate wallet payments through the same pool policy. A
            // paused or stale payment can never be served by getdata.
            let payments = {
                let mut q = n.db.prepare("SELECT txid,raw FROM pending ORDER BY time")?;
                let mut rows = q.query([])?;
                let mut payments = Vec::new();
                let mut bytes = 0;
                while let Some(row) = rows.next()? {
                    let id = row.get::<_, Hash>(0)?;
                    if n.pool.get(&id).is_some() || n.network.pause_relay.contains(&id) {
                        continue;
                    }
                    let raw = row.get::<_, Vec<u8>>(1)?;
                    if n.net.hash(&raw) != id {
                        return Err("outbox mismatch".into());
                    }
                    bytes += raw.len();
                    payments.push(raw);
                    if payments.len() == 128 || bytes >= 2 * MAX_BLOCK {
                        break;
                    }
                }
                payments
            };
            for raw in payments {
                let _ = n.receive_tx(raw);
            }
            if !n.wallet.minter.active()
                || n.network
                    .live
                    .proposal
                    .as_ref()
                    .is_some_and(|p| p.parent == tip)
            {
                return Ok(());
            }
            ips
        };
        for ip in ips {
            if let Some(raw) = wallet::mint::current(&self.node, ip)? {
                let h = Header::decode(&raw[..80])?;
                let mut n = lock(&self.node)?;
                if n.tip().1 == h.previous
                    && n.ready()
                    && n.wallet.minter.active()
                    && !n.network.stopped
                {
                    n.network.live.proposal = Some(Proposal {
                        parent: h.previous,
                        hash: h.hash(n.net),
                        raw: Arc::new(raw),
                    });
                }
                break;
            }
        }
        Ok(())
    }
}
