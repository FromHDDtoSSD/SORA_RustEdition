//! Mainnet-only outbound address discovery. A seed or an addr message
//! supplies endpoints, never chain state. Explicit connections bypass this.
pub(super) mod legacy;
use super::{
    Result, now,
    sync::{self, Shared, lock},
};
use crate::{
    MAINNET_PEERS,
    block::{compact_size, fixed},
};
use serde_json::{Value, json};
use std::{
    collections::HashSet,
    fs,
    io::{Read, Write},
    net::{IpAddr, Ipv6Addr, SocketAddr, ToSocketAddrs},
    path::{Path, PathBuf},
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};

// The lookup column (not the source label) in src/net.cpp strDNSSeed.
pub(super) const SEEDS: [&str; 5] = [
    "www.iuec-recovery.jp",
    "dns1.junkhdd.com",
    "dns3.junkhdd.com",
    "dns5.junkhdd.com",
    "dns7.junkhdd.com",
];
const PORTS: [u16; 2] = [21587, 6350];
const MAX_ADVERTISED: usize = 128;
const MAX_AGE: u32 = 30 * 86400;
const INTERVAL: Duration = Duration::from_secs(1800);

fn endpoint(ip: IpAddr, port: u16) -> Option<SocketAddr> {
    if !PORTS.contains(&port) {
        return None;
    }
    let ip = ip.to_canonical();
    // Do not let a DNS answer, cache record or unauthenticated peer
    // redirect an automatic outbound connection into private networks.
    let public = match ip {
        IpAddr::V4(v) => {
            let [a, b, c, _] = v.octets();
            !(a == 0
                || a >= 224
                || v.is_private()
                || v.is_loopback()
                || v.is_link_local()
                || v.is_documentation()
                || (a == 100 && (64..=127).contains(&b))
                || (a == 192 && ((b == 0 && c == 0) || (b == 88 && c == 99)))
                || (a == 198 && matches!(b, 18 | 19)))
        }
        IpAddr::V6(v) => {
            let [a, b, ..] = v.segments();
            (0x2000..=0x3fff).contains(&a)
                && a != 0x2002
                && !(a == 0x2001 && (b < 0x0200 || b == 0x0db8))
                && !(a == 0x3fff && b < 0x1000)
        }
    };
    public.then_some(SocketAddr::new(ip, port))
}
fn prefix(addr: SocketAddr) -> u64 {
    match addr.ip() {
        IpAddr::V4(v) => u64::from(u32::from(v) >> 16),
        IpAddr::V6(v) => (1 << 32) | (u128::from(v) >> 96) as u64,
    }
}
fn recent(stamp: u32, time: u32) -> bool {
    stamp != 0 && stamp <= time.saturating_add(600) && time.saturating_sub(stamp) <= MAX_AGE
}

// src/protocol.h CAddress::SerializationOp initializes its local nVersion
// to zero. This C++ tree therefore emits 26 bytes per entry even on modern
// connections. Also accept a homogeneous, timestamped CAddress vector.
// Both have LE services, a network-order IP (IPv4 mapped), and BE port.
fn addresses(mut data: &[u8], time: u32) -> Result<Vec<SocketAddr>> {
    let count = compact_size(&mut data)?;
    if count > 1000 || (data.len() != 26 * count && data.len() != 30 * count) {
        return Err("invalid addr size".into());
    }
    let timestamped = data.len() == 30 * count;
    let mut found = Vec::new();
    let mut seen = HashSet::new();
    for _ in 0..count {
        let stamp = if timestamped {
            u32::from_le_bytes(fixed(&mut data)?)
        } else {
            time
        };
        let services = u64::from_le_bytes(fixed(&mut data)?);
        let ip = Ipv6Addr::from(fixed::<16>(&mut data)?);
        let port = u16::from_be_bytes(fixed(&mut data)?);
        if services & 1 != 0
            && recent(stamp, time)
            && let Some(addr) = endpoint(ip.into(), port)
            && seen.insert(addr)
        {
            found.push(addr);
        }
    }
    Ok(found)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Source {
    Imported,
    Seed,
    Dns,
    Learned,
    Cache,
}
struct Entry {
    address: SocketAddr,
    source: Source,
    expires: u32,
    last_good: u32,
    attempts: u8,
    due: Instant,
    asked: Option<Instant>,
}
struct Query {
    name: &'static str,
    answers: Option<mpsc::Receiver<Vec<IpAddr>>>,
    due: Instant,
}
pub(super) struct Book {
    entries: Vec<Entry>,
    queries: Vec<Query>,
    dns: HashSet<IpAddr>,
    file: PathBuf,
    last_save: Option<Instant>,
    collecting: bool,
    trying: Option<SocketAddr>,
    attempts: u64,
}

impl Book {
    pub(super) fn open(dir: &Path) -> Result<Self> {
        let mut book = Self {
            entries: Vec::new(),
            queries: SEEDS
                .map(|name| Query {
                    name,
                    answers: None,
                    due: Instant::now(),
                })
                .into(),
            dns: HashSet::new(),
            file: dir.join("peers-rust-v1.txt"),
            last_save: None,
            collecting: false,
            trying: None,
            attempts: 0,
        };
        // Imported endpoints are hints. Do not carry a C++ success, clock,
        // source address or bucket secret over into our verification state.
        match legacy::saved(dir) {
            Ok(peers) => {
                for peer in peers {
                    book.insert(peer, Source::Imported, u32::MAX);
                }
            }
            Err(e) => eprintln!("Ignoring invalid imported peer list: {e}"),
        }
        for peer in MAINNET_PEERS.into_iter().chain(["202.229.98.202:21587"]) {
            book.insert(peer.parse()?, Source::Seed, u32::MAX);
        }
        let time = now()?;
        // Retain the separate cache of previously matched peers.
        if let Ok(meta) = book.file.symlink_metadata()
            && meta.is_file()
            && meta.len() <= 8192
            && let Ok(file) = fs::File::open(&book.file)
        {
            let mut text = String::new();
            if file.take(8193).read_to_string(&mut text).is_ok() && text.len() <= 8192 {
                for line in text.lines().take(32) {
                    if let Some((stamp, host)) = line.split_once(' ')
                        && let (Ok(stamp), Ok(host)) =
                            (stamp.parse::<u32>(), host.parse::<SocketAddr>())
                        && recent(stamp, time)
                        && let Some(addr) = endpoint(host.ip(), host.port())
                    {
                        book.insert(addr, Source::Cache, stamp.saturating_add(MAX_AGE));
                    }
                }
            }
        }
        Ok(book)
    }
    fn insert(&mut self, address: SocketAddr, source: Source, expires: u32) {
        if let Some(e) = self.entries.iter_mut().find(|e| e.address == address) {
            if source == Source::Dns && matches!(e.source, Source::Learned | Source::Cache) {
                e.source = Source::Dns;
            }
            if e.source == source {
                e.expires = e.expires.max(expires);
            }
            return;
        }
        if source == Source::Learned
            && (self
                .entries
                .iter()
                .filter(|e| e.source == Source::Learned)
                .count()
                >= MAX_ADVERTISED
                || self
                    .entries
                    .iter()
                    .filter(|e| prefix(e.address) == prefix(address))
                    .count()
                    >= 4)
        {
            return;
        }
        self.entries.push(Entry {
            address,
            source,
            expires,
            last_good: 0,
            attempts: 0,
            due: Instant::now(),
            asked: None,
        });
    }
    pub(super) fn refresh(&mut self, time: u32) {
        self.entries.retain(|e| e.expires >= time);
        let mut results = Vec::new();
        for q in &mut self.queries {
            if let Some(rx) = &q.answers {
                let ips = match rx.try_recv() {
                    Ok(answers) => answers,
                    Err(mpsc::TryRecvError::Empty) => continue,
                    Err(mpsc::TryRecvError::Disconnected) => vec![],
                };
                q.answers = None;
                q.due = Instant::now()
                    + if ips.is_empty() {
                        Duration::from_secs(60)
                    } else {
                        INTERVAL
                    };
                results.extend(ips);
            } else if Instant::now() >= q.due {
                // At most one outstanding OS resolver call per seed.
                let (tx, rx) = mpsc::channel();
                let name = q.name;
                q.answers = Some(rx);
                let _ = thread::Builder::new()
                    .name("sora-dns".into())
                    .spawn(move || {
                        let addresses = (name, PORTS[0])
                            .to_socket_addrs()
                            .into_iter()
                            .flatten()
                            .filter_map(|addr| endpoint(addr.ip(), addr.port()))
                            .map(|addr| addr.ip())
                            .take(16)
                            .collect();
                        let _ = tx.send(addresses);
                    });
            }
        }
        for ip in results {
            self.dns.insert(ip);
            for port in PORTS {
                self.insert(
                    SocketAddr::new(ip, port),
                    Source::Dns,
                    time.saturating_add(3600),
                );
            }
        }
        self.dns
            .retain(|ip| self.entries.iter().any(|e| e.address.ip() == *ip));
    }
    pub(super) fn ask(&mut self, addr: SocketAddr) -> bool {
        self.collecting = self.request_due(addr);
        self.collecting
    }
    pub(super) fn request_due(&mut self, addr: SocketAddr) -> bool {
        if let Some(e) = self.entries.iter_mut().find(|e| e.address == addr)
            && e.asked.is_none_or(|at| at.elapsed() >= INTERVAL)
        {
            e.asked = Some(Instant::now());
            return true;
        }
        false
    }
    pub(super) fn learn(&mut self, data: &[u8]) -> Result<()> {
        if !self.collecting {
            return Ok(());
        }
        self.collecting = false;
        self.learn_reply(data)
    }
    // Persistent sessions track outstanding getaddr requests independently.
    pub(super) fn learn_reply(&mut self, data: &[u8]) -> Result<()> {
        let time = now()?;
        let mut candidates = addresses(data, time)?;
        if !candidates.is_empty() {
            let start = u32::from_le_bytes(super::wallet::random()?) as usize % candidates.len();
            candidates.rotate_left(start);
        }
        for addr in candidates.into_iter().take(24) {
            self.insert(addr, Source::Learned, time.saturating_add(86400));
        }
        Ok(())
    }
    pub(super) fn collecting(&self) -> bool {
        self.collecting
    }
    pub(super) fn next(&self, tried: &HashSet<SocketAddr>, explore: bool) -> Option<SocketAddr> {
        let now = Instant::now();
        // Alternate with seed and peer discovery so neither pool can crowd out the other.
        let prefer_imports = tried.len().is_multiple_of(2);
        self.entries
            .iter()
            .filter(|e| e.due <= now && !tried.contains(&e.address))
            .min_by_key(|e| {
                (
                    e.attempts > 0,
                    !explore && e.last_good == 0,
                    explore && e.last_good != 0,
                    (e.source == Source::Imported) != prefer_imports,
                    e.address.port() != PORTS[0],
                    e.due,
                )
            })
            .map(|e| e.address)
    }
    pub(super) fn finish(&mut self, addr: SocketAddr, matched: bool, time: u32) {
        self.collecting = false;
        self.trying = None;
        self.attempts += 1;
        if let Some(e) = self.entries.iter_mut().find(|e| e.address == addr) {
            if matched {
                e.attempts = 0;
                e.last_good = time;
                e.expires = e.expires.max(time.saturating_add(MAX_AGE));
                e.due = Instant::now();
            } else {
                e.attempts = e.attempts.saturating_add(1);
                e.due = Instant::now()
                    + Duration::from_secs(15u64 << e.attempts.min(6).saturating_sub(1));
            }
        }
    }
    pub(super) fn cache(&mut self) -> Option<(PathBuf, String)> {
        if self
            .last_save
            .is_some_and(|t| t.elapsed() < Duration::from_secs(600))
        {
            return None;
        }
        let mut good: Vec<_> = self.entries.iter().filter(|e| e.last_good != 0).collect();
        good.sort_by_key(|e| std::cmp::Reverse(e.last_good));
        if good.is_empty() {
            return None;
        }
        self.last_save = Some(Instant::now());
        let text = good
            .iter()
            .take(32)
            .map(|e| format!("{} {}\n", e.last_good, e.address))
            .collect();
        Some((self.file.clone(), text))
    }
    pub(super) fn info(&self) -> Value {
        json!({"candidates":self.entries.len(),"dns":self.dns.len(),
            "resolving":self.queries.iter().filter(|q|q.answers.is_some()).count(),
            "learned":self.entries.iter().filter(|e|e.source==Source::Learned).count(),
            "imported":self.entries.iter().filter(|e|e.source==Source::Imported).count(),
            "cached":self.entries.iter().filter(|e|e.source==Source::Cache).count(),
            "trying":self.trying,"attempts":self.attempts,
            "due":self.entries.iter().map(|e|e.due.saturating_duration_since(Instant::now()).as_secs()).min()})
    }
}

pub(super) fn persist(file: &Path, text: &str) -> Result<()> {
    let temp = file.with_extension(format!(
        "tmp-{}",
        u64::from_le_bytes(super::wallet::random()?)
    ));
    let mut out = super::server::private_file(&temp)?;
    out.write_all(text.as_bytes())?;
    out.sync_all()?;
    drop(out);
    fs::rename(temp, file)?;
    Ok(())
}

pub(super) fn round(node: &Shared) -> Result<()> {
    round_with(node, |addr| sync::download(node, addr))
}
fn round_with(node: &Shared, mut connect: impl FnMut(SocketAddr) -> Result<u32>) -> Result<()> {
    let mut tried = HashSet::new();
    let mut matched = 0;
    let mut problem = None;
    let start = Instant::now();
    while tried.len() < 16 && matched < 3 {
        let (next, pending) = {
            let mut n = lock(node)?;
            if n.network.stopped {
                return Err("sync stopped".into());
            }
            let book = n.network.book.as_mut().ok_or("discovery disabled")?;
            book.refresh(now()?);
            // Keep trying new peers even if three old ones still respond.
            book.trying = book.next(&tried, matched == 1);
            (
                book.trying,
                book.queries.iter().any(|q| q.answers.is_some()),
            )
        };
        let Some(addr) = next else {
            if pending && start.elapsed() < Duration::from_secs(15) {
                thread::sleep(Duration::from_millis(100));
                continue;
            }
            break;
        };
        tried.insert(addr);
        let result = connect(addr);
        match &result {
            Ok(count) => {
                matched += 1;
                eprintln!("{addr} +{count} blocks, height {}", lock(node)?.tip().0);
            }
            Err(e) => {
                problem.get_or_insert(sync::problem(&**e));
                eprintln!("{addr}: {e}");
            }
        }
        if let Some(book) = &mut lock(node)?.network.book {
            book.finish(addr, result.is_ok(), now()?);
        }
    }
    let saved = {
        let mut n = lock(node)?;
        if !tried.is_empty() {
            n.sync_result = Some(matched > 0);
            n.network.problem = if matched > 0 { None } else { problem };
        }
        if matched > 0 {
            n.network.stage("matched");
        }
        n.network.book.as_mut().and_then(Book::cache)
    };
    if let Some((path, text)) = saved
        && let Err(e) = persist(&path, &text)
    {
        eprintln!("Peer cache not saved: {e}");
    }
    if matched == 0 {
        return Err("no peer synchronized".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests;
