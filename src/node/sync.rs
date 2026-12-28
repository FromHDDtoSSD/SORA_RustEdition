//! P2P primitives and finite synchronization for --once.
//! Normal GUI and daemon operation use the full-duplex live sessions.
pub(super) mod live;
mod transactions;
use super::{Node, Result, script::compact};
use crate::{
    Hash, Network,
    block::{Header, MAX_BLOCK, compact_size, fixed},
    wire::{self, Socket, read_frame, write_frame},
};
use rusqlite::OptionalExtension;
use std::{
    net::{SocketAddr, TcpStream},
    sync::{Arc, Mutex, MutexGuard},
    time::{Duration, Instant},
};
use transactions::Flow;

pub(super) type Shared = Arc<Mutex<Node>>;
pub(super) fn lock(node: &Shared) -> Result<MutexGuard<'_, Node>> {
    node.lock().map_err(|_| "node lock poisoned".into())
}
// Wallet policy only. Never treat the height of a bootstrap file, a
// successful TCP handshake or a peer's version field as tip confirmation.
const VERIFIED_HISTORY: u32 = 1_414_743;
const CHECK_TTL: Duration = Duration::from_secs(90);

#[derive(Default)]
pub(super) struct Status {
    pub(super) book: Option<super::discovery::Book>,
    pub(super) live: live::Hub,
    checked: Option<(Hash, SocketAddr, Instant)>,
    target_seen: Option<Instant>,
    pub(super) stopped: bool,
    pub(super) socket: Option<TcpStream>,
    pub(super) pause_relay: std::collections::HashSet<Hash>,
    pub(super) phase: &'static str,
    changed: Option<Instant>,
    advanced: Option<Instant>,
    active: Option<SocketAddr>,
    failed: Option<(&'static str, &'static str, Option<SocketAddr>, u32, Instant)>,
    pub(super) problem: Option<&'static str>,
    sent: std::collections::HashMap<(Hash, SocketAddr), (Instant, bool)>,
}
impl Status {
    pub(super) fn stage(&mut self, phase: &'static str) {
        self.phase = phase;
        self.changed = Some(Instant::now());
    }
    pub(super) fn failed(&mut self, problem: &'static str, h: u32) {
        self.failed = Some((self.phase, problem, self.active, h, Instant::now()));
        self.problem = Some(problem);
        self.active = None;
        self.socket = None;
        self.stage("retry");
    }
    pub(super) fn diagnostics(&self, h: u32, ready: bool, offline: bool) -> serde_json::Value {
        use serde_json::json;
        let phase = if offline {
            "offline"
        } else if self.phase.is_empty() {
            "discovery"
        } else if self.phase == "matched" && !ready {
            "stale"
        } else {
            self.phase
        };
        let age = |t: Instant| t.elapsed().as_secs();
        let last=self.failed.map(|(step,why,peer,height,at)|json!({"phase":step,"problem":why,"peer":peer,"height":height,"age":age(at)}));
        json!({"phase":phase,"elapsed":self.changed.map(age),"lastblock":self.advanced.map(age),"peer":self.active,
               "height":h,"failure":last,"held":self.pause_relay.len()})
    }
    pub(super) fn peer(&self) -> Option<SocketAddr> {
        self.checked.map(|(_, addr, _)| addr)
    }
    pub(super) fn delivery(&self, id: &Hash) -> &'static str {
        let mut result = "queued";
        for ((tx, _), (_, echoed)) in &self.sent {
            if tx == id {
                if *echoed {
                    return "echoed";
                }
                result = "sent";
            }
        }
        result
    }
}
pub(super) fn problem(e: &(dyn std::error::Error + 'static)) -> &'static str {
    use std::io::ErrorKind::*;
    match e.downcast_ref::<std::io::Error>().map(std::io::Error::kind) {
        Some(std::io::ErrorKind::InvalidData) => "protocol",
        Some(std::io::ErrorKind::NetworkUnreachable | std::io::ErrorKind::HostUnreachable) => {
            "unreachable"
        }
        Some(PermissionDenied) => "denied",
        Some(ConnectionRefused) => "refused",
        Some(TimedOut | WouldBlock) => "timeout",
        Some(ConnectionAborted | ConnectionReset | UnexpectedEof) => "closed",
        _ if e.is::<rusqlite::Error>() => "database",
        _ if e.to_string().starts_with("batch at height") => "validation",
        _ if e.to_string().contains("peer cannot confirm") => "behind",
        _ if e.to_string().contains("tip not matched") => "mismatch",
        _ if e.to_string().contains("empty block inventory")
            || e.to_string().contains("no progress") =>
        {
            "empty"
        }
        _ => "unverified",
    }
}
fn freshness(height: u32, time: u32, now: u32) -> bool {
    height >= VERIFIED_HISTORY
        && now.saturating_sub(time) <= 7200
        && time.saturating_sub(now) <= 600
}
impl Node {
    pub(super) fn ready(&self) -> bool {
        let (h, hash) = self.tip();
        self.sync_result == Some(true)
            && self.peer_height == Some(h)
            && self
                .network
                .checked
                .is_some_and(|(id, _, at)| id == hash && at.elapsed() <= CHECK_TTL)
            && (self.net == Network::Test
                || super::now().is_ok_and(|now| freshness(h, self.index[h as usize].time, now)))
    }
    fn observe(&mut self, height: u32) {
        if self.peer_height.is_none_or(|old| height >= old)
            || self
                .network
                .target_seen
                .is_none_or(|t| t.elapsed() > CHECK_TTL)
        {
            self.peer_height = Some(height);
            self.network.target_seen = Some(Instant::now());
        }
    }
}

// C++ block_process.cpp accepts "tx" directly. A subsequent getdata(MSG_TX)
// can return the exact bytes from its relay cache or mempool. A pong alone
// is never an acknowledgement, and neither message is a block confirmation.
fn echoed(
    net: Network,
    socket: &mut Socket,
    raw: &[u8],
    id: Hash,
    flow: &mut Flow,
) -> Result<bool> {
    let nonce = super::wallet::random::<8>()?;
    let mut query = vec![1, 1, 0, 0, 0];
    query.extend(id);
    write_frame(net, socket, "getdata", &query)?;
    write_frame(net, socket, "ping", &nonce)?;
    for _ in 0..32 {
        let (cmd, data) = read_frame(net, socket, MAX_BLOCK)?;
        match cmd.as_str() {
            "tx" if data == raw => return Ok(true),
            "tx" => flow.buffer(data),
            "inv" => flow.announce(&data)?,
            "ping" if data.len() == 8 => write_frame(net, socket, "pong", &data)?,
            "pong" if data == nonce => break,
            "notfound" | "reject" => break,
            _ => {}
        }
    }
    Ok(false)
}
fn relay(
    node: &Shared,
    net: Network,
    addr: SocketAddr,
    socket: &mut Socket,
    flow: &mut Flow,
) -> Result<()> {
    let outgoing = {
        let current = lock(node)?;
        if net == Network::Main && !current.ready() {
            return Ok(());
        }
        current.outgoing()?
    };
    for raw in outgoing {
        let tx = crate::block::Transaction::decode(net, &raw)?;
        if net == Network::Main {
            let n = lock(node)?;
            if !n.ready() {
                break;
            }
            if n.network.pause_relay.contains(&tx.id) {
                continue;
            }
            if n.network
                .sent
                .get(&(tx.id, addr))
                .is_some_and(|(at, _)| at.elapsed() < Duration::from_secs(300))
            {
                continue;
            }
            // Recheck restored payments against the current active chain.
            if !n
                .db
                .prepare("SELECT 1 FROM pending WHERE txid=? AND raw=?")?
                .exists(rusqlite::params![tx.id, &raw])?
            {
                return Err("outbox mismatch".into());
            }
            for (i, prev) in tx.inputs.iter().enumerate() {
                let coin = super::Coin::lookup(&n.db, prev)?;
                super::script::spend(&n.verifier, net, &tx, i, &coin.script, coin.value)?;
            }
        }
        socket.renew();
        write_frame(net, socket, "tx", &raw)?;
        let seen = if net == Network::Main {
            echoed(net, socket, &raw, tx.id, flow)
        } else {
            Ok(false)
        };
        let mut n = lock(node)?;
        let old = n
            .network
            .sent
            .entry((tx.id, addr))
            .or_insert((Instant::now(), false));
        old.0 = Instant::now();
        old.1 |= seen?;
    }
    Ok(())
}
fn locator(node: &Node, start: usize) -> Vec<u8> {
    let mut hashes = vec![];
    let mut step = 1;
    let mut i = start;
    loop {
        hashes.push(node.index[i].hash);
        if i == 0 {
            break;
        }
        i = i.saturating_sub(step);
        if hashes.len() > 10 {
            step *= 2;
        }
    }
    let mut data = vec![0; 4]; // CBlockLocator::nVersion is always zero.
    compact(&mut data, hashes.len());
    for id in hashes {
        data.extend(id);
    }
    data.extend([0; 32]);
    data
}
pub(super) fn inventory(ids: &[Hash]) -> Vec<u8> {
    let mut buf = vec![];
    compact(&mut buf, ids.len());
    for hash in ids {
        buf.extend(2u32.to_le_bytes());
        buf.extend(hash);
    }
    buf
}
pub(super) fn blocks(data: &[u8]) -> Result<Vec<Hash>> {
    let ids = transactions::items(data)?
        .filter_map(|(kind, id)| (kind == 2).then_some(id))
        .take(501)
        .collect::<Vec<_>>();
    if ids.len() > 500 {
        return Err("oversized block inventory".into());
    }
    Ok(ids)
}
fn receive(
    node: &Shared,
    net: Network,
    s: &mut Socket,
    want: &str,
    flow: &mut Flow,
) -> Result<Vec<u8>> {
    if want == "addr" {
        s.short_wait();
    } else {
        s.renew();
    }
    for _ in 0..64 {
        let (cmd, data) = read_frame(net, s, transactions::FRAME)?;
        match cmd.as_str() {
            "ping" if data.len() == 8 => write_frame(net, s, "pong", &data)?,
            "addr" => {
                if let Some(book) = &mut lock(node)?.network.book {
                    book.learn(&data)?;
                }
                if want == "addr" {
                    return Ok(data);
                }
            }
            "checkpoint" if net == Network::Main => {
                super::checkpoints::record(&*lock(node)?, &data)?
            }
            "notfound" | "reject" => return Err("peer rejected request".into()),
            "tx" => flow.buffer(data),
            "inv" => {
                flow.announce(&data)?;
                if want == "inv" && (data == [0] || !blocks(&data)?.is_empty()) {
                    return Ok(data);
                }
            }
            "block" if data.len() > MAX_BLOCK => return Err("oversized block".into()),
            cmd if cmd == want => return Ok(data),
            _ => {}
        }
    }
    Err("peer response limit exceeded".into())
}
fn height(node: &Node, id: Hash) -> Result<Option<u32>> {
    #[cfg(all(feature = "gui", feature = "storage"))]
    if let Some(h) = node.cached_height(id) {
        return Ok(Some(h));
    }
    Ok(node
        .db
        .query_row("SELECT height FROM blocks WHERE hash=?", [id], |row| {
            row.get(0)
        })
        .optional()?)
}
struct Connection<'a>(&'a Shared);
impl Drop for Connection<'_> {
    fn drop(&mut self) {
        if let Ok(mut node) = self.0.lock() {
            node.connections -= 1;
        }
    }
}

pub(super) fn download(node: &Shared, addr: SocketAddr) -> Result<u32> {
    let (net, start_height) = {
        let mut n = lock(node)?;
        if n.network.stopped {
            return Err("sync stopped".into());
        }
        n.network.active = Some(addr);
        n.network.stage("tcp");
        (n.net, n.tip().0)
    };
    let result = (|| -> Result<u32> {
        let socket = Socket::connect(addr, Duration::from_secs(12))?;
        {
            let mut n = lock(node)?;
            if n.network.stopped {
                return Err("sync stopped".into());
            }
            n.network.stage("handshake");
            n.network.socket = Some(socket.cancel_handle()?);
        }
        let (socket, remote) = wire::handshake_from(net, addr, start_height, socket)?;
        exchange(node, addr, socket, remote)
    })();
    let mut n = lock(node)?;
    n.network.socket = None;
    if let Err(e) = &result {
        let h = n.tip().0;
        n.network.failed(problem(&**e), h);
    } else {
        n.network.stage("matched");
        n.network.problem = None;
        n.network.failed = None;
        n.network.active = None;
    }
    result
}

pub(super) fn exchange(
    node: &Shared,
    addr: SocketAddr,
    mut socket: Socket,
    remote: wire::Peer,
) -> Result<u32> {
    let (net, start_height) = {
        let n = lock(node)?;
        (n.net, n.tip().0)
    };
    lock(node)?.connections += 1;
    let _connection = Connection(node);
    let peer_height = u32::try_from(remote.height)?;
    let ask = lock(node)?
        .network
        .book
        .as_mut()
        .is_some_and(|book| book.ask(addr));
    if ask {
        lock(node)?.network.stage("peers");
        write_frame(net, &mut socket, "getaddr", &[])?;
    }
    lock(node)?.network.stage("tip");
    let behind = peer_height < start_height
        || (net == Network::Main && (peer_height == 0 || remote.services & 1 == 0));
    let mut flow = Flow::default();
    let result = if behind {
        Err("peer cannot confirm our tip".into())
    } else {
        pull(node, net, &mut socket, addr, peer_height, &mut flow)
    };
    if result.is_ok() {
        lock(node)?.network.stage("relay");
        relay(node, net, addr, &mut socket, &mut flow)?;
        if lock(node)?.ready() {
            // Failure of optional transaction discovery is not a failure of
            // chain sync. Never reuse a partially read frame after a timeout.
            let _ = flow.collect(node, net, &mut socket);
            broadcast_stake(node, addr, net, &mut socket)?;
            return result;
        }
    }
    // A behind peer can still introduce another node. Do not block chain
    // download on an optional reply or resume reading a broken frame.
    if ask
        && (behind || result.is_ok())
        && lock(node)?
            .network
            .book
            .as_ref()
            .is_some_and(|b| b.collecting())
    {
        if result.is_ok() {
            lock(node)?.network.stage("peers");
        }
        let _ = receive(node, net, &mut socket, "addr", &mut flow);
    }
    result
}
fn pull(
    node: &Shared,
    net: Network,
    socket: &mut Socket,
    addr: SocketAddr,
    peer_height: u32,
    flow: &mut Flow,
) -> Result<u32> {
    lock(node)?.observe(peer_height);
    let mut downloaded = 0;
    let mut matched = None;
    loop {
        let tip = lock(node)?.tip().0;
        if downloaded > 0 && tip >= peer_height || peer_height == 0 {
            break;
        }
        // Ask from one known predecessor on equal heights to detect forks
        // without relying on the peer sending an empty inventory.
        let start = if tip >= peer_height {
            peer_height - 1
        } else {
            tip
        };
        lock(node)?.network.stage("inventory");
        let request = locator(&*lock(node)?, start as usize);
        socket.renew();
        write_frame(net, socket, "getblocks", &request)?;
        let mut ids = blocks(&receive(node, net, socket, "inv", flow)?)?;
        // At the 500-block boundary C++ can announce its tip separately.
        if downloaded > 0
            && ids.len() == 1
            && (peer_height > tip + 1 || height(&*lock(node)?, ids[0])?.is_some())
        {
            ids = blocks(&receive(node, net, socket, "inv", flow)?)?;
        }
        matched = ids.last().copied();
        if ids.is_empty() && tip < peer_height {
            return Err("empty block inventory before peer tip".into());
        }
        let mut first = 0;
        {
            let current = lock(node)?;
            while first < ids.len() && height(&current, ids[first])?.is_some() {
                first += 1;
            }
        }
        if first == ids.len() {
            if tip < peer_height {
                return Err("peer made no progress".into());
            }
            break;
        }
        let mut fork = Vec::new();
        let mut parent = None;
        let mut bytes = 0;
        for chunk in ids[first..].chunks(16) {
            {
                let mut current = lock(node)?;
                if current.network.stopped {
                    return Err("sync stopped".into());
                }
                current.network.stage("blocks");
            }
            write_frame(net, socket, "getdata", &inventory(chunk))?;
            // One durable commit per group. No lock is held while reading.
            let mut batch = Vec::with_capacity(chunk.len());
            for &id in chunk {
                let raw = receive(node, net, socket, "block", flow)?;
                batch.push((raw, id));
            }
            let mut current = lock(node)?;
            current.network.stage("verify");
            let first_header = Header::decode(batch[0].0.get(..80).ok_or("truncated block")?)?;
            if fork.is_empty() && first_header.previous == current.tip().1 {
                current.accept_peer_batch(&batch).map_err(
                    |e| -> Box<dyn std::error::Error + Send + Sync> {
                        if e.is::<rusqlite::Error>() {
                            e
                        } else {
                            format!("batch at height {}: {e}", current.index.len()).into()
                        }
                    },
                )?;
                current.network.advanced = Some(Instant::now());
                downloaded += batch.len() as u32;
            } else {
                for (raw, id) in batch {
                    let header = Header::decode(raw.get(..80).ok_or("truncated block")?)?;
                    if let Some((last, _)) = fork.last() {
                        if header.previous != *last {
                            return Err("unlinked fork".into());
                        }
                    } else {
                        parent =
                            Some(height(&current, header.previous)?.ok_or("unknown fork parent")?);
                    }
                    bytes += raw.len();
                    if bytes > 64 * 1024 * 1024 {
                        return Err("fork exceeds staging limit".into());
                    }
                    fork.push((id, raw));
                }
            }
        }
        if let Some(parent) = parent {
            if !lock(node)?.replace(parent, &fork)? {
                return Err("fork lacks chain trust".into());
            }
            lock(node)?.network.advanced = Some(Instant::now());
            downloaded += fork.len() as u32;
        }
    }
    {
        let mut n = lock(node)?;
        let (height, id) = n.tip();
        n.network.stage("tip");
        if height != peer_height || (height != 0 && matched != Some(id)) {
            return Err("peer tip not matched".into());
        }
        n.network.checked = Some((id, addr, Instant::now()));
        n.sync_result = Some(true);
    }
    Ok(downloaded)
}
fn broadcast_stake(
    node: &Shared,
    addr: SocketAddr,
    net: Network,
    socket: &mut Socket,
) -> Result<()> {
    if let Some(raw) = super::wallet::mint::current(node, addr.ip())? {
        // C++ block_process.cpp consumes a direct block message. A successful
        // write is not an acknowledgement. Only a later pull can credit it.
        let enabled = {
            let n = lock(node)?;
            n.wallet.minter.active()
                && n.ready()
                && !n.network.stopped
                && raw.get(4..36) == Some(n.tip().1.as_slice())
        };
        if enabled {
            socket.renew();
            write_frame(net, socket, "block", &raw)?;
        }
    }
    Ok(())
}
#[cfg(test)]
pub(super) fn serve_blocks(node: &Shared, mut stream: TcpStream) -> Result<()> {
    let net = lock(node)?.net;
    stream.set_read_timeout(Some(Duration::from_secs(30)))?;
    stream.set_write_timeout(Some(Duration::from_secs(30)))?;
    let (cmd, data) = read_frame(net, &mut stream, 1024)?;
    if cmd != "version" || data.len() < 85 {
        return Err("invalid version".into());
    }
    let mut version = wire::version(stream.peer_addr()?);
    version[4] = 1;
    let end = version.len();
    version[end - 4..].copy_from_slice(&lock(node)?.tip().0.to_le_bytes());
    write_frame(net, &mut stream, "version", &version)?;
    write_frame(net, &mut stream, "verack", &[])?;
    if read_frame(net, &mut stream, 0)?.0 != "verack" {
        return Err("verack expected".into());
    }
    let mut flow = Flow::default();
    loop {
        let (cmd, raw) = read_frame(net, &mut stream, transactions::FRAME)?;
        match cmd.as_str() {
            "ping" => write_frame(net, &mut stream, "pong", &raw)?,
            "getblocks" => {
                let mut data = raw.get(4..).ok_or("missing locator version")?;
                let n = compact_size(&mut data)?;
                if n > 101 || data.len() != 32 * (n + 1) {
                    return Err("invalid locator".into());
                }
                let ids = {
                    let current = lock(node)?;
                    let mut found = None;
                    for _ in 0..n {
                        let id = fixed(&mut data)?;
                        if found.is_none() {
                            found = height(&current, id)?;
                        }
                    }
                    let stop: Hash = fixed(&mut data)?;
                    current
                        .index
                        .iter()
                        .skip(found.ok_or("no common ancestor")? as usize + 1)
                        .take_while(|e| e.hash != stop)
                        .take(500)
                        .map(|e| e.hash)
                        .collect::<Vec<_>>()
                };
                write_frame(net, &mut stream, "inv", &inventory(&ids))?;
            }
            "tx" => {
                flow.transaction(node, net, raw)?;
                flow.request(node, net, &mut stream)?;
            }
            "inv" => {
                flow.announce(&raw)?;
                flow.request(node, net, &mut stream)?;
            }
            "mempool" if raw.is_empty() => {
                let ids = {
                    let mut n = lock(node)?;
                    n.expire_pool();
                    n.pool.ids().to_vec()
                };
                if !ids.is_empty() {
                    write_frame(net, &mut stream, "inv", &transactions::inventory_tx(&ids))?;
                }
            }
            "getdata" => transactions::data(node, net, &mut stream, &raw)?,
            "getaddr" => write_frame(net, &mut stream, "addr", &[0])?,
            _ => {}
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::{net::TcpListener, path::Path, thread};

    #[test]
    fn mainnet_tip_policy_and_ports() {
        let now = 1_800_000_000;
        assert!(freshness(VERIFIED_HISTORY, now, now));
        assert!(!freshness(VERIFIED_HISTORY - 1, now, now));
        assert!(!freshness(VERIFIED_HISTORY, now - 7201, now));
        assert!(!freshness(VERIFIED_HISTORY, now + 601, now));
        for addr in crate::MAINNET_PEERS {
            assert_eq!(
                addr.parse::<SocketAddr>().unwrap().port(),
                Network::Main.p2p_port()
            );
        }
        assert_eq!(Network::Main.p2p_port(), 21587);
        assert_eq!(Network::Main.rpc_port(), 21588);
    }
    #[test]
    fn echo_requires_identical_transaction() -> Result<()> {
        let net = Network::Main;
        let raw = include_bytes!("../../tests/data/qai4-wallet.tx");
        let id = crate::block::Transaction::decode(net, raw)?.id;
        for positive in [false, true] {
            let listener = TcpListener::bind("127.0.0.1:0")?;
            let addr = listener.local_addr()?;
            let t = thread::spawn(move || -> Result<()> {
                let (mut socket, _) = listener.accept()?;
                let (cmd, request) = read_frame(net, &mut socket, 37)?;
                assert_eq!(cmd, "getdata");
                assert_eq!(&request[..5], &[1, 1, 0, 0, 0]);
                assert_eq!(&request[5..], &id);
                let (cmd, nonce) = read_frame(net, &mut socket, 8)?;
                assert_eq!(cmd, "ping");
                let mut payload = raw.to_vec();
                if !positive {
                    payload[50] ^= 1;
                }
                write_frame(net, &mut socket, "tx", &payload)?;
                if !positive {
                    write_frame(net, &mut socket, "pong", &nonce)?;
                }
                Ok(())
            });
            let mut socket = Socket::connect(addr, Duration::from_secs(4))?;
            assert_eq!(
                echoed(net, &mut socket, raw, id, &mut Flow::default())?,
                positive
            );
            t.join().unwrap()?;
        }
        Ok(())
    }

    #[test]
    fn peer_ids_are_checked_before_batch_commit() -> Result<()> {
        let net = Network::Test;
        let data = include_bytes!("../../tests/data/testnet.dat");
        let mut src = Node::open(net, Path::new(":memory:"))?;
        src.import(&data[..])?;
        let mut batch = src
            .db
            .prepare("SELECT raw,hash FROM blocks WHERE height BETWEEN 1 AND 2 ORDER BY height")?
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
            .collect::<rusqlite::Result<Vec<(Vec<u8>, Hash)>>>()?;
        let mut dst = Node::open(net, Path::new(":memory:"))?;
        batch[1].1[1] ^= 1;
        assert!(dst.accept_peer_batch(&batch).is_err());
        assert_eq!(dst.tip().0, 0);
        assert_eq!(dst.index.len(), 1);
        batch[1].1[1] ^= 1;
        dst.accept_peer_batch(&batch)?;
        assert_eq!(dst.tip(), (2, batch[1].1));
        Ok(())
    }
}
