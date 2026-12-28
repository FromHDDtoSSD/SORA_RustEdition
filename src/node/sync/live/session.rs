use super::*;
use std::collections::VecDeque;

#[path = "chain.rs"]
mod chain;
use chain::Download;

const RECHECK: Duration = Duration::from_secs(if cfg!(test) { 2 } else { 25 });
const WINDOW: Duration = Duration::from_secs(15);
const PING: Duration = Duration::from_secs(45);

pub(super) fn run(
    node: Shared,
    addr: SocketAddr,
    stream: Option<TcpStream>,
    nonce: [u8; 8],
    offline: bool,
) -> Result<()> {
    let inbound = stream.is_some();
    let timeout = Duration::from_secs(10);
    let mut socket = match stream {
        Some(s) => {
            s.set_nodelay(true)?;
            Socket::from_stream(s, timeout)
        }
        None => Socket::connect(addr, timeout)?,
    };
    let (net, height) = {
        let mut n = lock(&node)?;
        if n.network.stopped {
            return Ok(());
        }
        n.network.live.links.get_mut(&addr).unwrap().socket = Some(socket.cancel_handle()?);
        if !inbound && n.network.live.leader.is_none() && n.network.checked.is_none() {
            n.network.active = Some(addr);
            n.network.stage("handshake");
        }
        (n.net, n.tip().0)
    };
    let mut hello = wire::version(addr);
    hello[4] = 1; // NODE_NETWORK, we serve validated blocks
    hello[72..80].copy_from_slice(&nonce);
    let end = hello.len();
    hello[end - 4..].copy_from_slice(&height.to_le_bytes());
    if !inbound {
        write_frame(net, &mut socket, "version", &hello)?;
    }
    let (cmd, data) = read_frame(net, &mut socket, 1024)?;
    if cmd != "version" || data.get(72..80) == Some(&nonce) {
        return Err("bad version or self connection".into());
    }
    let remote = wire::peer(&data)?;
    let target = u32::try_from(remote.height)?;
    if !inbound && net == Network::Main && (remote.services & 1 == 0 || target == 0) {
        return Err("peer cannot confirm our tip".into());
    }
    if inbound {
        write_frame(net, &mut socket, "version", &hello)?;
    }
    write_frame(net, &mut socket, "verack", &[])?;
    if read_frame(net, &mut socket, 0)?.0 != "verack" {
        return Err("verack expected".into());
    }
    let ask = {
        let mut n = lock(&node)?;
        if n.network.stopped {
            return Ok(());
        }
        n.network.live.links.get_mut(&addr).unwrap().remote = Some(remote);
        n.connections += 1;
        if !inbound {
            n.observe(target);
        }
        !inbound && n.network.book.as_mut().is_some_and(|b| b.request_due(addr))
    };
    let at = Instant::now();
    let mut session = Session {
        node,
        net,
        addr,
        socket,
        inbound,
        offline,
        asked: ask,
        download: Download::new(target),
        flow: Flow::default(),
        known: HashSet::new(),
        last_tip: None,
        offered: None,
        next_ping: at + PING,
        ping: None,
        window: at,
        frames: 0,
        rx: 0,
        upload: 0,
        next_pool: at,
        continue_after: None,
        lookups: 0,
        headers_sent: 0,
        next_push: at,
    };
    if ask {
        session.send("getaddr", &[])?;
    }
    session.run()
}

struct Session {
    node: Shared,
    net: Network,
    addr: SocketAddr,
    socket: Socket,
    inbound: bool,
    offline: bool,
    asked: bool,
    flow: Flow,
    download: Download,
    known: HashSet<Hash>,
    last_tip: Option<Hash>,
    offered: Option<Hash>,
    next_ping: Instant,
    ping: Option<[u8; 8]>,
    window: Instant,
    frames: usize,
    rx: usize,
    upload: usize,
    next_pool: Instant,
    continue_after: Option<Hash>,
    lookups: usize,
    headers_sent: usize,
    next_push: Instant,
}

impl Session {
    fn send(&mut self, cmd: &str, data: &[u8]) -> Result<()> {
        self.upload += data.len() + 24;
        if self.upload > 128 * 1024 * 1024 {
            return Err("peer upload limit".into());
        }
        write_frame(self.net, &mut self.socket, cmd, data)?;
        Ok(())
    }
    fn run(&mut self) -> Result<()> {
        loop {
            if lock(&self.node)?.network.stopped {
                return Ok(());
            }
            if self.window.elapsed() >= WINDOW {
                self.window = Instant::now();
                self.frames = 0;
                self.lookups = 0;
                self.headers_sent = 0;
                self.rx = 0;
                self.upload = 0;
                self.flow = Flow::default();
            }
            self.socket.renew();
            let at = Instant::now();
            if at >= self.next_ping {
                if self.ping.is_some() {
                    return Err("peer ping timed out".into());
                }
                let nonce = wallet::random::<8>()?;
                self.send("ping", &nonce)?;
                self.ping = Some(nonce);
                self.next_ping = at + PING;
            }
            self.chain_tick()?;
            if at >= self.next_push {
                self.push()?;
                self.next_push = at + TICK;
            }
            // Peek only between complete messages. Partial headers/payloads
            // always use one bounded deadline and are never re-framed.
            if self.socket.wait_frame(TICK)? {
                self.socket.renew();
                let (cmd, raw) = read_frame(self.net, &mut self.socket, transactions::FRAME)?;
                self.frames += 1;
                self.rx += raw.len() + 24;
                if self.frames > 8192 || self.rx > 128 * 1024 * 1024 {
                    return Err("peer receive limit".into());
                }
                self.handle(&cmd, raw)?;
            }
        }
    }

    fn handle(&mut self, cmd: &str, raw: Vec<u8>) -> Result<()> {
        match cmd {
            "ping" if raw.len() == 8 => self.send("pong", &raw)?,
            "pong" if self.ping.as_ref().is_some_and(|p| p.as_slice() == raw) => self.ping = None,
            "addr" if self.asked => {
                self.asked = false;
                if let Some(b) = &mut lock(&self.node)?.network.book {
                    b.learn_reply(&raw)?;
                }
            }
            "getaddr" if raw.is_empty() => self.send("addr", &[0])?,
            "checkpoint" if !self.inbound && self.net == Network::Main => {
                crate::node::checkpoints::record(&*lock(&self.node)?, &raw)?
            }
            "getblocks" | "getheaders" => self.serve_chain(&raw, cmd == "getheaders")?,
            "getdata" => self.serve_data(&raw)?,
            "headers" if !self.inbound => self.headers(&raw)?,
            "block" if !self.offline => self.block(raw)?,
            "inv" => {
                // Keep tx and block inventories independent even in a mixed message.
                let ids = blocks(&raw)?;
                if !self.offline
                    && (!ids.is_empty() || (raw == [0] && self.download.probe.is_some()))
                {
                    self.inventory(ids)?;
                }
                if self.allow_tx()? {
                    self.lookups += transactions::items(&raw)?.count().min(4096);
                    if self.lookups > 32768 {
                        return Err("peer inventory limit".into());
                    }
                    let ids: Vec<_> = transactions::items(&raw)?
                        .filter(|(kind, _)| *kind == 1)
                        .take(4096)
                        .map(|(_, id)| id)
                        .collect();
                    for id in &ids {
                        self.remember(*id);
                    }
                    self.flow.announce(&transactions::inventory_tx(&ids))?;
                    self.flow.request(&self.node, self.net, &mut self.socket)?;
                }
            }
            "tx" if self.allow_tx()? => {
                let id = self.net.hash(&raw);
                self.remember(id);
                self.flow.transaction(&self.node, self.net, raw)?;
                self.flow.request(&self.node, self.net, &mut self.socket)?;
                let mut n = lock(&self.node)?;
                if n.pool.get(&id).is_some()
                    && let Some(entry) = n.network.sent.get_mut(&(id, self.addr))
                {
                    entry.1 = true;
                }
            }
            "mempool" if raw.is_empty() && self.allow_tx()? => {
                let ids = lock(&self.node)?.pool.ids().to_vec();
                if !ids.is_empty() {
                    self.send("inv", &transactions::inventory_tx(&ids))?;
                }
            }
            "notfound" => {
                if !blocks(&raw)?.is_empty() && self.download.busy() {
                    return Err("requested block unavailable".into());
                }
                self.flow.unavailable(&raw)?;
            }
            "reject" if self.download.busy() => return Err("peer rejected request".into()),
            "version" | "verack" => return Err("duplicate version handshake".into()),
            _ => {}
        }
        Ok(())
    }
    fn allow_tx(&self) -> Result<bool> {
        let n = lock(&self.node)?;
        Ok(!n.network.stopped && (n.ready() || self.net == Network::Test || self.offline))
    }
    fn remember(&mut self, id: Hash) {
        if self.known.len() >= 8192 {
            self.known.clear();
        }
        self.known.insert(id);
    }

    // A pool snapshot includes newly promoted children, regardless of
    // which peer supplied the missing inputs. Relay only inventory and
    // recheck availability when the receiver requests the bytes.
    fn push(&mut self) -> Result<()> {
        let allow = self.allow_tx()?;
        let (tip, announce, candidate, txs) = {
            let n = lock(&self.node)?;
            let (height, tip) = n.tip();
            let active = n.can_relay_stake();
            let available = n
                .network
                .live
                .proposal
                .as_ref()
                .filter(|p| active && p.parent == tip)
                .map(|p| p.hash);
            let announce = height > 0
                && self.last_tip.is_some()
                && self.last_tip != Some(tip)
                && (n.ready()
                    || self.net == Network::Test
                    || self.offline
                    || now().is_ok_and(|t| freshness(height, n.index[height as usize].time, t)));
            let txs = if allow {
                n.pool
                    .ids()
                    .iter()
                    .filter(|id| !self.known.contains(*id))
                    .copied()
                    .take(128)
                    .collect::<Vec<_>>()
            } else {
                vec![]
            };
            (tip, announce, available, txs)
        };
        if announce {
            self.send("inv", &inventory(&[tip]))?;
        }
        if self.last_tip.is_none() || announce {
            self.last_tip = Some(tip);
        }
        if self.offered != candidate {
            if let Some(hash) = candidate {
                self.send("inv", &inventory(&[hash]))?;
            }
            self.offered = candidate;
        }
        if allow && !txs.is_empty() {
            self.send("inv", &transactions::inventory_tx(&txs))?;
            for id in txs {
                self.remember(id);
            }
        }
        if allow && !self.inbound && Instant::now() >= self.next_pool {
            self.send("mempool", &[])?;
            self.next_pool = Instant::now() + Duration::from_secs(60);
        }
        Ok(())
    }

    fn serve_data(&mut self, raw: &[u8]) -> Result<()> {
        let mut missing = vec![];
        let mut count = 0;
        let mut bytes = 0;
        let mut block_count = 0;
        for (kind, id) in transactions::items(raw)? {
            self.lookups += 1;
            if self.lookups > 32768 {
                return Err("peer lookup limit".into());
            }
            match kind {
                1 => {
                    count += 1;
                    if count > 2048 {
                        return Err("too many transaction requests".into());
                    }
                    let tx = if self.allow_tx()? {
                        lock(&self.node)?.pool.get(&id).map(<[u8]>::to_vec)
                    } else {
                        None
                    };
                    if let Some(tx) = tx
                        && bytes + tx.len() <= 8 * 1024 * 1024
                    {
                        bytes += tx.len();
                        self.send("tx", &tx)?;
                        self.remember(id);
                        let mut n = lock(&self.node)?;
                        n.network.live.tx_sent += 1;
                        if n.db
                            .prepare("SELECT 1 FROM pending WHERE txid=?")?
                            .exists([id])?
                        {
                            let first = !n.network.sent.contains_key(&(id, self.addr));
                            if first
                                && n.network.sent.len() >= 8192
                                && let Some(k) = n
                                    .network
                                    .sent
                                    .iter()
                                    .min_by_key(|(_, (at, _))| *at)
                                    .map(|(k, _)| *k)
                            {
                                n.network.sent.remove(&k);
                            }
                            n.network
                                .sent
                                .entry((id, self.addr))
                                .or_insert((Instant::now(), false))
                                .0 = Instant::now();
                            drop(n);
                            // Ask once for an exact echo of our own payment.
                            // Never classify an inv or pong as receipt.
                            if first && !self.inbound {
                                self.send("getdata", &transactions::inventory_tx(&[id]))?;
                            }
                        }
                    } else {
                        missing.push((kind, id));
                    }
                }
                2 => {
                    block_count += 1;
                    if block_count > 500 {
                        return Err("too many block requests".into());
                    }
                    let block = {
                        let n = lock(&self.node)?;
                        if n.network.stopped {
                            return Ok(());
                        }
                        if let Some(p) = n.network.live.proposal.as_ref()
                            && p.hash == id
                            && p.parent == n.tip().1
                            && n.can_relay_stake()
                        {
                            Some(p.raw.clone())
                        } else {
                            n.db.query_row("SELECT raw FROM blocks WHERE hash=?", [id], |r| {
                                r.get::<_, Vec<u8>>(0)
                            })
                            .optional()?
                            .map(Arc::new)
                        }
                    };
                    if let Some(block) = block {
                        self.send("block", &block)?;
                        lock(&self.node)?.network.live.blocks_sent += 1;
                        if self.continue_after == Some(id) {
                            self.continue_after = None;
                            let tip = lock(&self.node)?.tip().1;
                            self.send("inv", &inventory(&[tip]))?;
                        }
                    } else {
                        missing.push((kind, id));
                    }
                }
                _ => {}
            }
        }
        if !missing.is_empty() {
            let mut b = vec![];
            compact(&mut b, missing.len());
            for (kind, id) in missing {
                b.extend(kind.to_le_bytes());
                b.extend(id);
            }
            self.send("notfound", &b)?;
        }
        Ok(())
    }
}
