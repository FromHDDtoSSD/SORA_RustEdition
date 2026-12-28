//! Inventory, header probes and bounded block downloads. The header
//! response in SorachanCoin also encodes an empty block-signature vector.
use super::*;

#[derive(Default)]
pub(super) struct Download {
    pub(super) target: u32,
    pub(super) probe: Option<(Hash, Instant)>,
    checked: Option<(Hash, Instant)>,
    queue: VecDeque<Hash>,
    batch: Vec<(Vec<u8>, Hash)>,
    remaining: usize,
    progress: Option<Instant>,
    fork: Vec<(Hash, Vec<u8>)>,
    bytes: usize,
    continued: bool,
    retried: bool,
}
impl Download {
    pub(super) fn new(target: u32) -> Self {
        Self {
            target,
            ..Self::default()
        }
    }
    pub(super) fn busy(&self) -> bool {
        self.progress.is_some()
    }
}

impl Session {
    pub(super) fn chain_tick(&mut self) -> Result<()> {
        if self
            .download
            .progress
            .is_some_and(|t| t.elapsed() > Duration::from_secs(30))
        {
            return Err("block download stalled".into());
        }
        if self.inbound || self.download.busy() {
            return Ok(());
        }
        if let Some((_, t)) = self.download.probe {
            if t.elapsed() > Duration::from_secs(30) {
                return Err("chain probe timeout".into());
            }
            return Ok(());
        }
        let request = {
            let mut n = lock(&self.node)?;
            let (h, tip) = n.tip();
            if self
                .download
                .checked
                .is_some_and(|(id, t)| id == tip && t.elapsed() < RECHECK)
            {
                return Ok(());
            }
            if h < self.download.target && n.network.live.leader.is_some() {
                return Ok(());
            }
            let headers = self.download.checked.is_some() || h > self.download.target;
            if !headers && h < self.download.target {
                n.network.live.leader = Some(self.addr);
            }
            if n.network.checked.is_none() && n.network.live.leader.is_none_or(|a| a == self.addr) {
                n.network.active = Some(self.addr);
                n.network.stage("inventory");
            }
            let start = if h < self.download.target {
                h
            } else {
                h.saturating_sub(1)
            };
            self.download.probe = Some((tip, Instant::now()));
            (
                if headers { "getheaders" } else { "getblocks" },
                locator(&n, start as usize),
            )
        };
        self.send(request.0, &request.1)
    }

    pub(super) fn serve_chain(&mut self, raw: &[u8], headers: bool) -> Result<()> {
        if headers {
            self.headers_sent += 1;
            if self.headers_sent > 32 {
                return Err("peer header rate limit".into());
            }
        }
        let mut data = raw.get(4..).ok_or("missing locator version")?;
        let count = compact_size(&mut data)?;
        if count > 101 || data.len() != 32 * (count + 1) {
            return Err("invalid block locator".into());
        }
        let payload = {
            let n = lock(&self.node)?;
            let mut found = None;
            for _ in 0..count {
                let id = fixed(&mut data)?;
                if found.is_none() {
                    found = height(&n, id)?;
                }
            }
            let stop: Hash = fixed(&mut data)?;
            let single = headers && count == 0;
            let start = if single {
                let Some(at) = height(&n, stop)? else {
                    return Ok(());
                };
                at as usize
            } else {
                found.ok_or("no common ancestor")? as usize + 1
            };
            if headers {
                let mut out = Vec::new();
                let mut q=n.db.prepare("SELECT hash,substr(raw,1,80) FROM blocks WHERE height>=? ORDER BY height LIMIT 2000")?;
                let mut rows = q.query([start as i64])?;
                while let Some(row) = rows.next()? {
                    let header: Vec<u8> = row.get(1)?;
                    if header.len() != 80 {
                        break;
                    }
                    out.extend(header);
                    out.extend([0, 0]);
                    if single || row.get::<_, Hash>(0)? == stop {
                        break;
                    }
                }
                let mut buf = vec![];
                compact(&mut buf, out.len() / 82);
                buf.extend(out);
                buf
            } else {
                let ids = n
                    .index
                    .iter()
                    .skip(start)
                    .take_while(|e| e.hash != stop)
                    .take(500)
                    .map(|e| e.hash)
                    .collect::<Vec<_>>();
                self.continue_after = (ids.len() == 500).then(|| ids[499]);
                inventory(&ids)
            }
        };
        self.send(if headers { "headers" } else { "inv" }, &payload)
    }

    pub(super) fn headers(&mut self, mut data: &[u8]) -> Result<()> {
        if self.download.probe.is_none() || self.download.busy() {
            return Ok(());
        }
        let count = compact_size(&mut data)?;
        if count > 2000 || data.len() != count * 82 {
            return Err("invalid headers length".into());
        }
        let mut ids = vec![];
        for chunk in data.as_chunks::<82>().0 {
            let h = Header::decode(&chunk[..80])?;
            if chunk[80..] != [0, 0] || ids.last().is_some_and(|id| *id != h.previous) {
                return Err("unlinked headers".into());
            }
            ids.push(h.hash(self.net));
        }
        ids.truncate(500);
        self.inventory(ids)
    }

    fn matched(&mut self, tip: Hash) -> Result<()> {
        if self.inbound {
            return Ok(());
        }
        let mut n = lock(&self.node)?;
        if n.network.live.leader == Some(self.addr) {
            n.network.live.leader = None;
        }
        let (h, current) = n.tip();
        if current != tip || h < self.download.target {
            return Ok(());
        }
        let at = Instant::now();
        self.download.checked = Some((tip, at));
        self.download.target = h;
        let l = n.network.live.links.get_mut(&self.addr).unwrap();
        let first = l.verified.is_none();
        l.verified = Some((tip, at));
        if first && let Some(b) = &mut n.network.book {
            b.finish(self.addr, true, now()?);
        }
        n.observe(h);
        n.network.checked = Some((tip, self.addr, at));
        n.sync_result = Some(true);
        if n.network.live.leader.is_none() {
            n.network.active = None;
            n.network.problem = None;
            n.network.stage("matched");
        }
        Ok(())
    }

    pub(super) fn inventory(&mut self, ids: Vec<Hash>) -> Result<()> {
        if self.download.busy() {
            return Ok(());
        }
        let at = Instant::now();
        let mut n = lock(&self.node)?;
        let (h, tip) = n.tip();
        // At a 500-block boundary C++ may append a one-item tip inv
        // before it answers the next locator (hashContinue).
        if ids.len() == 1
            && h.saturating_add(1) < self.download.target
            && self.download.continued
            && self.download.probe.is_some()
        {
            self.download.continued = false;
            return Ok(());
        }
        let probe = self.download.probe.take();
        if ids.is_empty() {
            if n.network.live.leader == Some(self.addr) {
                n.network.live.leader = None;
            }
            if h < self.download.target {
                return Err("empty block inventory before peer tip".into());
            }
            if probe.is_some() {
                self.download.checked = Some((tip, at));
            }
            return Ok(());
        }
        let last = ids.last().copied();
        if last == Some(tip) {
            drop(n);
            if h < self.download.target && probe.is_some() {
                return Err("peer made no progress".into());
            }
            return self.matched(tip);
        }
        let mut unknown = vec![];
        for &id in &ids {
            if height(&n, id)?.is_none() {
                unknown.push(id);
            }
        }
        if unknown.is_empty() {
            if h < self.download.target && probe.is_some() {
                return Err("peer made no progress".into());
            }
            if n.network.live.leader == Some(self.addr) {
                n.network.live.leader = None;
            }
            self.download.checked = Some((tip, at));
            return Ok(());
        }
        // Only an outbound session can stage a competing branch. Incoming
        // announcements may extend the active chain by one verified block.
        if self.inbound {
            if unknown.len() != 1 || n.network.live.leader.is_some() {
                return Ok(());
            }
        } else {
            if n.network.live.leader.is_some_and(|a| a != self.addr) {
                return Ok(());
            }
            n.network.live.leader = Some(self.addr);
            n.network.active = Some(self.addr);
            n.network.stage("blocks");
        }
        drop(n);
        self.download.continued = ids.len() == 500;
        self.download.queue = unknown.into();
        self.request_chunk()
    }

    fn request_chunk(&mut self) -> Result<()> {
        let d = &mut self.download;
        d.remaining = d.queue.len().min(16);
        d.progress = Some(Instant::now());
        let ids = d
            .queue
            .iter()
            .copied()
            .take(d.remaining)
            .collect::<Vec<_>>();
        self.send("getdata", &inventory(&ids))
    }

    pub(super) fn block(&mut self, raw: Vec<u8>) -> Result<()> {
        if raw.len() > MAX_BLOCK {
            return Err("oversize block".into());
        }
        let header = Header::decode(raw.get(..80).ok_or("truncated block")?)?;
        let id = header.hash(self.net);
        if !self.download.busy() {
            let mut n = lock(&self.node)?;
            if height(&n, id)?.is_some() {
                return Ok(());
            }
            if n.network.live.leader.is_some() || header.previous != n.tip().1 {
                self.download.checked = None;
                return Ok(());
            }
            n.accept(&raw, Some(id))?;
            n.network.advanced = Some(Instant::now());
            self.last_tip = Some(id);
            self.download.probe = None;
            drop(n);
            return self.matched(id);
        }
        let d = &mut self.download;
        if d.queue.pop_front() != Some(id) {
            return Err("unexpected block hash".into());
        }
        d.batch.push((raw, id));
        d.remaining -= 1;
        d.progress = Some(Instant::now());
        if d.remaining != 0 {
            return Ok(());
        }
        let mut n = lock(&self.node)?;
        if n.network.stopped {
            return Ok(());
        }
        if !self.inbound {
            n.network.stage("verify");
        }
        let mut batch = std::mem::take(&mut d.batch);
        while let Some((_, first)) = batch.first() {
            if height(&n, *first)?.is_none() {
                break;
            }
            batch.remove(0);
        }
        let mut advanced = false;
        if let Some((first, _)) = batch.first() {
            let prev = Header::decode(&first[..80])?.previous;
            if d.fork.is_empty() && prev == n.tip().1 {
                n.accept_peer_batch(&batch)
                    .map_err(|e| format!("batch at height {}: {e}", n.tip().0 + 1))?;
                advanced = true;
            } else if !self.inbound {
                for (raw, id) in batch {
                    let h = Header::decode(&raw[..80])?;
                    if let Some((last, _)) = d.fork.last() {
                        if h.previous != *last {
                            return Err("unlinked fork".into());
                        }
                    } else if height(&n, h.previous)?.is_none() {
                        // A tip-only inv may arrive before its predecessors.
                        // Restart from a full locator, never accept it alone.
                        if !d.retried && !d.continued {
                            n.network.live.leader = None;
                            d.retried = true;
                            d.progress = None;
                            d.checked = None;
                            d.queue.clear();
                            return Ok(());
                        }
                        return Err("unknown fork parent".into());
                    }
                    d.bytes += raw.len();
                    if d.bytes > 64 * 1024 * 1024 {
                        return Err("fork exceeds staging limit".into());
                    }
                    d.fork.push((id, raw));
                }
            }
        }
        if advanced {
            d.retried = false;
            n.network.advanced = Some(Instant::now());
        }
        if !d.queue.is_empty() {
            n.network.stage("blocks");
            drop(n);
            return self.request_chunk();
        }
        d.progress = None;
        if !d.fork.is_empty() {
            let prev = Header::decode(&d.fork[0].1[..80])?.previous;
            let parent = height(&n, prev)?.ok_or("unknown fork parent")?;
            if !n.replace(parent, &d.fork)? {
                return Err("fork lacks chain trust".into());
            }
            d.fork.clear();
            d.bytes = 0;
            n.network.advanced = Some(Instant::now());
        }
        let (h, tip) = n.tip();
        if n.network.live.leader == Some(self.addr) {
            n.network.live.leader = None;
        }
        if tip == id {
            self.last_tip = Some(id);
        }
        d.checked = None;
        if self.inbound || d.continued || h < d.target || tip != id {
            return Ok(());
        }
        drop(n);
        self.matched(tip)
    }
}
