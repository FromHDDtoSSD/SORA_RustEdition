//! Permissionless L2. Peers, identity counts and announcements have NO weight.
//! The parent selects the work target. SFP3 authenticates GGUF rows and SFP4 replays every decoder layer.
//! The public chain cannot contain an old private publication without a
//! second, explicitly public signature by its author.
mod distributed;
mod finality;
mod inference;
use super::*;
use crate::node::anchor::{Receipt, View};
use crate::paiq::compute::work as fp;
use compute::{gguf, transformer};
pub(super) use inference::miner;
use inference::{Candidate, Control};
use rusqlite::{Connection, params};
use std::collections::HashMap;

const COUNT: usize = 4;
const PACKET: usize = tx::MAX_BYTES + tx::PROOF + 8;
const HEADER: usize = 48; // parent, timestamp (ms), nonce
pub(super) const MAX_ITEM: usize = 1 + inference::START + gguf::MAX_EXTRA + COUNT * (4 + PACKET);
const WINDOW: usize = 48;
const POOL: usize = 256;
const FUTURE: u64 = 30_000;
const BLOCK: u8 = 1;
const MESSAGE: u8 = 2;
const LOCATORS: usize = 42;
pub(super) const EXTRA: usize = 32 * (LOCATORS + 1);
type Pair = (Hash, Hash);
#[derive(Clone, Copy, Debug)]
struct Message {
    who: Pair,
    id: Hash,
    sequence: u64,
    previous: Hash,
}
struct Pending {
    message: Message,
    packet: Arc<Vec<u8>>,
    local: bool,
}
struct Header {
    eligible: bool,
    parent: Hash,
    height: usize,
    time: u64,
    target: u64,
    work: u128,
    ai_count: usize,
    gguf_count: u64,
    gguf_work: u128,
    transformer_count: u64,
    transformer_work: u128,
    token: Option<u32>,
    profile: Option<gguf::Profile>,
    prediction: Option<fp::Output>,
    messages: Vec<Message>,
}
#[derive(Clone, Copy)]
struct Entry {
    height: usize,
    index: usize,
}
pub(super) fn genesis(net: Network) -> Hash {
    hash(&[
        b"SORA/PAIQ/public/genesis/v1\0",
        &net.magic(),
        &crate::block::genesis(net)[..80],
    ])
}
fn depth(net: Network) -> u32 {
    if net == Network::Main { 12 } else { 6 }
}
fn easiest(net: Network) -> u64 {
    u64::MAX >> if net == Network::Main { 22 } else { 16 }
}
fn easiest_ai(net: Network) -> u64 {
    u64::MAX >> if net == Network::Main { 19 } else { 13 }
}
impl Header {
    fn beats(&self, id: Hash, old: &Self, tip: Hash) -> bool {
        (self.ai_count != 0, self.work, std::cmp::Reverse(id))
            > (old.ai_count != 0, old.work, std::cmp::Reverse(tip))
    }
}
fn interval(net: Network) -> u64 {
    if net == Network::Main { 15_000 } else { 1_000 }
}
fn number(h: &Hash) -> u64 {
    u64::from_be_bytes(h[..8].try_into().unwrap())
}
fn work(target: u64) -> u128 {
    (1u128 << 64) / (u128::from(target) + 1)
}
fn seal(g: &Room, id: &Hash) -> Hash {
    hash(&[b"SORA/PAIQ/public/release/v1\0", &g.id, id])
}
// Anti-spam stamp on the complete, signed release. Not chain work.
fn stamp(prefix: &Hash, nonce: &[u8]) -> bool {
    number(&hash(&[b"SORA/PAIQ/public/post/v1\0", prefix, nonce])) <= u64::MAX >> 14
}
fn verify(g: &Room, p: &[u8]) -> Result<Message> {
    if p.len() <= 8 + tx::PROOF || p.len() > PACKET || !stamp(&hash(&[&p[8..]]), &p[..8]) {
        return Err(Error::Invalid);
    }
    let (sig, raw) = p[8..].split_at(tx::PROOF);
    let v = tx::verify(g.net, raw).map_err(|_| Error::Invalid)?;
    g.verify(v.sender.0, &seal(g, &v.id), sig)?;
    Ok(Message {
        who: (v.sender.0, v.recipient.0),
        id: v.id,
        sequence: v.sequence,
        previous: v.previous,
    })
}
fn parts(bytes: &[u8]) -> Result<Vec<&[u8]>> {
    let start = if inference::is_ai(bytes) {
        inference::START + inference::extra_len(bytes)?
    } else {
        HEADER
    };
    let mut rest = bytes.get(start..).ok_or(Error::Invalid)?;
    let mut parts = vec![];
    while !rest.is_empty() {
        if parts.len() >= COUNT || rest.len() < 4 {
            return Err(Error::Invalid);
        }
        let len = u32::from_le_bytes(array(&rest[..4])?) as usize;
        if len > PACKET || len == 0 || rest.len() - 4 < len {
            return Err(Error::Invalid);
        }
        parts.push(&rest[4..4 + len]);
        rest = &rest[4 + len..];
    }
    Ok(parts)
}
fn template(genesis: Hash, p: &[u8], target: u64) -> Hash {
    hash(&[
        b"SORA/PAIQ/public/header/v1\0",
        &genesis,
        &p[..40],
        &target.to_le_bytes(),
        &hash(&[&p[HEADER..]]),
    ])
}
fn proof(prefix: &Hash, nonce: &[u8]) -> Hash {
    hash(&[b"SORA/PAIQ/public/work/v1\0", prefix, nonce])
}
struct Book {
    models: Arc<Mutex<Models>>,
    db: Connection,
    net: Network,
    headers: HashMap<Hash, Header>,
    replays: Mutex<std::collections::VecDeque<(Hash, Hash)>>,
    order: Vec<Hash>,
    view: Option<View>,
    anchor: Option<Receipt>,
    waiting: Option<Receipt>,
    best: Vec<Hash>,
    transactions: Vec<Hash>,
    positions: HashMap<Hash, Entry>,
    history: HashMap<Pair, Vec<(usize, Hash)>>,
    pool: BTreeMap<Hash, Pending>,
    reorgs: u64,
}
impl Book {
    fn open(dir: &Path, g: &Room) -> Result<Self> {
        let path = dir.join(format!("paiq-public-{}.sqlite", g.net.name()));
        if path.is_symlink() {
            return Err(Error::Storage);
        }
        let db = Connection::open(path)?;
        db.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA journal_mode=DELETE; PRAGMA synchronous=FULL;
        CREATE TABLE IF NOT EXISTS identity(idx INTEGER PRIMARY KEY CHECK(idx=1),genesis BLOB NOT NULL);
        CREATE TABLE IF NOT EXISTS blocks(pos INTEGER PRIMARY KEY,id BLOB UNIQUE NOT NULL,packet BLOB NOT NULL);
        CREATE TABLE IF NOT EXISTS outbox(id BLOB PRIMARY KEY,packet BLOB NOT NULL) WITHOUT ROWID;
        CREATE TABLE IF NOT EXISTS routes(id BLOB PRIMARY KEY,beacon BLOB NOT NULL) WITHOUT ROWID;")?;
        db.execute("INSERT OR IGNORE INTO identity VALUES(1,?)", [g.id])?;
        if db.query_row("SELECT genesis FROM identity WHERE idx=1", [], |r| {
            r.get::<_, Hash>(0)
        })? != g.id
        {
            return Err(Error::Storage);
        }
        let origin = Header {
            eligible: true,
            parent: ZERO,
            height: 0,
            time: 0,
            target: easiest_ai(g.net),
            work: 0,
            ai_count: 0,
            gguf_count: 0,
            gguf_work: 0,
            transformer_count: 0,
            transformer_work: 0,
            token: None,
            profile: None,
            prediction: None,
            messages: vec![],
        };
        let mut book = Self {
            models: g.models.clone(),
            db,
            net: g.net,
            order: vec![],
            view: None,
            anchor: None,
            waiting: None,
            replays: Mutex::default(),
            headers: HashMap::from([(g.id, origin)]),
            best: vec![g.id],
            transactions: vec![],
            positions: HashMap::new(),
            history: HashMap::new(),
            pool: BTreeMap::new(),
            reorgs: 0,
        };
        let count = book
            .db
            .query_row("SELECT count(*) FROM blocks", [], |r| r.get::<_, i64>(0))?;
        for i in 1..=count {
            let (expected, p) = book.db.query_row(
                "SELECT id,packet FROM blocks WHERE pos=? AND length(packet)<?",
                params![i, MAX_ITEM as i64],
                |r| Ok((r.get::<_, Hash>(0)?, r.get::<_, Vec<u8>>(1)?)),
            )?;
            if book.block(g, &p, true)? != expected {
                return Err(Error::Storage);
            }
        }
        book.refresh(g)?;
        let saved = {
            let mut q = book
                .db
                .prepare("SELECT id,packet FROM outbox WHERE length(packet)<=? LIMIT 256")?;
            q.query_map([PACKET as i64], |r| {
                Ok((r.get::<_, Hash>(0)?, r.get::<_, Vec<u8>>(1)?))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?
        };
        for (id, p) in saved {
            let m = verify(g, &p)?;
            if m.id != id {
                return Err(Error::Storage);
            }
            if book.next(&m) {
                book.enqueue(m, p, true);
            }
        }
        book.clean_outbox()?;
        Ok(book)
    }
    fn tip(&self) -> Hash {
        *self.best.last().unwrap()
    }
    fn height(&self) -> usize {
        self.best.len() - 1
    }
    fn target(&self, parent: Hash) -> u64 {
        self.next_target(parent, true)
    }
    fn next_target(&self, parent: Hash, ai: bool) -> u64 {
        let p = &self.headers[&parent];
        let n = if ai { p.ai_count } else { p.height };
        // One v2 trial checks eight challenge rows. Reset the retarget
        // window at the transition; v1 work never inflates an AI score.
        let cap = if ai {
            easiest_ai(self.net)
        } else {
            easiest(self.net)
        };
        if n == 0 {
            return cap;
        }
        if !n.is_multiple_of(WINDOW) {
            return p.target;
        }
        let mut start = p;
        for _ in 1..WINDOW {
            start = &self.headers[&start.parent];
        }
        let expected = interval(self.net) * (WINDOW - 1) as u64;
        let elapsed = p
            .time
            .saturating_sub(start.time)
            .clamp(expected / 4, expected * 4);
        ((u128::from(p.target) * u128::from(elapsed) / u128::from(expected)) as u64).clamp(1, cap)
    }
    fn earliest(&self, parent: Hash) -> u64 {
        // Strictly increasing timestamps, also across retarget boundaries.
        self.headers[&parent].time + 1
    }
    // Look up the previous release on THIS branch, never on an unrelated
    // higher-work sibling. The active history is indexed by stream.
    fn previous(&self, mut h: Hash, who: Pair) -> (u64, Hash) {
        loop {
            let b = &self.headers[&h];
            if self.best.get(b.height) == Some(&h) {
                let Some(rows) = self.history.get(&who) else {
                    return (0, ZERO);
                };
                let pos = rows.partition_point(|(n, _)| *n <= b.height);
                return (pos as u64, if pos == 0 { ZERO } else { rows[pos - 1].1 });
            }
            if let Some(m) = b.messages.iter().find(|m| m.who == who) {
                return (m.sequence, m.id);
            }
            h = b.parent;
        }
    }
    fn next(&self, m: &Message) -> bool {
        self.previous(self.tip(), m.who) == (m.sequence - 1, m.previous)
    }
    fn read(&self, id: Hash) -> Result<Vec<u8>> {
        let p: Vec<u8> = self.db.query_row(
            "SELECT packet FROM blocks WHERE id=? AND length(packet)<?",
            params![id, MAX_ITEM as i64],
            |r| r.get(0),
        )?;
        if p.len() < HEADER {
            return Err(Error::Storage);
        }
        let h = &self.headers[&id];
        if p[..32] != h.parent
            || self
                .checked_proof(&p, h.parent, h.target)
                .map_err(|_| Error::Storage)?
                .0
                != id
        {
            return Err(Error::Storage);
        }
        Ok(p)
    }
    fn block(&mut self, g: &Room, p: &[u8], replay: bool) -> Result<Hash> {
        if !(HEADER..MAX_ITEM).contains(&p.len()) {
            return Err(Error::Invalid);
        }
        let parent = array(&p[..32])?;
        let prev = self.headers.get(&parent).ok_or(Error::Order)?;
        let time = u64::from_le_bytes(array(&p[32..40])?);
        if time < self.earliest(parent) || time > clock().saturating_add(FUTURE) {
            return Err(Error::Invalid);
        }
        let ai = inference::is_ai(p);
        let profile = inference::profile(p)?;
        let target = self.next_target(parent, ai);
        let (id, prediction) = self.checked_proof(p, parent, target)?;
        if self.headers.contains_key(&id) {
            return if replay { Err(Error::Storage) } else { Ok(id) };
        }
        let mut messages = vec![];
        let mut pairs = BTreeSet::new();
        for part in parts(p)? {
            let m = verify(g, part)?;
            if !pairs.insert(m.who) || self.previous(parent, m.who) != (m.sequence - 1, m.previous)
            {
                return Err(Error::Order);
            }
            messages.push(m);
        }
        let prior = if ai && prev.ai_count == 0 {
            0
        } else {
            prev.work
        };
        let credit = work(target) * if ai { fp::SCENARIOS as u128 } else { 1 };
        let full = inference::full(p);
        let extra = profile.map_or(0, |p| if full { p.full_credit() } else { p.credit() });
        let token = if full {
            Some(inference::token(p)?)
        } else {
            None
        };
        let total = prior.checked_add(credit + extra).ok_or(Error::Limit)?;
        let old = self.tip();
        let block = Header {
            ai_count: prev.ai_count + usize::from(ai),
            gguf_count: prev.gguf_count + u64::from(profile.is_some()),
            gguf_work: prev.gguf_work + extra,
            transformer_count: prev.transformer_count + u64::from(full),
            transformer_work: prev.transformer_work + if full { extra } else { 0 },
            token,
            profile,
            prediction,
            eligible: prev.eligible,
            parent,
            height: prev.height + 1,
            time,
            target,
            work: total,
            messages,
        };
        let wins = block.eligible && block.beats(id, &self.headers[&old], old);
        if !replay {
            self.db
                .execute("INSERT INTO blocks(id,packet) VALUES(?,?)", params![id, p])?;
        }
        self.order.push(id);
        self.headers.insert(id, block);
        if wins {
            self.adopt(id)?;
            if !replay {
                self.clean_outbox()?;
            }
        }
        if !replay && self.view.as_ref().is_some_and(|v| v.roots.contains(&id)) {
            self.reconcile()?;
        }
        Ok(id)
    }
    fn adopt(&mut self, id: Hash) -> Result<()> {
        let mut h = id;
        let mut branch = vec![];
        while self.best.get(self.headers[&h].height) != Some(&h) {
            branch.push(h);
            h = self.headers[&h].parent;
        }
        let mut orphaned = vec![];
        let common = self.headers[&h].height;
        if self.height() > common {
            self.reorgs += 1;
            // Read before mutating state, so a disk error cannot leave a
            // partially disconnected active chain.
            for &b in self.best[common + 1..].iter().take(POOL) {
                if self.headers[&b].messages.is_empty() {
                    continue;
                }
                let packet = self.read(b)?;
                for (m, p) in self.headers[&b].messages.iter().zip(parts(&packet)?) {
                    if orphaned.len() < POOL {
                        orphaned.push((*m, p.to_vec()));
                    }
                }
            }
        }
        while self.height() > common {
            let b = self.best.pop().unwrap();
            for m in self.headers[&b].messages.iter().rev() {
                self.history.get_mut(&m.who).unwrap().pop();
                self.transactions.pop();
                self.positions.remove(&m.id);
            }
        }
        for b in branch.into_iter().rev() {
            let height = self.best.len();
            self.best.push(b);
            for (index, m) in self.headers[&b].messages.iter().enumerate() {
                self.transactions.push(m.id);
                self.positions.insert(m.id, Entry { height, index });
                self.history.entry(m.who).or_default().push((height, m.id));
            }
        }
        let stale = self
            .pool
            .iter()
            .filter_map(|(&id, v)| (!self.next(&v.message)).then_some(id))
            .collect::<Vec<_>>();
        for id in stale {
            self.pool.remove(&id);
        }
        for (m, p) in orphaned {
            if self.next(&m) {
                self.enqueue(m, p, false);
            }
        }
        Ok(())
    }
    fn clean_outbox(&self) -> Result<()> {
        let mut q = self.db.prepare("SELECT id FROM outbox")?;
        let ids = q
            .query_map([], |r| r.get::<_, Hash>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        for id in ids {
            if !self.pool.contains_key(&id) {
                self.db.execute("DELETE FROM outbox WHERE id=?", [id])?;
            }
        }
        Ok(())
    }
    fn enqueue(&mut self, m: Message, p: Vec<u8>, local: bool) -> bool {
        if !self.pool.contains_key(&m.id) && self.pool.len() >= POOL {
            if !local {
                return false;
            }
            let Some(victim) = self
                .pool
                .iter()
                .find_map(|(&id, v)| (!v.local).then_some(id))
            else {
                return false;
            };
            self.pool.remove(&victim);
        }
        self.pool.insert(
            m.id,
            Pending {
                message: m,
                packet: Arc::new(p),
                local,
            },
        );
        true
    }
    fn receive(&mut self, g: &Room, p: &[u8]) -> Result<()> {
        if self.pool.len() >= POOL {
            return Ok(());
        }
        let m = verify(g, p)?;
        if self.next(&m)
            && !self.pool.contains_key(&m.id)
            && !self.pool.values().any(|v| v.message.who == m.who)
        {
            self.enqueue(m, p.to_vec(), false);
        }
        Ok(())
    }
    fn candidate(&self, g: &Room, nonce: u64) -> Result<Candidate> {
        if let Some(p) = lock(&self.models)?.needed() {
            return Err(Error::Weights(p));
        }
        let parent = self.tip();
        let target = self.target(parent);
        let mut packet = parent.to_vec();
        let time = clock().max(self.earliest(parent));
        if time > clock() + FUTURE {
            return Err(Error::Order);
        }
        packet.extend(time.to_le_bytes());
        packet.extend([0; 8]);
        let mut pairs = BTreeSet::new();
        for item in self.pool.values() {
            if !pairs.insert(item.message.who) {
                continue;
            }
            packet.extend((item.packet.len() as u32).to_le_bytes());
            packet.extend(item.packet.as_slice());
            if pairs.len() == COUNT {
                break;
            }
        }
        Ok(Candidate::new(
            g.id,
            packet,
            target,
            self.features(parent),
            nonce,
        ))
    }
    fn record(&self, id: Option<Hash>, offset: usize) -> Result<Record> {
        let required = depth(self.net);
        let id = match id {
            Some(h) => h,
            None => {
                let i = self
                    .settled()
                    .checked_sub(offset.saturating_add(1))
                    .ok_or(Error::Missing)?;
                self.transactions[i]
            }
        };
        let (packet, votes) = if let Some(e) = self.positions.get(&id) {
            let data = self.read(self.best[e.height])?;
            let p = parts(&data)?.get(e.index).ok_or(Error::Storage)?.to_vec();
            (
                p,
                (self.best.len() - e.height).min(u32::MAX as usize) as u32,
            )
        } else {
            (
                self.pool
                    .get(&id)
                    .ok_or(Error::Missing)?
                    .packet
                    .as_ref()
                    .clone(),
                0,
            )
        };
        Ok(Record {
            l1: self.confirmations(id),
            l1_required: l1_depth(self.net),
            id,
            required,
            votes,
            raw: packet[8 + tx::PROOF..].to_vec(),
        })
    }
}

// One fixed-size locator per exchange. Acknowledge the last validated
// block even on a side branch, so a competing chain can overtake ours.
#[derive(Default)]
pub(super) struct Exchange {
    remote: Vec<Hash>,
    waiting_for: Option<gguf::Profile>,
    ack: Hash,
    sent: BTreeSet<Hash>,
}
impl Exchange {
    pub fn send(&mut self, s: &Open, meta: &mut Vec<u8>) -> Result<Option<Vec<u8>>> {
        let b = lock(&s.book)?;
        // A null locator pauses only this direction of ledger sync. The
        // encrypted route still carries session data and orderly shutdown.
        // Never acknowledge a block until we have independently replayed it.
        if let Some(p) = self.waiting_for
            && lock(&b.models)?.get(p).is_err()
        {
            meta.resize(meta.len() + EXTRA, 0);
        } else {
            self.waiting_for = None;
            meta.extend(self.ack);
            let mut pos = b.height();
            for i in 0..LOCATORS {
                meta.extend(b.best[pos]);
                pos = pos.saturating_sub(1usize << i.saturating_sub(8).min(30));
            }
        }
        if self.remote.is_empty() {
            return Ok(None);
        }
        let common = self
            .remote
            .iter()
            .filter_map(|id| {
                let n = b.headers.get(id)?.height;
                (b.best.get(n) == Some(id)).then_some(n)
            })
            .max()
            .unwrap_or(0);
        if let Some(&id) = b.best.get(common + 1) {
            let mut out = vec![BLOCK];
            out.extend(b.read(id)?);
            return Ok(Some(out));
        }
        self.sent.retain(|id| b.pool.contains_key(id));
        for (&id, p) in &b.pool {
            if self.sent.insert(id) {
                let mut out = vec![MESSAGE];
                out.extend(p.packet.as_slice());
                return Ok(Some(out));
            }
        }
        Ok(None)
    }
    pub fn update(&mut self, meta: &[u8]) {
        self.remote.clear();
        if meta.iter().any(|v| *v != 0) {
            self.remote.extend_from_slice(meta.as_chunks::<32>().0);
        }
    }
    pub fn receive(&mut self, s: &Open, g: &Room, data: &[u8]) -> Result<()> {
        let (kind, p) = data.split_first().ok_or(Error::Invalid)?;
        let mut b = lock(&s.book)?;
        match *kind {
            BLOCK => {
                match b.block(g, p, false) {
                    Ok(id) => self.ack = id,
                    Err(Error::Weights(profile)) => self.waiting_for = Some(profile),
                    Err(e) => return Err(e),
                }
                Ok(())
            }
            MESSAGE => b.receive(g, p),
            _ => Err(Error::Invalid),
        }
    }
}

type CachedRoute = (Hash, Arc<Vec<u8>>);
const RELAY_LIFE: u64 = 86_400_000;
pub(super) const AUTH_SIZE: usize = 8 + 1952 + tx::PROOF + 3309;
struct Relay {
    key: crate::paiq::SigningKey,
    certificate: Vec<u8>,
    until: u64,
}
fn delegation(g: &Room, who: &Hash, p: &[u8]) -> Hash {
    hash(&[b"SORA/PAIQ/public/transport/v1\0", &g.id, who, p])
}
impl Relay {
    fn issue(g: &Room) -> Result<Self> {
        let key = crate::paiq::SigningKey::generate(crate::paiq::Scheme::MlDsa65)
            .map_err(|_| Error::Storage)?;
        let until = clock() + RELAY_LIFE;
        let mut certificate = until.to_le_bytes().to_vec();
        certificate.extend(key.public());
        certificate.extend(g.sign(&delegation(g, &g.own, &certificate))?);
        Ok(Self {
            key,
            certificate,
            until,
        })
    }
}
pub(super) fn check_transport(g: &Room, who: Hash, d: &Hash, p: &[u8]) -> Result<()> {
    if p.len() != AUTH_SIZE {
        return Err(Error::Invalid);
    }
    let expiry = u64::from_le_bytes(array(&p[..8])?);
    let now = clock();
    if expiry < now || expiry > now + RELAY_LIFE + 3000 {
        return Err(Error::Invalid);
    }
    let (cert, sig) = p.split_at(1960 + tx::PROOF);
    if !crate::paiq::Scheme::MlDsa65.verify(g.net, &cert[8..1960], d, sig) {
        return Err(Error::Invalid);
    }
    g.verify(who, &delegation(g, &who, &cert[..1960]), &cert[1960..])
}
pub(super) struct Open {
    relay: Mutex<Relay>,
    book: Mutex<Book>,
    control: Mutex<Control>,
}
impl Open {
    // This session key is in memory only. It cannot publish, spend, vote
    // or approve AI terms, even when the wallet stays locked.
    pub fn transport(&self, g: &Room, d: &Hash) -> Result<Vec<u8>> {
        let mut r = lock(&self.relay)?;
        if r.until < clock() + 60_000 && g.wallet.authorized() {
            *r = Relay::issue(g)?;
        }
        if r.until < clock() + 3000 {
            return Err(Error::Locked);
        }
        let mut out = r.certificate.clone();
        out.extend(r.key.sign(g.net, d).map_err(|_| Error::Storage)?);
        Ok(out)
    }
    pub fn available(&self) -> bool {
        self.relay.lock().is_ok_and(|r| r.until >= clock() + 3000)
    }
    pub fn start(dir: &Path, g: &Room) -> Result<Self> {
        Ok(Self {
            book: Mutex::new(Book::open(dir, g)?),
            relay: Mutex::new(Relay::issue(g)?),
            control: Mutex::new(Control::default()),
        })
    }
    pub fn status(&self, n: &Node) -> Result<Status> {
        let mut b = lock(&self.book)?;
        b.refresh(&n.room)?;
        let links = lock(&n.links)?;
        let peers = lock(&n.beacons)?;
        let mut known = 0;
        let mut providers = 0;
        let mut remote_providers = 0;
        for ad in peers
            .values()
            .filter(|v| v.fresh() && v.path.first().is_some_and(|h| links.contains_key(h)))
        {
            known += 1;
            if ad.offer != [0; 64] {
                providers += 1;
                remote_providers += usize::from(ad.path.len() > 1);
            }
        }
        let committed = b.settled();
        let control = *lock(&self.control)?;
        Ok(Status {
            finality: Some(b.state()),
            public: true,
            mining: control.enabled || control.distributed,
            ai: Some(b.ai_status(control)),
            work: b.headers[&b.tip()].work,
            reorgs: b.reorgs,
            height: Some(b.height() as u64),
            group: n.room.id,
            root: b.tip(),
            active: true,
            leaving: false,
            round: 0,
            bind: n.bind,
            account: n.room.account,
            own: Address(n.room.own),
            members: known + 1,
            required: depth(b.net),
            connected: links.len(),
            known,
            providers,
            remote_providers,
            committed,
            pending: b.pool.len() + b.transactions.len() - committed,
            fault: *lock(&n.fault)?,
            unlocked: n.room.wallet.authorized(),
        })
    }
    pub fn publish(&self, g: &Room, raw: &[u8]) -> Result<Hash> {
        let v = tx::verify(g.net, raw).map_err(|_| Error::Invalid)?;
        if g.wallet.is_seed() || v.sender.0 != g.own {
            return Err(Error::Invalid);
        }
        let mut p = vec![0; 8];
        p.extend(g.sign(&seal(g, &v.id))?);
        p.extend(raw);
        let prefix = hash(&[&p[8..]]);
        let nonce = (0u64..)
            .find(|i| stamp(&prefix, &i.to_le_bytes()))
            .ok_or(Error::Limit)?;
        p[..8].copy_from_slice(&nonce.to_le_bytes());
        let m = verify(g, &p)?;
        let mut b = lock(&self.book)?;
        if b.positions.contains_key(&m.id) || b.pool.contains_key(&m.id) {
            return Ok(m.id);
        }
        if !b.next(&m) {
            return Err(Error::Order);
        }
        if b.pool.values().filter(|v| v.local).count() >= POOL {
            return Err(Error::Limit);
        }
        b.db.execute(
            "INSERT OR REPLACE INTO outbox VALUES(?,?)",
            params![m.id, p],
        )?;
        b.enqueue(m, p, true);
        Ok(m.id)
    }
    pub fn record(&self, g: &Room, id: Option<Hash>, offset: usize) -> Result<Record> {
        let mut b = lock(&self.book)?;
        b.refresh(g)?;
        b.record(id, offset)
    }
    pub fn routes(&self, save: Option<&[CachedRoute]>) -> Result<Vec<Vec<u8>>> {
        let mut b = lock(&self.book)?;
        if let Some(rows) = save {
            let tx = b.db.transaction()?;
            tx.execute("DELETE FROM routes", [])?;
            for (id, p) in rows.iter().take(MAX_LINKS) {
                tx.execute("INSERT INTO routes VALUES(?,?)", params![id, p.as_slice()])?;
            }
            tx.commit()?;
            return Ok(vec![]);
        }
        let mut q =
            b.db.prepare("SELECT beacon FROM routes WHERE length(beacon)<30000 LIMIT 24")?;
        Ok(q.query_map([], |r| r.get(0))?
            .collect::<rusqlite::Result<_>>()?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::node::Node as Core;
    fn scenario(test: impl FnOnce(&Room, &Path)) {
        let net = Network::Test;
        let mut node = Core::open(net, Path::new(":memory:")).unwrap();
        node.create_wallet(b"synthetic public test wallet").unwrap();
        let node = Arc::new(Mutex::new(node));
        let wallet = Layer2::wallet(Arc::downgrade(&node));
        let own = wallet.account(0).unwrap().0;
        let room = Room {
            models: Arc::default(),
            id: genesis(net),
            own,
            founder: ZERO,
            token: Zeroizing::new(ZERO),
            net,
            wallet,
            account: 0,
        };
        let dir = std::env::temp_dir().join(format!("paiq-open-{}", crate::display_hash(&own)));
        fs::create_dir(&dir).unwrap();
        test(&room, &dir);
        fs::remove_dir_all(dir).unwrap();
    }
    fn extend(b: &mut Book, g: &Room, parent: Hash, time: u64, body: &[u8]) -> Result<Hash> {
        let mut packet = parent.to_vec();
        packet.extend(time.to_le_bytes());
        packet.extend([0; 8]);
        packet.extend(body);
        let target = b.target(parent);
        let mut c = Candidate::new(g.id, packet, target, b.features(parent), 0);
        let mut cpu = fp::Engine::default();
        while !c.search(&mut cpu)? {}
        b.block(g, &c.packet, false)
    }
    #[test]
    fn public_first_anchor_pins_fork_until_l1_replacement() {
        scenario(|g, dir| {
            let mut b = Book::open(dir, g).unwrap();
            let t = clock() - 1000;
            let (mut a, mut other) = (g.id, g.id);
            for i in 1..=6 {
                a = extend(&mut b, g, a, t + i, &[]).unwrap();
                other = extend(&mut b, g, other, t + i + 50, &[]).unwrap();
            }
            let competing = extend(&mut b, g, other, t + 60, &[]).unwrap();
            assert_eq!(b.tip(), competing);
            let receipt = |h, root| Receipt {
                height: h,
                point: crate::node::anchor::Point { height: 6, root },
                txid: [h as u8; 32],
                block: [h as u8; 32],
            };
            let view = |tag, records: Vec<Receipt>| View {
                tip: (20, [tag; 32]),
                roots: records.iter().map(|r| r.point.root).collect(),
                records,
            };
            // Unknown block and dishonest height cannot pin. Conflicting
            // later records cannot overturn an earlier validated anchor.
            b.view = Some(view(
                1,
                vec![
                    receipt(1, [2; 32]),
                    receipt(2, competing),
                    receipt(3, a),
                    receipt(4, other),
                ],
            ));
            b.reconcile().unwrap();
            assert_eq!(b.tip(), a);
            assert_eq!(b.state().through, 1);
            let more = extend(&mut b, g, competing, t + 61, &[]).unwrap();
            assert_eq!(b.tip(), a);
            b.view = Some(view(2, vec![receipt(4, other)]));
            b.reconcile().unwrap();
            assert_eq!(b.tip(), more);
            b.view = Some(view(3, vec![receipt(16, a)]));
            b.reconcile().unwrap();
            assert_eq!(b.state().through, 0);
            assert!(b.waiting.is_some());
            assert_eq!(b.tip(), more);
        });
    }
    #[test]
    fn public_fp32_transition_vectors_and_replay() {
        scenario(|g, dir| {
            // Independently calculated testnet v1 header and its first v2 child.
            let (v1, v2) =
                include_bytes!("../../../../tests/data/public-ai-v2.dat").split_at(HEADER);
            let mut b = Book::open(dir, g).unwrap();
            let old = b.block(g, v1, false).unwrap();
            assert_eq!(b.headers[&old].ai_count, 0);
            let id = b.block(g, v2, false).unwrap();
            assert_eq!(
                crate::display_hash(&id),
                "96e4b8ad2df4a1644cd863557ff6abdb06cac00b31b899ebddb90015797c0300"
            );
            assert_eq!(b.headers[&id].work, 65536);
            assert_eq!(b.headers[&id].prediction, Some([1759, 2869]));
            assert_eq!(b.headers[&id].ai_count, 1);
            let legacy = |parent: Hash, t: u64| {
                let mut buf = parent.to_vec();
                buf.extend(t.to_le_bytes());
                buf.extend([0; 8]);
                let target = easiest(g.net);
                let prefix = template(g.id, &buf, target);
                for n in 0u64.. {
                    let nonce = n.to_le_bytes();
                    if number(&proof(&prefix, &nonce)) <= target {
                        buf[40..].copy_from_slice(&nonce);
                        return buf;
                    }
                }
                unreachable!()
            };
            assert_eq!(
                b.block(g, &legacy(id, 1645000002000), false),
                Err(Error::Invalid)
            );
            b.block(g, &legacy(old, 1645000002001), false).unwrap();
            assert_eq!(b.tip(), id);
            drop(b);
            let b = Book::open(dir, g).unwrap();
            assert_eq!(b.tip(), id);
            assert_eq!(b.read(id).unwrap(), v2);
        });
    }
    #[test]
    fn public_incorrect_ai_output_with_valid_hash_is_rejected() {
        scenario(|g, dir| {
            let (v1, v2) =
                include_bytes!("../../../../tests/data/public-ai-v2.dat").split_at(HEADER);
            let mut b = Book::open(dir, g).unwrap();
            let old = b.block(g, v1, false).unwrap();
            for i in [32, 40, 48, 52, inference::OUTPUT, inference::START - 1] {
                let mut changed = v2.to_vec();
                changed[i] ^= 1;
                assert!(b.block(g, &changed, false).is_err());
            }
            for end in [48, 49, inference::OUTPUT, inference::START - 1] {
                assert!(b.block(g, &v2[..end], false).is_err());
            }
            let mut fake = v2.to_vec();
            let prefix = Candidate::new(
                g.id,
                v2[..HEADER].to_vec(),
                b.target(old),
                b.features(old),
                0,
            )
            .prefix;
            fake[inference::OUTPUT..].fill(0);
            for n in 0u64.. {
                let nonce = n.to_le_bytes();
                if number(&inference::digest(
                    &prefix,
                    &nonce,
                    &fake[inference::OUTPUT..],
                )) <= b.target(old)
                {
                    fake[40..HEADER].copy_from_slice(&nonce);
                    break;
                }
            }
            assert_eq!(b.block(g, &fake, false), Err(Error::Invalid));
            assert_eq!(b.tip(), old);
            let id = b.block(g, v2, false).unwrap();
            b.db.execute("UPDATE blocks SET packet=? WHERE id=?", params![fake, id])
                .unwrap();
            assert!(b.read(id).is_err());
            drop(b);
            assert!(Book::open(dir, g).is_err());
        });
    }
    #[test]
    fn public_chainwork_wins_even_if_shorter() {
        scenario(|g, dir| {
            let mut b = Book::open(dir, g).unwrap();
            let t = clock() - 100_000;
            let mut slow = g.id;
            for i in 1..=51 {
                slow = extend(&mut b, g, slow, t + i * 1000, &[]).unwrap();
            }
            let mut fast = g.id;
            for i in 1..=48 {
                fast = extend(&mut b, g, fast, t + i * 200, &[]).unwrap();
            }
            assert_eq!(b.tip(), slow);
            assert_eq!(b.target(slow), easiest_ai(g.net));
            assert_eq!(b.target(fast), easiest_ai(g.net) / 4);
            fast = extend(&mut b, g, fast, t + 11000, &[]).unwrap();
            assert_eq!(b.tip(), fast);
            assert_eq!(b.height(), 49);
            assert!(b.headers[&slow].work < b.headers[&fast].work);
            drop(b);
            assert_eq!(Book::open(dir, g).unwrap().tip(), fast)
        })
    }
    #[test]
    fn public_bad_block_wrong_release_replay_and_disk_tamper() {
        scenario(|g, dir| {
            let s = Open::start(dir, g).unwrap();
            let raw = g
                .wallet
                .sign(0, &Address([2; 32]).encode(g.net), "explicit")
                .unwrap();
            let id = s.publish(g, &raw).unwrap();
            let auth = s.transport(g, &id).unwrap();
            assert!(check_transport(g, g.own, &id, &auth).is_ok());
            assert!(check_transport(g, g.own, &[1; 32], &auth).is_err());
            assert!(g.verify(g.own, &seal(g, &id), &auth).is_err());
            assert!(
                s.publish(
                    g,
                    &g.wallet
                        .sign(0, &Address([2; 32]).encode(g.net), "gap")
                        .unwrap()
                )
                .is_err()
            );
            let mut b = s.book.lock().unwrap();
            let mut p = b.pool[&id].packet.as_ref().clone();
            // A valid private endorsement cannot authorize public release,
            // even if the relayer paid for a fresh stamp and valid work.
            let mut body = vec![4u8];
            body.extend(g.own);
            body.extend(id);
            let private = g
                .sign(&hash(&[b"SORA/PAIQ/live/event/v1\0", &[6; 32], &body]))
                .unwrap();
            p[8..8 + tx::PROOF].copy_from_slice(&private);
            let prefix = hash(&[&p[8..]]);
            let nonce = (0u64..).find(|i| stamp(&prefix, &i.to_le_bytes())).unwrap();
            p[..8].copy_from_slice(&nonce.to_le_bytes());
            assert!(verify(g, &p).is_err());
            let mut bad = (p.len() as u32).to_le_bytes().to_vec();
            bad.extend(p);
            let t = clock() - 10;
            assert_eq!(extend(&mut b, g, g.id, t, &bad), Err(Error::Invalid));
            assert_eq!(
                extend(&mut b, g, g.id, t + FUTURE + 60000, &[]),
                Err(Error::Invalid)
            );
            let mut job = b.candidate(g, 0).unwrap();
            let payload = job.packet[inference::START..].to_vec();
            let mut cpu = fp::Engine::default();
            while !job.search(&mut cpu).unwrap() {}
            let mut wrong = job.packet.clone();
            while number(&inference::digest(
                &job.prefix,
                &wrong[40..48],
                &wrong[inference::OUTPUT..inference::START],
            )) <= job.target
            {
                let i = u64::from_le_bytes(array(&wrong[40..48]).unwrap()).wrapping_add(1);
                wrong[40..48].copy_from_slice(&i.to_le_bytes());
            }
            assert_eq!(b.block(g, &wrong, false), Err(Error::Invalid));
            assert_eq!(b.tip(), g.id);
            let tip = b.block(g, &job.packet, false).unwrap();
            assert_eq!(b.record(Some(id), 0).unwrap().votes, 1);
            assert!(b.record(None, 0).is_err());
            assert_eq!(
                extend(&mut b, g, tip, clock() + 20, &payload),
                Err(Error::Order)
            );
            assert_eq!(b.tip(), tip);
            b.db.execute("UPDATE blocks SET packet=? WHERE id=?", params![wrong, tip])
                .unwrap();
            assert!(b.read(tip).is_err());
            drop(b);
            drop(s);
            assert!(Book::open(dir, g).is_err());
        })
    }
}
