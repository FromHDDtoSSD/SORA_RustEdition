//! A message has one slot (group, sender, recipient, sequence). Signed
//! proposals and votes are the durable journal. Local arrival order is not
//! consensus order. Only quorum certificates advance a stream's head.
use super::*;
use rusqlite::{Connection, params};
use std::collections::{BTreeMap, HashMap, HashSet};

type Slot = (u64, Hash, Hash);
const BALLOT: usize = 1 + tx::PROOF;
pub(super) const MAX_PACKET: usize = BALLOT + tx::MAX_BYTES;
const MAX_PENDING: usize = 1024;
#[derive(Clone, Copy)]
struct Entry {
    pos: usize,
    slot: Slot,
    mask: u16,
}
impl Entry {
    fn voted(self, who: u8) -> bool {
        self.mask & (1 << who) != 0
    }
    fn votes(self) -> u32 {
        self.mask.count_ones()
    }
}
fn slot(v: &tx::Verified<'_>) -> Slot {
    (v.sequence, v.sender.0, v.recipient.0)
}
fn scope(group: &Group, key: &Slot) -> Hash {
    tx::hash(&[
        b"SORA/PAIQ/slot/v1\0",
        &group.id,
        &key.0.to_le_bytes(),
        &key.1,
        &key.2,
    ])
}
pub(super) fn digest(group: &Group, key: &Slot, id: &Hash) -> Hash {
    tx::hash(&[b"SORA/PAIQ/quorum/v1\0", &scope(group, key), id])
}
#[derive(Default)]
struct Index {
    entries: HashMap<Hash, Entry>,
    committed: BTreeMap<Slot, Hash>,
    pending: BTreeMap<Slot, Vec<Hash>>,
    variants: HashMap<Slot, usize>,
    blocked: HashSet<Hash>,
    packets: HashSet<Hash>,
    log: Vec<Hash>,
    root: Hash,
}
impl Index {
    fn check_next(&self, key: Slot, previous: Hash) -> Result<()> {
        if key.0 == 0
            || (key.0 == 1 && previous != [0; 32])
            || (key.0 > 1 && self.committed.get(&(key.0 - 1, key.1, key.2)) != Some(&previous))
        {
            return Err(Error::Order);
        }
        Ok(())
    }
    fn decode(&self, g: &Group, packet: &[u8]) -> Result<Option<(Hash, Entry)>> {
        if !(BALLOT + 32..=MAX_PACKET).contains(&packet.len()) {
            return Err(Error::Invalid);
        }
        let who = packet[0];
        let voter = g.members.get(who as usize).ok_or(Error::Invalid)?;
        let (proof, rest) = packet[1..].split_at(tx::PROOF);
        let (id, mut entry) = if rest.len() == 32 {
            let id: Hash = rest.try_into().unwrap();
            let e = *self.entries.get(&id).ok_or(Error::Order)?;
            (id, e)
        } else {
            let v = tx::verify(g.net, rest).map_err(|_| Error::Invalid)?;
            if voter != &v.sender {
                return Err(Error::Invalid);
            }
            let key = slot(&v);
            self.check_next(key, v.previous)?;
            // A dishonest sender may release competing IDs. A different
            // first arrival must not hide the winning certificate.
            if self.variants.get(&key).copied().unwrap_or(0) >= MAX_MEMBERS
                && !self.entries.contains_key(&v.id)
            {
                return Err(Error::Limit);
            }
            (
                v.id,
                Entry {
                    pos: self.log.len(),
                    slot: key,
                    mask: 0,
                },
            )
        };
        if !voter.verify(g.net, &digest(g, &entry.slot, &id), proof) {
            return Err(Error::Invalid);
        }
        if self.entries.get(&id).is_some_and(|e| e.voted(who)) {
            return Ok(None);
        }
        if entry.mask == 0 && self.pending.len() >= MAX_PENDING {
            return Err(Error::Limit);
        }
        entry.mask |= 1 << who;
        if entry.votes() >= g.threshold()
            && self
                .committed
                .get(&entry.slot)
                .is_some_and(|old| old != &id)
        {
            return Err(Error::Conflict);
        }
        Ok(Some((id, entry)))
    }
    fn apply(&mut self, g: &Group, hash: Hash, id: Hash, entry: Entry) {
        self.log.push(hash);
        self.packets.insert(hash);
        let first = self.entries.insert(id, entry).is_none();
        if first {
            *self.variants.entry(entry.slot).or_default() += 1;
        }
        if entry.votes() < g.threshold() {
            if first && !self.committed.contains_key(&entry.slot) {
                self.pending.entry(entry.slot).or_default().push(id);
            }
        } else if self.committed.insert(entry.slot, id).is_none() {
            self.pending.remove(&entry.slot);
            // Order by sequence, sender, recipient. Exclude witness bytes
            // and the set of signers, which may legitimately differ.
            self.root = root(g, &self.committed);
        }
    }
}
fn root(g: &Group, ordered: &BTreeMap<Slot, Hash>) -> Hash {
    use sha3::{Digest, Sha3_256};
    let mut h = Sha3_256::new()
        .chain_update(b"SORA/PAIQ/ledger/v1\0")
        .chain_update(g.id)
        .chain_update((ordered.len() as u64).to_le_bytes());
    for id in ordered.values() {
        h.update(id)
    }
    h.finalize().into()
}

// Fixed groups have parallel sender streams, not a single arrival order.
// Each L1 checkpoint adds one quorum-certified slot to the previously
// anchored set. Hash the resulting *whole* sorted ledger with the original
// root function. Never infer membership from an uncommitted local suffix.
fn coverage(
    g: &Group,
    chain: &crate::node::anchor::View,
    certified: &BTreeMap<Slot, Hash>,
) -> settlement::Coverage {
    use crate::node::anchor::Point;
    let mut result = settlement::Coverage::default();
    let mut approved = BTreeMap::new();
    let mut cursor = 0;
    while approved.len() < certified.len() {
        let height = approved.len() as u64 + 1;
        let mut candidates = HashMap::new();
        for (&key, &id) in certified {
            if approved.contains_key(&key)
                || (key.0 > 1 && !approved.contains_key(&(key.0 - 1, key.1, key.2)))
            {
                continue;
            }
            approved.insert(key, id);
            let digest = root(g, &approved);
            approved.remove(&key);
            candidates.insert(digest, (key, id));
            result.target.get_or_insert(Point {
                height,
                root: digest,
            });
        }
        let Some((pos, r)) = chain
            .records
            .iter()
            .enumerate()
            .skip(cursor)
            .find(|(_, r)| r.point.height == height && candidates.contains_key(&r.point.root))
        else {
            break;
        };
        cursor = pos + 1;
        let (key, id) = candidates[&r.point.root];
        let depth = r.depth(chain.tip.0);
        let finalized = depth >= l1_depth(g.net);
        result.include(*r, depth, finalized, &[id]);
        result.target = None;
        if !finalized {
            break;
        }
        approved.insert(key, id);
    }
    result
}

pub(super) struct Ledger {
    settlement: settlement::Cache,
    db: Connection,
    index: Index,
}
impl Ledger {
    pub fn open(dir: &Path, g: &Group) -> Result<Self> {
        let file = dir.join(format!("paiq-l2-{}.sqlite", crate::display_hash(&g.id)));
        if file.is_symlink() {
            return Err(Error::Storage);
        }
        let db = Connection::open(file)?;
        db.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA synchronous=FULL;
            PRAGMA journal_mode=DELETE;
            CREATE TABLE IF NOT EXISTS journal(pos INTEGER PRIMARY KEY,packet BLOB NOT NULL);
            CREATE TABLE IF NOT EXISTS binding(id INTEGER PRIMARY KEY CHECK(id=1),scope BLOB NOT NULL);")?;
        db.execute("INSERT OR IGNORE INTO binding VALUES(1,?)", [g.id])?;
        if db.query_row("SELECT scope FROM binding WHERE id=1", [], |r| {
            r.get::<_, Hash>(0)
        })? != g.id
        {
            return Err(Error::Storage);
        }
        let mut index = Index::default();
        index.root = root(g, &index.committed);
        {
            let mut stmt = db.prepare("SELECT pos,packet FROM journal ORDER BY pos")?;
            let mut rows = stmt.query([])?;
            while let Some(row) = rows.next()? {
                if row.get::<_, i64>(0)? != index.log.len() as i64 {
                    return Err(Error::Storage);
                }
                let data = row.get_ref(1)?.as_blob().map_err(|_| Error::Storage)?;
                let (id, e) = index.decode(g, data)?.ok_or(Error::Storage)?;
                index.apply(g, tx::hash(&[data]), id, e)
            }
        }
        Ok(Self {
            db,
            index,
            settlement: Default::default(),
        })
    }
    pub fn ingest(&mut self, g: &Group, packet: &[u8]) -> Result<()> {
        if packet.len() > MAX_PACKET {
            return Err(Error::Invalid);
        }
        let hash = tx::hash(&[packet]);
        if self.index.packets.contains(&hash) {
            return Ok(());
        }
        if let Some((id, e)) = self.index.decode(g, packet)? {
            self.db.execute(
                "INSERT INTO journal VALUES(?,?)",
                params![self.index.log.len() as i64, packet],
            )?;
            self.index.apply(g, hash, id, e)
        }
        Ok(())
    }
    pub fn packet(&self, pos: usize) -> Result<Option<Vec<u8>>> {
        let Some(expected) = self.index.log.get(pos) else {
            return Ok(None);
        };
        let data = self.db.query_row(
            "SELECT packet FROM journal WHERE pos=?",
            [pos as i64],
            |r| r.get::<_, Vec<u8>>(0),
        )?;
        if &tx::hash(&[&data]) != expected {
            return Err(Error::Storage);
        }
        Ok(Some(data))
    }
    pub fn coverage(&mut self, g: &Group) -> &settlement::Coverage {
        let idx = &self.index;
        self.settlement
            .refresh(g.net, &g.wallet, idx.root, idx.committed.len(), |v| {
                coverage(g, v, &idx.committed)
            })
    }
    pub fn checked(&mut self, g: &Group, id: Option<Hash>, offset: usize) -> Result<Record> {
        let (id, depth) = self.coverage(g).lookup(id, offset)?;
        let mut record = self.record(g, Some(id), 0)?;
        record.l1 = depth;
        Ok(record)
    }
    pub fn counts(&self) -> (usize, usize, Hash) {
        (
            self.index.committed.len(),
            self.index.pending.len(),
            self.index.root,
        )
    }
    pub fn record(&self, g: &Group, id: Option<Hash>, offset: usize) -> Result<Record> {
        let id = match id {
            Some(id) => id,
            None => *self
                .index
                .committed
                .values()
                .rev()
                .nth(offset)
                .ok_or(Error::Missing)?,
        };
        let e = self.index.entries.get(&id).ok_or(Error::Missing)?;
        let packet = self.packet(e.pos)?.ok_or(Error::Storage)?;
        Ok(Record {
            l1: 0,
            l1_required: l1_depth(g.net),
            id,
            votes: e.votes(),
            required: g.threshold(),
            raw: packet[BALLOT..].to_vec(),
        })
    }
    pub fn next_vote(&self, who: u8) -> Option<Hash> {
        self.index
            .pending
            .values()
            .filter(|ids| !ids.iter().any(|id| self.index.entries[id].voted(who)))
            .flatten()
            .copied()
            .find(|id| !self.index.blocked.contains(id))
    }
    pub fn publish(&mut self, g: &Group, raw: &[u8]) -> Result<Hash> {
        let v = tx::verify(g.net, raw).map_err(|_| Error::Invalid)?;
        if v.sender != g.own() {
            return Err(Error::Config);
        }
        if self.index.entries.contains_key(&v.id) {
            return Ok(v.id);
        }
        let key = slot(&v);
        self.index.check_next(key, v.previous)?;
        if self.index.pending.contains_key(&key) || self.index.committed.contains_key(&key) {
            return Err(Error::Conflict);
        }
        if self.index.pending.len() >= MAX_PENDING {
            return Err(Error::Limit);
        }
        self.vote(g, key, v.id, raw)?;
        Ok(v.id)
    }
    pub fn endorse(&mut self, g: &Group, id: Hash) -> Result<()> {
        let e = self.index.entries.get(&id).ok_or(Error::Missing)?;
        if e.voted(g.me) || e.votes() >= g.threshold() {
            return Ok(());
        }
        if self.index.committed.contains_key(&e.slot) {
            return Err(Error::Conflict);
        }
        let result = self.vote(g, e.slot, id, &id);
        if result == Err(Error::Conflict) {
            self.index.blocked.insert(id);
        }
        result
    }
    fn vote(&mut self, g: &Group, key: Slot, id: Hash, body: &[u8]) -> Result<()> {
        if !g.wallet.authorized() {
            return Err(Error::Locked);
        }
        // Durable intent first, including across a cold wallet restore.
        // The same ID may be signed again after a crash. No second ID may.
        g.wallet
            .reserve(g.account, scope(g, &key), id)
            .map_err(|e| {
                if !g.wallet.authorized() {
                    Error::Locked
                } else if e.to_string() == "PAIQ vote conflict" {
                    Error::Conflict
                } else {
                    Error::Storage
                }
            })?;
        let mut packet = vec![g.me];
        packet.extend(g.sign(&digest(g, &key, &id))?);
        packet.extend_from_slice(body);
        self.ingest(g, &packet)
    }
}
