//! One ordered log for membership and messages. The parent tip commits
//! to all previous changes. A quorum always refers to its PRE-state.
//! Ballots are per parent, round and phase. A precommit needs a prevote
//! quorum. A locked node can change value only with a newer such proof.
use super::*;
use rusqlite::{Connection, params};
use std::collections::{HashMap, HashSet};

const JOIN: u8 = 1;
const EXIT: u8 = 2;
const REMOVE: u8 = 3;
const SEND: u8 = 4;
const PREPARE: u8 = 5;
const COMMIT: u8 = 6;
const ADVANCE: u8 = 7;
const HEAD: usize = 65;
const BODY: usize = HEAD + tx::PROOF;
pub(super) const MAX_PACKET: usize = BODY + tx::MAX_BYTES;
const MAX_POOL: usize = 256;
const GRACE: u64 = 45;
const ROUND: Duration = Duration::from_secs(4);
type Slot = (Hash, Hash);
type Vote = (u32, u8, Hash);

#[derive(Clone, Copy)]
struct Item {
    kind: u8,
    who: Hash,
    pos: usize,
    // (recipient, sequence) for a released transaction
    to: Hash,
    seq: u64,
}
#[derive(Default)]
struct View {
    votes: BTreeMap<Vote, BTreeSet<Hash>>,
    // Highest locally proven prevote quorum and most recent own lock.
    valid: Option<(u32, Hash)>,
    locked: Option<(u32, Hash)>,
    since: Option<Instant>,
}
impl View {
    fn count(&self, key: Vote) -> u32 {
        self.votes.get(&key).map_or(0, |v| v.len() as u32)
    }
    fn voted(&self, who: &Hash, r: u32, phase: u8) -> bool {
        self.votes
            .range((r, phase, ZERO)..=(r, phase, [255; 32]))
            .any(|(_, m)| m.contains(who))
    }
}
enum Change {
    Request(Hash, Item),
    Ballot(Vote, Hash),
}
pub(super) struct Book {
    db: Connection,
    pub tip: Hash,
    pub height: u64,
    pub round: u32,
    pub members: BTreeSet<Hash>,
    history: HashSet<Hash>,
    alumni: HashSet<Hash>,
    streams: HashMap<Slot, (u64, Hash)>,
    pending: BTreeMap<Hash, Item>,
    confirmed: HashMap<Hash, (usize, u32)>,
    order: Vec<Hash>,
    checkpoints: Vec<crate::node::anchor::Point>,
    settlement: settlement::Cache,
    log: Vec<Hash>,
    known: HashSet<Hash>,
    view: View,
    // Local suspicions can only trigger a proposal. They never change N.
    last: BTreeMap<Hash, Instant>,
}
fn digest(g: &Room, body: &[u8]) -> Hash {
    hash(&[b"SORA/PAIQ/live/event/v1\0", &g.id, body])
}
fn lock_id(value: (u32, Hash)) -> Hash {
    hash(&[
        b"SORA/PAIQ/live/lock/v1\0",
        &value.0.to_le_bytes(),
        &value.1,
    ])
}
impl Book {
    pub fn open(dir: &Path, g: &Room) -> Result<Self> {
        let path = dir.join(format!("paiq-live-{}.sqlite", crate::display_hash(&g.id)));
        if path.is_symlink() {
            return Err(Error::Storage);
        }
        let db = Connection::open(path)?;
        db.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA journal_mode=DELETE; PRAGMA synchronous=FULL;
          CREATE TABLE IF NOT EXISTS genesis(id INTEGER PRIMARY KEY CHECK(id=1),room BLOB NOT NULL);
          CREATE TABLE IF NOT EXISTS events(pos INTEGER PRIMARY KEY,packet BLOB NOT NULL);
          CREATE TABLE IF NOT EXISTS routes(id BLOB PRIMARY KEY, beacon BLOB NOT NULL) WITHOUT ROWID;")?;
        db.execute("INSERT OR IGNORE INTO genesis VALUES(1,?)", [g.id])?;
        if db.query_row("SELECT room FROM genesis WHERE id=1", [], |r| {
            r.get::<_, Hash>(0)
        })? != g.id
        {
            return Err(Error::Storage);
        }
        let mut b = Self {
            db,
            tip: g.id,
            height: 0,
            round: 0,
            members: BTreeSet::from([g.founder]),
            history: HashSet::new(),
            alumni: HashSet::from([g.founder]),
            streams: HashMap::new(),
            pending: BTreeMap::new(),
            confirmed: HashMap::new(),
            order: vec![],
            checkpoints: vec![],
            settlement: Default::default(),
            log: vec![],
            known: HashSet::new(),
            view: View::default(),
            last: BTreeMap::new(),
        };
        let n =
            b.db.query_row("SELECT count(*) FROM events", [], |r| r.get::<_, i64>(0))? as usize;
        for pos in 0..n {
            let packet = b.read(pos)?;
            let change = b.decode(g, &packet)?.ok_or(Error::Storage)?;
            b.apply(g, change, hash(&[&packet]));
        }
        Ok(b)
    }
    pub fn member(&self, who: &Hash) -> bool {
        self.members.contains(who)
    }
    pub fn quorum(&self) -> u32 {
        self.members.len() as u32 * 2 / 3 + 1
    }
    pub fn coverage(&mut self, g: &Room) -> &settlement::Coverage {
        let (points, order) = (&self.checkpoints, &self.order);
        self.settlement
            .refresh(g.net, &g.wallet, self.tip, order.len(), |v| {
                settlement::linear(g.net, v, points, order)
            })
    }
    pub fn checked(&mut self, g: &Room, id: Option<Hash>, offset: usize) -> Result<Record> {
        let (id, depth) = self.coverage(g).lookup(id, offset)?;
        let mut record = self.record(Some(id), 0)?;
        record.l1 = depth;
        record.l1_required = l1_depth(g.net);
        Ok(record)
    }
    pub fn count(&self) -> usize {
        self.order.len()
    }
    pub fn pending(&self) -> usize {
        self.pending.values().filter(|e| e.kind == SEND).count()
    }
    fn read(&self, i: usize) -> Result<Vec<u8>> {
        Ok(self.db.query_row(
            "SELECT packet FROM events WHERE pos=? AND length(packet)<=?",
            params![i as i64, MAX_PACKET as i64],
            |r| r.get(0),
        )?)
    }
    pub fn packet(&self, i: usize) -> Result<Option<Vec<u8>>> {
        let Some(expected) = self.log.get(i) else {
            return Ok(None);
        };
        let bytes = self.read(i)?;
        if hash(&[&bytes]) != *expected {
            return Err(Error::Storage);
        }
        Ok(Some(bytes))
    }
    pub fn cache(&mut self, rows: &[(Hash, Arc<Vec<u8>>)]) -> Result<()> {
        let tx = self.db.transaction()?;
        tx.execute("DELETE FROM routes", [])?;
        for (id, b) in rows.iter().take(MAX_LINKS) {
            tx.execute("INSERT INTO routes VALUES(?,?)", params![id, b.as_slice()])?;
        }
        tx.commit()?;
        Ok(())
    }
    pub fn cached(&self) -> Result<Vec<Vec<u8>>> {
        let mut q = self
            .db
            .prepare("SELECT beacon FROM routes WHERE length(beacon) < 24000 LIMIT 24")?;
        Ok(q.query_map([], |r| r.get(0))?
            .collect::<rusqlite::Result<_>>()?)
    }
    fn check(&self, v: &tx::Verified<'_>) -> Result<()> {
        let prior = self
            .streams
            .get(&(v.sender.0, v.recipient.0))
            .copied()
            .unwrap_or((0, ZERO));
        if prior.0 + 1 != v.sequence || prior.1 != v.previous {
            return Err(Error::Order);
        }
        Ok(())
    }
    fn eligible(&self, e: &Item) -> bool {
        match e.kind {
            JOIN => !self.member(&e.who) && self.members.len() < MAX_VOTERS,
            EXIT => self.member(&e.who) && self.members.len() > 1,
            REMOVE => self.member(&e.who) && self.members.len() >= 4,
            SEND => self.member(&e.who) && self.members.len() >= 3,
            _ => false,
        }
    }
    fn decode(&self, g: &Room, p: &[u8]) -> Result<Option<Change>> {
        if !(HEAD..=MAX_PACKET).contains(&p.len()) {
            return Err(Error::Invalid);
        }
        let kind = p[0];
        let who = array(&p[1..33])?;
        let anchor = array(&p[33..HEAD])?;
        if who == ZERO {
            return Err(Error::Invalid);
        }
        if kind != SEND && anchor != self.tip {
            return if self.history.contains(&anchor) {
                Ok(None)
            } else {
                Err(Error::Order)
            };
        }
        if (PREPARE..=ADVANCE).contains(&kind) {
            if p.len() != BODY + 36 || !self.member(&who) {
                return Err(Error::Invalid);
            }
            let round = u32::from_le_bytes(array(&p[HEAD..HEAD + 4])?);
            let id = array(&p[HEAD + 4..HEAD + 36])?;
            let key = (round, kind, id);
            if round > self.round || round == u32::MAX {
                return Err(Error::Order);
            }
            if self
                .view
                .votes
                .get(&key)
                .is_some_and(|set| set.contains(&who))
            {
                return Ok(None);
            }
            if kind == ADVANCE {
                if id != ZERO {
                    return Err(Error::Invalid);
                }
            } else {
                let item = self.pending.get(&id).ok_or(Error::Order)?;
                if !self.eligible(item) {
                    return Err(Error::Invalid);
                }
                if kind == COMMIT && self.view.count((round, PREPARE, id)) < self.quorum() {
                    return Err(Error::Order);
                }
            }
            g.verify(who, &digest(g, &p[..HEAD + 36]), &p[HEAD + 36..])?;
            return Ok(Some(Change::Ballot(key, who)));
        }
        let mut e = Item {
            kind,
            who,
            pos: self.log.len(),
            to: ZERO,
            seq: 0,
        };
        let req = digest(g, &p[..HEAD]);
        let id = if kind == SEND { anchor } else { req };
        if self.pending.contains_key(&id) || self.confirmed.contains_key(&id) {
            return Ok(None);
        }
        match kind {
            SEND => {
                if p.len() <= BODY || !self.alumni.contains(&who) {
                    return Err(Error::Invalid);
                }
                let v = tx::verify(g.net, &p[BODY..]).map_err(|_| Error::Invalid)?;
                if v.sender.0 != who || v.id != id {
                    return Err(Error::Invalid);
                }
                e.to = v.recipient.0;
                e.seq = v.sequence;
                if self
                    .streams
                    .get(&(who, e.to))
                    .is_some_and(|(seq, _)| *seq >= e.seq)
                {
                    return Ok(None);
                }
                self.check(&v)?;
                g.verify(who, &req, &p[HEAD..BODY])?;
            }
            JOIN | EXIT if p.len() == BODY => {
                if !self.eligible(&e) {
                    return Err(Error::Invalid);
                }
                g.verify(who, &req, &p[HEAD..])?;
            }
            REMOVE if p.len() == HEAD && self.eligible(&e) => {}
            _ => return Err(Error::Invalid),
        }
        if self.pending.len() >= MAX_POOL {
            return Err(Error::Limit);
        }
        Ok(Some(Change::Request(id, e)))
    }
    fn apply(&mut self, g: &Room, change: Change, packet: Hash) {
        self.known.insert(packet);
        self.log.push(packet);
        let Change::Ballot(key @ (round, phase, id), who) = change else {
            if let Change::Request(id, e) = change {
                self.pending.insert(id, e);
            }
            return;
        };
        let q = self.quorum();
        let set = self.view.votes.entry(key).or_default();
        set.insert(who);
        let reached = set.len() as u32 >= q;
        if who == g.own && phase == COMMIT && self.view.locked.is_none_or(|(r, _)| round > r) {
            self.view.locked = Some((round, id));
        }
        if !reached {
            return;
        }
        match phase {
            PREPARE if self.view.valid.is_none_or(|(r, _)| round > r) => {
                self.view.valid = Some((round, id))
            }
            ADVANCE if round == self.round => {
                self.round += 1;
                self.view.since = None;
            }
            COMMIT => {
                let e = self.pending[&id];
                match e.kind {
                    JOIN => {
                        self.members.insert(e.who);
                        self.alumni.insert(e.who);
                    }
                    EXIT | REMOVE => {
                        self.members.remove(&e.who);
                        self.last.remove(&e.who);
                    }
                    SEND => {
                        self.confirmed.insert(id, (e.pos, q));
                        self.order.push(id);
                        self.streams.insert((e.who, e.to), (e.seq, id));
                    }
                    _ => unreachable!(),
                }
                self.history.insert(self.tip);
                self.height += 1;
                self.tip = hash(&[
                    b"SORA/PAIQ/live/step/v1\0",
                    &self.tip,
                    &self.height.to_le_bytes(),
                    &[e.kind],
                    &e.who,
                    &id,
                ]);
                if e.kind == SEND {
                    self.checkpoints.push(crate::node::anchor::Point {
                        height: self.height,
                        root: self.tip,
                    });
                }
                self.view = View::default();
                self.round = 0;
                self.pending.retain(|_, v| {
                    v.kind == SEND
                        && !(e.kind == SEND && (v.who, v.to, v.seq) == (e.who, e.to, e.seq))
                });
            }
            _ => {}
        }
    }
    pub fn ingest(&mut self, g: &Room, packet: &[u8]) -> Result<()> {
        let fingerprint = hash(&[packet]);
        if self.known.contains(&fingerprint) {
            return Ok(());
        }
        if let Some(change) = self.decode(g, packet)? {
            self.db.execute(
                "INSERT INTO events VALUES(?,?)",
                params![self.log.len() as i64, packet],
            )?;
            self.apply(g, change, fingerprint)
        }
        Ok(())
    }
    pub fn record(&self, id: Option<Hash>, offset: usize) -> Result<Record> {
        let id = match id {
            Some(id) => id,
            None => *self.order.iter().rev().nth(offset).ok_or(Error::Missing)?,
        };
        let (pos, votes, required) = if let Some(&(pos, q)) = self.confirmed.get(&id) {
            (pos, q, q)
        } else {
            let e = self
                .pending
                .get(&id)
                .filter(|e| e.kind == SEND)
                .ok_or(Error::Missing)?;
            let count = self
                .view
                .votes
                .iter()
                .filter(|((_, phase, v), _)| *phase == COMMIT && *v == id)
                .map(|(_, set)| set.len() as u32)
                .max()
                .unwrap_or(0);
            (e.pos, count, self.quorum())
        };
        let p = self.packet(pos)?.ok_or(Error::Storage)?;
        Ok(Record {
            l1: 0,
            l1_required: 0,
            id,
            votes,
            required,
            raw: p[BODY..].to_vec(),
        })
    }
    pub fn publish(&mut self, g: &Room, raw: &[u8]) -> Result<Hash> {
        let v = tx::verify(g.net, raw).map_err(|_| Error::Invalid)?;
        if v.sender.0 != g.own || !self.member(&g.own) || self.members.len() < 3 {
            return Err(Error::Config);
        }
        if self.confirmed.contains_key(&v.id) || self.pending.contains_key(&v.id) {
            return Ok(v.id);
        }
        self.check(&v)?;
        let mut p = vec![SEND];
        p.extend(g.own);
        p.extend(v.id);
        p.extend(g.sign(&digest(g, &p))?);
        p.extend(raw);
        self.ingest(g, &p)?;
        Ok(v.id)
    }
    pub fn request(&mut self, g: &Room, exit: bool) -> Result<()> {
        let mut p = vec![if exit { EXIT } else { JOIN }];
        p.extend(g.own);
        p.extend(self.tip);
        let d = digest(g, &p);
        if self.pending.contains_key(&d) {
            return Ok(());
        }
        p.extend(g.sign(&d)?);
        self.ingest(g, &p)
    }
    fn vote(&mut self, g: &Room, phase: u8, id: Hash) -> Result<()> {
        let r = self.round;
        if self.view.voted(&g.own, r, phase) {
            return Ok(());
        }
        let mut p = vec![phase];
        p.extend(g.own);
        p.extend(self.tip);
        p.extend(r.to_le_bytes());
        p.extend(id);
        let intent = hash(&[
            b"SORA/PAIQ/live/intent/v1\0",
            &g.id,
            &self.tip,
            &[phase],
            &r.to_le_bytes(),
        ]);
        let marker = hash(&[b"SORA/PAIQ/live/marker/v1\0", &g.id, &self.tip]);
        let next = (phase == COMMIT).then(|| lock_id((r, id)));
        g.wallet
            .mesh_lock(g.account, marker, self.view.locked.map(lock_id), next)
            .map_err(|_| Error::Conflict)?;
        g.wallet
            .reserve(g.account, intent, id)
            .map_err(|_| Error::Conflict)?;
        p.extend(g.sign(&digest(g, &p))?);
        self.ingest(g, &p)
    }
    pub fn step(&mut self, g: &Room, live: &BTreeSet<Hash>, leaving: bool) -> Result<()> {
        if !self.member(&g.own) {
            if !leaving && !live.is_empty() && self.members.len() < MAX_VOTERS {
                self.request(g, false)?
            }
            return Ok(());
        }
        if leaving && self.members.len() > 1 {
            self.request(g, true)?
        }
        let now = Instant::now();
        let mut absent = BTreeSet::new();
        for &id in &self.members {
            let last = self.last.entry(id).or_insert(now);
            if live.contains(&id) || id == g.own {
                *last = now
            }
            if last.elapsed() >= Duration::from_secs(GRACE) {
                absent.insert(id);
            }
        }
        if (self.members.intersection(live).count() + 1) < self.quorum() as usize {
            return Ok(());
        }
        if self.members.len() >= 4 {
            for &who in &absent {
                let mut p = vec![REMOVE];
                p.extend(who);
                p.extend(self.tip);
                self.ingest(g, &p)?;
            }
        }
        // No locally computed membership or liveness threshold. Each
        // decision takes a complete, old-set precommit certificate.
        let r = self.round;
        let proven = self.view.valid;
        let choice = proven.map(|(_, id)| id).or_else(|| {
            self.pending
                .iter()
                .filter(|(_, e)| {
                    self.eligible(e)
                        && match e.kind {
                            REMOVE => absent.contains(&e.who),
                            JOIN => live.contains(&e.who),
                            _ => true,
                        }
                })
                .min_by_key(|(id, e)| {
                    (
                        match e.kind {
                            EXIT => 0,
                            SEND => 1,
                            JOIN => 2,
                            _ => 3,
                        },
                        **id,
                    )
                })
                .map(|(&id, _)| id)
        });
        if choice.is_none() && self.view.votes.is_empty() {
            self.view.since = None;
            return Ok(());
        }
        let age = self.view.since.get_or_insert(now).elapsed();
        if let Some((cert, value)) = proven
            && cert == r
            && !self.view.voted(&g.own, r, COMMIT)
        {
            return self.vote(g, COMMIT, value);
        }
        if age >= ROUND && !self.view.voted(&g.own, r, ADVANCE) {
            return self.vote(g, ADVANCE, ZERO);
        }
        // A short collection period lets concurrent requests converge.
        // If arrivals split a round, a quorum of ADVANCE votes retries.
        if age >= Duration::from_millis(350)
            && let Some(value) = choice
            && self
                .view
                .locked
                .is_none_or(|(r, id)| id == value || proven.is_some_and(|(cert, _)| cert > r))
            && !self.view.voted(&g.own, r, ADVANCE)
        {
            self.vote(g, PREPARE, value)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::node::Node as CoreNode;
    #[test]
    fn live_split_prevote_and_recovery_lock() {
        let net = Network::Test;
        let nodes: [Arc<Mutex<CoreNode>>; 4] = std::array::from_fn(|_| {
            let mut n = CoreNode::open(net, Path::new(":memory:")).unwrap();
            n.create_wallet(b"sample only pass").unwrap();
            Arc::new(Mutex::new(n))
        });
        let wallets = nodes.each_ref().map(|n| Layer2::wallet(Arc::downgrade(n)));
        let founder = wallets[0].account(0).unwrap().0;
        let rooms = wallets.map(|wallet| Room {
            models: Arc::default(),
            net,
            wallet: wallet.clone(),
            account: 0,
            own: wallet.account(0).unwrap().0,
            founder,
            id: hash(&[&founder]),
            token: Zeroizing::new([99; 32]),
        });
        let g = &rooms[0];
        let path = std::env::temp_dir().join(format!("rounds-{}", crate::display_hash(&founder)));
        fs::create_dir(&path).unwrap();
        let mut db = Book::open(&path, g).unwrap();
        // Inject actual independently signed ballots as received by the
        // first validator, without clocks or network ordering assumptions.
        let ballot = |b: &mut Book, i: usize, phase: u8, value: Hash| {
            let mut packet = vec![phase];
            packet.extend(rooms[i].own);
            packet.extend(b.tip);
            packet.extend(b.round.to_le_bytes());
            packet.extend(value);
            packet.extend(rooms[i].sign(&digest(g, &packet)).unwrap());
            b.ingest(g, &packet)
        };
        for (i, new) in rooms.iter().enumerate().skip(1) {
            db.request(new, false).unwrap();
            let id = *db.pending.keys().next().unwrap();
            for phase in [PREPARE, COMMIT] {
                for signer in 0..i {
                    ballot(&mut db, signer, phase, id).unwrap();
                }
            }
        }
        assert_eq!(db.quorum(), 3);
        let to = Address(rooms[3].own).encode(net);
        let ids = [0, 1].map(|i| {
            let tx = rooms[i].wallet.sign(0, &to, "parallel").unwrap();
            db.publish(&rooms[i], &tx).unwrap()
        });
        for i in 0..4 {
            ballot(&mut db, i, PREPARE, ids[i % 2]).unwrap()
        }
        assert!(db.view.valid.is_none());
        assert_eq!(ballot(&mut db, 0, COMMIT, ids[0]), Err(Error::Order));
        for i in 0..2 {
            ballot(&mut db, i, ADVANCE, ZERO).unwrap()
        }
        assert_eq!(db.round, 0);
        assert_eq!(ballot(&mut db, 2, ADVANCE, ZERO), Ok(()));
        assert_eq!(db.round, 1);
        for i in 0..3 {
            ballot(&mut db, i, PREPARE, ids[0]).unwrap()
        }
        db.vote(g, COMMIT, ids[0]).unwrap();
        let marker = db.view.locked;
        assert_eq!(marker, Some((1, ids[0])));
        drop(db);
        let reopened = Book::open(&path, g).unwrap();
        assert_eq!(reopened.view.locked, marker);
        assert_eq!(reopened.round, 1);
        assert_eq!(reopened.count(), 0);
        // Without the local precommit record, the sealed wallet marker
        // still prevents signing a different value after a rollback.
        let pos = reopened.log.len() - 1;
        let packet = reopened.read(pos).unwrap();
        reopened
            .db
            .execute("DELETE FROM events WHERE pos=?", [pos as i64])
            .unwrap();
        drop(reopened);
        let mut fresh = Book::open(&path, g).unwrap();
        assert_eq!(fresh.vote(g, PREPARE, ids[1]), Ok(())); // already prevoted
        assert_eq!(fresh.vote(g, ADVANCE, ZERO), Err(Error::Conflict));
        fresh.ingest(g, &packet).unwrap();
        for i in 1..3 {
            ballot(&mut fresh, i, COMMIT, ids[0]).unwrap()
        }
        assert_eq!(fresh.record(None, 0).unwrap().id, ids[0]);
        assert_eq!(fresh.pending(), 1);
        drop(fresh);
        fs::remove_dir_all(path).unwrap();
    }
}
