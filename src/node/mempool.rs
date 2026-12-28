//! Local policy for unconfirmed peer transactions. Never relax the block
//! connector or write unconfirmed outputs into the chain's UTXO set.
use super::{
    CENT, COIN, Coin, Hash, MATURITY, MAX_MONEY, Node, Result, batch, now, qai, script, wallet,
};
use crate::block::{Block, MAX_BLOCK, OutPoint, Output, Transaction};
use std::{
    collections::{BTreeSet, HashMap, HashSet, VecDeque},
    time::{Duration, Instant},
};

const MAX_COUNT: usize = 2048;
const MAX_BYTES: usize = 8 * 1024 * 1024;
const MAX_AGE: Duration = Duration::from_secs(72 * 3600);
const MAX_ORPHANS: usize = 64;
const ORPHAN_BYTES: usize = 512 * 1024;
const ORPHAN_AGE: Duration = Duration::from_secs(120);
const GENERATE: usize = MAX_BLOCK / 2;
const TEMPLATE: usize = GENERATE / 2;
const PRIORITY_BYTES: usize = 27000;
const MAX_OPS: usize = 20000;
const FREE_BUDGET: usize = 150_000;

struct Entry {
    raw: Vec<u8>,
    inputs: Vec<OutPoint>,
    outputs: Vec<Output>,
    time: u32,
    earliest: u32,
    fee: u64,
    ops: usize,
    priority: u128,
    added: Instant,
}
struct Orphan {
    id: Hash,
    parent: Hash,
    raw: Vec<u8>,
    added: Instant,
}
#[derive(Default)]
pub(super) struct Pool {
    // An entry can only depend on earlier entries in order.
    order: Vec<Hash>,
    entries: HashMap<Hash, Entry>,
    spent: HashSet<OutPoint>,
    orphans: VecDeque<Orphan>,
    bytes: usize,
    free: Option<(Instant, usize)>,
}
impl Pool {
    pub(super) fn ids(&self) -> &[Hash] {
        &self.order
    }
    pub(super) fn bytes(&self) -> usize {
        self.bytes
    }
    pub(super) fn spends(&self, p: &OutPoint) -> bool {
        self.spent.contains(p)
    }
    pub(super) fn get(&self, id: &Hash) -> Option<&[u8]> {
        self.entries.get(id).map(|e| e.raw.as_slice())
    }
    pub(super) fn missing_parent(&self, id: &Hash) -> Option<Hash> {
        self.orphans.iter().find(|o| &o.id == id).map(|o| o.parent)
    }
    fn insert(&mut self, id: Hash, e: Entry) {
        self.spent.extend(e.inputs.iter().copied());
        self.bytes += e.raw.len();
        self.order.push(id);
        self.entries.insert(id, e);
    }
    fn remaining_free(&self) -> usize {
        let Some((at, used)) = self.free else {
            return FREE_BUDGET;
        };
        let refill = (at.elapsed().as_millis() / 4).min(FREE_BUDGET as u128) as usize;
        FREE_BUDGET - used.saturating_sub(refill)
    }
    fn keep_orphan(&mut self, orphan: Orphan) {
        if self.orphans.len() < MAX_ORPHANS
            && self.orphans.iter().map(|o| o.raw.len()).sum::<usize>() + orphan.raw.len()
                <= ORPHAN_BYTES
        {
            self.orphans.push_back(orphan);
        }
    }
}

// CTransaction::GetMinFee. The first 27 kB have a priority allowance.
// Small nonempty outputs still incur their individual surcharges.
fn minimum(size: usize, block: usize, dust: usize) -> u64 {
    let next = size + block;
    if next >= GENERATE {
        return MAX_MONEY;
    }
    let base = if next < PRIORITY_BYTES {
        0
    } else {
        1 + size / 1000
    };
    let scale = if next >= TEMPLATE {
        GENERATE / (GENERATE - next)
    } else {
        1
    };
    CENT * ((base + dust) * scale) as u64
}
fn canonical_pushes(mut s: &[u8]) -> Result<(usize, &[u8])> {
    let mut count = 0;
    let mut last = &s[..0];
    while !s.is_empty() {
        let (op, data) = script::next(&mut s)?;
        if op > 77
            || data.len() > 520
            || matches!((op, data), (1, [0..=16]))
            || (op == 76 && data.len() < 76)
            || (op == 77 && data.len() <= 255)
        {
            return Err("nonstandard script push".into());
        }
        count += 1;
        last = data;
    }
    Ok((count, last))
}
fn p2sh(s: &[u8]) -> bool {
    matches!(s, [0xa9, 20, .., 0x87]) && s.len() == 23
}
fn arguments(s: &[u8], wrapped: bool) -> Option<usize> {
    match s {
        [0x76, 0xa9, 20, .., 0x88, 0xac] if s.len() == 25 => Some(2),
        [len @ (33 | 65), pk @ .., 0xac] if pk.len() == *len as usize => Some(1),
        [0, 20, ..] if s.len() == 22 => Some(0),
        [0, 32, ..] if s.len() == 34 => Some(0),
        [m @ 81..=96, keys @ .., n @ 81..=96, 0xae] if m <= n && (wrapped || *n <= 83) => {
            let mut rest = keys;
            for _ in 80..*n {
                let (op, _) = script::next(&mut rest).ok()?;
                if !matches!(op, 33 | 65) {
                    return None;
                }
            }
            rest.is_empty().then_some((m - 80) as usize + 1)
        }
        _ => None,
    }
}
fn standard_input(script_sig: &[u8], prev: &[u8], bulk: bool) -> Result<()> {
    if script_sig.len() > 9450 {
        return Err("nonstandard input length".into());
    }
    let (count, redeem) = canonical_pushes(script_sig)?;
    let (code, n) = if p2sh(prev) {
        if bulk || qai::matches(redeem) {
            // These programs enforce their own exact stack grammar.
            return Ok(());
        }
        (redeem, 1)
    } else {
        (prev, 0)
    };
    if bulk || arguments(code, n == 1).is_none_or(|expected| count != n + expected) {
        return Err("nonstandard input arguments".into());
    }
    Ok(())
}
fn standard_outputs(outputs: &[Output]) -> Result<usize> {
    let mut data = false;
    for out in outputs {
        let code = &out.script;
        if let Some(mut rest) = code.strip_prefix(&[0x6a]) {
            if data || code.len() > 10000 {
                return Err("nonstandard data output".into());
            }
            data = true;
            while !rest.is_empty() {
                if script::next(&mut rest)?.0 > 96 {
                    return Err("non-push data output".into());
                }
            }
        } else if out.amount == 0 || (!p2sh(code) && arguments(code, false).is_none()) {
            return Err("nonstandard output".into());
        }
    }
    Ok(outputs.iter().filter(|o| o.amount < CENT).count())
}
fn priority(value: u64, depth: u32) -> u128 {
    u128::from(value) * u128::from(depth)
}

impl Node {
    fn known_tx(&self, id: &Hash) -> Result<bool> {
        Ok(self
            .db
            .prepare("SELECT 1 FROM coins WHERE txid=? LIMIT 1")?
            .exists([id])?)
    }
    pub(super) fn want_tx(&self, id: &Hash) -> Result<bool> {
        Ok(!self.pool.entries.contains_key(id)
            && !self.network.pause_relay.contains(id)
            && !self.pool.orphans.iter().any(|o| &o.id == id)
            && !self.known_tx(id)?)
    }
    pub(super) fn expire_pool(&mut self) {
        self.pool.orphans.retain(|o| o.added.elapsed() < ORPHAN_AGE);
        if self
            .pool
            .entries
            .values()
            .any(|e| e.added.elapsed() >= MAX_AGE)
        {
            self.refresh_pool();
        }
    }
    // Unknown parents are held separately, never advertised or mined.
    // Re-run every policy and signature check once the missing parent arrives.
    pub(super) fn receive_tx(&mut self, raw: Vec<u8>) -> Result<bool> {
        self.expire_pool();
        let id = self.admit(raw, Instant::now(), false)?;
        if let Some(id) = id {
            self.retry_children(vec![id]);
        }
        Ok(id.is_some())
    }
    fn retry_children(&mut self, mut ready: Vec<Hash>) {
        while let Some(id) = ready.pop() {
            for _ in 0..self.pool.orphans.len() {
                let Some(o) = self.pool.orphans.pop_front() else {
                    break;
                };
                if o.added.elapsed() >= ORPHAN_AGE {
                    continue;
                }
                if o.parent != id {
                    self.pool.orphans.push_back(o);
                } else if let Ok(Some(child)) = self.admit(o.raw, o.added, false) {
                    ready.push(child);
                }
            }
        }
    }
    fn admit(&mut self, raw: Vec<u8>, added: Instant, recheck: bool) -> Result<Option<Hash>> {
        if self.pool.order.len() >= MAX_COUNT
            || raw.len() + 1000 >= TEMPLATE
            || self.pool.bytes + raw.len() > MAX_BYTES
            || added.elapsed() >= MAX_AGE
        {
            return Err("mempool capacity or age limit".into());
        }
        let tx = Transaction::decode(self.net, &raw)?;
        let time = now()?;
        let height = self.tip().0 + 1;
        let bulk = tx.version == batch::VERSION;
        if tx.coinbase
            || tx.coinstake
            || tx.time > time.saturating_add(7200)
            || tx.lock_time > i32::MAX as u32
            || !tx.is_final(height, time)
            || tx.inputs.len() > batch::MAX_INPUTS
            || !(tx.version == 1 || (bulk && self.batch_active()))
        {
            return Err("ineligible mempool transaction".into());
        }
        if !self.want_tx(&tx.id)? {
            return Err("known or paused transaction".into());
        }
        let dust = standard_outputs(&tx.outputs)?;
        let mut ops = tx
            .outputs
            .iter()
            .map(|out| script::sigops(&out.script, false))
            .sum::<usize>();
        let mut value = 0u64;
        let mut weight = 0u128;
        let mut coins = Vec::with_capacity(tx.inputs.len());
        for (i, p) in tx.inputs.iter().enumerate() {
            if self.pool.spends(p) || p.txid == tx.id {
                return Err("mempool double spend".into());
            }
            let coin = if let Some(parent) = self.pool.entries.get(&p.txid) {
                let out = parent
                    .outputs
                    .get(p.index as usize)
                    .ok_or("bad parent index")?;
                Coin {
                    point: *p,
                    height,
                    time: parent.time,
                    offset: 0,
                    reward: false,
                    value: out.amount,
                    script: out.script.clone(),
                }
            } else if let Some(c) = Coin::unspent(&self.db, p)? {
                c
            } else if self.known_tx(&p.txid)? {
                return Err("spent or invalid output".into());
            } else {
                self.pool.keep_orphan(Orphan {
                    id: tx.id,
                    parent: p.txid,
                    raw,
                    added,
                });
                return Ok(None);
            };
            standard_input(&tx.scripts[i], &coin.script, bulk)?;
            let depth = height
                .checked_sub(coin.height)
                .ok_or("invalid coin height")?;
            if coin.time > tx.time || (coin.reward && depth < MATURITY) {
                return Err("premature spend".into());
            }
            value = value
                .checked_add(coin.value)
                .filter(|v| *v <= MAX_MONEY)
                .ok_or("input sum out of range")?;
            weight += priority(coin.value, depth);
            coins.push(coin);
        }
        let fee = value.checked_sub(tx.value).ok_or("overspending inputs")?;
        if fee < minimum(raw.len(), 1000, dust) {
            return Err("insufficient relay fee".into());
        }
        let free = fee < CENT && !recheck;
        let budget = self.pool.remaining_free();
        if free && raw.len() > budget {
            return Err("free relay rate limit".into());
        }
        let mut prev = Vec::new();
        for (i, coin) in coins.iter().enumerate() {
            if bulk {
                prev.extend(coin.value.to_le_bytes());
                prev.extend_from_slice(&coin.script);
                ops += 3;
            } else {
                ops += script::spend(&self.verifier, self.net, &tx, i, &coin.script, coin.value)?;
            }
            if ops >= MAX_OPS {
                return Err("mempool signature operation limit".into());
            }
        }
        if bulk {
            batch::verify(&self.verifier, self.net, &tx, &prev)?;
        }
        // A verified Lamport signature is public even if the payment later
        // expires. Remember only exposure, never credit the unconfirmed outputs.
        let db = self.db.transaction()?;
        for (sig, c) in tx.scripts.iter().zip(&coins) {
            db.execute(
                "INSERT INTO temp.pool_spent VALUES(?,?,?)",
                rusqlite::params![c.point.txid, c.point.index, tx.id],
            )?;
            wallet::observe_signature(&db, tx.id, sig, &c.script)?;
        }
        db.commit()?;
        if free {
            self.pool.free = Some((Instant::now(), FREE_BUDGET - budget + raw.len()));
        }
        let earliest = if tx.lock_time >= 500_000_000 && tx.sequences.iter().any(|s| *s != u32::MAX)
        {
            tx.lock_time + 1
        } else {
            0
        };
        self.pool.insert(
            tx.id,
            Entry {
                raw,
                inputs: tx.inputs,
                outputs: tx.outputs,
                time: tx.time,
                earliest,
                fee,
                ops,
                priority: weight,
                added,
            },
        );
        Ok(Some(tx.id))
    }
}

impl Node {
    // A forward extension cannot change the contents of a referenced
    // transaction. Check availability in parent-first order, promoting a
    // confirmed parent's children to direct chain spends.
    pub(super) fn refresh_pool(&mut self) {
        self.refresh_pool_at(Instant::now());
    }
    fn refresh_pool_at(&mut self, at: Instant) {
        if self.pool.order.is_empty() && self.pool.orphans.is_empty() {
            return;
        }
        let height = self.tip().0 + 1;
        for id in std::mem::take(&mut self.pool.order) {
            let Some(mut e) = self.pool.entries.remove(&id) else {
                continue;
            };
            let valid = (|| -> Result<bool> {
                if at.saturating_duration_since(e.added) >= MAX_AGE || self.known_tx(&id)? {
                    return Ok(false);
                }
                e.priority = 0;
                for p in &e.inputs {
                    if !self.pool.entries.contains_key(&p.txid) {
                        let Some(c) = Coin::unspent(&self.db, p)? else {
                            return Ok(false);
                        };
                        e.priority += priority(c.value, height - c.height);
                    }
                }
                Ok(true)
            })();
            if matches!(valid, Ok(true)) {
                self.pool.order.push(id);
                self.pool.entries.insert(id, e);
            } else {
                // A failure here can only keep a coin held until restart.
                if let Err(e) = self
                    .db
                    .execute("DELETE FROM temp.pool_spent WHERE spender=?", [id])
                {
                    eprintln!("Cannot release mempool reservation: {e}");
                }
                self.pool.bytes -= e.raw.len();
                for p in &e.inputs {
                    self.pool.spent.remove(p);
                }
            }
        }
        self.pool
            .orphans
            .retain(|o| at.saturating_duration_since(o.added) < ORPHAN_AGE);
        let parents = self
            .pool
            .orphans
            .iter()
            .filter_map(|o| self.known_tx(&o.parent).ok()?.then_some(o.parent))
            .collect();
        self.retry_children(parents);
    }
    // Stage only a bounded suffix, without changing the current pool. A
    // losing fork never commits, hence never causes transaction resurrection.
    pub(super) fn displaced_transactions(&self, parent: u32) -> Result<Vec<Vec<u8>>> {
        let mut q = self
            .db
            .prepare("SELECT raw FROM blocks WHERE height>? ORDER BY height DESC LIMIT 20")?;
        let mut rows = q.query([parent])?;
        let mut old = Vec::new();
        let mut bytes = 0;
        while let Some(row) = rows.next()? {
            let raw = row.get_ref(0)?.as_blob()?;
            bytes += raw.len();
            if bytes > 2 * MAX_BLOCK {
                break;
            }
            let Ok(block) = Block::decode(self.net, raw) else {
                continue;
            };
            for tx in block
                .transactions
                .iter()
                .rev()
                .filter(|tx| !tx.coinbase && !tx.coinstake)
            {
                let start = tx.offset as usize;
                old.push(raw[start..start + tx.size as usize].to_vec());
                if old.len() >= MAX_COUNT {
                    break;
                }
            }
            if old.len() >= MAX_COUNT {
                break;
            }
        }
        old.reverse();
        Ok(old)
    }
    pub(super) fn reconsider_pool(&mut self, displaced: Vec<Vec<u8>>) {
        let mut old = std::mem::take(&mut self.pool);
        if let Err(e) = self.db.execute("DELETE FROM temp.pool_spent", []) {
            eprintln!("Cannot reset mempool reservations: {e}");
            return;
        }
        self.pool.free = old.free;
        for raw in displaced {
            let _ = self.admit(raw, Instant::now(), true);
        }
        for id in old.order {
            if let Some(e) = old.entries.remove(&id) {
                let _ = self.admit(e.raw, e.added, true);
            }
        }
        for orphan in old.orphans {
            if orphan.added.elapsed() < ORPHAN_AGE {
                let _ = self.admit(orphan.raw, orphan.added, false);
            }
        }
    }

    // Two orderings for the same ready set, so only children whose parents
    // were actually selected can be considered, even across the fee switch.
    pub(super) fn stake_transactions(
        &self,
        time: u32,
        reserved: &HashSet<OutPoint>,
        header_bytes: usize,
        base_ops: usize,
    ) -> Vec<(Hash, &[u8])> {
        let mut size = header_bytes.max(1000);
        let mut ops = base_ops.max(100);
        let mut sorted_by_fee = false;
        let mut selected = vec![];
        let mut by_priority = BTreeSet::new();
        let mut by_fee = BTreeSet::new();
        let mut children = HashMap::<Hash, Vec<Hash>>::new();
        let mut waiting = HashMap::new();
        let scores = |id: Hash| {
            let e = &self.pool.entries[&id];
            let len = e.raw.len() as u128;
            let priority = e.priority * 1000 / len;
            let rate = u128::from(e.fee) * 1_000_000 / len;
            ((priority, rate, id), (rate, priority, id))
        };
        for &id in &self.pool.order {
            let e = &self.pool.entries[&id];
            if e.time > time
                || e.earliest > time
                || e.added.elapsed() >= MAX_AGE
                || self.network.pause_relay.contains(&id)
                || e.inputs.iter().any(|p| reserved.contains(p))
            {
                continue;
            }
            let mut depends = 0usize;
            for p in &e.inputs {
                if self.pool.entries.contains_key(&p.txid) {
                    children.entry(p.txid).or_default().push(id);
                    depends += 1;
                }
            }
            if depends == 0 {
                let (p, f) = scores(id);
                by_priority.insert(p);
                by_fee.insert(f);
            } else {
                waiting.insert(id, depends);
            }
        }
        while let Some(&(priority, _, first)) = by_priority.last() {
            if priority < u128::from(COIN * 144 / 250) * 1000
                || size + self.pool.entries[&first].raw.len() >= PRIORITY_BYTES
            {
                sorted_by_fee = true;
            }
            let id = if sorted_by_fee {
                by_fee.last().unwrap().2
            } else {
                first
            };
            let (p, f) = scores(id);
            by_priority.remove(&p);
            by_fee.remove(&f);
            let e = &self.pool.entries[&id];
            let len = e.raw.len();
            let dust = e.outputs.iter().filter(|out| out.amount < CENT).count();
            if size + len >= TEMPLATE
                || ops + e.ops >= MAX_OPS
                || e.fee < minimum(len, size, dust)
                || (sorted_by_fee && e.fee * 1000 < CENT * len as u64)
            {
                continue;
            }
            size += len;
            ops += e.ops;
            selected.push((id, e.raw.as_slice()));
            for child in children.remove(&id).unwrap_or_default() {
                let n = waiting.get_mut(&child).unwrap();
                *n -= 1;
                if *n == 0 {
                    let (p, f) = scores(child);
                    by_priority.insert(p);
                    by_fee.insert(f);
                }
            }
        }
        selected
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::node::tests::{memory, pool::pair};
    #[test]
    fn fee_boundaries() {
        assert_eq!(minimum(999, 26000, 0), 0);
        assert_eq!(minimum(1000, 26000, 0), 2 * CENT);
        assert_eq!(minimum(999, 26000, 2), 2 * CENT);
    }
    #[test]
    fn expiry_releases_reservations_and_drops_children() -> Result<()> {
        let mut n = memory()?;
        let [parent, child] = pair(&n)?;
        n.receive_tx(child.clone())?;
        n.refresh_pool_at(Instant::now() + ORPHAN_AGE);
        n.receive_tx(parent.clone())?;
        assert_eq!(n.pool.ids().len(), 1);
        let expire = Instant::now() + MAX_AGE;
        n.receive_tx(child)?;
        n.refresh_pool_at(expire);
        assert!(n.pool.ids().is_empty() && n.pool.spent.is_empty());
        assert_eq!(n.pool.bytes(), 0);
        assert!(!n.db.prepare("SELECT 1 FROM temp.pool_spent")?.exists([])?);
        assert!(n.receive_tx(parent)?);
        Ok(())
    }
}
