//! Standalone SORA node. All active-chain writes pass through connect_block.
pub mod anchor;
mod archive;
pub mod batch;
#[cfg(all(feature = "gui", feature = "storage"))]
mod block_index;
mod checkpoints;
mod cpp;
mod discovery;
mod import;
mod layer2;
pub use layer2::Layer2;
mod mempool;
mod qai;
mod readonly;
mod script;
mod server;
#[cfg(feature = "gui")]
pub(crate) use server::Core;
mod sql;
mod stake;
mod sync;
mod wallet;
mod witness;
use crate::{
    Hash, Network,
    block::{Block, OutPoint, Transaction, genesis},
    chain::{Branch, Proof, stake_reward, work_reward},
    display_hash,
    payment::{COIN, MAX_MONEY},
};
use rusqlite::{Connection, OptionalExtension, params};
use secp256k1::{Secp256k1, VerifyOnly};
pub use server::{run, run_with_accelerator};
use stake::Index;
use std::{
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};
pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;
const MATURITY: u32 = 15;
const CENT: u64 = COIN / 100;

fn now() -> Result<u32> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)?
        .as_secs()
        .try_into()?)
}

struct Coin {
    point: OutPoint,
    height: u32,
    time: u32,
    offset: u32,
    reward: bool,
    value: u64,
    script: Vec<u8>,
}
impl Coin {
    fn read(row: &rusqlite::Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self {
            point: OutPoint {
                txid: row.get(0)?,
                index: row.get(1)?,
            },
            height: row.get(2)?,
            time: row.get(3)?,
            offset: row.get(4)?,
            reward: row.get(5)?,
            value: row
                .get::<_, i64>(6)?
                .try_into()
                .map_err(|_| rusqlite::Error::InvalidQuery)?,
            script: row.get(7)?,
        })
    }
    fn unspent(db: &Connection, point: &OutPoint) -> Result<Option<Self>> {
        Ok(db.prepare("SELECT txid,n,height,time,pos,reward,value,script FROM coins WHERE txid=? AND n=? AND spent IS NULL")?
        .query_row(params![point.txid,point.index],Self::read).optional()?)
    }
    fn lookup(db: &Connection, point: &OutPoint) -> Result<Self> {
        Self::unspent(db, point)?.ok_or_else(|| "missing or spent output".into())
    }
}

pub struct Node {
    net: Network,
    db: Connection,
    branch: Branch,
    index: Vec<Index>,
    #[cfg(all(feature = "gui", feature = "storage"))]
    block_index: Option<block_index::BlockIndex>,
    verifier: Secp256k1<VerifyOnly>,
    wallet: wallet::Wallet,
    pool: mempool::Pool,
    connections: u32,
    peer_height: Option<u32>,
    sync_result: Option<bool>,
    network: sync::Status,
    progress: Option<fn(u32) -> Result<()>>,
    desktop_progress: Option<std::sync::Arc<std::sync::atomic::AtomicU64>>,
}

fn check_identity(net: Network, height: u32, hash: Hash) -> Result<()> {
    if height == 0 && Block::decode(net, &genesis(net))?.header.hash(net) != hash {
        return Err("genesis mismatch: wrong network or corrupt database".into());
    }
    if net == Network::Main
        && checkpoints::MAIN
            .iter()
            .any(|(h, id)| *h == height && display_hash(&hash) != *id)
    {
        return Err("hardened checkpoint mismatch".into());
    }
    Ok(())
}
fn restore(db: &Connection, net: Network, limit: u32) -> Result<(Branch, Vec<Index>)> {
    let mut branch = Branch::new(net);
    let mut index = Vec::new();
    let mut stmt=db.prepare("SELECT height,hash,version,time,bits,kernel,modifier,generated FROM blocks WHERE height<=? ORDER BY height")?;
    let mut rows = stmt.query([limit])?;
    while let Some(row) = rows.next()? {
        let height: u32 = row.get(0)?;
        let entry = Index {
            hash: row.get(1)?,
            version: row.get(2)?,
            time: row.get(3)?,
            kernel: row.get(5)?,
            modifier: u64::from_le_bytes(row.get(6)?),
            generated: row.get(7)?,
        };
        if height as usize != index.len() {
            return Err("gap in block index".into());
        }
        check_identity(net, height, entry.hash)?;
        let proof = if entry.kernel.is_some() {
            Proof::Stake
        } else {
            Proof::Work
        };
        branch.record(entry.hash, height, entry.time, row.get(4)?, proof);
        index.push(entry);
    }
    Ok((branch, index))
}
fn height_prefix(height: u32) -> Vec<u8> {
    if height <= 16 {
        return vec![80 + height as u8];
    }
    let mut bytes = height.to_le_bytes().to_vec();
    while bytes.last() == Some(&0) {
        bytes.pop();
    }
    if bytes.last().is_some_and(|v| v & 128 != 0) {
        bytes.push(0);
    }
    bytes.insert(0, bytes.len() as u8);
    bytes
}
fn stake_credit(value: u64, cent_seconds: u128) -> Result<u64> {
    let days = (cent_seconds * u128::from(CENT) / u128::from(COIN) / 86400).try_into()?;
    let reward = stake_reward(days).ok_or("stake reward overflow")?;
    value
        .checked_add(reward)
        .ok_or_else(|| "stake overflow".into())
}
fn stake_limit(tx: &Transaction, value: u64, cent_seconds: u128) -> Result<u64> {
    let credit = stake_credit(value, cent_seconds)?;
    let dust = tx
        .outputs
        .iter()
        .filter(|o| o.amount < CENT && (o.amount != 0 || !o.script.is_empty()))
        .count() as u64;
    credit
        .checked_sub((u64::from(tx.size) / 1000 + dust) * CENT)
        .ok_or_else(|| "stake penalty exceeds value".into())
}
enum HeaderCheck {
    Expected(Option<Hash>),
    Computed(Hash),
}
fn connect_block(
    db: &Connection,
    net: Network,
    ctx: &Secp256k1<VerifyOnly>,
    branch: &mut Branch,
    index: &[Index],
    raw: &[u8],
    check: HeaderCheck,
) -> Result<Index> {
    let block = Block::decode(net, raw)?;
    let header = &block.header;
    let height = u32::try_from(index.len())?;
    if height == 0 {
        if raw != genesis(net) {
            return Err("unexpected genesis".into());
        }
    } else {
        if header.time > now()?.saturating_add(7200) {
            return Err("future block".into());
        }
        let (window, minimum) = if net == Network::Test {
            (100, 51)
        } else {
            (1000, 750)
        };
        if (header.version <= 6
            || index
                .iter()
                .rev()
                .take(window)
                .filter(|e| e.version >= 7)
                .count()
                >= minimum)
            && !block.transactions[0].scripts[0].starts_with(&height_prefix(height))
        {
            return Err("incorrect coinbase height".into());
        }
    }
    let expected = match check {
        HeaderCheck::Computed(hash) => {
            branch.append_hashed(&block, hash)?;
            None
        }
        HeaderCheck::Expected(expected) => {
            branch.append(&block)?;
            expected
        }
    };
    let hash = branch.tip().ok_or("missing tip")?.1;
    if expected.is_some_and(|id| id != hash) {
        return Err("unexpected block hash".into());
    }
    check_identity(net, height, hash)?;
    let mut kernel = None;
    if block.is_stake() {
        script::block_signature(ctx, hash, &block.signature, &block.transactions[1])?;
    }
    let mut fees = 0;
    let mut ops = 0;
    for tx in &block.transactions {
        if tx.coinbase && tx.flags != 0 {
            return Err("unsupported coinbase extension".into());
        }
        if db
            .prepare("SELECT 1 FROM coins WHERE txid=? AND spent IS NULL LIMIT 1")?
            .exists([tx.id])?
        {
            return Err("overwriting unspent transaction".into());
        }
        for code in tx
            .scripts
            .iter()
            .chain(tx.outputs.iter().map(|o| &o.script))
        {
            ops += script::sigops(code, false);
        }
        if ops > 20000 {
            return Err("too many signature operations".into());
        }
        let bulk = tx.version == batch::VERSION;
        if bulk
            && (tx.coinbase
                || tx.coinstake
                || !batch::active(
                    net,
                    height,
                    index.get(batch::ANCHOR_HEIGHT as usize).map(|e| e.hash),
                ))
        {
            return Err("inactive or invalid SQM1 transfer".into());
        }
        if !tx.coinbase {
            let mut prev = vec![];
            let mut value = 0;
            let mut cent_seconds = 0;
            for (i, point) in tx.inputs.iter().enumerate() {
                let coin = Coin::lookup(db, point)?;
                if coin.time > tx.time || (coin.reward && height - coin.height < MATURITY) {
                    return Err("premature spend".into());
                }
                value += coin.value;
                if value > MAX_MONEY {
                    return Err("input value out of range".into());
                }
                if tx.coinstake {
                    if i == 0 {
                        kernel = Some(stake::check(net, index, header.bits, &coin, tx.time)?);
                    }
                    if let Some(source) = index.get(coin.height as usize)
                        && tx.time.saturating_sub(source.time) >= stake::MIN_AGE
                    {
                        cent_seconds += u128::from(coin.value) * u128::from(tx.time - coin.time)
                            / u128::from(CENT);
                    }
                }
                if bulk {
                    if coin.script.len() != 23 || i >= batch::MAX_INPUTS {
                        return Err("invalid SQM1 prevout".into());
                    }
                    prev.extend(coin.value.to_le_bytes());
                    prev.extend_from_slice(&coin.script);
                    ops += 3;
                } else {
                    ops += script::spend(ctx, net, tx, i, &coin.script, coin.value)?;
                }
                wallet::observe_signature(db, tx.id, &tx.scripts[i], &coin.script)?;
                if ops > 20000 {
                    return Err("too many P2SH signature operations".into());
                }
                db.prepare(
                    "UPDATE coins SET spent=?,spender=? WHERE txid=? AND n=? AND spent IS NULL",
                )?
                .execute(params![height, tx.id, point.txid, point.index])?;
            }
            if bulk {
                batch::verify(ctx, net, tx, &prev)?;
            }
            if tx.coinstake {
                if tx.value > stake_limit(tx, value, cent_seconds)? {
                    return Err("excessive stake reward".into());
                }
            } else {
                fees += value.checked_sub(tx.value).ok_or("overspending inputs")?;
                if fees > MAX_MONEY {
                    return Err("fees out of range".into());
                }
            }
        }
        for (i, out) in tx.outputs.iter().enumerate() {
            if height == 0 {
                continue;
            }
            db.prepare("INSERT INTO coins(txid,n,height,time,pos,reward,value,script) VALUES(?,?,?,?,?,?,?,?)")?.execute(params![tx.id,i as u32,height,tx.time,tx.offset,tx.coinbase||tx.coinstake,out.amount as i64,out.script])?;
        }
    }
    if height > 0
        && !block.is_stake()
        && block.transactions[0].value
            > work_reward(net, height - 1, fees).ok_or("work reward overflow")?
    {
        return Err("excessive work reward".into());
    }
    let (modifier, generated) = stake::next(net, index, header.time)?;
    db.execute(
        "INSERT INTO blocks VALUES(?,?,?,?,?,?,?,?,?)",
        params![
            height,
            hash,
            header.version,
            header.time,
            header.bits,
            kernel,
            modifier.to_le_bytes(),
            generated,
            raw
        ],
    )?;
    Ok(Index {
        hash,
        version: header.version,
        time: header.time,
        kernel,
        modifier,
        generated,
    })
}

impl Node {
    pub fn open(net: Network, path: &Path) -> Result<Self> {
        let mut db = Connection::open(path)?;
        db.execute_batch(
            "PRAGMA temp_store=MEMORY;
PRAGMA journal_mode=WAL;
PRAGMA synchronous=FULL;
PRAGMA cache_size=-196608;
PRAGMA trusted_schema=OFF;
PRAGMA foreign_keys=ON;",
        )?;
        // 0.4 restricted the QAI table to v1 and v4. Preserve all issued
        // keys, change addresses and retirement markers in a single migration.
        let schema = db.transaction()?;
        schema.execute_batch("DROP VIEW IF EXISTS retired_once;")?;
        let upgrade = schema.query_row(
            "SELECT count(*)>0 AND sum(name='agg_size')=0 FROM pragma_table_info('qai_keys')",
            [],
            |r| r.get::<_, bool>(0),
        )?;
        if upgrade {
            schema.execute_batch(
                "DROP VIEW IF EXISTS stake_inputs; DROP VIEW IF EXISTS wallet_coins; ALTER TABLE qai_keys RENAME TO qai_v04;",
            )?;
        }
        let backfill = !schema
            .prepare("SELECT 1 FROM sqlite_schema WHERE type='table' AND name='seen_lamport'")?
            .exists([])?;
        schema.execute_batch(include_str!("schema.sql"))?;
        schema.execute_batch(include_str!("schema_wallet.sql"))?;
        schema.execute_batch(include_str!("schema_views.sql"))?;
        if backfill {
            wallet::backfill_signatures(&schema, net)?;
        }
        if upgrade {
            schema.execute_batch(
                "INSERT INTO qai_keys(address,version,change_address,signed_txid)
                  SELECT address,version,change_address,signed_txid FROM qai_v04;
                  DROP TABLE qai_v04;",
            )?;
        }
        schema.commit()?;
        Self::load_index(net, db)
    }
    fn load_index(net: Network, db: Connection) -> Result<Self> {
        let (branch, index) = restore(&db, net, u32::MAX)?;
        let mut node = Self {
            net,
            db,
            branch,
            index,
            verifier: Secp256k1::verification_only(),
            wallet: wallet::Wallet::default(),
            pool: mempool::Pool::default(),
            connections: 0,
            peer_height: None,
            sync_result: None,
            network: sync::Status::default(),
            #[cfg(all(feature = "gui", feature = "storage"))]
            block_index: None,
            progress: None,
            desktop_progress: None,
        };
        if node.index.is_empty() {
            node.accept(&genesis(net), None)?;
        }
        Ok(node)
    }
    /// Replay the stored bytes from genesis, replacing only the block/coin
    /// indexes. Retain the wallet, pending payments and reservations. Any
    /// error, including a crash, rolls the entire rebuild back.
    pub fn reindex(&mut self) -> Result<()> {
        let db = self.db.transaction()?;
        // SQLite rewrites dependent views when a table is renamed. Rebind
        // the tip reservation and staking views to the new active table.
        db.execute_batch(
            "DROP VIEW IF EXISTS stake_inputs; DROP VIEW IF EXISTS wallet_coins;
            ALTER TABLE blocks RENAME TO archive; DELETE FROM coins;",
        )?;
        db.execute_batch(include_str!("schema.sql"))?;
        let views = include_str!("schema_views.sql");
        if db
            .prepare("SELECT 1 FROM pragma_database_list WHERE name='wallet'")?
            .exists([])?
        {
            db.execute_batch(&views.replace("CREATE VIEW", "CREATE TEMP VIEW"))?;
        } else {
            db.execute_batch(views)?;
        }
        let mut branch = Branch::new(self.net);
        let mut index = Vec::with_capacity(self.index.len());
        {
            let mut stmt = db.prepare("SELECT height,hash,raw FROM archive ORDER BY height")?;
            let mut rows = stmt.query([])?;
            while let Some(row) = rows.next()? {
                let h: u32 = row.get(0)?;
                if h as usize != index.len() {
                    return Err("missing block in archive".into());
                }
                let raw: Vec<u8> = row.get(2)?;
                let e = connect_block(
                    &db,
                    self.net,
                    &self.verifier,
                    &mut branch,
                    &index,
                    &raw,
                    HeaderCheck::Expected(Some(row.get(1)?)),
                )
                .map_err(|e| format!("reindex at block {h}: {e}"))?;
                index.push(e);
                if h.is_multiple_of(1024) {
                    Self::report_height(&self.desktop_progress, self.progress, h)?;
                }
            }
        }
        if branch.tip() != self.branch.tip() {
            return Err("reindex tip mismatch".into());
        }
        db.execute_batch("DROP TABLE archive;")?;
        db.commit()?;
        self.index = index;
        self.branch = branch;
        self.refresh_pool();
        Ok(())
    }
    fn report_height(
        progress: &Option<std::sync::Arc<std::sync::atomic::AtomicU64>>,
        notify: Option<fn(u32) -> Result<()>>,
        h: u32,
    ) -> Result<()> {
        if let Some(v) = progress {
            use std::sync::atomic::Ordering::Relaxed;
            let prev = v.load(Relaxed);
            if prev == u64::MAX
                || v.compare_exchange(prev, u64::from(h), Relaxed, Relaxed)
                    .is_err()
            {
                return Err("window closed".into());
            }
        } else if let Some(f) = notify {
            f(h)?;
        }
        Ok(())
    }
    pub fn tip(&self) -> (u32, Hash) {
        self.branch.tip().expect("initialized genesis")
    }
    // Fully validate local proposals without advancing the tip or crediting
    // unconfirmed rewards. Use the same connector as the network.
    fn check_proposal(&mut self, raw: &[u8]) -> Result<Hash> {
        let tx = self.db.transaction()?;
        let e = connect_block(
            &tx,
            self.net,
            &self.verifier,
            &mut self.branch.clone(),
            &self.index,
            raw,
            HeaderCheck::Expected(None),
        )?;
        tx.rollback()?;
        if e.kernel.is_none() {
            return Err("not a stake block".into());
        }
        Ok(e.hash)
    }
    pub fn accept(&mut self, raw: &[u8], expected: Option<Hash>) -> Result<()> {
        let tx = self.db.transaction()?;
        let mut next = self.branch.clone();
        let entry = connect_block(
            &tx,
            self.net,
            &self.verifier,
            &mut next,
            &self.index,
            raw,
            HeaderCheck::Expected(expected),
        )?;
        tx.commit()?;
        self.index.push(entry);
        self.branch = next;
        self.refresh_pool();
        #[cfg(all(feature = "gui", feature = "storage"))]
        self.index_from(self.index.len() - 1);
        Ok(())
    }
    // Rewind within a single SQL transaction. A losing or invalid branch
    // cannot affect either the active UTXOs or outgoing payments.
    fn replace(&mut self, parent: u32, blocks: &[(Hash, Vec<u8>)]) -> Result<bool> {
        if parent >= self.tip().0 {
            return Err("not a fork".into());
        }
        if self.net == Network::Main
            && checkpoints::MAIN
                .iter()
                .any(|(h, _)| *h > parent && *h <= self.tip().0)
        {
            return Err("fork crosses a hardened checkpoint".into());
        }
        if self.net == Network::Main
            && self
                .db
                .prepare("SELECT 1 FROM anchors JOIN blocks USING(hash) WHERE height>?")?
                .exists([parent])?
        {
            return Err("fork crosses an authenticated sync checkpoint".into());
        }
        let displaced = self.displaced_transactions(parent)?;
        let tx = self.db.transaction()?;
        let (mut branch, mut index) = restore(&tx, self.net, parent)?;
        tx.execute("DELETE FROM blocks WHERE height>?", [parent])?;
        tx.execute("DELETE FROM coins WHERE height>?", [parent])?;
        tx.execute(
            "UPDATE coins SET spent=NULL,spender=NULL WHERE spent>?",
            [parent],
        )?;
        for (hash, raw) in blocks {
            let entry = connect_block(
                &tx,
                self.net,
                &self.verifier,
                &mut branch,
                &index,
                raw,
                HeaderCheck::Expected(Some(*hash)),
            )?;
            index.push(entry);
        }
        if branch.trust() <= self.branch.trust() {
            return Ok(false);
        }
        tx.commit()?;
        self.index = index;
        self.branch = branch;
        self.reconsider_pool(displaced);
        #[cfg(all(feature = "gui", feature = "storage"))]
        self.index_from(parent as usize + 1);
        Ok(true)
    }
}

#[cfg(test)]
mod tests;
