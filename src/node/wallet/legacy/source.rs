//! Strict, read-only readers for the two CWalletDB backends. Walk only
//! live records reachable from the Btree root. No log replay or salvage.
use super::{Bytes, Network, Records, Result};
use crate::node::readonly::immutable;
use rusqlite::Connection;
use std::{
    collections::HashSet,
    fs::File,
    io::{Read, Seek, SeekFrom},
    path::Path,
};
use zeroize::Zeroizing;

const MAX_ITEM: usize = 16 * 1024 * 1024;
pub(super) fn read(path: &Path, net: Network, records: &mut Records) -> Result<&'static str> {
    let mut f = File::open(path)?;
    let info = f.metadata()?;
    if !info.is_file() || info.len() > 4 * 1024 * 1024 * 1024 {
        return Err("expected a standalone wallet backup up to 4 GiB".into());
    }
    let mut header = [0; 100];
    f.read_exact(&mut header)?;
    if header.starts_with(b"SQLite format 3\0") {
        sqlite(path, net, records)?;
        return Ok("SQLite");
    }
    if u32at(&header, 12)? != 0x53162 {
        return Err("expected SORA wallet.dat (Btree) or walletsql.dat (SQLite)".into());
    }
    let size = u32at(&header, 20)? as usize;
    if !(512..=65536).contains(&size)
        || !size.is_power_of_two()
        || !info.len().is_multiple_of(size as u64)
    {
        return Err("bad Btree page size or truncated backup".into());
    }
    let mut tree = Tree {
        file: f,
        size,
        pages: (info.len() / size as u64) as u32,
        seen: HashSet::new(),
    };
    let meta = tree.page(0)?;
    if u32at(&meta, 32)? != tree.pages - 1 {
        return Err("incomplete Btree backup".into());
    }
    let mut root = tree.root(&meta)?;
    if u32at(&meta, 48)? & 0x20 != 0 {
        let mut main = None;
        tree.walk(root, None, &mut |k, v| {
            if k == b"main" {
                if main.is_some() {
                    return Err("duplicate main database".into());
                }
                main = Some(u32::from_be_bytes(v.try_into()?));
            }
            Ok(())
        })?;
        let page = tree.page(main.ok_or("Btree main database missing")?)?;
        root = tree.root(&page)?;
    }
    tree.walk(root, None, &mut |k, v| records.add(net, k, v))?;
    Ok("Berkeley DB")
}

fn sqlite(path: &Path, net: Network, records: &mut Records) -> Result<()> {
    let db = immutable(path)?;
    if !db
        .prepare(
            "SELECT 1 FROM sqlite_schema WHERE name='key_value' AND type='table' AND rootpage>0",
        )?
        .exists([])?
        || db.query_row("PRAGMA quick_check(1)", [], |r| r.get::<_, String>(0))? != "ok"
    {
        return Err("invalid walletsql.dat key_value database".into());
    }
    let mut q = db.prepare("SELECT key,value FROM key_value")?;
    let mut rows = q.query([])?;
    while let Some(r) = rows.next()? {
        let k = r.get_ref(0)?.as_blob()?;
        let v = r.get_ref(1)?.as_blob()?;
        if k.len() > MAX_ITEM || v.len() > MAX_ITEM {
            return Err("oversize wallet record".into());
        }
        records.add(net, k, v)?;
    }
    Ok(())
}

// A complete Rust backup also contains the chain. Only open the tables
// needed for continuity of one-use state, never copy keys, balances, block
// data, reservations or a pending queue from the backup.
pub(super) fn history(
    path: &Path,
    net: Network,
    local: &Connection,
    key: &super::Key,
    records: &mut Records,
) -> Result<&'static str> {
    let mut f = File::open(path)?;
    let mut header = [0; 16];
    if !f.metadata()?.is_file() {
        return Err("history must be a standalone backup".into());
    }
    f.read_exact(&mut header)?;
    if &header == b"SQLite format 3\0" {
        let db = immutable(path)?;
        if db
            .prepare("SELECT 1 FROM sqlite_schema WHERE name='outbox'")?
            .exists([])?
        {
            rust_history(&db, net, local, key, records)?;
            return Ok("Rust SQLite");
        }
    }
    let backend = read(path, net, records)?;
    let (pk, _) = records.hd.as_ref().ok_or("backup has no HD root")?;
    if !local
        .prepare("SELECT 1 FROM legacy_hd WHERE public=?")?
        .exists([pk])?
    {
        return Err("C++ history does not match the imported HD root".into());
    }
    Ok(backend)
}

fn rust_history(
    db: &Connection,
    net: Network,
    local: &Connection,
    key: &super::Key,
    records: &mut Records,
) -> Result<()> {
    use super::{Hash, Id, Transaction, decrypt, sweep};
    let n: u32 = db.query_row(
        "SELECT count(*) FROM sqlite_schema
        WHERE type='table' AND rootpage>0 AND name IN ('vault','blocks','legacy_hd','outbox',
        'legacy_once','qai_keys','seen_lamport','legacy_v4_signed')",
        [],
        |r| r.get(0),
    )?;
    if n != 8 {
        return Err("incomplete Rust history (expected version 0.7 or later)".into());
    }
    // Match public identity and the vault on both sides. This guards
    // against mixing different imports of the same C++ root. It is not
    // authority to spend. Each candidate must still pass full review.
    for sql in [
        "SELECT hash FROM blocks WHERE height=0",
        "SELECT public FROM legacy_hd WHERE id=1",
        "SELECT salt FROM vault WHERE id=1",
        "SELECT checktag FROM vault WHERE id=1",
    ] {
        let expected: Vec<u8> = local.query_row(sql, [], |r| r.get(0))?;
        if !db.query_row(sql, [], |r| Ok(r.get_ref(0)?.as_blob()? == expected))? {
            return Err("Rust history belongs to another network or wallet".into());
        }
    }
    const LIMIT: usize = 100_000;
    let mut known = local.prepare("SELECT 1 FROM legacy_once WHERE family=?")?;
    let mut evidence = db.prepare(
        "SELECT family,txid FROM seen_lamport UNION ALL
        SELECT x.family,q.signed_txid FROM legacy_once x JOIN qai_keys q USING(address)
        WHERE q.signed_txid IS NOT NULL",
    )?;
    let mut rows = evidence.query([])?;
    let mut checked = 0;
    while let Some(row) = rows.next()? {
        checked += 1;
        if checked > LIMIT {
            return Err("oversize one-time signature history".into());
        }
        let family: Id = row.get(0)?;
        if known.exists([family])? {
            records.signed.insert((family, row.get(1)?));
        }
    }
    for (sealed, sql) in [
        (false, "SELECT txid,raw FROM outbox"),
        (true, "SELECT txid,sealed FROM legacy_v4_signed"),
    ] {
        let mut stmt = db.prepare(sql)?;
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            let id: Hash = row.get(0)?;
            let data = row.get_ref(1)?.as_blob()?;
            if data.len() > MAX_ITEM || records.txs as usize >= LIMIT {
                return Err("oversize Rust wallet history".into());
            }
            let plain;
            let raw = if sealed {
                plain = decrypt(key, &sweep::signed_binding(net, &id), data)?;
                plain.as_slice()
            } else {
                data
            };
            let tx = Transaction::decode(net, raw)?;
            records.record(id, &tx, raw)?;
        }
    }
    Ok(())
}

fn u32at(p: &[u8], at: usize) -> Result<u32> {
    Ok(u32::from_le_bytes(
        p.get(at..at + 4)
            .ok_or("truncated Btree entry")?
            .try_into()?,
    ))
}
fn u16at(p: &[u8], at: usize) -> Result<usize> {
    Ok(u16::from_le_bytes(
        p.get(at..at + 2)
            .ok_or("truncated Btree index")?
            .try_into()?,
    ) as usize)
}
struct Tree {
    file: File,
    size: usize,
    pages: u32,
    seen: HashSet<u32>,
}
impl Tree {
    fn page(&mut self, id: u32) -> Result<Bytes> {
        if id >= self.pages || !self.seen.insert(id) {
            return Err("invalid or cyclic Btree page".into());
        }
        let mut b = Zeroizing::new(vec![0; self.size]);
        self.file
            .seek(SeekFrom::Start(u64::from(id) * self.size as u64))?;
        self.file.read_exact(&mut b)?;
        if u32at(&b, 8)? != id {
            return Err("wrong Btree page number".into());
        }
        Ok(b)
    }
    fn root(&self, meta: &[u8]) -> Result<u32> {
        if u32at(meta, 12)? != 0x53162
            || u32at(meta, 16)? != 9
            || u32at(meta, 20)? != self.size as u32
            || meta[24] != 0
            || meta[25] != 9
            || meta[26] != 0
            || u32at(meta, 48)? & !0x20 != 0
        {
            return Err("expected a plain little-endian Berkeley DB Btree v9 file".into());
        }
        u32at(meta, 88)
    }
    fn entry(&mut self, slot: &[u8]) -> Result<Bytes> {
        match slot.get(2) {
            Some(1) => Ok(Zeroizing::new(
                slot.get(3..3 + u16at(slot, 0)?)
                    .ok_or("truncated Btree record")?
                    .to_vec(),
            )),
            Some(3) => {
                let mut id = u32at(slot, 4)?;
                let len = u32at(slot, 8)? as usize;
                if len > MAX_ITEM {
                    return Err("oversize Btree record".into());
                }
                let mut data = Zeroizing::new(Vec::with_capacity(len));
                let mut prev = 0;
                while id != 0 {
                    let p = self.page(id)?;
                    let n = u16at(&p, 22)?;
                    if p[25] != 7 || u32at(&p, 12)? != prev || n == 0 || n > len - data.len() {
                        return Err("invalid Btree overflow chain".into());
                    }
                    data.extend_from_slice(p.get(26..26 + n).ok_or("short Btree overflow")?);
                    prev = id;
                    id = u32at(&p, 16)?;
                }
                if len != data.len() {
                    return Err("truncated Btree overflow".into());
                }
                Ok(data)
            }
            _ => Err("unsupported Btree record type".into()),
        }
    }
    fn walk(
        &mut self,
        id: u32,
        level: Option<u8>,
        add: &mut impl FnMut(&[u8], &[u8]) -> Result<()>,
    ) -> Result<()> {
        let p = self.page(id)?;
        let n = u16at(&p, 20)?;
        let depth = p[24];
        if !(1..=32).contains(&depth) || level.is_some_and(|l| l != depth) || 26 + 2 * n > self.size
        {
            return Err("invalid Btree depth or index".into());
        }
        let slot = |i: usize| -> Result<&[u8]> {
            let off = u16at(&p, 26 + 2 * i)?;
            if off < 26 + 2 * n || off < u16at(&p, 22)? {
                return Err("invalid Btree slot".into());
            }
            Ok(p.get(off..).ok_or("bad Btree offset")?)
        };
        match p[25] {
            3 if depth > 1 && n > 0 => {
                for i in 0..n {
                    let item = slot(i)?;
                    if item.get(2) != Some(&1) {
                        return Err("unsupported Btree internal key".into());
                    }
                    self.walk(u32at(item, 4)?, Some(depth - 1), add)?;
                }
            }
            5 if depth == 1 && n.is_multiple_of(2) => {
                for i in (0..n).step_by(2) {
                    add(&self.entry(slot(i)?)?, &self.entry(slot(i + 1)?)?)?;
                }
            }
            _ => return Err("unexpected Btree page".into()),
        }
        Ok(())
    }
}
