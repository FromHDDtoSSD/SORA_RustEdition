//! SORA CAddrDB backups. Only the network endpoints leave this module.
//! The bucket randomization key, source IPs and connection history are private.
use super::{endpoint, persist, prefix};
use crate::{
    Network,
    block::{compact_size, fixed, take, vector},
    node::{Result, readonly},
};
use serde_json::{Value, json};
use std::{
    collections::{HashMap, HashSet},
    fs,
    io::{Read, Seek},
    net::{Ipv6Addr, SocketAddr},
    path::{Path, PathBuf},
};

const STORE: &str = "peers-cpp-v1.txt";
const HEADER: &str = "SORA Mainnet peers v1";
const MAX_IMPORT: usize = 512;
const DB_LIMIT: u64 = 16 * 1024 * 1024;
const VALUE_LIMIT: usize = 2 * 1024 * 1024;
const KEY: &[u8] = b"\x06addrdb";

fn word(raw: &mut &[u8]) -> Result<usize> {
    Ok(u32::from_le_bytes(fixed(raw)?) as usize)
}

fn checked(raw: &[u8]) -> Result<&[u8]> {
    let (body, sum) = raw.split_at(raw.len().checked_sub(32).ok_or("missing peers checksum")?);
    if Network::Main.hash(body) != sum {
        return Err("C++ peer checksum mismatch".into());
    }
    Ok(body)
}

struct Records {
    total: usize,
    peers: Vec<SocketAddr>,
}

// CAddrMan format 0, defined in src/addrman.h. Its nNew/nTried, bucket
// counts and indices are fixed-size ints. Only nKey uses CompactSize.
fn manager(mut raw: &[u8]) -> Result<Records> {
    if fixed::<1>(&mut raw)? != [0] || compact_size(&mut raw)? != 32 {
        return Err("unsupported CAddrMan header".into());
    }
    take(&mut raw, 32)?;
    let new = word(&mut raw)?;
    let tried = word(&mut raw)?;
    if new > 256 * 64 || tried > 64 * 64 || word(&mut raw)? != 256 {
        return Err("invalid CAddrMan counts".into());
    }
    let total = new + tried;
    // CDataStream(0,0) and CDBStream omit nTime. Also handle the
    // timestamped disk encoding, requiring one consistent layout.
    let decode = |timed: bool| -> Result<Records> {
        let mut data = raw;
        let mut candidates = Vec::new();
        for _ in 0..total {
            if timed {
                take(&mut data, 4)?;
            }
            let services = u64::from_le_bytes(fixed(&mut data)?);
            let ip = Ipv6Addr::from(fixed::<16>(&mut data)?);
            let port = u16::from_be_bytes(fixed(&mut data)?);
            take(&mut data, 16)?; // source
            let success = i64::from_le_bytes(fixed(&mut data)?);
            let attempts = i32::from_le_bytes(fixed(&mut data)?);
            if success < 0 || attempts < 0 {
                return Err("invalid peer statistics".into());
            }
            if services & 1 != 0
                && let Some(peer) = endpoint(ip.into(), port)
            {
                candidates.push((std::cmp::Reverse(success), attempts, peer));
            }
        }
        let mut refs = vec![0u8; new];
        for _ in 0..256 {
            let count = word(&mut data)?;
            if count > 64 {
                return Err("oversize CAddrMan bucket".into());
            }
            let mut bucket = HashSet::new();
            for _ in 0..count {
                let index = word(&mut data)?;
                let n = refs.get_mut(index).ok_or("invalid CAddrMan index")?;
                if *n >= 4 || !bucket.insert(index) {
                    return Err("invalid CAddrMan reference".into());
                }
                *n += 1;
            }
        }
        if !data.is_empty() || refs.contains(&0) {
            return Err("inconsistent CAddrMan data".into());
        }
        candidates.sort_unstable();
        Ok(Records {
            total,
            peers: candidates.into_iter().map(|(_, _, p)| p).collect(),
        })
    };
    decode(false).or_else(|_| decode(true))
}

fn sqlite(path: &Path) -> Result<Records> {
    let db = readonly::immutable(path)?;
    if !db
        .prepare(
            "SELECT 1 FROM sqlite_schema WHERE type='table' AND name='key_value' AND rootpage>0",
        )?
        .exists([])?
        || db
            .prepare("SELECT 1 FROM pragma_table_xinfo('key_value') WHERE hidden<>0")?
            .exists([])?
        || db.query_row("PRAGMA quick_check(1)", [], |r| r.get::<_, String>(0))? != "ok"
    {
        return Err("invalid C++ peers SQLite database".into());
    }
    let mut q = db.prepare("SELECT key,value FROM key_value WHERE substr(key,1,7)=?1 LIMIT 2")?;
    let mut rows = q.query([KEY])?;
    let row = rows.next()?.ok_or("missing addrdb record")?;
    let key = row.get_ref(0)?.as_blob()?;
    let value = row.get_ref(1)?.as_blob()?;
    if value.len() > VALUE_LIMIT {
        return Err("oversize addrdb".into());
    }
    // src/db_addr.cpp places the checksum after addrdb_info. In the
    // short-lived bf95e3d6e version it followed the key instead.
    let mut data = match key.strip_prefix(KEY) {
        Some([]) => checked(value)?,
        Some(sum) if sum.len() == 32 && Network::Main.hash(value) == sum => value,
        _ => return Err("invalid addrdb key or checksum".into()),
    };
    if vector(&mut data)? != Network::Main.magic() {
        return Err("expected Mainnet peers".into());
    }
    let records = manager(vector(&mut data)?)?;
    if !data.is_empty() || rows.next()?.is_some() {
        return Err("ambiguous addrdb record".into());
    }
    Ok(records)
}

fn read(path: &Path) -> Result<Records> {
    let meta = fs::symlink_metadata(path)?;
    if !meta.is_file() || meta.len() > DB_LIMIT {
        return Err("expected a standalone peers backup up to 16 MiB".into());
    }
    let mut file = fs::File::open(path)?;
    let mut head = [0; 16];
    file.read_exact(&mut head)?;
    if &head == b"SQLite format 3\0" {
        return sqlite(path);
    }
    if !head.starts_with(&Network::Main.magic()) {
        return Err("expected Mainnet peers".into());
    }
    file.rewind()?;
    let mut buf = Vec::new();
    file.take(VALUE_LIMIT as u64 + 1).read_to_end(&mut buf)?;
    if buf.len() > VALUE_LIMIT {
        return Err("oversize peers.dat".into());
    }
    let mut body = checked(&buf)?;
    if fixed::<4>(&mut body)? != Network::Main.magic() {
        return Err("expected Mainnet peers".into());
    }
    manager(body)
}

pub(in crate::node) fn saved(dir: &Path) -> Result<Vec<SocketAddr>> {
    let path = dir.join(STORE);
    if !path.try_exists()? {
        return Ok(vec![]);
    }
    if !fs::symlink_metadata(&path)?.is_file() {
        return Err("invalid imported peer storage".into());
    }
    let mut text = String::new();
    fs::File::open(path)?
        .take(32769)
        .read_to_string(&mut text)?;
    let mut lines = text.lines();
    if text.len() > 32768 || lines.next() != Some(HEADER) {
        return Err("invalid imported peer list".into());
    }
    let mut list = Vec::new();
    for line in lines {
        let addr: SocketAddr = line.parse()?;
        if list.len() >= MAX_IMPORT || endpoint(addr.ip(), addr.port()) != Some(addr) {
            return Err("invalid imported endpoint".into());
        }
        list.push(addr);
    }
    Ok(list)
}

// Validate every input before replacing the normalized list. Mixing in
// existing records lets the GUI import the two formats one at a time.
pub(in crate::node) fn import(dir: &Path, paths: &[PathBuf]) -> Result<Value> {
    if paths.is_empty() || paths.len() > 8 {
        return Err("expected 1 to 8 peer files".into());
    }
    let previous = saved(dir)?;
    let mut records = 0;
    let mut list = Vec::new();
    let mut seen = HashSet::new();
    let mut groups = HashMap::new();
    let mut merge = |list: &mut Vec<SocketAddr>, addr: SocketAddr| {
        let count = groups.entry(prefix(addr)).or_insert(0);
        if list.len() < MAX_IMPORT && *count < 16 && seen.insert(addr) {
            list.push(addr);
            *count += 1;
        }
    };
    for path in paths {
        let batch = read(path)?;
        records += batch.total;
        for addr in batch.peers {
            merge(&mut list, addr);
        }
    }
    if list.is_empty() {
        return Err("no usable Mainnet peers".into());
    }
    let accepted = list.len();
    for &addr in &previous {
        merge(&mut list, addr);
    }
    let added = list.iter().filter(|p| !previous.contains(p)).count();
    let mut text = format!("{HEADER}\n");
    for addr in &list {
        text.push_str(&format!("{addr}\n"))
    }
    persist(&dir.join(STORE), &text)?;
    Ok(json!({"records":records,"accepted":accepted,"added":added,"saved":list.len()}))
}

pub(in crate::node) fn clear(dir: &Path) -> Result<()> {
    if !saved(dir)?.is_empty() {
        persist(&dir.join(STORE), &format!("{HEADER}\n"))?;
    }
    Ok(())
}
