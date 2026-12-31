//! Read commitments from *validated active* SORA blocks. L1 has no dependency
//! on L2 validity. No new L1 transaction type, index, script rule or RPC.
use super::{Block, Hash, Network, Result, check_identity};
use rusqlite::Connection;
use std::collections::HashSet;

/// Exact OP_RETURN PUSH48 "S2A" 01 <network> <height LE> <internal L2 hash>.
/// The block hash recursively commits to all prior blocks and signed messages.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Point {
    pub height: u64,
    pub root: Hash,
}
impl Point {
    pub fn script(self, net: Network) -> Vec<u8> {
        [
            b"\x6a\x30S2A\x01".as_slice(),
            &net.magic(),
            &self.height.to_le_bytes(),
            &self.root,
        ]
        .concat()
    }
    fn decode(net: Network, script: &[u8]) -> Option<Self> {
        if script.len() != 50 || script[..6] != *b"\x6a\x30S2A\x01" || script[6..10] != net.magic()
        {
            return None;
        }
        let height = u64::from_le_bytes(script[10..18].try_into().ok()?);
        let root = script[18..].try_into().ok()?;
        (height != 0 && root != [0; 32]).then_some(Self { height, root })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Receipt {
    pub point: Point,
    pub block: Hash,
    pub height: u32,
    pub txid: Hash,
}
impl Receipt {
    pub fn depth(self, tip: u32) -> u32 {
        tip.saturating_add(1).saturating_sub(self.height)
    }
}

pub(crate) struct View {
    pub tip: (u32, Hash),
    pub records: Vec<Receipt>,
    pub roots: HashSet<Hash>,
}
pub(crate) enum Update {
    Current,
    Replace(View),
}

// SQLite's existing byscript index includes the whole active history. A
// trusted local L1 node removes displaced outputs and inserts the replacement
// in one SQL transaction. Never follow a hash supplied by an L2 peer.
pub(super) fn read(db: &Connection, net: Network, cached: Option<(u32, Hash)>) -> Result<Update> {
    let snapshot = db.unchecked_transaction()?;
    let tip = snapshot.query_row(
        "SELECT height,hash FROM blocks ORDER BY height DESC LIMIT 1",
        [],
        |r| Ok((r.get::<_, u32>(0)?, r.get::<_, Hash>(1)?)),
    )?;
    if Some(tip) == cached {
        return Ok(Update::Current);
    }
    check_identity(
        net,
        0,
        snapshot.query_row("SELECT hash FROM blocks WHERE height=0", [], |r| r.get(0))?,
    )?;
    let mut stmt = snapshot.prepare(
        "SELECT c.height,c.txid,c.pos,c.script,b.hash FROM coins c INDEXED BY byscript
        JOIN blocks b ON b.height=c.height
        WHERE c.script>=? AND c.script<? AND length(c.script)=50 AND c.value=0
        AND c.n=0 AND c.height>0 AND c.reward=0
        ORDER BY c.height,c.pos,c.txid",
    )?;
    let mut rows = stmt.query([b"\x6a\x30S2A\x01", b"\x6a\x30S2A\x02"])?;
    let mut records = Vec::new();
    let mut roots = HashSet::new();
    let mut last = None;
    while let Some(row) = rows.next()? {
        let Some(point) = Point::decode(net, &row.get::<_, Vec<u8>>(3)?) else {
            continue;
        };
        let height: u32 = row.get(0)?;
        let txid: Hash = row.get(1)?;
        let pos: u32 = row.get(2)?;
        let block: Hash = row.get(4)?;
        if last.as_ref().is_none_or(|(id, _)| *id != block) {
            let raw: Vec<u8> =
                snapshot.query_row("SELECT raw FROM blocks WHERE height=?", [height], |r| {
                    r.get(0)
                })?;
            let b = Block::decode(net, &raw)?;
            if b.header.hash(net) != block {
                return Err("L1 anchor block mismatch".into());
            }
            last = Some((block, b));
        }
        let b = &last.as_ref().unwrap().1;
        let i = b.transactions.partition_point(|t| t.offset < pos);
        let t = b.transactions.get(i).ok_or("L1 anchor offset")?;
        if t.offset != pos
            || t.id != txid
            || t.coinbase
            || t.coinstake
            || t.outputs[0].amount != 0
            || Point::decode(net, &t.outputs[0].script) != Some(point)
        {
            return Err("L1 anchor index mismatch".into());
        }
        if t.outputs[1..]
            .iter()
            .any(|o| o.script.first() == Some(&0x6a))
        {
            continue;
        }
        records.push(Receipt {
            point,
            block,
            height,
            txid,
        });
        roots.insert(point.root);
    }
    Ok(Update::Replace(View {
        tip,
        records,
        roots,
    }))
}

#[cfg(target_os = "linux")]
pub(super) fn read_chain(
    path: &std::path::Path,
    net: Network,
    cached: Option<(u32, Hash)>,
) -> Result<Update> {
    if !path.is_absolute() || !path.symlink_metadata()?.is_file() {
        return Err("provide an absolute local L1 chain database path".into());
    }
    let db = Connection::open_with_flags(
        path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    db.busy_timeout(std::time::Duration::from_millis(250))?;
    db.execute_batch("PRAGMA trusted_schema=OFF;PRAGMA query_only=ON;PRAGMA temp_store=MEMORY;")?;
    read(&db, net, cached)
}

/// Only handed to the local desktop, never to L2 transport, mining or AI jobs.
/// A confirmed plan can pay a fee for one checkpoint, never a recipient.
#[cfg(any(feature = "gui", test))]
#[derive(Clone)]
pub struct Payer(pub(super) std::sync::Weak<std::sync::Mutex<super::Node>>);
#[cfg(any(feature = "gui", test))]
pub struct Quote {
    pub point: Point,
    pub fee: String,
    pub ml_dsa: bool,
    pub(crate) plan: Hash,
}
#[cfg(any(feature = "gui", test))]
impl Payer {
    pub(crate) fn pay(
        &self,
        net: Network,
        tip: (u32, Hash),
        point: Point,
        plan: Option<Hash>,
    ) -> crate::paiq::mesh::Result<(Quote, Option<Hash>)> {
        use crate::paiq::mesh::Error;
        let node = self.0.upgrade().ok_or(Error::Offline)?;
        let mut n = node.lock().map_err(|_| Error::Storage)?;
        if n.net != net || n.network.stopped || !n.ready() || n.tip() != tip {
            return Err(Error::Offline);
        }
        if n.wallet.locked() || n.wallet.minter.active() {
            return Err(Error::Locked);
        }
        n.anchor_at(point, plan, super::now().map_err(|_| Error::Storage)?)
            .map_err(|e| match e.to_string().as_str() {
                "anchor funds" => Error::Missing,
                "anchor pending" | "anchor changed" => Error::Conflict,
                _ => Error::Storage,
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_network_separated_anchor() {
        let p = Point {
            height: 257,
            root: [9; 32],
        };
        let mut script = p.script(Network::Test);
        assert_eq!(Point::decode(Network::Test, &script), Some(p));
        assert!(Point::decode(Network::Main, &script).is_none());
        for i in [0, 1, 2, 5, 6, 9] {
            script[i] ^= 1;
            assert!(Point::decode(Network::Test, &script).is_none());
            script[i] ^= 1;
        }
        script.push(0);
        assert!(Point::decode(Network::Test, &script).is_none());
        for h in [Point { height: 0, ..p }, Point { root: [0; 32], ..p }] {
            assert_eq!(Point::decode(Network::Test, &h.script(Network::Test)), None);
        }
    }
}
