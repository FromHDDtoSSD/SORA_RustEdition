//! Ordered bootstrap.dat import. CPU workers only hash headers. The owner
//! checks linkage, proofs, all transactions and SQLite state in chain order.
use super::{HeaderCheck, Node, Result, connect_block};
use crate::{
    Hash, Network,
    block::{Header, MAX_BLOCK},
};
use std::{io::Read, sync::mpsc::sync_channel, thread};

fn read_one(net: Network, input: &mut impl Read) -> Result<Option<Vec<u8>>> {
    let mut prefix = [0; 8];
    if input.read(&mut prefix[..1])? == 0 {
        return Ok(None);
    }
    input.read_exact(&mut prefix[1..])?;
    let len = u32::from_le_bytes(prefix[4..].try_into()?) as usize;
    if prefix[..4] != net.magic() || !(81..=MAX_BLOCK).contains(&len) {
        return Err("invalid block record".into());
    }
    let mut raw = vec![0; len];
    input.read_exact(&mut raw)?;
    Ok(Some(raw))
}

type Batch = Vec<(Vec<u8>, Hash)>;
fn prepare(
    net: Network,
    input: &mut impl Read,
    first: Option<Vec<u8>>,
    output: std::sync::mpsc::SyncSender<Batch>,
) -> Result<()> {
    let mut next = first;
    let workers = thread::available_parallelism()
        .map(usize::from)
        .unwrap_or(2)
        .saturating_sub(1)
        .clamp(1, 8);
    loop {
        let mut batch = Vec::new();
        let mut size = 0;
        let mut status = Ok(());
        while batch.len() < 1024 && size < 4 * 1024 * 1024 {
            let raw = match next.take() {
                Some(b) => b,
                None => match read_one(net, input) {
                    Ok(Some(b)) => b,
                    Ok(None) => break,
                    Err(e) => {
                        status = Err(e);
                        break;
                    }
                },
            };
            size += raw.len();
            batch.push((raw, [0; 32]));
        }
        if batch.is_empty() {
            return status;
        }
        thread::scope(|scope| {
            let width = batch.len().div_ceil(workers);
            for chunk in batch.chunks_mut(width) {
                scope.spawn(move || {
                    for (raw, hash) in chunk {
                        *hash = Header::decode(&raw[..80])
                            .expect("80-byte header")
                            .hash(net);
                    }
                });
            }
        });
        if output.send(batch).is_err() {
            return Ok(());
        }
        status?;
    }
}

impl Node {
    // A peer only supplies *expected* IDs. Only the local archive hash
    // workers are allowed to pass precomputed header hashes.
    pub(super) fn accept_peer_batch(&mut self, batch: &Batch) -> Result<()> {
        self.commit_batch(batch, |id| HeaderCheck::Expected(Some(id)))
    }
    fn commit_batch(&mut self, batch: &Batch, check: impl Fn(Hash) -> HeaderCheck) -> Result<()> {
        let original = self.index.len();
        let mut branch = self.branch.clone();
        let tx = self.db.transaction()?;
        let result = (|| -> Result<()> {
            for (raw, hash) in batch {
                let entry = connect_block(
                    &tx,
                    self.net,
                    &self.verifier,
                    &mut branch,
                    &self.index,
                    raw,
                    check(*hash),
                )?;
                self.index.push(entry);
            }
            tx.commit()?;
            Ok(())
        })();
        if result.is_err() {
            self.index.truncate(original);
        } else {
            self.branch = branch;
            self.refresh_pool();
            #[cfg(all(feature = "gui", feature = "storage"))]
            self.index_from(original);
        }
        result
    }
    pub fn import(&mut self, mut input: impl Read + Send) -> Result<u32> {
        let net = self.net;
        let start = self.tip().0;
        // Resume an ordered file by comparing its exact bytes with the
        // committed records. Never skip unknown data based on height alone.
        let first = {
            let mut prior = self
                .db
                .prepare("SELECT raw FROM blocks WHERE height>=? ORDER BY height")?;
            let Some(mut raw) = read_one(net, &mut input)? else {
                return Ok(0);
            };
            let parent = Header::decode(&raw[..80])?.previous;
            let h = if parent == [0; 32] {
                0
            } else if parent == self.tip().1 {
                start + 1
            } else {
                self.db
                    .query_row(
                        "SELECT height+1 FROM blocks WHERE hash=?",
                        [parent],
                        |row| row.get::<_, u32>(0),
                    )
                    .map_err(|_| "unknown import parent")?
            };
            let mut rows = prior.query([h])?;
            let mut height = h;
            while let Some(row) = rows.next()? {
                if row.get_ref(0)?.as_blob()? != raw {
                    return Err(format!("different block at height {height}").into());
                }
                height += 1;
                raw = match read_one(net, &mut input)? {
                    Some(b) => b,
                    None => return Ok(0),
                };
            }
            raw
        };
        thread::scope(|scope| -> Result<()> {
            let (writer, reader) = sync_channel(1);
            let worker = scope.spawn(move || prepare(net, &mut input, Some(first), writer));
            for batch in reader {
                let before = self.tip().0;
                if self.commit_batch(&batch, HeaderCheck::Computed).is_err() {
                    // Preserve a valid prefix and report the precise failing height.
                    for (raw, hash) in batch {
                        self.accept(&raw, Some(hash))
                            .map_err(|e| format!("import at height {}: {e}", self.index.len()))?;
                    }
                }
                Self::report_height(&self.desktop_progress, self.progress, self.tip().0)?;
                if self.tip().0 / 25000 != before / 25000 {
                    eprintln!("validated height {}", self.tip().0);
                }
            }
            worker.join().map_err(|_| "header worker failed")?
        })?;
        Ok(self.tip().0 - start)
    }
}
