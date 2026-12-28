//! Derived hash -> height index for Core. Only committed blocks enter
//! the index. Hits must match the active chain, including after a reorg or
//! interrupted write. A missing or unavailable index falls back to SQLite.
use super::{Hash, Index, Node};
#[cfg(not(sora_bdb))]
use crate::storage::{Change, Store};
#[cfg(sora_bdb)]
use sora_bdb::Index as Store;
use std::path::Path;

#[cfg(sora_bdb)]
pub(super) const ENGINE: &str = "Berkeley DB";
#[cfg(not(sora_bdb))]
pub(super) const ENGINE: &str = "LevelDB";

const TIP: &[u8] = b"SORA Core block index v1";

pub(super) struct BlockIndex {
    db: Store,
    next: usize,
}
impl BlockIndex {
    fn open(dir: &Path, chain: &[Index]) -> Option<Self> {
        #[cfg(sora_bdb)]
        {
            let path = dir.join("blkindex.dat");
            let fresh = !path.try_exists().ok()?;
            if path.is_symlink() || (!fresh && !path.is_file()) {
                return None;
            }
            if !fresh {
                // Reject unrelated files before even passing them to libdb.
                use std::io::Read;
                let mut header = [0u8; 20];
                std::fs::File::open(&path)
                    .ok()?
                    .read_exact(&mut header)
                    .ok()?;
                if header[12..20] != [0x62, 0x31, 0x05, 0, 9, 0, 0, 0] {
                    return None;
                }
            }
            let mut db = Store::open(&path, fresh)?;
            if fresh && (!db.put(TIP, &[]) || !db.sync()) {
                return None;
            }
            let tip = db.get(TIP)?;
            Self::resume(db, chain, tip)
        }
        #[cfg(not(sora_bdb))]
        {
            let path = dir.join("blockindex.leveldb");
            if path.is_symlink() {
                return None;
            }
            let db = if path.try_exists().ok()? {
                if !path.is_dir()
                    || std::fs::read_dir(&path)
                        .ok()?
                        .any(|f| !f.and_then(|e| e.file_type()).is_ok_and(|t| t.is_file()))
                {
                    return None;
                }
                Store::level(&path, false).ok()?
            } else {
                let mut fresh = Store::create_leveldb(&path).ok()?;
                fresh.apply(&[Change::Put(TIP, &[])]).ok()?;
                fresh
            };
            // An absent format marker means this belongs to some other program.
            let tip = db.get(TIP).ok()??;
            Self::resume(db, chain, tip)
        }
    }
    fn resume(db: Store, chain: &[Index], tip: Vec<u8>) -> Option<Self> {
        let next = if let Ok(id) = Hash::try_from(tip.as_slice()) {
            Self::lookup(&db, chain, id).map_or(0, |h| h as usize + 1)
        } else if tip.is_empty() {
            0
        } else {
            return None;
        };
        Some(Self { db, next })
    }
    fn lookup(db: &Store, chain: &[Index], id: Hash) -> Option<u32> {
        #[cfg(not(sora_bdb))]
        let bytes = db.get(&id).ok()??;
        #[cfg(sora_bdb)]
        let bytes = db.get(&id)?;
        let h = u32::from_le_bytes(bytes.try_into().ok()?);
        (chain.get(h as usize)?.hash == id).then_some(h)
    }
    fn catch_up(&mut self, chain: &[Index]) -> bool {
        while self.next < chain.len() {
            let end = (self.next + 4096).min(chain.len());
            #[cfg(sora_bdb)]
            {
                for (height, b) in chain.iter().enumerate().take(end).skip(self.next) {
                    if !self.db.put(&b.hash, &(height as u32).to_le_bytes()) {
                        return false;
                    }
                }
                let id = &chain[end - 1].hash;
                if !self.db.put(b"\x0dhashBestChain", id)
                    || !self.db.put(TIP, id)
                    || (self.next / 4096 != end / 4096 && !self.db.sync())
                {
                    return false;
                }
            }
            #[cfg(not(sora_bdb))]
            {
                let heights: Vec<_> = (self.next..end).map(|i| (i as u32).to_le_bytes()).collect();
                let mut updates: Vec<_> = chain[self.next..end]
                    .iter()
                    .zip(&heights)
                    .map(|(b, h)| Change::Put(&b.hash, h))
                    .collect();
                updates.push(Change::Put(TIP, &chain[end - 1].hash));
                if self.db.apply_cache(&updates).is_err() {
                    return false;
                }
            }
            self.next = end;
        }
        true
    }
}
impl Node {
    pub(super) fn open_block_index(&mut self, dir: &Path) {
        self.block_index = BlockIndex::open(dir, &self.index);
        self.index_from(self.index.len());
    }
    pub(super) fn index_from(&mut self, first: usize) {
        if let Some(cache) = &mut self.block_index {
            cache.next = cache.next.min(first);
            if !cache.catch_up(&self.index) {
                self.block_index = None;
            }
        }
    }
    pub(super) fn cached_height(&self, id: Hash) -> Option<u32> {
        BlockIndex::lookup(&self.block_index.as_ref()?.db, &self.index, id)
    }
}
