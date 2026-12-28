//! Read a stopped C++ node's best-chain pointer. C++ chain state, work,
//! UTXOs, keys and transactions never replace the Rust validation state.
use super::{Node, Result, archive::Archive, readonly};
use crate::{Hash, Network, block::disk_height};
use std::{
    fs,
    path::{Path, PathBuf},
};

const SQL: &str = "blkmainchain.dat";
const LEVEL: &str = "txleveldb";

fn segment(name: &str) -> Option<usize> {
    let digits = name.strip_prefix("blk")?.strip_suffix(".dat")?;
    if digits.len() != 4 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok()
}

fn sqlite_tip(path: &Path, net: Network) -> Result<(u32, Hash)> {
    if !fs::symlink_metadata(path)?.is_file() {
        return Err("expected regular blkmainchain.dat".into());
    }
    let c = readonly::immutable(path)?;
    if !c
        .prepare(
            "SELECT 1 FROM sqlite_schema WHERE type='table' AND name='key_value' AND rootpage>0",
        )?
        .exists([])?
        || c.prepare("SELECT 1 FROM pragma_table_xinfo('key_value') WHERE hidden<>0")?
            .exists([])?
    {
        return Err("invalid C++ chain database".into());
    }
    let mut q =
        c.prepare("SELECT value FROM key_value WHERE key=? AND length(value)<=260 LIMIT 2")?;
    let mut get = |key: &[u8]| -> Result<Vec<u8>> {
        let mut rows = q.query([key])?;
        let data = rows
            .next()?
            .ok_or("missing C++ chain record")?
            .get::<_, Vec<u8>>(0)?;
        if rows.next()?.is_some() {
            return Err("duplicate C++ chain record".into());
        }
        Ok(data)
    };
    let hash: Hash = get(b"\x0dhashBestChain")?
        .try_into()
        .map_err(|_| "invalid hashBestChain")?;
    let value = get(&[b"\x0ablockindex" as &[u8], &hash].concat())?;
    Ok((disk_height(net, hash, &value)?, hash))
}

#[cfg(feature = "storage")]
fn level_tip(path: &Path, net: Network) -> Result<(u32, Hash)> {
    if !fs::symlink_metadata(path)?.is_dir() {
        return Err("expected txleveldb directory".into());
    }
    // LevelDB may compact or replay a log even on open. The existing
    // storage reader gives it only a disposable private copy.
    let meta = crate::storage::inspect_leveldb(net, path).map_err(|e| e.to_string())?;
    Ok((
        u32::try_from(meta.height.ok_or("missing C++ block index")?)?,
        meta.best.ok_or("missing hashBestChain")?,
    ))
}
#[cfg(not(feature = "storage"))]
fn level_tip(_: &Path, _: Network) -> Result<(u32, Hash)> {
    Err("txleveldb requires the storage feature".into())
}

struct Source {
    parts: Vec<PathBuf>,
    tip: (u32, Hash),
    stamps: Vec<(PathBuf, u64, std::time::SystemTime)>,
}

fn source(path: &Path, net: Network) -> Result<Source> {
    // The GUI uses a file chooser on all three platforms. A CLI caller
    // may also select the data directory itself.
    let name = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
    let (dir, level) = if path.is_dir() && name != LEVEL {
        (path, !path.join(SQL).try_exists()?)
    } else if name == "CURRENT" && path.parent().is_some_and(|p| p.ends_with(LEVEL)) {
        (
            path.parent()
                .and_then(Path::parent)
                .ok_or("missing chain directory")?,
            true,
        )
    } else if name == LEVEL || name == SQL || segment(name).is_some() {
        let dir = path.parent().ok_or("missing chain directory")?;
        (
            dir,
            name == LEVEL || (name != SQL && !dir.join(SQL).try_exists()?),
        )
    } else {
        return Err(
            "select the C++ data directory, blkmainchain.dat, blk0001.dat or txleveldb/CURRENT"
                .into(),
        );
    };
    let dir = if dir.as_os_str().is_empty() {
        Path::new(".")
    } else {
        dir
    };
    if !path.try_exists()? {
        return Err("C++ source does not exist".into());
    }
    let mut parts = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        if let Some(id) = entry.file_name().to_str().and_then(segment) {
            if !entry.file_type()?.is_file() || id == 0 || id > 256 {
                return Err("invalid C++ block file".into());
            }
            parts.push((id, entry.path()));
        }
    }
    parts.sort_unstable();
    if parts.is_empty() || parts.iter().enumerate().any(|(i, (n, _))| i + 1 != *n) {
        return Err("missing C++ block file, expected consecutive blk0001.dat onwards".into());
    }
    let index = if level {
        dir.join(LEVEL).join("CURRENT")
    } else {
        dir.join(SQL)
    };
    let parts: Vec<_> = parts.into_iter().map(|(_, p)| p).collect();
    let mut stamps = Vec::new();
    for p in parts.iter().chain([&index]) {
        let meta = fs::symlink_metadata(p)?;
        if !meta.is_file() {
            return Err("expected regular C++ chain files".into());
        }
        stamps.push((p.clone(), meta.len(), meta.modified()?));
    }
    let tip = if level {
        level_tip(&dir.join(LEVEL), net)?
    } else {
        sqlite_tip(&dir.join(SQL), net)?
    };
    Ok(Source { parts, tip, stamps })
}

impl Node {
    /// Return newly verified block count and the verified source tip.
    /// The caller can resume after a stop or a bad record at any boundary.
    pub fn import_cpp(&mut self, path: &Path) -> Result<(u32, u32, Hash)> {
        let Source {
            parts,
            tip: (height, hash),
            stamps,
        } = source(path, self.net)?;
        if self
            .index
            .get(height as usize)
            .is_some_and(|b| b.hash != hash)
        {
            return Err("C++ tip conflicts with the local chain".into());
        }
        let archive = Archive::open(self.net, &parts, Some((height, hash)))?;
        let count = self.import(archive)?;
        if self.index.get(height as usize).map(|b| b.hash) != Some(hash) {
            return Err("C++ tip not reached".into());
        }
        for (p, len, modified) in stamps {
            let meta = fs::symlink_metadata(p)?;
            if !meta.is_file() || meta.len() != len || meta.modified()? != modified {
                return Err(
                    "C++ files changed during import, stop the C++ client and retry".into(),
                );
            }
        }
        Ok((count, height, hash))
    }
}
