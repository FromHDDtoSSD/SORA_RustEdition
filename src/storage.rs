//! Binary key/value compatibility with src/db.h and src/txdb-leveldb.cpp.
use crate::{Hash, Network, block::disk_height};
use leveldb::{
    batch::{Batch, Writebatch},
    database::Database,
    kv::KV,
    options::{Options, ReadOptions, WriteOptions},
};
use rusqlite::{Connection, OpenFlags, OptionalExtension};
use std::{fs, path::Path};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
const VERSION: &[u8] = b"\x07version";
const BEST: &[u8] = b"\x0dhashBestChain";
const INDEX: &[u8] = b"\x0ablockindex";

struct Key(Vec<u8>);
impl db_key::Key for Key {
    fn from_u8(bytes: &[u8]) -> Self {
        Self(bytes.to_vec())
    }
    fn as_slice<T, F: Fn(&[u8]) -> T>(&self, f: F) -> T {
        f(&self.0)
    }
}
enum Backend {
    Sql(Connection),
    Level(Database<Key>),
}
pub struct Store(Backend);
pub enum Change<'a> {
    Put(&'a [u8], &'a [u8]),
    Delete(&'a [u8]),
}

impl Store {
    /// For new files only. Never initialise a schema on an existing wallet.
    pub fn create_sqlite(path: &Path) -> Result<Self> {
        let mut create = fs::OpenOptions::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            create.mode(0o600);
        }
        create.create_new(true).write(true).open(path)?;
        let c = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        c.execute_batch("CREATE TABLE key_value(key BLOB PRIMARY KEY, value BLOB NOT NULL);")?;
        Ok(Self(Backend::Sql(c)))
    }
    pub fn read_sqlite(path: &Path) -> Result<Self> {
        let c = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        c.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA query_only=ON;")?;
        Ok(Self(Backend::Sql(c)))
    }
    pub(crate) fn level(path: &Path, create: bool) -> Result<Self> {
        if path.to_str().is_none_or(|s| s.as_bytes().contains(&0)) {
            return Err("Invalid LevelDB path".into());
        }
        let mut opts = Options::new();
        opts.create_if_missing = create;
        opts.error_if_exists = create;
        opts.paranoid_checks = true;
        Ok(Self(Backend::Level(Database::open(path, opts)?)))
    }
    pub fn create_leveldb(path: &Path) -> Result<Self> {
        fs::create_dir(path)?;
        Self::level(path, true)
    }
    pub fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>> {
        Ok(match &self.0 {
            Backend::Sql(c) => c
                .query_row("SELECT value FROM key_value WHERE key=?1", [key], |row| {
                    row.get(0)
                })
                .optional()?,
            Backend::Level(d) => {
                let mut opts = ReadOptions::new();
                opts.verify_checksums = true;
                d.get(opts, Key(key.to_vec()))?
            }
        })
    }
    pub fn apply(&mut self, changes: &[Change<'_>]) -> Result<()> {
        self.write(changes, true)
    }
    #[cfg(all(not(sora_bdb), feature = "gui", feature = "daemon"))]
    pub(crate) fn apply_cache(&mut self, changes: &[Change<'_>]) -> Result<()> {
        self.write(changes, false)
    }
    fn write(&mut self, changes: &[Change<'_>], sync: bool) -> Result<()> {
        match &mut self.0 {
            Backend::Sql(c) => {
                let tx = c.transaction()?;
                for change in changes {
                    match *change {
                        Change::Put(k, v) => tx.execute(
                            "INSERT OR REPLACE INTO key_value(key,value) VALUES(?1,?2)",
                            [k, v],
                        )?,
                        Change::Delete(k) => {
                            tx.execute("DELETE FROM key_value WHERE key=?1", [k])?
                        }
                    };
                }
                tx.commit()?;
            }
            Backend::Level(d) => {
                let mut batch = Writebatch::new();
                for change in changes {
                    match *change {
                        Change::Put(k, v) => batch.put(Key(k.to_vec()), v),
                        Change::Delete(k) => batch.delete(Key(k.to_vec())),
                    }
                }
                let mut opts = WriteOptions::new();
                opts.sync = sync;
                d.write(opts, &batch)?;
            }
        }
        Ok(())
    }

    /// Never enumerate the wallet or expose private key material.
    pub fn metadata(&self, net: Network) -> Result<Metadata> {
        let version = self
            .get(VERSION)?
            .map(|v| {
                v.try_into()
                    .map(i32::from_le_bytes)
                    .map_err(|_| "invalid DB version")
            })
            .transpose()?;
        let mut info = Metadata {
            version,
            best: None,
            height: None,
        };
        if let Some(value) = self.get(BEST)? {
            let best: Hash = value.try_into().map_err(|_| "invalid chain tip")?;
            info.best = Some(best);
            if let Some(v) = self.get(&[INDEX, &best].concat())? {
                let height = i32::try_from(disk_height(net, best, &v)?)?;
                info.height = Some(height);
            }
        }
        Ok(info)
    }
}

#[derive(Debug, PartialEq)]
pub struct Metadata {
    pub version: Option<i32>,
    pub best: Option<Hash>,
    pub height: Option<i32>,
}

/// A LevelDB open can replay a log or compact tables. Only open a fresh
/// private copy, made with soracoind stopped. No hard links to live files.
pub fn inspect_leveldb(net: Network, path: &Path) -> Result<Metadata> {
    if !path.join("CURRENT").is_file() || path.join("CURRENT").metadata()?.len() > 128 {
        return Err("Missing LevelDB CURRENT file".into());
    }
    let tmp = std::env::temp_dir().join(format!(
        "sora-copy-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos()
    ));
    #[cfg(unix)]
    {
        let mut builder = fs::DirBuilder::new();
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700).create(&tmp)?;
    }
    #[cfg(not(unix))]
    fs::create_dir(&tmp)?;
    let result = (|| {
        for entry in fs::read_dir(path)? {
            let entry = entry?;
            let name = entry.file_name();
            // Ignore unrelated files, locks and process logs.
            let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
            let data_file = name.to_str().is_some_and(|n| {
                n == "CURRENT"
                    || n.strip_prefix("MANIFEST-").is_some_and(digits)
                    || n.split_once('.')
                        .is_some_and(|(id, ext)| digits(id) && matches!(ext, "log" | "sst" | "ldb"))
            });
            if !data_file || !entry.file_type()?.is_file() {
                continue;
            }
            fs::copy(entry.path(), tmp.join(name))?;
        }
        // Reject path separators in the manifest pointer before entering C++.
        let current = fs::read_to_string(tmp.join("CURRENT"))?;
        if !current
            .trim_end()
            .strip_prefix("MANIFEST-")
            .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
        {
            return Err("Invalid LevelDB manifest name".into());
        }
        Store::level(&tmp, false)?.metadata(net)
    })();
    fs::remove_dir_all(tmp)?;
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::block::Header;
    use Change::*;
    #[test]
    fn original_layout_both_backends() -> Result<()> {
        let dir = std::env::temp_dir().join(format!("sora-test-{}", std::process::id()));
        fs::create_dir(&dir)?;
        let net = Network::Main;
        let raw = crate::block::genesis(net);
        let header = &raw[..80];
        let hash = Header::decode(header)?.hash(net);
        let key = [INDEX, &hash].concat();
        let record = [&[0u8; 76][..], header, &hash].concat();
        for (name, sql) in [("blkmainchain.dat", true), ("txleveldb", false)] {
            let path = dir.join(name);
            let mut d = if sql {
                Store::create_sqlite(&path)?
            } else {
                Store::create_leveldb(&path)?
            };
            d.apply(&[
                Put(VERSION, &70707i32.to_le_bytes()),
                Put(BEST, &hash),
                Put(&key, &record),
                Put(b"\0x", b"a\0b"),
            ])?;
            assert_eq!(d.get(b"\0x")?.unwrap(), b"a\0b");
            d.apply(&[Delete(b"\0x")])?;
            assert!(d.get(b"\0x")?.is_none());
            assert!(d.metadata(Network::Test).is_err());
            drop(d);
            let info = if sql {
                assert!(Store::create_sqlite(&path).is_err());
                let mut d = Store::read_sqlite(&path)?;
                assert!(d.apply(&[Delete(VERSION)]).is_err());
                d.metadata(net)?
            } else {
                assert!(Store::create_leveldb(&path).is_err());
                inspect_leveldb(net, &path)?
            };
            assert_eq!(
                info,
                Metadata {
                    version: Some(70707),
                    best: Some(hash),
                    height: Some(0)
                }
            );
        }
        fs::remove_dir_all(dir)?;
        Ok(())
    }
}
