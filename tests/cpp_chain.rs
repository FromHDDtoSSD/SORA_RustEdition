#![cfg(feature = "daemon")]
//! Stopped C++ SQLite node, mainnet genesis through height 501.
//! Contains only public blocks and the chain index. No wallet files.
use rusqlite::Connection;
use sorachan::{
    Network, display_hash,
    node::{Node, Result},
};
use std::{
    fs,
    path::{Path, PathBuf},
};

const DATA: &[u8] = include_bytes!("data/cpp-chain/blk0001.dat");
const INDEX: &[u8] = include_bytes!("data/cpp-chain/blkmainchain.dat");
const BEST: &[u8] = b"\x0dhashBestChain";
const TIP: &str = "000005a93e2173c8e40dd0d7e9da22bb5aa6d23be193ea7f69fa4f6eecf4c2b8";
struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Result<Self> {
        let mut id = [0; 12];
        getrandom::fill(&mut id).unwrap();
        let path = std::env::temp_dir().join(format!("sora-cpp-{id:x?}"));
        fs::create_dir(&path)?;
        fs::write(path.join("blk0001.dat"), DATA)?;
        fs::write(path.join("blkmainchain.dat"), INDEX)?;
        Ok(Self(path))
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn records() -> Vec<&'static [u8]> {
    let mut data = DATA;
    let mut records = vec![];
    while !data.is_empty() {
        let len = u32::from_le_bytes(data[4..8].try_into().unwrap()) as usize + 8;
        records.push(&data[..len]);
        data = &data[len..];
    }
    assert_eq!(records.len(), 502);
    records
}
fn mainnet() -> Result<Node> {
    Node::open(Network::Main, Path::new(":memory:"))
}

#[test]
fn split_branches_and_resume() -> Result<()> {
    let root = Fixture::new()?;
    let mut r = records();
    let mut fork = r[501].to_vec();
    fork[84] ^= 1;
    let mut earlier = r[200].to_vec();
    earlier[84] ^= 1;
    let mut end = r.split_off(201);
    end.insert(0, &earlier);
    end.push(r[199]);
    end.push(&fork);
    fs::write(root.0.join("blk0001.dat"), r.concat())?;
    fs::write(root.0.join("blk0002.dat"), end.concat())?;
    let mut n = mainnet()?;
    assert_eq!(n.import(r.concat().as_slice())?, 200);
    let (added, height, hash) = n.import_cpp(&root.0.join("blk0001.dat"))?;
    assert_eq!((added, height), (301, 501));
    assert_eq!(display_hash(&hash), TIP);
    assert_eq!(
        n.import_cpp(&root.0.join("blkmainchain.dat"))?,
        (0, 501, hash)
    );
    assert_eq!(fs::read(root.0.join("blkmainchain.dat"))?, INDEX);
    assert_eq!(fs::read_dir(&root.0)?.count(), 3);
    Ok(())
}
#[test]
fn indexed_tip_outranks_later_blocks_and_cannot_rewind() -> Result<()> {
    let root = Fixture::new()?;
    let mut ahead = mainnet()?;
    ahead.import(DATA)?;
    let db = Connection::open(root.0.join("blkmainchain.dat"))?;
    // Change just the tip pointer, keeping records above it in the log.
    let mut n = mainnet()?;
    n.import(records()[..101].concat().as_slice())?;
    let at100 = n.tip().1;
    db.execute(
        "UPDATE key_value SET value=? WHERE key=?",
        (&at100[..], BEST),
    )?;
    drop(db);
    assert_eq!(mainnet()?.import_cpp(&root.0)?, (100, 100, at100));
    assert_eq!(ahead.import_cpp(&root.0)?, (0, 100, at100));
    assert_eq!(display_hash(&ahead.tip().1), TIP);
    Ok(())
}
#[test]
fn refuses_incomplete_or_damaged_cpp_data() -> Result<()> {
    let root = Fixture::new()?;
    let mut n = mainnet()?;
    let path = root.0.join("blk0001.dat");
    let r = records();
    for broken in [
        &DATA[1..],
        &DATA[..DATA.len() - 1],
        &DATA[r[0].len()..],
        &DATA[..DATA.len() - r[501].len()],
    ] {
        fs::write(&path, broken)?;
        assert!(n.import_cpp(&root.0).is_err());
        assert_eq!(n.tip().0, 0);
    }
    fs::write(&path, DATA)?;
    fs::write(root.0.join("blk0003.dat"), r[501])?;
    assert!(n.import_cpp(&root.0).is_err());
    fs::remove_file(root.0.join("blk0003.dat"))?;
    let mut conflict = r[501].to_vec();
    conflict[100] ^= 1;
    fs::write(&path, [DATA, &conflict].concat())?;
    assert!(n.import_cpp(&root.0).is_err());
    assert_eq!(n.tip().0, 0);
    fs::write(
        &path,
        [&DATA[..DATA.len() - conflict.len()], &conflict].concat(),
    )?;
    assert!(n.import_cpp(&root.0).is_err());
    assert!(n.tip().0 < 501);
    fs::write(&path, DATA)?;
    n.import_cpp(&root.0)?;
    assert_eq!(display_hash(&n.tip().1), TIP);
    Ok(())
}
#[test]
fn refuses_wrong_network_live_journal_or_missing_tip() -> Result<()> {
    let root = Fixture::new()?;
    let mut n = mainnet()?;
    assert!(
        Node::open(Network::Test, Path::new(":memory:"))?
            .import_cpp(&root.0)
            .is_err()
    );
    let journal = root.0.join("blkmainchain.dat-wal");
    fs::write(&journal, b"active")?;
    assert!(n.import_cpp(&root.0).is_err());
    fs::remove_file(journal)?;
    let db = Connection::open(root.0.join("blkmainchain.dat"))?;
    db.execute("DELETE FROM key_value WHERE key=?", [BEST])?;
    drop(db);
    assert!(n.import_cpp(&root.0).is_err());
    assert_eq!(n.tip().0, 0);
    Ok(())
}
#[cfg(feature = "storage")]
#[test]
fn private_leveldb_copy_and_explicit_selection() -> Result<()> {
    use sorachan::storage::{Change, Store};
    let root = Fixture::new()?;
    let dir = root.0.join("txleveldb");
    let sql = root.0.join("blkmainchain.dat");
    let mut db = Store::create_leveldb(&dir).map_err(|e| e.to_string())?;
    let source = Store::read_sqlite(&sql).map_err(|e| e.to_string())?;
    let tip = source.get(BEST).map_err(|e| e.to_string())?.unwrap();
    let key = [b"\x0ablockindex" as &[u8], &tip].concat();
    let index = source.get(&key).map_err(|e| e.to_string())?.unwrap();
    db.apply(&[Change::Put(BEST, &tip), Change::Put(&key, &index)])
        .map_err(|e| e.to_string())?;
    drop(source);
    drop(db);
    let path = dir.join("CURRENT");
    let original = fs::read(&path)?;
    fs::write(&sql, b"bad")?;
    let mut n = mainnet()?;
    assert!(n.import_cpp(&root.0).is_err());
    assert_eq!(n.import_cpp(&path)?.0, 501);
    fs::remove_file(&sql)?;
    assert_eq!(n.import_cpp(&root.0)?.0, 0);
    assert_eq!(fs::read(&path)?, original);
    fs::write(&path, b"../MANIFEST-000001\n")?;
    assert!(n.import_cpp(&path).is_err());
    Ok(())
}
