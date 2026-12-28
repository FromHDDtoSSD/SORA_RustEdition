//! Count data actually present on the imported branch. This report reads an
//! existing index and checks the December 2026 reference point. Use the daemon
//! for validation from raw blocks. This example never opens a wallet.
use rusqlite::{Connection, OpenFlags};
use sorachan::{Hash, Network, block::Block, display_hash};
use std::collections::BTreeMap;

const HEIGHT: u32 = 1_414_743;
const TIP: &str = "e9ff342ea8a70bebf708722804b296d4904a62f706072b137f5a7fc8a4a12056";

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let file = std::env::args_os()
        .nth(1)
        .ok_or("expected path to node.sqlite")?;
    let db = Connection::open_with_flags(file, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let mut stmt = db.prepare(
        "SELECT height,hash,raw,kernel IS NOT NULL FROM blocks WHERE height<=? ORDER BY height",
    )?;
    let mut rows = stmt.query([HEIGHT])?;
    let mut last: Hash = [0; 32];
    let (mut blocks, mut stake, mut txs) = (0u32, 0u32, 0u64);
    let mut versions = BTreeMap::new();
    let mut flags = [0u64; 4];
    while let Some(row) = rows.next()? {
        let h: u32 = row.get(0)?;
        let block = Block::decode(Network::Main, row.get_ref(2)?.as_blob()?)?;
        if h != blocks
            || block.header.previous != last
            || block.is_stake() != row.get::<_, bool>(3)?
        {
            return Err(format!("index mismatch at {h}").into());
        }
        last = row.get(1)?;
        if h == HEIGHT && block.header.hash(Network::Main) != last {
            return Err("incorrect final hash".into());
        }
        blocks += 1;
        stake += u32::from(block.is_stake());
        for tx in block.transactions {
            txs += 1;
            flags[usize::from(tx.flags)] += 1;
            if tx.coinbase {
                continue;
            }
            for input in tx.scripts {
                let Some(script) = input.last_chunk::<105>() else {
                    continue;
                };
                if script[..2] == [81, 33]
                    && script[35..37] == [33, 2]
                    && script[57..69] == [0; 12]
                    && script[69..71] == [33, 2]
                    && script[92..103] == [255; 11]
                    && script[103..] == [83, 174]
                {
                    let item = versions.entry(script[71]).or_insert((0u64, h));
                    item.0 += 1;
                }
            }
        }
    }
    println!(
        "blocks={blocks} work={} stake={stake} txs={txs} flags={flags:?}",
        blocks - stake
    );
    for (v, (count, first)) in versions {
        println!("QAI v{v} inputs={count} first={first}");
    }
    println!("hash={}", display_hash(&last));
    if blocks != HEIGHT + 1 || display_hash(&last) != TIP {
        return Err("December 2026 snapshot not present".into());
    }
    Ok(())
}
