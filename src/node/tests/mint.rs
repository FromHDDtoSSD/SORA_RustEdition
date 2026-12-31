//! Use the historical test kernel and real transactions at heights 0..19.
//! Pad only the intervening height/time index, so the production 150-block
//! eligibility rule and the normal tip, wallet and block validators all run.
use super::*;
use crate::node::{
    sync::{Shared, lock},
    wallet::mint::proposal,
};
use std::{net::IpAddr, time::Duration};

pub(super) fn extend_index(n: &mut Node, end: u32, at: u32) -> Result<()> {
    for height in n.tip().0 + 1..=end {
        let time = at - (end - height) * 60;
        let bits = n.branch.next_bits(Proof::Work).unwrap();
        // Persistent peers recheck this tip via getheaders. Supply actual
        // serialized headers for the padded index, with matching hashes.
        let header = Header {
            version: 6,
            previous: n.tip().1,
            merkle: NET.hash(&height.to_le_bytes()),
            time,
            bits,
            nonce: 0,
        };
        let hash = header.hash(NET);
        n.branch.record(hash, height, time, bits, Proof::Work);
        let modifier = n.index.last().unwrap().modifier;
        n.index.push(Index {
            hash,
            time,
            version: 6,
            kernel: None,
            modifier,
            generated: false,
        });
        n.db.execute(
            "INSERT INTO blocks VALUES(?,?,6,?,?,NULL,?,0,?)",
            params![
                height,
                hash,
                time,
                bits,
                modifier.to_le_bytes(),
                header.encode()
            ],
        )?;
    }
    Ok(())
}
pub(super) fn peer_once(node: &Shared, peer: &Shared) -> Result<u32> {
    let addr = TcpListener::bind("127.0.0.1:0")?;
    let target = addr.local_addr()?;
    let source = peer.clone();
    let t = thread::spawn(move || {
        let _ = sync::serve_blocks(&source, addr.accept().unwrap().0);
    });
    let result = sync::download(node, target);
    t.join().unwrap();
    result
}

#[test]
fn staking_access_cannot_spend_or_leak_into_unlock() -> Result<()> {
    let mut n = memory()?;
    n.create_wallet(PASS)?;
    let a = n.store_key(&[1; 32])?;
    n.lock();
    assert!(n.start_minting(b"wrong secret phrase", 300).is_err());
    for seconds in [0, 86401] {
        assert!(n.start_minting(PASS, seconds).is_err())
    }
    n.start_minting(PASS, 300)?;
    assert!(n.wallet.locked() && n.wallet.minter.active());
    assert!(n.new_address().is_err());
    assert!(n.new_fips204_address().is_err());
    assert!(
        n.send_at(&a, "1".parse()?, STAKE_TIME)
            .unwrap_err()
            .to_string()
            .contains("locked")
    );
    assert!(n.outgoing()?.is_empty());
    let ip: IpAddr = "127.0.0.1".parse()?;
    let shared = Arc::new(Mutex::new(n));
    assert!(proposal(&shared, ip, STAKE_TIME)?.is_none());
    let mut n = lock(&shared)?;
    assert_eq!(n.mint_info()?["state"], "sync");
    n.unlock(PASS, 60)?;
    assert!(!n.wallet.minter.active());
    n.start_minting(PASS, 1)?;
    assert!(n.wallet.locked());
    thread::sleep(Duration::from_millis(1050));
    n.wallet.expire();
    assert_eq!(n.mint_info()?["state"], "expired");
    assert!(n.wallet.locked() && !n.wallet.minter.active());
    Ok(())
}

#[test]
fn staking_relay_restart_and_credit_after_peer_acceptance() -> Result<()> {
    let path =
        std::env::temp_dir().join(format!("mint-{}.sqlite", display_hash(&wallet::random()?)));
    let mut n = Node::open(NET, &path)?;
    n.import(DATA)?;
    n.create_wallet(PASS)?;
    n.store_key(&[1; 32])?;
    let mut other = memory()?;
    for node in [&mut n, &mut other] {
        extend_index(node, 152, STAKE_TIME - 120)?;
    }
    let parent = n.tip();
    let peer = Arc::new(Mutex::new(other));
    let shared = Arc::new(Mutex::new(n));
    let ip = "127.0.0.1".parse()?;
    assert_eq!(peer_once(&shared, &peer)?, 0);
    lock(&shared)?.start_minting(PASS, 600)?;
    let raw = proposal(&shared, ip, STAKE_TIME)?.ok_or("missed historical kernel")?;
    let block = Block::decode(NET, &raw)?;
    assert!(block.is_stake());
    let id = block.header.hash(NET);
    let tx = &block.transactions[1];
    assert_eq!(tx.time, STAKE_TIME);
    let reward = tx.value - 3 * COIN;
    assert!(reward > 0);
    {
        let mut n = lock(&shared)?;
        assert_eq!(n.tip(), parent);
        assert_eq!(n.mint_info()?["last"]["state"], "pending");
        assert_eq!(n.held()?, (3 * COIN) as i64);
        n.lock();
    }
    assert!(proposal(&shared, ip, STAKE_TIME + 1)?.is_none());
    drop(shared);
    let mut n = Node::open(NET, &path)?;
    assert!(!n.wallet.minter.active());
    n.start_minting(PASS, 600)?;
    let shared = Arc::new(Mutex::new(n));
    // The new connection has exactly the same parent. It can only get the
    // same sealed bytes, never a competing proposal on this parent.
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?;
    let validator = peer.clone();
    let remote = thread::spawn(move || -> Result<()> {
        let (mut s, _) = listener.accept()?;
        s.set_read_timeout(Some(Duration::from_secs(5)))?;
        assert_eq!(read_frame(NET, &mut s, 1024)?.0, "version");
        let mut version = crate::wire::version(addr);
        let end = version.len();
        version[end - 4..].copy_from_slice(&parent.0.to_le_bytes());
        write_frame(NET, &mut s, "version", &version)?;
        read_frame(NET, &mut s, 0)?;
        write_frame(NET, &mut s, "verack", &[])?;
        assert_eq!(read_frame(NET, &mut s, 4096)?.0, "getblocks");
        write_frame(NET, &mut s, "inv", &sync::inventory(&[parent.1]))?;
        assert_eq!(read_frame(NET, &mut s, 0)?.0, "mempool");
        let (kind, nonce) = read_frame(NET, &mut s, 8)?;
        assert_eq!(kind, "ping");
        write_frame(NET, &mut s, "pong", &nonce)?;
        let (cmd, sent) = read_frame(NET, &mut s, 4096)?;
        assert_eq!(cmd, "block");
        assert_eq!(sent, raw);
        lock(&validator)?.accept(&sent, Some(id))?;
        Ok(())
    });
    assert_eq!(sync::download(&shared, addr)?, 0);
    remote.join().unwrap()?;
    assert_eq!(lock(&shared)?.tip(), parent);
    lock(&shared)?.lock();
    assert_eq!(peer_once(&shared, &peer)?, 1);
    {
        let mut n = lock(&shared)?;
        assert_eq!(n.tip(), (153, id));
        assert_eq!(n.mint_info()?["last"]["state"], "accepted");
        assert_eq!(n.balance()?.1, tx.value as i64);
        assert_eq!(n.held()?, 0);
        let log = server::lists::page(&n, "stake", 0)?;
        assert_eq!(log["rows"][0]["net"], wallet::money(reward as i64));
        assert_eq!(log["rows"][0]["remaining"], MATURITY - 1);
        let before = n.balance()?.0;
        extend_index(&mut n, 153 + MATURITY - 1, STAKE_TIME + 1440)?;
        assert_eq!(n.balance()?, (before + tx.value as i64, 0));
    }
    drop(shared);
    std::fs::remove_file(path)?;
    Ok(())
}

#[test]
fn inputs_below_policy_depth_are_skipped() -> Result<()> {
    let mut n = memory()?;
    n.create_wallet(PASS)?;
    n.store_key(&[1; 32])?;
    let node = Arc::new(Mutex::new(n));
    let peer = Arc::new(Mutex::new(memory()?));
    peer_once(&node, &peer)?;
    lock(&node)?.start_minting(PASS, 300)?;
    assert!(proposal(&node, "127.0.0.1".parse()?, STAKE_TIME)?.is_none());
    assert_eq!(lock(&node)?.mint_info()?["state"], "inputs");
    Ok(())
}

#[test]
fn p2pkh_returns_only_to_own_public_key() -> Result<()> {
    let mut n = memory()?;
    n.create_wallet(PASS)?;
    let a = n.store_key(&[1; 32])?;
    let code = NET.address(&a)?.script_pubkey();
    // Vary only the locking script in the UTXO fixture. The kernel's
    // hash preimage is independent of the type of the previous script.
    let original: Vec<u8> =
        n.db.query_row("SELECT script FROM coins WHERE height=3 AND n=0", [], |r| {
            r.get(0)
        })?;
    n.db.execute("UPDATE coins SET script=? WHERE height=3 AND n=0", [code])?;
    extend_index(&mut n, 152, STAKE_TIME - 120)?;
    let mut other = memory()?;
    extend_index(&mut other, 152, STAKE_TIME - 120)?;
    let node = Arc::new(Mutex::new(n));
    let peer = Arc::new(Mutex::new(other));
    peer_once(&node, &peer)?;
    lock(&node)?.start_minting(PASS, 600)?;
    let raw = proposal(&node, "127.0.0.1".parse()?, STAKE_TIME)?.unwrap();
    let block = Block::decode(NET, &raw)?;
    let tx = &block.transactions[1];
    assert!(tx.scripts[0].len() > 100);
    assert!(tx.outputs[1..].iter().all(|out| out.script == original));
    let mut n = lock(&node)?;
    n.accept(&raw, None)?;
    assert_eq!(n.balance()?.1, tx.value as i64);
    Ok(())
}

#[test]
fn combine_old_inputs_keep_kernel_first_and_reserve_every_coin() -> Result<()> {
    let mut n = memory()?;
    n.create_wallet(PASS)?;
    let address = n.store_key(&[1; 32])?;
    let own = NET.address(&address)?.script_pubkey();
    let other = NET.address(&n.new_address()?)?.script_pubkey();
    extend_index(&mut n, 152, STAKE_TIME - 120)?;
    n.db.execute("UPDATE coins SET value=330000 WHERE height=3 AND n=0", [])?;
    let kernel: Hash =
        n.db.query_row("SELECT txid FROM coins WHERE height=3 AND n=0", [], |r| {
            r.get(0)
        })?;
    let p2pk: Vec<u8> =
        n.db.query_row("SELECT script FROM coins WHERE height=3 AND n=0", [], |r| {
            r.get(0)
        })?;
    for (i, code, value, age) in [
        (0, &own, 450000, 92),
        (1, &p2pk, 320000, 93),
        (2, &own, 10000, 89),
        (3, &other, 10000, 96),
        (4, &own, 9000, 94),
        (5, &p2pk, 1200000, 98),
    ] {
        n.db.execute(
            "INSERT INTO coins(txid,n,height,time,pos,reward,value,script)
            VALUES(?,1,2,?,81,0,?,?)",
            params![[i as u8 + 30; 32], STAKE_TIME - age * 86400, value, code],
        )?;
    }
    n.start_minting(PASS, 60)?;
    let point = OutPoint {
        txid: kernel,
        index: 0,
    };
    let raw = n.build_stake(point, STAKE_TIME)?;
    let block = Block::decode(NET, &raw)?;
    let tx = &block.transactions[1];
    assert_eq!(tx.inputs.len(), 3);
    assert_eq!(tx.inputs[0], point);
    assert_eq!(tx.inputs[1].txid, [31; 32]);
    assert_eq!(tx.inputs[2].txid, [30; 32]);
    assert_eq!(tx.outputs.len(), 2);
    assert_eq!(tx.outputs[1].script, p2pk);
    assert_eq!(n.held()?, 1100000);
    assert_eq!(n.mint_info()?["last"]["inputs"], 3);
    assert!(n.build_stake(point, STAKE_TIME).is_err());
    assert!(n.wallet.locked());
    n.accept(&raw, None)?;
    assert_eq!(n.held()?, 0);
    assert_eq!(n.balance()?.1, tx.value as i64);
    assert_eq!(
        n.mint_info()?["last"]["reward"],
        wallet::money(tx.value as i64 - 1100000)
    );
    Ok(())
}

#[test]
fn combine_accounts_for_signed_size_and_protects_net_reward() -> Result<()> {
    for days in [400, 92] {
        let mut n = memory()?;
        n.create_wallet(PASS)?;
        let address = n.store_key(&[1; 32])?;
        let script = NET.address(&address)?.script_pubkey();
        extend_index(&mut n, 152, STAKE_TIME - 120)?;
        n.db.execute("UPDATE coins SET value=330000 WHERE height=3 AND n=0", [])?;
        let (txid, time): (Hash, u32) = n.db.query_row(
            "SELECT txid,time FROM coins WHERE height=3 AND n=0",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        // A sibling of the kernel must never be consumed, even when older.
        for id in (0..8).map(|i| [90 + i; 32]).chain([txid]) {
            n.db.execute(
                "INSERT INTO coins(txid,n,height,time,pos,reward,value,script)
                VALUES(?,1,2,?,81,0,?,?)",
                params![
                    id,
                    STAKE_TIME - (days + u32::from(id == txid)) * 86400,
                    80000,
                    script
                ],
            )?;
        }
        n.start_minting(PASS, 60)?;
        let raw = n.build_stake(OutPoint { txid, index: 0 }, STAKE_TIME)?;
        let block = Block::decode(NET, &raw)?;
        let tx = &block.transactions[1];
        assert!(tx.inputs[1..].iter().all(|p| p.txid != txid));
        let fee = if days == 400 {
            assert_eq!(tx.inputs.len(), 9);
            assert!((1000..2000).contains(&tx.size));
            CENT
        } else {
            assert!(tx.size < 1000);
            assert!(tx.inputs.len() > 1 && tx.inputs.len() < 9);
            0
        };
        let count = (tx.inputs.len() - 1) as u64;
        let principal = 330000 + 80000 * count;
        let age = 33 * u128::from(STAKE_TIME - time) + 8 * u128::from(count) * days as u128 * 86400;
        assert_eq!(tx.value, stake_credit(principal, age)? - fee);
        assert_eq!(n.held()?, principal as i64);
        n.accept(&raw, None)?;
        assert_eq!(n.held()?, 0);
    }
    Ok(())
}
