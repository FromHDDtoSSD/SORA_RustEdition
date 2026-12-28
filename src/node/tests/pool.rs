//! The testnet fixture supplies keys and historical kernels. No public traffic.
use super::*;
use std::{collections::HashSet, time::Duration};

pub(super) fn point(node: &Node, height: u32) -> Result<OutPoint> {
    let txid = node.db.query_row(
        "SELECT txid FROM coins WHERE height=? AND n=0",
        [height],
        |r| r.get(0),
    )?;
    Ok(OutPoint { txid, index: 0 })
}
fn payment(prev: OutPoint, amount: u64, time: u32) -> Result<Vec<u8>> {
    let ctx = Secp256k1::new();
    let key = SecretKey::from_byte_array([1; 32]).unwrap();
    let script = script::p2pk(&key.public_key(&ctx).serialize());
    let outputs = [Output {
        amount,
        script: script.clone(),
    }];
    let tx = Transaction::decode(NET, &script::encode(time, &[prev], &[vec![]], &outputs))?;
    let mut sig = ctx
        .sign_ecdsa(script::sighash(NET, &tx, 0, &script, 1)?, &key)
        .serialize_der()
        .to_vec();
    sig.push(1);
    let mut input = vec![];
    qai::push(&mut input, &sig);
    Ok(script::encode(time, &[prev], &[input], &outputs))
}
pub(in crate::node) fn pair(n: &Node) -> Result<[Vec<u8>; 2]> {
    pair_at(n, 4)
}
fn pair_at(n: &Node, height: u32) -> Result<[Vec<u8>; 2]> {
    let parent = payment(point(n, height)?, 3 * COIN - CENT, STAKE_TIME - 2)?;
    let child = payment(
        OutPoint {
            txid: NET.hash(&parent),
            index: 0,
        },
        3 * COIN - 2 * CENT,
        STAKE_TIME - 1,
    )?;
    Ok([parent, child])
}
fn tx_inv(ids: &[Hash]) -> Vec<u8> {
    let mut bytes = sync::inventory(ids);
    for item in bytes[1..].as_chunks_mut::<36>().0 {
        item[0] = 1;
    }
    bytes
}

#[test]
fn policy_rejects_invalid_overspends_rewards_and_conflicts() -> Result<()> {
    let mut n = memory()?;
    n.create_wallet(PASS)?;
    n.store_key(&[1; 32])?;
    let before = n.balance()?;
    let input = point(&n, 4)?;
    let [parent, child] = pair(&n)?;
    let block = signed_stake(&n, 3, STAKE_TIME, 0, &[])?;
    for reward in Block::decode(NET, &block)?.transactions {
        let start = reward.offset as usize;
        assert!(
            n.receive_tx(block[start..start + reward.size as usize].to_vec())
                .is_err()
        );
    }
    let mut bad = parent.clone();
    bad[60] ^= 1;
    let mut nonfinal = parent.clone();
    let len = nonfinal.len();
    nonfinal[len - 4..].copy_from_slice(&u32::MAX.to_le_bytes());
    for data in [
        bad,
        nonfinal,
        vec![1, 2],
        payment(input, 3 * COIN + 1, STAKE_TIME)?,
        payment(input, COIN, now()? + 7201)?,
        payment(point(&n, 6)?, COIN, STAKE_TIME)?,
        payment(OutPoint { index: 99, ..input }, COIN, STAKE_TIME)?,
    ] {
        assert!(n.receive_tx(data).is_err());
    }
    assert!(n.pool.ids().is_empty());
    assert_eq!(n.balance()?, before);
    assert!(!n.receive_tx(child.clone())?);
    assert!(n.pool.ids().is_empty());
    assert!(n.receive_tx(parent.clone())?);
    assert_eq!(n.pool.ids(), [NET.hash(&parent), NET.hash(&child)]);
    assert_eq!(n.pool.bytes(), parent.len() + child.len());
    assert!(n.receive_tx(parent.clone()).is_err());
    assert!(n.receive_tx(payment(input, COIN, STAKE_TIME)?).is_err());
    assert!(n.pool.spends(&input));
    assert_eq!(n.balance()?.0, before.0 - 3 * COIN as i64);
    assert_eq!(n.held()?, 3 * COIN as i64);
    assert!(Coin::lookup(&n.db, &input).is_ok());
    assert!(
        Coin::lookup(
            &n.db,
            &OutPoint {
                txid: NET.hash(&parent),
                index: 0
            }
        )
        .is_err()
    );
    assert!(
        n.stake_transactions(STAKE_TIME, &HashSet::from([input]), 500, 2)
            .is_empty()
    );
    assert!(
        n.stake_transactions(STAKE_TIME, &HashSet::new(), 249_999, 2)
            .is_empty()
    );
    assert!(
        n.stake_transactions(STAKE_TIME, &HashSet::new(), 1000, 19_999)
            .is_empty()
    );
    assert!(
        n.stake_transactions(STAKE_TIME - 3, &HashSet::new(), 500, 2)
            .is_empty()
    );
    assert_eq!(
        n.stake_transactions(STAKE_TIME - 2, &HashSet::new(), 500, 2)
            .len(),
        1
    );
    // A failed batch may not evict transactions. A different confirmed
    // spend removes the whole subtree, even when it pays a smaller fee.
    let conflict = payment(input, 3 * COIN - 1, STAKE_TIME)?;
    let winner = signed_stake(&n, 3, STAKE_TIME, 0, &[conflict])?;
    assert!(
        n.accept_peer_batch(&vec![(winner.clone(), [7; 32])])
            .is_err()
    );
    assert_eq!(n.pool.ids().len(), 2);
    n.accept_peer_batch(&vec![(
        winner.clone(),
        Header::decode(&winner[..80])?.hash(NET),
    )])?;
    assert!(n.pool.ids().is_empty());
    assert_eq!(n.held()?, 0);
    assert!(n.receive_tx(parent).is_err());
    Ok(())
}

#[test]
fn confirmed_parent_reorg_and_branch_rollback() -> Result<()> {
    // The replacement chain stakes the output at height 4. The
    // independent pair can return, the pair spending #4 cannot.
    for h in [2, 4] {
        let mut n = memory()?;
        let [parent, child] = pair_at(&n, h)?;
        let alt = signed_stake(&n, 3, STAKE_TIME, 1, &[])?;
        let first = signed_stake(&n, 3, STAKE_TIME, 1, std::slice::from_ref(&parent))?;
        n.receive_tx(parent.clone())?;
        n.receive_tx(child.clone())?;
        n.accept(&first, None)?;
        assert_eq!(n.pool.ids(), [NET.hash(&child)]);
        let mut other = memory()?;
        other.accept(&alt, None)?;
        let next = signed_stake(&other, 4, 1787124880, 1, &[])?;
        let branch = [
            (other.tip().1, alt),
            (Header::decode(&next[..80])?.hash(NET), next),
        ];
        assert!(!n.replace(19, &branch[..1])?);
        assert_eq!(n.pool.ids(), [NET.hash(&child)]);
        assert!(n.replace(19, &branch)?);
        if h == 2 {
            assert_eq!(n.pool.ids(), [NET.hash(&parent), NET.hash(&child)]);
        } else {
            assert!(n.pool.ids().is_empty());
        }
    }
    Ok(())
}

#[test]
fn mixed_inventory_direct_tx_and_pos_block_with_dependencies() -> Result<()> {
    let mut n = memory()?;
    n.create_wallet(PASS)?;
    n.store_key(&[1; 32])?;
    let kernel = point(&n, 3)?;
    let [parent, child] = pair(&n)?;
    let other = payment(point(&n, 5)?, 3 * COIN - CENT, STAKE_TIME + 1)?;
    let wrong = payment(point(&n, 2)?, COIN, STAKE_TIME)?;
    mint::extend_index(&mut n, 152, STAKE_TIME - 120)?;
    let mut validator = memory()?;
    mint::extend_index(&mut validator, 152, STAKE_TIME - 120)?;
    let tip = n.tip();
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?;
    let ids = [NET.hash(&parent), NET.hash(&child)];
    let remote = thread::spawn(move || -> Result<()> {
        let (mut socket, _) = listener.accept()?;
        socket.set_read_timeout(Some(Duration::from_secs(5)))?;
        assert_eq!(read_frame(NET, &mut socket, 1024)?.0, "version");
        let mut version = crate::wire::version(addr);
        let len = version.len();
        version[len - 4..].copy_from_slice(&tip.0.to_le_bytes());
        write_frame(NET, &mut socket, "version", &version)?;
        write_frame(NET, &mut socket, "verack", &[])?;
        assert_eq!(read_frame(NET, &mut socket, 0)?.0, "verack");
        assert_eq!(read_frame(NET, &mut socket, 4096)?.0, "getblocks");
        write_frame(NET, &mut socket, "tx", &other)?;
        write_frame(NET, &mut socket, "inv", &tx_inv(&[ids[1]]))?;
        let mut mixed = sync::inventory(&[tip.1]);
        mixed[0] = 2;
        mixed.extend(&tx_inv(&[ids[1]])[1..]);
        write_frame(NET, &mut socket, "inv", &mixed)?;
        assert_eq!(read_frame(NET, &mut socket, 0)?.0, "mempool");
        assert_eq!(
            read_frame(NET, &mut socket, 37)?,
            ("getdata".into(), tx_inv(&[ids[1]]))
        );
        let (cmd, nonce) = read_frame(NET, &mut socket, 8)?;
        assert_eq!(cmd, "ping");
        // Only the child was announced. Ignore the wrong getdata reply
        // and ask its sender for the parent after decoding the child.
        write_frame(NET, &mut socket, "pong", &nonce)?;
        write_frame(NET, &mut socket, "tx", &wrong)?;
        write_frame(NET, &mut socket, "tx", &child)?;
        assert_eq!(
            read_frame(NET, &mut socket, 37)?,
            ("getdata".into(), tx_inv(&[ids[0]]))
        );
        write_frame(NET, &mut socket, "tx", &parent)?;
        Ok(())
    });
    let node = Arc::new(Mutex::new(n));
    assert_eq!(sync::download(&node, addr)?, 0);
    remote.join().unwrap()?;
    let mut n = sync::lock(&node)?;
    assert_eq!(n.pool.ids().len(), 3);
    n.start_minting(PASS, 600)?;
    let raw = n.build_stake(kernel, STAKE_TIME)?;
    let b = Block::decode(NET, &raw)?;
    assert_eq!(b.transactions.len(), 4);
    assert_eq!([b.transactions[2].id, b.transactions[3].id], ids);
    let mut single = memory()?;
    single.create_wallet(PASS)?;
    single.store_key(&[1; 32])?;
    mint::extend_index(&mut single, 152, STAKE_TIME - 120)?;
    single.start_minting(PASS, 600)?;
    let standalone = Block::decode(NET, &single.build_stake(kernel, STAKE_TIME)?)?;
    assert_eq!(b.transactions[1].value, standalone.transactions[1].value);
    assert_eq!(n.pool.ids().len(), 3);
    assert_eq!(n.tip(), tip);
    validator.accept(&raw, None)?;
    n.accept(&raw, Some(validator.tip().1))?;
    assert_eq!(n.pool.ids().len(), 1);
    assert_eq!(n.mint_info()?["last"]["transactions"], 2);
    Ok(())
}

#[test]
fn rust_peer_serves_only_validated_transactions() -> Result<()> {
    let mut peer = memory()?;
    let [parent, child] = pair(&peer)?;
    peer.receive_tx(parent.clone())?;
    peer.receive_tx(child.clone())?;
    let other = Arc::new(Mutex::new(peer));
    let receiver = Arc::new(Mutex::new(memory()?));
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?;
    let t = thread::spawn(move || {
        let _ = sync::serve_blocks(&other, listener.accept().unwrap().0);
    });
    sync::download(&receiver, addr)?;
    t.join().unwrap();
    assert_eq!(
        sync::lock(&receiver)?.pool.ids(),
        [NET.hash(&parent), NET.hash(&child)]
    );
    Ok(())
}

#[test]
fn transaction_count_crosses_compact_size_boundary() -> Result<()> {
    let mut n = memory()?;
    n.create_wallet(PASS)?;
    n.store_key(&[1; 32])?;
    mint::extend_index(&mut n, 152, STAKE_TIME - 120)?;
    let kernel = point(&n, 3)?;
    let mut prev = point(&n, 4)?;
    for i in 1..=251 {
        let tx = payment(prev, 3 * COIN - CENT * i, STAKE_TIME)?;
        prev = OutPoint {
            txid: NET.hash(&tx),
            index: 0,
        };
        assert!(n.receive_tx(tx)?);
    }
    n.start_minting(PASS, 600)?;
    let raw = n.build_stake(kernel, STAKE_TIME)?;
    assert_eq!(raw[80..83], [253, 253, 0]);
    n.accept(&raw, None)?;
    assert!(n.pool.ids().is_empty());
    assert_eq!(n.mint_info()?["last"]["transactions"], 251);
    Ok(())
}
