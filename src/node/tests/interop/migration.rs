//! Real encrypted C++ HD wallet, desktop storage and isolated proof of stake.
use super::{
    wallets::{call, check_v4},
    *,
};
use crate::bignum::from_compact;
use std::os::unix::fs::DirBuilderExt;

const OLD: &str = "C++ isolated test only";

// Re-mine the Testnet suffix because the HD destination is fresh each run.
// The recipient needs 150 confirmations to stake. No UTXOs are injected.
fn work(n: &mut Node, time: u32, address: &str) -> Result<()> {
    let (h, previous) = n.tip();
    let tx = script::encode(
        time,
        &[OutPoint {
            txid: [0; 32],
            index: u32::MAX,
        }],
        &[height_prefix(h + 1)],
        &[Output {
            amount: work_reward(NET, h, 0).unwrap(),
            script: NET.address(address)?.script_pubkey(),
        }],
    );
    let bits = n.branch.next_bits(Proof::Work).unwrap();
    let mut raw = Header {
        version: 6,
        previous,
        time,
        bits,
        merkle: NET.hash(&tx),
        nonce: 0,
    }
    .encode()
    .to_vec();
    let bytes = crate::bignum::pow_target(bits).unwrap().to_bytes_le();
    let mut target = [0u8; 32];
    target[..bytes.len()].copy_from_slice(&bytes);
    for nonce in 0..=u32::MAX {
        raw[76..].copy_from_slice(&nonce.to_le_bytes());
        if NET.hash(&raw).iter().rev().le(target.iter().rev()) {
            raw.push(1);
            raw.extend(tx);
            raw.push(0);
            return n.accept(&raw, None);
        }
    }
    Err("no testnet PoW nonce".into())
}

fn fund(hd: &str, recipient: &str, other: &str) -> Result<(Node, String, Hash)> {
    let mut n = memory()?;
    n.create_wallet(PASS)?;
    let mining = n.store_key(&[1; 32])?;
    let payer = n.new_fips204_address()?;
    n.lock();
    for h in 20..=175 {
        let dest = match h {
            20 => hd,
            21 => other,
            22 => &payer,
            _ => &mining,
        };
        work(&mut n, 1777195800 + 3600 * h, dest)?;
        if h % 25 == 0 {
            eprintln!("verified PoW {h}");
        }
    }
    n.unlock(PASS, 60)?;
    let paid = n.pay_at(Some(&payer), recipient, "1.25".parse()?, STAKE_TIME)?;
    assert!(n.receive_tx(n.outgoing()?.pop().unwrap())?);
    n.start_minting(PASS, 60)?;
    let raw = n.build_stake(pool::point(&n, 3)?, STAKE_TIME)?;
    n.accept(&raw, None)?;
    n.lock();
    assert_eq!(Block::decode(NET, &raw)?.transactions[2].id, paid);
    Ok((n, payer, paid))
}

fn wallet(dir: &Path, bin: &Path) -> Result<Daemon> {
    Daemon::start(dir, bin, Some("127.0.0.1:1".parse()?), false)
}

#[test]
#[ignore = "mines real Testnet blocks and requires C++ binaries, see INTEROP.md"]
fn cpp_hd_migration() -> Result<()> {
    let root = env::temp_dir().join(format!("sora-hd-{}", display_hash(&wallet::random()?)));
    fs::DirBuilder::new().mode(0o700).create(&root)?;
    eprintln!("isolated HD test {}", root.display());
    let bin = Path::new(&env::var("SORA_CPP_DIR")?)
        .canonicalize()?
        .join("interop-wallet");
    let (src, peer) = thread::scope(|scope| -> Result<_> {
        let first = scope.spawn(|| wallet(&root.join("source"), &bin));
        let peer = wallet(&root.join("peer"), &bin)?;
        Ok((first.join().unwrap()?, peer))
    })?;
    let hd = src.query("getnewaddress").as_str().unwrap().to_owned();
    let receive = src
        .query("getnewfips204address")
        .as_str()
        .unwrap()
        .to_owned();
    let other = peer
        .query("getnewfips204address")
        .as_str()
        .unwrap()
        .to_owned();
    let (funded, payer, paid) = fund(&hd, &receive, &other)?;
    let tip = funded.tip();
    let hub = Arc::new(Mutex::new(funded));
    let (service, _) = live::local(&hub, &[src.peer, peer.peer])?;
    wait("both C++ wallets validated funding", || {
        [&src, &peer]
            .iter()
            .all(|d| d.query("getbestblockhash") == display_hash(&tip.1))
    });
    assert_eq!(src.query("getbalance").as_f64(), Some(4.25));
    assert_eq!(peer.query("getbalance").as_f64(), Some(3.0));
    assert_eq!(
        call(&src, "gettransaction", json!([display_hash(&paid)]))?["amount"].as_f64(),
        Some(1.25)
    );
    call(&src, "encryptwallet", json!([OLD]))?;
    drop((service, hub, src));
    let file = root.join("source/testnet2/walletsql.dat");
    let before = NET.hash(&fs::read(&file)?);
    let dir = root.join("rust");
    fs::create_dir(&dir)?;
    let mut n = Node::open_core(NET, &dir, false)?;
    assert!(
        n.import_legacy(&file, b"incorrect passphrase", PASS, false)
            .is_err()
    );
    let preview = n.import_legacy(&file, OLD.as_bytes(), PASS, true)?;
    assert_eq!(n.hd_info()?["hd"], false);
    assert_eq!(preview["balance"].as_f64(), Some(0.0));
    let report = n.import_legacy(&file, OLD.as_bytes(), PASS, false)?;
    eprintln!("migrated {report}");
    assert_eq!(report["encrypted_source"], true);
    assert_eq!(report["children"], 500);
    assert_eq!(report["qai"]["v4"], 1);
    assert_eq!(report["skipped_foreign_qai"], 1);
    assert_eq!(NET.hash(&fs::read(&file)?), before);
    assert_eq!(n.address_info(&hd)?["ismine"], true);
    assert_eq!(n.address_info(&receive)?["qaiversion"], 4);
    assert_eq!(n.address_info(&payer)?["ismine"], false);
    assert_eq!(n.balance()?, (0, 0));
    n.unlock(PASS, 60)?;
    let layer = n.paiq_account(0)?;
    let recipient = n.paiq_account(1)?;
    let payload = n.paiq_sign(0, &recipient.encode(NET), "C++ HD → Rust PAIQ")?;
    assert_eq!(
        crate::paiq::transaction::verify(NET, &payload)?.sender,
        layer
    );
    let child = n.new_hd_address()?;
    n.lock();
    drop(n);
    let mut n = Node::open_core(NET, &dir, false)?;
    n.unlock(PASS, 60)?;
    assert_eq!(n.paiq_account(0)?, layer);
    assert_eq!(n.paiq_account(1)?, recipient);
    assert_eq!(n.paiq_history(0, 0)?.1, payload);
    n.paiq_accept(1, &payload)?;
    n.verify_paiq_wallet()?;
    n.lock();
    eprintln!("C++ HD PAIQ signing, reopen and receipt ok");
    assert_eq!(n.address_info(&child)?["ismine"], true);
    assert_eq!(n.hd_info()?["next_child"], 5502);
    let rust = Arc::new(Mutex::new(n));
    // A normal C++ daemon independently verifies the chain and the stake
    // at wall time. The historical sender only participates up to relay.
    let stock = bin.with_file_name("SorachanCoind");
    let witness_dir = root.join("verifier");
    fs::create_dir_all(witness_dir.join("testnet2"))?;
    let blocks = fs::read(root.join("source/testnet2/blk0001.dat"))?;
    fs::write(
        witness_dir.join("testnet2/bootstrap.dat"),
        &blocks[8 + genesis(NET).len()..],
    )?;
    let verifier = wallet(&witness_dir, &stock)?;
    assert_eq!(verifier.query("getbestblockhash"), display_hash(&tip.1));
    let (service, addr) = live::local(&rust, &[peer.peer, verifier.peer])?;
    wait("restored wallet synced from C++", || {
        lock(&rust).is_ok_and(|n| n.tip() == tip && n.ready())
    });
    let when = {
        let n = lock(&rust)?;
        assert_eq!(n.balance()?, (4_250_000, 0));
        assert_eq!(n.v4_funds()?, 1_250_000);
        let coin = Coin::lookup(&n.db, &pool::point(&n, 20)?)?;
        let k = stake::Kernel::new(&n.index, &coin)?;
        let target = from_compact(n.branch.next_bits(Proof::Stake).unwrap())
            .into_parts()
            .1;
        (1787205267..now()?.saturating_sub(MATURITY * 3600))
            .find(|&t| k.proof(NET, &target, t).is_some())
            .ok_or("no kernel in test interval")?
    };
    let sent = {
        let mut n = lock(&rust)?;
        n.unlock(PASS, 60)?;
        let id = n.pay_at(Some(&receive), &other, "0.75".parse()?, 1787201667)?;
        n.lock();
        id
    };
    let incoming = call(&peer, "sendtoaddress", json!([receive, 0.25]))?;
    let sent_hex = display_hash(&sent);
    wait("migrated ML-DSA-44 payments in both pools", || {
        [&peer, &verifier].iter().all(|d| {
            d.query("getrawmempool").as_array().is_some_and(|ids| {
                ids.len() == 2 && ids.contains(&incoming) && ids.contains(&json!(sent_hex))
            })
        }) && lock(&rust).unwrap().pool.ids().len() == 2
    });
    drop(peer);
    wait("wall clock verifier matched", || {
        lock(&rust).is_ok_and(|n| n.ready() && n.network.live.info()["outbound"] == 1)
    });
    let raw = {
        let mut n = lock(&rust)?;
        n.start_minting(PASS, 600)?;
        assert!(n.new_hd_address().is_err());
        assert!(
            n.send_from_address(&receive, &other, "0.10".parse()?)
                .is_err()
        );
        let point = pool::point(&n, 20)?;
        n.build_stake(point, when)?
    };
    let block = Block::decode(NET, &raw)?;
    assert!(block.is_stake());
    assert_eq!(block.transactions.len(), 4);
    let outgoing = block.transactions.iter().find(|tx| tx.id == sent).unwrap();
    check_v4(
        outgoing,
        &OutPoint {
            txid: paid,
            index: 0,
        },
        &other,
        750_000,
    )?;
    let reply = block
        .transactions
        .iter()
        .find(|tx| display_hash(&tx.id) == incoming)
        .unwrap();
    check_v4(reply, &pool::point(&*lock(&rust)?, 21)?, &receive, 250_000)?;
    let hash = display_hash(&block.header.hash(NET));
    wait("C++ accepted restored HD stake", || {
        verifier.query("getbestblockhash") == hash && lock(&rust).unwrap().tip().0 == 177
    });
    let credit = block.transactions[1].value as i64;
    assert!(credit > 3_000_000);
    {
        let mut n = lock(&rust)?;
        n.lock();
        assert_eq!(n.mint_info()?["last"]["state"], "accepted");
        assert_eq!(n.balance()?, (700_000, credit));
        assert_eq!(n.v4_funds()?, 700_000);
        assert!(n.pool.ids().is_empty());
    }
    assert_eq!(verifier.query("getrawmempool"), json!([]));
    let peer = Daemon::start(&root.join("peer"), &stock, Some(addr), false)?;
    wait("recipient C++ wallet caught up", || {
        peer.query("getbestblockhash") == hash
    });
    assert_eq!(peer.query("getbalance").as_f64(), Some(3.45));
    assert_eq!(peer.query("getrawmempool"), json!([]));
    eprintln!(
        "HD stake 177 {hash} credit {credit} time {when} outgoing {sent_hex} incoming {incoming}"
    );
    drop((service, rust, peer, verifier));
    let mut n = Node::open_core(NET, &dir, false)?;
    assert_eq!(n.balance()?, (700_000, credit));
    for i in 1..=MATURITY {
        work(&mut n, when + i * 3600, &other)?;
    }
    assert_eq!(n.balance()?, (700_000 + credit, 0));
    assert_eq!(n.v4_funds()?, 700_000);
    assert_eq!(NET.hash(&fs::read(&file)?), before);
    eprintln!("mature balance {} at {}", n.balance()?.0, n.tip().0);
    drop(n);
    fs::remove_dir_all(root)?;
    Ok(())
}
