//! Each wallet signs its own payment. Staking keys belong to separate nodes.
use super::*;

pub(super) fn call(node: &Daemon, method: &str, params: Value) -> Result<Value> {
    Ok(node
        .rpc
        .as_ref()
        .unwrap()
        .command(method, params.to_string().as_bytes())?)
}

pub(super) fn check_v4(tx: &Transaction, previous: &OutPoint, to: &str, amount: u64) -> Result<()> {
    assert_eq!(tx.inputs, [*previous]);
    assert_eq!(tx.scripts.len(), 1);
    let script = &tx.scripts[0];
    // Canonical v4 redeem script ends with the 33-byte tag, OP_3 and CHECKMULTISIG.
    assert_eq!(&script[script.len() - 35..script.len() - 33], &[2, 4]);
    assert_eq!(&script[script.len() - 2..], &[0x53, 0xae]);
    assert_eq!(tx.outputs.len(), 2);
    let dest = NET.address(to)?.script_pubkey();
    assert!(
        tx.outputs
            .iter()
            .any(|o| o.amount == amount && o.script == dest)
    );
    Ok(())
}

fn cpp_coin(cpp: &Daemon, id: &Value, amount: f64) -> Value {
    let coins = cpp.query("listunspent");
    assert_eq!(coins.as_array().unwrap().len(), 1);
    let coin = &coins[0];
    assert_eq!(&coin["txid"], id);
    assert_eq!(coin["amount"].as_f64(), Some(amount));
    assert_eq!(coin["confirmations"], 1);
    assert_eq!(coin["spendable"], true);
    let redeem = coin["redeemScript"].as_str().unwrap();
    assert_eq!(redeem.len(), 210);
    assert_eq!(&redeem[140..144], "0204");
    coin["address"].clone()
}

fn check_history(rust: &Daemon, cpp: &Daemon, paid: &str, returned: &Value) -> Result<()> {
    for (id, depth, net, amount) in [
        (json!(paid), 2, -1.30, 1.25),
        (returned.clone(), 1, 0.75, -0.75),
    ] {
        let r = call(rust, "gettransaction", json!([id]))?;
        let c = call(cpp, "gettransaction", json!([id]))?;
        assert_eq!(r["confirmations"], depth);
        assert_eq!(c["confirmations"], depth);
        assert_eq!(r["blockhash"], c["blockhash"]);
        assert_eq!(r["net"].as_f64(), Some(net));
        assert_eq!(c["amount"].as_f64(), Some(amount));
        let sender = if depth == 2 { r } else { c };
        assert_eq!(sender["fee"].as_f64(), Some(-0.05));
    }
    Ok(())
}

#[test]
#[ignore = "requires Linux C++ and Rust executables, see INTEROP.md"]
fn wallet_round_trip() -> Result<()> {
    let bin = Path::new(&env::var("SORA_CPP_DIR")?).canonicalize()?;
    let rustd = Path::new(&env::var("SORA_RUSTD")?).canonicalize()?;
    let root = env::temp_dir().join(format!("sora-wallet-{}", display_hash(&wallet::random()?)));
    use std::os::unix::fs::DirBuilderExt;
    fs::DirBuilder::new().mode(0o700).create(&root)?;
    eprintln!("wallet test directory {}", root.display());
    let data = root.join("miner/testnet2");
    fs::create_dir_all(&data)?;
    fs::create_dir_all(root.join("rust/testnet"))?;
    let mut n = Node::open(NET, &root.join("rust/testnet/node.sqlite"))?;
    n.create_wallet(PASS)?;
    let src = n.new_fips204_address()?;
    let dest = n.new_fips204_address()?;
    n.lock();

    // Fund a single ML-DSA output and keep staking income off both wallets.
    let mut stake = memory()?;
    stake.import(EXTRA)?;
    stake.create_wallet(PASS)?;
    stake.store_key(&[1; 32])?;
    let funding = stake.send_at(&src, "2.50".parse()?, STAKE_TIME)?;
    for tx in stake.outgoing()? {
        assert!(stake.receive_tx(tx)?);
    }
    stake.start_minting(PASS, 600)?;
    let raw = stake.build_stake(pool::point(&stake, 3)?, STAKE_TIME)?;
    stake.lock();
    let mut bootstrap = [DATA, EXTRA].concat();
    bootstrap.extend(NET.magic());
    bootstrap.extend((raw.len() as u32).to_le_bytes());
    bootstrap.extend(raw);
    fs::write(data.join("bootstrap.dat"), bootstrap)?;
    let miner = Daemon::start(
        &root.join("miner"),
        &bin.join("interop-daemon"),
        None,
        false,
    )?;
    let rust = Arc::new(Mutex::new(n));
    let (service, addr) = live::local(&rust, &[miner.peer])?;
    wait("Rust wallet funded", || {
        lock(&rust).is_ok_and(|n| n.tip().0 == 176 && n.ready())
    });
    let mint = Arc::new(Mutex::new(stake));
    let (staking, _) = live::local(&mint, &[addr])?;
    let cpp = Daemon::start(
        &root.join("cpp"),
        &bin.join("interop-wallet"),
        Some(addr),
        false,
    )?;
    let cppaddr = cpp
        .query("getnewfips204address")
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(
        call(&cpp, "validateaddress", json!([cppaddr]))?["ismine"],
        true
    );
    wait("HD wallet and staker synchronized", || {
        cpp.query("getblockcount") == 176 && lock(&mint).unwrap().ready()
    });
    assert_eq!(cpp.query("getbalance").as_f64(), Some(0.0));
    assert_eq!(lock(&rust)?.balance()?.0, 2_500_000);
    let id = {
        // A fresh C++ HD wallet can take longer than the initial unlock period.
        let mut payer = lock(&rust)?;
        payer.unlock(PASS, 60)?;
        let id = payer.pay_at(Some(&src), &cppaddr, "1.25".parse()?, SECOND)?;
        payer.lock();
        id
    };
    eprintln!("Rust -> C++ {}", display_hash(&id));
    wait("Rust payment on C++ peers and Rust staker", || {
        [&miner, &cpp]
            .iter()
            .all(|d| d.query("getrawmempool") == json!([display_hash(&id)]))
            && lock(&mint).unwrap().pool.ids() == [id]
    });
    assert_eq!(lock(&rust)?.balance()?.0, 0);
    assert_eq!(cpp.query("getbalance").as_f64(), Some(0.0));
    let raw = {
        let mut m = lock(&mint)?;
        m.start_minting(PASS, 600)?;
        let pt = pool::point(&m, 4)?;
        m.build_stake(pt, SECOND)?
    };
    let block = Block::decode(NET, &raw)?;
    assert!(block.is_stake());
    assert_eq!(block.transactions.len(), 3);
    let tx = &block.transactions[2];
    assert_eq!(tx.id, id);
    check_v4(
        tx,
        &OutPoint {
            txid: funding,
            index: 0,
        },
        &cppaddr,
        1_250_000,
    )?;
    assert_eq!(tx.value, 2_450_000);
    let hash = display_hash(&block.header.hash(NET));
    wait("PoS 177", || {
        [&miner, &cpp]
            .iter()
            .all(|d| d.query("getbestblockhash") == hash && d.query("getrawmempool") == json!([]))
            && [&rust, &mint]
                .iter()
                .all(|n| display_hash(&lock(n).unwrap().tip().1) == hash)
    });
    lock(&mint)?.lock();
    eprintln!(
        "177 {hash} balances Rust {} C++ {}",
        lock(&rust)?.balance()?.0,
        cpp.query("getbalance")
    );
    assert_eq!(lock(&rust)?.balance()?.0, 1_200_000);
    assert_eq!(cpp.query("getbalance").as_f64(), Some(1.25));
    assert_eq!(cpp_coin(&cpp, &json!(display_hash(&id)), 1.25), cppaddr);
    assert_eq!(lock(&rust)?.v4_funds()?, 1_200_000);
    let returned = call(&cpp, "sendtoaddress", json!([dest, 0.75]))?;
    eprintln!("C++ -> Rust {returned}");
    wait("C++ payment on both Rust nodes and C++ miner", || {
        miner.query("getrawmempool") == json!([returned])
            && [&rust, &mint].iter().all(|n| {
                lock(n)
                    .unwrap()
                    .pool
                    .ids()
                    .iter()
                    .any(|h| returned == display_hash(h))
            })
    });
    assert_eq!(lock(&rust)?.balance()?.0, 1_200_000);
    fs::write(data.join("mint.once"), b"")?;
    let result = data.join("mint.result");
    wait("C++ miner", || {
        fs::read_to_string(&result).is_ok_and(|s| s.ends_with('\n'))
    });
    let hash = fs::read_to_string(result)?.trim().to_owned();
    eprintln!("C++ PoS 178 {hash}");
    assert_eq!(hash.len(), 64);
    wait("PoS 178", || {
        [&miner, &cpp]
            .iter()
            .all(|d| d.query("getbestblockhash") == hash && d.query("getrawmempool") == json!([]))
            && [&rust, &mint].iter().all(|n| {
                let n = lock(n).unwrap();
                display_hash(&n.tip().1) == hash && n.pool.ids().is_empty()
            })
    });
    let last: Vec<u8> =
        lock(&rust)?
            .db
            .query_row("SELECT raw FROM blocks WHERE height=178", [], |r| r.get(0))?;
    let block = Block::decode(NET, &last)?;
    assert!(block.is_stake());
    assert_eq!(block.transactions.len(), 3);
    let reply = &block.transactions[2];
    assert_eq!(display_hash(&reply.id), returned);
    let index = tx
        .outputs
        .iter()
        .position(|o| o.amount == 1_250_000)
        .unwrap() as u32;
    check_v4(reply, &OutPoint { txid: id, index }, &dest, 750_000)?;
    assert!((SECOND..=block.header.time).contains(&reply.time));
    let change = cpp_coin(&cpp, &returned, 0.45);
    assert_ne!(change, cppaddr);
    assert_eq!(lock(&rust)?.v4_funds()?, 1_950_000);
    eprintln!("178 balances Rust 1.950000 C++ 0.450000, both changes spendable ML-DSA-44");
    assert_eq!(reply.value, 1_200_000);
    assert_eq!(lock(&rust)?.balance()?.0, 1_950_000);
    assert_eq!(cpp.query("getbalance").as_f64(), Some(0.45));
    drop((cpp, staking, mint, service, rust));
    let reopened = Daemon::start(&root.join("rust"), &rustd, Some(miner.peer), true)?;
    let cpp = Daemon::start(
        &root.join("cpp"),
        &bin.join("SorachanCoind"),
        Some(reopened.peer),
        false,
    )?;
    assert_eq!(reopened.query("getbestblockhash"), hash);
    assert_eq!(cpp.query("getbestblockhash"), hash);
    assert_eq!(reopened.query("getbalance").as_f64(), Some(1.95));
    assert_eq!(cpp.query("getbalance").as_f64(), Some(0.45));
    assert_eq!(
        call(&cpp, "validateaddress", json!([cppaddr]))?["ismine"],
        true
    );
    assert_eq!(cpp_coin(&cpp, &returned, 0.45), change);
    check_history(&reopened, &cpp, &display_hash(&id), &returned)?;
    assert_eq!(reopened.query("listpending"), json!([]));
    let coins = reopened.query("listunspent");
    assert_eq!(coins.as_array().unwrap().len(), 2);
    for coin in coins.as_array().unwrap() {
        assert_eq!(coin["spendable"], true);
        assert_eq!(coin["qaiversion"], 4);
    }
    eprintln!("ok balances, v4 outputs and transaction history after restart");

    // Unused v1 and v4 receive addresses share a C++ account namespace.
    let label = json!(["roundtrip"]);
    let old = call(&cpp, "getaccountqaiaddress", label.clone())?;
    let new = call(&cpp, "getaccountfips204address", label.clone())?;
    assert_ne!(old, new);
    assert_eq!(new, call(&cpp, "getaccountfips204address", label)?);
    let info = call(&cpp, "validateaddress", json!([new]))?;
    assert_eq!(&info["hex"].as_str().unwrap()[140..144], "0204");
    eprintln!("ok ML-DSA request on unused legacy account");

    // Additional spendability probes end at relay, after accounting checks.
    // Use the actual wall clock and both unmodified production executables.
    call(
        &reopened,
        "walletpassphrase",
        json!([std::str::from_utf8(PASS)?, 60]),
    )?;
    let to_rust = call(&cpp, "sendtoaddress", json!([src, 0.10]))?;
    let to_cpp = call(&reopened, "sendfromaddress", json!([dest, new, 0.25]))?;
    reopened.query("walletlock");
    wait(
        "both wallets re-signed received funds after restart",
        || {
            [&miner, &reopened, &cpp].iter().all(|d| {
                d.query("getrawmempool").as_array().is_some_and(|ids| {
                    ids.len() == 2 && ids.contains(&to_cpp) && ids.contains(&to_rust)
                })
            })
        },
    );
    drop((cpp, reopened, miner));
    fs::remove_dir_all(root)?;
    Ok(())
}
