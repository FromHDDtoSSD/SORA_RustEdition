//! Linux interoperability harness. No RPC added to either released daemon.
#[cfg(feature = "gui")]
mod migration;
mod wallets;
use super::*;
use crate::{
    node::sync::{
        live::{Binding, Service},
        lock,
    },
    rpc::Client,
};
use serde_json::{Value, json};
use std::{
    env, fs,
    net::SocketAddr,
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

const EXTRA: &[u8] = include_bytes!("../../../tests/data/interop-work.dat");
const SECOND: u32 = 1787124880;

fn funded_wallet(path: &Path) -> Result<(Node, String, String, String)> {
    let mut alice = memory()?;
    let mut bob = memory()?;
    for n in [&mut alice, &mut bob] {
        assert_eq!(n.import(EXTRA)?, 156);
        n.create_wallet(PASS)?;
    }
    let back = alice.store_key(&[1; 32])?;
    let first = bob.new_fips204_address()?;
    let second = bob.new_fips204_address()?;
    for address in [&first, &second] {
        alice.send_at(address, "1.25".parse()?, STAKE_TIME)?;
    }
    for tx in alice.outgoing()? {
        assert!(alice.receive_tx(tx)?);
    }
    alice.start_minting(PASS, 600)?;
    let raw = alice.build_stake(pool::point(&alice, 3)?, STAKE_TIME)?;
    bob.accept(&raw, None)?;
    assert_eq!(bob.balance()?.0, 2_500_000);
    let mut bootstrap = [DATA, EXTRA].concat();
    bootstrap.extend(NET.magic());
    bootstrap.extend((raw.len() as u32).to_le_bytes());
    bootstrap.extend(raw);
    fs::write(path, bootstrap)?;
    Ok((bob, first, second, back))
}

fn fixture(path: &Path) -> Result<(Node, String, String, Hash)> {
    let (mut bob, first, second, back) = funded_wallet(path)?;
    for address in [&first, &second] {
        bob.pay_at(Some(address), &back, "0.75".parse()?, SECOND)?;
    }
    let hash = bob.tip().1;
    Ok((bob, first, back, hash))
}

#[test]
#[ignore = "requires C++ Linux interop-daemon"]
fn cpp_l1_anchor() -> Result<()> {
    use crate::node::anchor::{Point, Update};
    use crate::paiq::mesh::{Mesh, PUBLIC, Settings};
    use std::os::unix::fs::DirBuilderExt;
    let bin = Path::new(&env::var("SORA_CPP_DIR")?).canonicalize()?;
    let root = env::temp_dir().join(format!(
        "sora-l1-interop-{}",
        display_hash(&wallet::random()?)
    ));
    fs::DirBuilder::new().mode(0o700).create(&root)?;
    let data = root.join("miner/testnet2");
    fs::create_dir_all(&data)?;
    let (bob, _, _, _) = funded_wallet(&data.join("bootstrap.dat"))?;
    let miner = Daemon::start(
        &root.join("miner"),
        &bin.join("interop-daemon"),
        None,
        false,
    )?;
    let bob = Arc::new(Mutex::new(bob));
    let link = Layer2::wallet(Arc::downgrade(&bob));
    let m = Mesh::new(NET, root.clone(), link.clone());
    m.start(Settings {
        account: 0,
        members: PUBLIC.into(),
        bind: "127.0.93.1:0".into(),
        peers: String::new(),
    })
    .unwrap();
    let msg = link.sign(0, &link.account(1)?.encode(NET), "L2 -> L1")?;
    let id = m.publish(&msg).unwrap();
    m.mine(true).unwrap();
    wait("L2 prefix", || {
        m.status().unwrap().finality.unwrap().eligible == 1
    });
    m.mine(false).unwrap();
    let s = m.status().unwrap();
    let point = Point {
        height: s.height.unwrap(),
        root: s.root,
    };
    let raw = {
        let mut n = lock(&bob)?;
        let (q, _) = n.anchor_at(point, None, SECOND)?;
        assert!(q.ml_dsa);
        n.anchor_at(point, Some(q.plan), SECOND)?;
        n.outgoing()?.pop().unwrap()
    };
    let digest = NET.hash(&raw);
    let mint = Arc::new(Mutex::new(Node::open(NET, Path::new(":memory:"))?));
    let service = Service::start(
        &mint,
        vec![miner.peer.to_string()],
        Binding::At("127.0.0.1:0".parse()?),
        false,
    )?;
    wait("C++ funding sync", || lock(&mint).unwrap().ready());
    assert_eq!(miner.send(&raw)?, display_hash(&digest));
    wait("C++ relay of ML-DSA-44 L1 anchor", || {
        lock(&mint).unwrap().pool.ids() == [digest]
    });
    let block = {
        let mut n = lock(&mint)?;
        n.create_wallet(PASS)?;
        n.store_key(&[1; 32])?;
        n.start_minting(PASS, 600)?;
        let point = pool::point(&n, 4)?;
        n.build_stake(point, SECOND)?
    };
    let hash = display_hash(&NET.hash(&block[..80]));
    assert_eq!(Block::decode(NET, &block)?.transactions[2].id, digest);
    wait("C++ accepted PoS with L1 anchor", || {
        miner.query("getbestblockhash") == hash && miner.query("getrawmempool") == json!([])
    });
    {
        let mut n = lock(&bob)?;
        n.accept(&block, None)?;
        let Update::Replace(view) = crate::node::anchor::read(&n.db, NET, None)? else {
            panic!()
        };
        assert_eq!(view.records[0].point, point);
    }
    eprintln!(
        "C++ L1 block {hash}, anchor {}, L2 {}",
        display_hash(&digest),
        display_hash(&point.root)
    );
    assert_eq!(m.record(id).unwrap().l1, 1);
    assert!(!m.record(id).unwrap().finalized());
    m.stop();
    drop((m, bob, service, miner));
    fs::remove_dir_all(root)?;
    Ok(())
}

fn wait(label: &str, mut ok: impl FnMut() -> bool) {
    let start = Instant::now();
    while !ok() {
        assert!(
            start.elapsed() < Duration::from_secs(120),
            "timeout: {label}"
        );
        thread::sleep(Duration::from_millis(100));
    }
    eprintln!("ok {label}");
}

struct Daemon {
    child: Child,
    rpc: Option<Client>,
    peer: SocketAddr,
}
impl Drop for Daemon {
    fn drop(&mut self) {
        if let Some(c) = &self.rpc {
            let _ = c.command("stop", b"[]");
        }
        for _ in 0..40 {
            if matches!(self.child.try_wait(), Ok(Some(_))) {
                return;
            }
            thread::sleep(Duration::from_millis(50));
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
impl Daemon {
    fn start(dir: &Path, bin: &Path, upstream: Option<SocketAddr>, rust: bool) -> Result<Self> {
        Self::launch(NET, dir, bin, upstream, rust)
    }
    fn launch(
        net: Network,
        dir: &Path,
        bin: &Path,
        upstream: Option<SocketAddr>,
        rust: bool,
    ) -> Result<Self> {
        let peer = TcpListener::bind("127.0.0.1:0")?;
        let rpc = TcpListener::bind("127.0.0.1:0")?;
        let endpoint = peer.local_addr()?;
        let port = rpc.local_addr()?.port();
        fs::create_dir_all(dir)?;
        let mut cmd = Command::new(bin);
        cmd.env("HOME", dir)
            .current_dir(dir)
            .stdout(Stdio::from(fs::File::create(dir.join("log"))?));
        if net == NET {
            cmd.arg(if rust { "--testnet" } else { "-testnet" });
        }
        let config = if rust {
            let existing = dir
                .join(net.name().to_lowercase())
                .join("SorachanCoin.conf");
            if !existing.exists() {
                cmd.args(["--rpcport", &port.to_string()]);
            }
            cmd.args([
                "--listen",
                &endpoint.to_string(),
                "--connect",
                &upstream.unwrap().to_string(),
                "--datadir",
            ])
            .arg(dir);
            existing
        } else {
            let config = dir.join("SorachanCoin.conf");
            fs::write(
                &config,
                format!(
                    "rpcuser=local\nrpcpassword={}\nrpcport={port}\n",
                    display_hash(&wallet::random()?)
                ),
            )?;
            cmd.args([
                "-server",
                "-listen=1",
                "-dnsseed=0",
                "-dns=0",
                "-ntp=0",
                "-upnp=0",
                "-discover=0",
                "-irc=0",
                "-debug",
                "-keypool=3",
            ])
            .arg(format!("-datadir={}", dir.display()))
            .arg(format!("-conf={}", config.display()))
            .arg(format!("-port={}", endpoint.port()))
            .arg(format!("-bind={endpoint}"))
            .arg(format!(
                "-connect={}",
                upstream.unwrap_or("127.0.0.1:1".parse()?)
            ));
            if bin.file_name().is_none_or(|s| s != "interop-wallet") {
                cmd.arg("-restorehdwallet=1");
            }
            if net == NET && upstream.is_none() {
                cmd.arg("-interop");
            }
            config
        };
        drop((peer, rpc));
        let mut d = Self {
            child: cmd.spawn()?,
            rpc: None,
            peer: endpoint,
        };
        wait("authenticated RPC", || {
            assert!(
                d.child.try_wait().unwrap().is_none(),
                "daemon exited at {}",
                dir.display()
            );
            d.rpc = Client::load(net, &config).ok();
            d.rpc
                .as_ref()
                .is_some_and(|c| c.command("getblockcount", b"[]").is_ok())
        });
        if !rust {
            assert_eq!(
                d.rpc
                    .as_ref()
                    .unwrap()
                    .command("getaddednodeinfo", b"[false]")?,
                json!({})
            );
        }
        Ok(d)
    }
    fn query(&self, method: &str) -> Value {
        self.rpc.as_ref().unwrap().command(method, b"[]").unwrap()
    }
    fn send(&self, raw: &[u8]) -> Result<Value> {
        use std::fmt::Write;
        let mut hex = String::new();
        for b in raw {
            write!(hex, "{b:02x}")?;
        }
        Ok(self
            .rpc
            .as_ref()
            .unwrap()
            .command("sendrawtransaction", json!([hex]).to_string().as_bytes())?)
    }
}

#[test]
#[ignore = "requires Linux C++ and Rust executables, see INTEROP.md"]
fn cpp_rust_network() -> Result<()> {
    let bin = env::var("SORA_CPP_DIR")?;
    let bin = Path::new(&bin).canonicalize()?;
    let rustd = Path::new(&env::var("SORA_RUSTD")?).canonicalize()?;
    let root = env::temp_dir().join(format!("sora-interop-{}", display_hash(&wallet::random()?)));
    use std::os::unix::fs::DirBuilderExt;
    fs::DirBuilder::new().mode(0o700).create(&root)?;
    eprintln!("isolated test directory {}", root.display());
    let data = root.join("miner/testnet2");
    fs::create_dir_all(&data)?;
    let (mut bob, first, back, funded) = fixture(&data.join("bootstrap.dat"))?;
    let miner = Daemon::start(
        &root.join("miner"),
        &bin.join("interop-daemon"),
        None,
        false,
    )?;
    eprintln!(
        "funded {} C++ height {}",
        display_hash(&funded),
        miner.query("getblockcount")
    );
    assert_eq!(miner.query("getbestblockhash"), display_hash(&funded));
    let hub = Daemon::start(&root.join("rust"), &rustd, Some(miner.peer), true)?;
    wait("C++ -> Rust from genesis", || {
        hub.query("getbestblockhash") == display_hash(&funded)
    });
    let replica = Daemon::start(
        &root.join("cpp"),
        &bin.join("SorachanCoind"),
        Some(hub.peer),
        false,
    )?;
    wait("Rust -> C++ from genesis", || {
        replica.query("getbestblockhash") == display_hash(&funded)
    });
    let nodes = [&miner, &hub, &replica];
    let mint = Arc::new(Mutex::new(Node::open(NET, Path::new(":memory:"))?));
    let service = Service::start(
        &mint,
        vec![hub.peer.to_string()],
        Binding::At("127.0.0.1:0".parse()?),
        false,
    )?;
    wait("Rust wallet synchronized", || {
        lock(&mint).is_ok_and(|n| n.tip().1 == funded && n.ready())
    });
    let txs = bob.outgoing()?;
    assert_eq!(txs.len(), 2);
    for tx in &txs {
        let script = &Transaction::decode(NET, tx)?.scripts[0];
        assert_eq!(script[script.len() - 34], 4);
    }
    // First 520-byte push in scriptSig is part of the ML-DSA signature.
    assert_eq!(&txs[0][48..51], &[0x4d, 8, 2]);
    let mut bad = txs[0].clone();
    bad[70] ^= 1;
    assert!(miner.send(&bad).is_err());
    assert!(lock(&mint)?.receive_tx(bad).is_err());
    assert_eq!(miner.query("getrawmempool"), json!([]));
    eprintln!("ok modified ML-DSA-44 signature rejected by C++ and Rust");
    let id = NET.hash(&txs[0]);
    assert_eq!(miner.send(&txs[0])?, display_hash(&id));
    wait("C++ -> Rust ML-DSA-44", || {
        lock(&mint).unwrap().pool.ids() == [id]
    });
    assert!(lock(&mint)?.receive_tx(txs[1].clone())?);
    let ids = txs
        .iter()
        .map(|tx| display_hash(&NET.hash(tx)))
        .collect::<Vec<_>>();
    eprintln!("ML-DSA-44 {ids:?}");
    wait("Rust -> C++ ML-DSA-44", || {
        nodes.iter().all(|d| {
            let pool = d.query("getrawmempool");
            pool.as_array()
                .is_some_and(|a| a.len() == 2 && ids.iter().all(|id| a.iter().any(|v| v == id)))
        })
    });
    let raw = {
        let mut n = lock(&mint)?;
        n.create_wallet(PASS)?;
        n.store_key(&[1; 32])?;
        n.start_minting(PASS, 600)?;
        let point = pool::point(&n, 4)?;
        n.build_stake(point, SECOND)?
    };
    bob.accept(&raw, None)?;
    let hash = display_hash(&bob.tip().1);
    eprintln!("Rust PoS 177 {hash}");
    wait("Rust stake verified by C++", || {
        nodes
            .iter()
            .all(|d| d.query("getbestblockhash") == hash && d.query("getrawmempool") == json!([]))
            && lock(&mint).unwrap().tip() == bob.tip()
    });
    assert_eq!(lock(&mint)?.mint_info()?["last"]["transactions"], 2);
    lock(&mint)?.lock();
    bob.pay_at(Some(&first), &back, "0.2".parse()?, SECOND + 1)?;
    let third = bob.outgoing()?.pop().unwrap();
    let id = display_hash(&NET.hash(&third));
    assert!(lock(&mint)?.receive_tx(third)?);
    wait("ML-DSA-44 change spend", || {
        nodes
            .iter()
            .all(|d| d.query("getrawmempool") == json!([id]))
    });
    fs::write(data.join("mint.once"), b"")?;
    let result = data.join("mint.result");
    wait("C++ miner", || {
        fs::read_to_string(&result).is_ok_and(|s| s.ends_with('\n'))
    });
    let hash = fs::read_to_string(result)?.trim().to_owned();
    eprintln!("C++ PoS 178 {hash} tx {id}");
    assert_eq!(hash.len(), 64);
    wait("C++ stake verified by Rust", || {
        nodes
            .iter()
            .all(|d| d.query("getbestblockhash") == hash && d.query("getrawmempool") == json!([]))
            && display_hash(&lock(&mint).unwrap().tip().1) == hash
    });
    let last: Vec<u8> =
        lock(&mint)?
            .db
            .query_row("SELECT raw FROM blocks WHERE height=178", [], |r| r.get(0))?;
    let block = Block::decode(NET, &last)?;
    assert_eq!(block.transactions.len(), 3);
    assert_eq!(display_hash(&block.transactions[2].id), id);
    assert!(block.is_stake());
    let mut tampered = last.clone();
    *tampered.last_mut().unwrap() ^= 1;
    assert!(bob.accept(&tampered, None).is_err());
    assert_eq!(bob.tip().0, 177);
    bob.accept(&last, None)?;
    assert_eq!(bob.balance()?.0, 650_000);
    eprintln!("ok modified PoS signatures rejected and final balance 0.650000");
    let stats = hub.query("getinfo");
    assert!(stats["p2p"]["txsent"].as_u64().unwrap() >= 3);
    assert!(stats["p2p"]["blockssent"].as_u64().unwrap() >= 178);
    drop((service, replica, hub));
    let reopened = Daemon::start(&root.join("rust"), &rustd, Some(miner.peer), true)?;
    wait("Rust restart and C++ reconnect", || {
        reopened.query("getconnectioncount") == 1
    });
    assert_eq!(reopened.query("getbestblockhash"), hash);
    assert_eq!(reopened.query("getrawmempool"), json!([]));
    drop((reopened, miner));
    fs::remove_dir_all(root)?;
    Ok(())
}

#[test]
#[ignore = "requires Linux C++ and Rust executables, see INTEROP.md"]
fn mainnet_history() -> Result<()> {
    let bin = Path::new(&env::var("SORA_CPP_DIR")?)
        .canonicalize()?
        .join("SorachanCoind");
    let rustd = Path::new(&env::var("SORA_RUSTD")?).canonicalize()?;
    let root = env::temp_dir().join(format!("sora-main-{}", display_hash(&wallet::random()?)));
    use std::os::unix::fs::DirBuilderExt;
    fs::DirBuilder::new().mode(0o700).create(&root)?;
    eprintln!("historical test directory {}", root.display());
    let from = root.join("source");
    fs::create_dir(&from)?;
    let net = Network::Main;
    // Two full getblocks pages plus one block. Reuse the existing C++
    // fixture without its genesis record, which the node creates on startup.
    let first = fs::read("tests/data/cpp-chain/blk0001.dat")?;
    let mut data = first[8 + genesis(net).len()..].to_vec();
    data.extend(fs::read("tests/data/mainnet-502-1001.dat")?);
    let expected = "000003eb33e4a14c5d95189dffaba2f137660c6cd481a08244905aafc2ef93b5";
    eprintln!("Mainnet 1001 {expected}");
    fs::write(from.join("bootstrap.dat"), data)?;
    let source = Daemon::launch(net, &from, &bin, None, false)?;
    assert_eq!(source.query("getbestblockhash"), expected);
    let hub = Daemon::launch(net, &root.join("rust"), &rustd, Some(source.peer), true)?;
    wait("Mainnet C++ -> Rust", || {
        hub.query("getbestblockhash") == expected
    });
    let replica = Daemon::launch(net, &root.join("replica"), &bin, Some(hub.peer), false)?;
    wait("Mainnet Rust -> C++", || {
        replica.query("getbestblockhash") == expected
    });
    for d in [&source, &hub, &replica] {
        assert_eq!(d.query("getblockcount"), 1001);
    }
    drop((replica, hub, source));
    fs::remove_dir_all(root)?;
    Ok(())
}
