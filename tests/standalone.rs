#![cfg(feature = "daemon")]
// Live processes and actual wire/RPC traffic on loopback, no public peers.
use sorachan::{Network, rpc::Client};
use std::{
    fs,
    io::{BufRead, BufReader},
    net::TcpListener,
    path::PathBuf,
    process::{Child, Command, Stdio},
};

struct Process {
    child: Child,
    root: PathBuf,
}
impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = fs::remove_dir_all(&self.root);
    }
}
#[test]
fn replica_and_authenticated_rpc() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let rpc = TcpListener::bind("127.0.0.1:0")?;
    let p2p = TcpListener::bind("127.0.0.1:0")?;
    let port = rpc.local_addr()?.port();
    let peer = p2p.local_addr()?;
    let mut random = [0; 16];
    getrandom::fill(&mut random).unwrap();
    let root = std::env::temp_dir().join(format!("sora-{random:x?}"));
    fs::create_dir(&root)?;
    let source = root.join("source");
    let sink = root.join("replica");
    let exe = env!("CARGO_BIN_EXE_soracoind");
    drop((rpc, p2p));
    let child = Command::new(exe)
        .args([
            "--testnet",
            "--offline",
            "--import",
            "tests/data/testnet.dat",
            "--rpcport",
            &port.to_string(),
            "--listen",
            &peer.to_string(),
            "--datadir",
        ])
        .arg(&source)
        .stdout(Stdio::piped())
        .spawn()?;
    let mut daemon = Process { child, root };
    let mut greeting = String::new();
    BufReader::new(daemon.child.stdout.take().unwrap()).read_line(&mut greeting)?;
    assert!(greeting.contains("Testnet RPC 127.0.0.1:"));
    let cfg = source.join("testnet/SorachanCoin.conf");
    let client = Client::load(Network::Test, &cfg)?;
    assert_eq!(client.info()?.height, 19);
    assert_eq!(client.command("getconnectioncount", b"[]")?, 0);
    assert_eq!(client.command("getpeerinfo", b"[]")?, serde_json::json!([]));
    assert_eq!(
        client.command("getinfo", b"[]")?["p2p"]["listen"],
        peer.to_string()
    );
    assert_eq!(client.command("getinfo", b"[]")?["pooledtx"], 0);
    assert_eq!(
        client.command("getrawmempool", b"[]")?,
        serde_json::json!([])
    );
    assert_eq!(
        client.command("getmempoolinfo", b"[]")?,
        serde_json::json!({"size":0,"bytes":0})
    );
    let wrong = source.join("wrong.conf");
    fs::write(
        &wrong,
        format!("rpcuser=other\nrpcpassword=wrong\nrpcport={port}\n"),
    )?;
    assert!(Client::load(Network::Test, &wrong)?.info().is_err());
    let expected = client.command("getbestblockhash", b"[]")?;
    let replica = Command::new(exe)
        .args([
            "--testnet",
            "--connect",
            &peer.to_string(),
            "--once",
            "--datadir",
        ])
        .arg(&sink)
        .output()?;
    assert!(replica.status.success(), "{:?}", replica.stderr);
    assert!(String::from_utf8(replica.stdout)?.contains(expected.as_str().unwrap()));
    let restart = Command::new(exe)
        .args(["--testnet", "--offline", "--reindex", "--once", "--datadir"])
        .arg(&sink)
        .output()?;
    assert!(restart.status.success());
    assert!(String::from_utf8(restart.stdout)?.contains("height=19"));
    client.command("createwallet", br#"["RPC test passphrase"]"#)?;
    let address = client.new_address()?;
    let v4 = client.new_fips204_address()?;
    let v1 = client.new_qai_address()?;
    let lookup = |addr: &str| {
        client.command(
            "validateaddress",
            serde_json::to_string(&[addr]).unwrap().as_bytes(),
        )
    };
    assert_eq!(lookup(&v1)?["onetime"], true);
    assert_eq!(lookup(&v4)?["qaiversion"], 4);
    let change = lookup(&v1)?["changeaddress"].as_str().unwrap().to_owned();
    assert_eq!(lookup(&change)?["ischange"], true);
    assert_eq!(
        client.command("listaddresses", b"[]")?,
        serde_json::json!([address, v4, v1])
    );
    let v2 = client.new_schnorr_address()?;
    assert_eq!(lookup(&v2)?["aggregation"], 5000);
    assert!(client.command("getnewschnorraddress", b"[49]").is_err());
    let recipient = client.cipher_address()?;
    assert!(recipient.starts_with("ciphertest1"));
    let args = serde_json::to_vec(&serde_json::json!([
        recipient,
        "private test message",
        true
    ]))?;
    let draft = client.command("prepareciphermessage", &args)?;
    let v3 = draft.as_str().unwrap();
    assert_eq!(lookup(v3)?["qaiversion"], 3);
    assert_eq!(
        client.command("listcipheraddresses", b"[]")?[0]["address"],
        v3
    );
    assert_eq!(
        client.command("getciphermessages", b"[]")?,
        serde_json::json!([])
    );
    for method in ["fundciphermessage", "sendciphermessage"] {
        assert!(client.command(method, &serde_json::to_vec(&[v3])?).is_err());
    }
    client.command("walletlock", b"[]")?;
    assert!(client.new_schnorr_address().is_err());
    assert!(client.command("getnewcipheraddress", &args).is_err());
    assert!(client.command("getciphermessages", b"[]").is_err());
    assert!(client.new_qai_address().is_err());
    assert!(client.new_fips204_address().is_err());
    assert!(client.new_address().is_err());
    let backup = client.command("backupwallet", b"[]")?;
    let path = PathBuf::from(backup.as_str().unwrap());
    assert!(
        !fs::read(&path)?
            .windows(19)
            .any(|w| w == b"RPC test passphrase")
    );
    assert!(
        !fs::read(&path)?
            .windows(20)
            .any(|w| w == b"private test message")
    );
    let verify = rusqlite::Connection::open(&path)?;
    for (addr, length) in [(&v1, 328), (&v2, 360), (&v4, 104), (&change, 104)] {
        let sizes: (i64, i64) = verify.query_row(
            "SELECT length(pub),length(sealed) FROM keys WHERE address=?",
            [addr],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        assert_eq!(sizes, (105, length));
    }
    drop(verify);
    let mut restored = sorachan::node::Node::open(Network::Test, &path)?;
    restored.unlock(b"RPC test passphrase", 30)?;
    assert_eq!(restored.cipher_address()?, recipient);
    assert_ne!(restored.new_address()?, address);
    drop(restored);
    assert_eq!(client.command("listaddresses", b"[]")?[0], address);
    client.command("stop", b"[]")?;
    assert!(daemon.child.wait()?.success());
    Ok(())
}
