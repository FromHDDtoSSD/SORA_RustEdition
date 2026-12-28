#![cfg(all(feature = "daemon", feature = "gui"))]
//! Exercise the real private child transport without a display, shell,
//! inherited RPC configuration, public peers or real keys.
use serde_json::json;
use sorachan::{Network, rpc::Client};
use std::{
    fs,
    io::{BufRead, BufReader},
    net::TcpListener,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};
const EXE: &str = env!("CARGO_BIN_EXE_soracoind");
const PASS: &str = r#"["public test only"]"#;
type Result = std::result::Result<(), Box<dyn std::error::Error>>;
struct Temp(PathBuf);
impl Temp {
    fn new() -> Self {
        let mut id = [0; 12];
        getrandom::fill(&mut id).unwrap();
        let path = std::env::temp_dir().join(format!("desktop-{id:x?}"));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
    fn client(&self) -> Client {
        Client::desktop(Path::new(EXE), Network::Test, &self.0, None, Arc::default()).unwrap()
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
#[test]
fn desktop_vault_snapshot_restore_and_eof() -> Result {
    let src = Temp::new();
    let c = src.client();
    assert!(!src.0.join("testnet/SorachanCoin.conf").exists());
    assert_eq!(c.local("desktopinfo", "[]")?["wallet"], false);
    assert!(Client::desktop(Path::new(EXE), Network::Test, &src.0, None, Arc::default()).is_err());
    c.local("createwallet", PASS)?;
    assert!(c.new_fips204_address().is_err());
    assert!(
        c.local("walletpassphrase", r#"["wrong test password"]"#)
            .is_err()
    );
    c.local("walletpassphrase", PASS)?;
    let addr = c.new_fips204_address()?;
    c.local("walletlock", "[]")?;
    let archive = Path::new("tests/data/sqm1.dat").canonicalize()?;
    assert_eq!(c.local("desktopimport", &json!([archive]).to_string())?, 21);
    assert_eq!(c.local("desktopinfo", "[]")?["isolated"], true);
    let snapshot = src.0.join("検証用 backup.sqlite");
    let args = json!([snapshot]).to_string();
    c.local("desktopbackup", &args)?;
    let saved = fs::read(&snapshot)?;
    assert!(c.local("desktopbackup", &args).is_err());
    assert_eq!(saved, fs::read(&snapshot)?);
    drop(c);
    assert_eq!(src.client().local("desktopinfo", "[]")?["locked"], true);
    let dst = Temp::new();
    drop(dst.client());
    fs::copy(&snapshot, dst.0.join("testnet/node.sqlite"))?;
    let c = dst.client();
    assert!(
        c.local("desktopverify", r#"["wrong test password"]"#)
            .is_err()
    );
    assert_eq!(c.local("desktopverify", PASS)?, 21);
    assert_eq!(c.local("desktopaddresses", "[0]")?, json!([addr]));
    assert_eq!(c.local("desktopinfo", "[]")?["locked"], true);
    assert!(c.local("desktoppay", "[]").is_err());
    assert!(c.local("sendtoaddress", "[]").is_err());
    Ok(())
}
#[test]
fn desktop_legacy_and_review() -> Result {
    let dir = Temp::new();
    let c = dir.client();
    let file = Path::new("tests/data/legacy-test.sqlite").canonicalize()?;
    let old = fs::read(&file)?;
    c.local(
        "desktoplegacy",
        &json!([file, "public test only", "public test only"]).to_string(),
    )?;
    assert_eq!(old, fs::read(&file)?);
    c.local("desktopimport", r#"["tests/data/qai-migration.dat"]"#)?;
    c.local("walletpassphrase", PASS)?;
    let v4 = c.new_fips204_address()?;
    c.local("walletlock", "[]")?;
    let args = json!([v4, "0.25"]).to_string();
    let review = c.local("desktopquote", &args)?;
    assert_eq!(c.local("desktopinfo", "[]")?["locked"], true);
    assert!(
        c.local(
            "desktoppay",
            &json!([v4, "0.25", review["plan"]]).to_string()
        )
        .is_err()
    );
    c.local("walletpassphrase", PASS)?;
    assert!(
        c.local(
            "desktoppay",
            &json!([v4, "0.26", review["plan"]]).to_string()
        )
        .is_err()
    );
    assert_eq!(c.local("listpending", "[]")?, json!([]));
    let id = c.local(
        "desktoppay",
        &json!([v4, "0.25", review["plan"]]).to_string(),
    )?;
    assert_eq!(c.local("listpending", "[]")?[0]["txid"], id);
    assert_eq!(c.local("desktopverify", PASS)?, 20);
    assert_eq!(c.local("desktopinfo", "[]")?["pending"], 1);
    Ok(())
}
struct Peer(Child);
impl Drop for Peer {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
#[test]
fn desktop_sync_loopback() -> Result {
    let data = Temp::new();
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let port = TcpListener::bind("127.0.0.1:0")?.local_addr()?.port();
    let peer = listener.local_addr()?.to_string();
    drop(listener);
    let mut server = Peer(
        Command::new(EXE)
            .args([
                "--testnet",
                "--offline",
                "--listen",
                &peer,
                "--rpcport",
                &port.to_string(),
                "--import",
                "tests/data/testnet.dat",
                "--datadir",
            ])
            .arg(&data.0)
            .stdout(Stdio::piped())
            .spawn()?,
    );
    let mut line = String::new();
    BufReader::new(server.0.stdout.take().unwrap()).read_line(&mut line)?;
    assert!(line.contains("Testnet RPC"));
    let dir = Temp::new();
    let progress = Arc::new(AtomicU64::new(0));
    let c = Client::desktop(
        Path::new(EXE),
        Network::Test,
        &dir.0,
        Some(&peer),
        progress.clone(),
    )?;
    for _ in 0..100 {
        let v = c.local("desktopinfo", "[]")?;
        if v["blocks"] == 19 && v["lastsync"] == true {
            assert_eq!(v["peerheight"], 19);
            assert_eq!(v["offline"], false);
            assert!(
                c.local("desktopimport", r#"["tests/data/sqm1.dat"]"#)
                    .is_err()
            );
            drop(c);
            assert_eq!(dir.client().local("desktopinfo", "[]")?["blocks"], 19);
            assert_eq!(progress.load(Ordering::Relaxed), 0);
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    Err("no synchronization".into())
}
#[test]
fn offline_mainnet_cannot_sign_or_relay() -> Result {
    let dir = Temp::new();
    let c = Client::desktop(Path::new(EXE), Network::Main, &dir.0, None, Arc::default())?;
    c.local("createwallet", PASS)?;
    c.local("walletpassphrase", PASS)?;
    let address = c.new_fips204_address()?;
    let info = c.local("desktopinfo", "[]")?;
    assert_eq!(info["ready"], false);
    assert!(info["discovery"].is_null());
    assert_eq!(info["v4funds"], 0.0);
    for method in [
        "desktopquote",
        "desktoppay",
        "fundciphermessage",
        "sendciphermessage",
    ] {
        assert_eq!(
            c.local(method, &json!([address, "0.1", "v4"]).to_string())
                .unwrap_err(),
            "Mainnet not ready"
        );
    }
    assert_eq!(c.local("listpending", "[]")?, json!([]));
    Ok(())
}

#[test]
fn mainnet_explicit_peer_is_exclusive() -> Result {
    let dir = Temp::new();
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let peer = listener.local_addr()?.to_string();
    let c = Client::desktop(
        Path::new(EXE),
        Network::Main,
        &dir.0,
        Some(&peer),
        Arc::default(),
    )?;
    let info = c.local("desktopinfo", "[]")?;
    assert_eq!(info["offline"], false);
    assert!(info["discovery"].is_null());
    assert_eq!(info["ready"], false);
    Ok(())
}

#[test]
fn desktop_cpp_peer_files_are_mainnet_offline_only() -> Result {
    let dir = Temp::new();
    let request = json!([fs::canonicalize("tests/data/cpp-peers_sql.dat")?]).to_string();
    {
        let c = dir.client();
        assert!(c.local("desktopimportpeers", &request).is_err());
    }
    {
        let c = Client::desktop(Path::new(EXE), Network::Main, &dir.0, None, Arc::default())?;
        let result = c.local("desktopimportpeers", &request)?;
        assert_eq!(result["accepted"], 2);
        let state = c.local("desktopinfo", "[]")?;
        assert_eq!(state["cpppeers"], 2);
        assert_eq!(state["ready"], false);
        assert_eq!(state["connections"], 0);
        assert_eq!(state["wallet"], false);
        assert!(state["discovery"].is_null());
    }
    {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let peer = listener.local_addr()?.to_string();
        let c = Client::desktop(
            Path::new(EXE),
            Network::Main,
            &dir.0,
            Some(&peer),
            Arc::default(),
        )?;
        assert!(c.local("desktopinfo", "[]")?["discovery"].is_null());
        assert!(c.local("desktopimportpeers", &request).is_err());
        assert!(c.local("desktopclearpeers", "[]").is_err());
    }
    let c = Client::desktop(Path::new(EXE), Network::Main, &dir.0, None, Arc::default())?;
    assert_eq!(c.local("desktopinfo", "[]")?["cpppeers"], 2);
    c.local("desktopclearpeers", "[]")?;
    assert_eq!(c.local("desktopinfo", "[]")?["cpppeers"], 0);
    Ok(())
}

#[test]
fn desktop_cpp_offline_persists_without_source() -> Result {
    let dir = Temp::new();
    let connect = || Client::desktop(Path::new(EXE), Network::Main, &dir.0, None, Arc::default());
    let c = connect()?;
    assert!(c.local("desktopcpp", r#"["blk0001.dat"]"#).is_err());
    let source = Temp::new();
    for part in ["blkmainchain.dat", "blk0001.dat"] {
        fs::copy(
            Path::new("tests/data/cpp-chain").join(part),
            source.0.join(part),
        )?;
    }
    let path = source.0.join("blk0001.dat");
    let info = c.local("desktopcpp", &json!([path]).to_string())?;
    assert_eq!(info["added"], 501);
    assert_eq!(info["height"], 501);
    drop(c);
    drop(source);
    let c = connect()?;
    let status = c.local("desktopinfo", "[]")?;
    assert_eq!(status["blocks"], 501);
    assert_eq!(status["bestblockhash"], info["hash"]);
    assert_eq!(status["wallet"], false);
    assert_eq!(status["offline"], true);
    assert_eq!(status["ready"], false);
    Ok(())
}
fn core_client(
    d: &Temp,
    net: Network,
    peer: Option<&str>,
    restore: bool,
) -> std::result::Result<Client, &'static str> {
    Client::core(net, &d.0, peer, Arc::default(), restore, true)
}
#[test]
fn core_separate_wallet_backup_and_restore() -> Result {
    let d = Temp::new();
    let c = core_client(&d, Network::Test, None, false)?;
    assert!(core_client(&d, Network::Test, None, false).is_err());
    let file = Path::new("tests/data/testnet.dat").canonicalize()?;
    assert_eq!(c.local("desktopimport", &json!([file]).to_string())?, 19);
    c.local("createwallet", PASS)?;
    c.local("walletpassphrase", PASS)?;
    let address = c.new_fips204_address()?;
    c.local("walletlock", "[]")?;
    let backup = d.0.join("wallet-backup.sqlite");
    c.local("desktopbackup", &json!([backup]).to_string())?;
    drop(c);
    let w = rusqlite::Connection::open(d.0.join("walletsql.dat"))?;
    assert!(w.prepare("SELECT 1 FROM vault")?.exists([])?);
    assert!(w.prepare("SELECT * FROM blocks").is_err());
    let b = rusqlite::Connection::open(d.0.join("chain.sqlite"))?;
    assert!(b.prepare("SELECT * FROM keys").is_err());
    assert_eq!(
        b.query_row("SELECT max(height) FROM blocks", [], |r| r.get::<_, u32>(0))?,
        19
    );
    drop((w, b));
    assert!(core_client(&d, Network::Main, None, false).is_err());
    let c = core_client(&d, Network::Test, None, false)?;
    assert_eq!(c.local("desktopaddresses", "[0]")?, json!([address]));
    drop(c);
    let t = Temp::new();
    fs::copy(backup, t.0.join("chain.sqlite"))?;
    let c = core_client(&t, Network::Test, None, true)?;
    assert_eq!(c.local("desktopverify", PASS)?, 19);
    assert_eq!(c.local("desktopaddresses", "[0]")?, json!([address]));
    drop(c);
    let other = Temp::new();
    drop(core_client(&other, Network::Test, None, false)?);
    fs::copy(other.0.join("walletsql.dat"), t.0.join("walletsql.dat"))?;
    assert!(core_client(&t, Network::Test, None, false).is_err());
    Ok(())
}
#[test]
fn core_cpp_wallet_read_only() -> Result {
    let d = Temp::new();
    let source = Temp::new();
    let file = source.0.join("walletsql.dat");
    fs::copy("tests/data/legacy-test.sqlite", &file)?;
    let old = fs::read(&file)?;
    assert!(core_client(&source, Network::Test, None, false).is_err());
    assert!(!source.0.join("chain.sqlite").exists());
    let c = core_client(&d, Network::Test, None, false)?;
    c.local(
        "desktoplegacy",
        &json!([file, "public test only", "public test only"]).to_string(),
    )?;
    assert_eq!(old, fs::read(&file)?);
    assert_eq!(c.local("desktopinfo", "[]")?["wallet"], true);
    c.local("walletpassphrase", PASS)?;
    let addr = c.new_fips204_address()?;
    drop(c);
    let c = core_client(&d, Network::Test, None, false)?;
    assert_eq!(c.local("desktopaddresses", "[0]")?[0], addr);
    Ok(())
}
#[test]
fn core_mainnet_progress_and_handshake_cancel() -> Result {
    let d = Temp::new();
    let c = core_client(&d, Network::Main, None, false)?;
    let path = Path::new("tests/data/cpp-chain/blk0001.dat").canonicalize()?;
    assert_eq!(
        c.local("desktopcpp", &json!([path]).to_string())?["height"],
        501
    );
    drop(c);
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?.to_string();
    let c = core_client(&d, Network::Main, Some(&addr), false)?;
    let (_socket, _) = listener.accept()?;
    for _ in 0..100 {
        if c.local("desktopinfo", "[]")?["sync"]["phase"] == "handshake" {
            break;
        }
        std::thread::sleep(Duration::from_millis(10))
    }
    let v = c.local("desktopinfo", "[]")?;
    #[cfg(feature = "storage")]
    assert_eq!(
        v["blockindex"],
        if cfg!(sora_bdb) {
            "Berkeley DB"
        } else {
            "LevelDB"
        }
    );
    assert_eq!(v["sync"]["phase"], "handshake");
    assert_eq!(v["sync"]["peer"], addr);
    assert_eq!(v["ready"], false);
    let start = std::time::Instant::now();
    drop(c);
    assert!(start.elapsed() < Duration::from_secs(3));
    drop(listener);
    let c = core_client(&d, Network::Main, Some(&addr), false)?;
    for _ in 0..200 {
        if c.local("desktopinfo", "[]")?["sync"]["phase"] == "retry" {
            break;
        }
        std::thread::sleep(Duration::from_millis(20))
    }
    let v = c.local("desktopinfo", "[]")?;
    assert_eq!(v["sync"]["failure"]["phase"], "tcp");
    assert_eq!(v["sync"]["failure"]["problem"], "refused");
    assert_eq!(v["sync"]["failure"]["peer"], addr);
    assert_eq!(v["blocks"], 501);
    #[cfg(feature = "storage")]
    {
        drop(c);
        let cache = d.0.join(if cfg!(sora_bdb) {
            "blkindex.dat"
        } else {
            "blockindex.leveldb"
        });
        fs::rename(&cache, d.0.join("saved-index"))?;
        fs::write(&cache, b"unrelated file")?;
        let c = core_client(&d, Network::Main, None, false)?;
        let fallback = c.local("desktopinfo", "[]")?;
        assert_eq!(fallback["blockindex"], "SQLite");
        assert_eq!(fallback["bestblockhash"], v["bestblockhash"]);
        assert_eq!(fs::read(&cache)?, b"unrelated file");
        drop(c);
        fs::rename(cache, d.0.join("unrelated"))?;
        let c = core_client(&d, Network::Main, None, false)?;
        assert_eq!(c.local("desktopinfo", "[]")?["blockindex"], v["blockindex"]);
    }
    Ok(())
}

#[test]
fn core_books_upgrade_restart_backup() -> Result {
    let dir = Temp::new();
    let c = core_client(&dir, Network::Test, None, false)?;
    c.local("createwallet", PASS)?;
    drop(c);
    // A 0.15 profile has no address book.
    rusqlite::Connection::open(dir.0.join("walletsql.dat"))?
        .execute("DROP TABLE address_book", [])?;
    let c = core_client(&dir, Network::Test, None, false)?;
    c.local("walletpassphrase", PASS)?;
    let classic = c.new_address()?;
    let a = c.new_fips204_address()?;
    let b = c.new_fips204_address()?;
    c.local("walletlock", "[]")?;
    let list = c.local("desktoplist", r#"["receive",0]"#)?;
    assert_eq!(list["rows"][0]["address"], b);
    assert_eq!(list["rows"][1]["address"], a);
    assert_eq!(list["rows"][2]["address"], classic);
    assert_eq!(list["rows"][2]["kind"], "ECDSA");
    assert_eq!(list["rows"][0]["kind"], "ML-DSA-44");
    let dest = sorachan::payment::Address::Key([6; 20]);
    let target = dest.encode(Network::Test);
    for (value, label) in [
        (dest.encode(Network::Main), "bad"),
        (target.clone(), "bad\nlabel"),
    ] {
        assert!(
            c.local("desktoplabel", &json!(["send", value, label]).to_string())
                .is_err()
        );
    }
    c.local(
        "desktoplabel",
        &json!(["send", target, "検証用"]).to_string(),
    )?;
    c.local(
        "desktoplabel",
        &json!(["receive", classic, "自分"]).to_string(),
    )?;
    let copy = dir.0.join("manual.sqlite");
    c.local("desktopbackup", &json!([copy]).to_string())?;
    drop(c);
    let d2 = Temp::new();
    fs::copy(copy, d2.0.join("chain.sqlite"))?;
    let c = core_client(&d2, Network::Test, None, true)?;
    assert_eq!(c.local("desktopverify", PASS)?, 0);
    let page = |name: &str| c.local("desktoplist", &json!([name, 0]).to_string());
    assert_eq!(page("receive")?["rows"][2]["label"], "自分");
    assert_eq!(page("send")?["rows"][0]["label"], "検証用");
    c.local("desktoplabel", &json!(["hide", target, ""]).to_string())?;
    assert_eq!(page("send")?["rows"], json!([]));
    assert_eq!(page("history")?["rows"], json!([]));
    assert_eq!(page("stake")?["rows"], json!([]));
    assert!(page("other").is_err());
    Ok(())
}

#[test]
fn core_staking_session_is_private_and_temporary() -> Result {
    let d = Temp::new();
    let request = r#"["public test only","3600"]"#;
    let c = core_client(&d, Network::Main, None, false)?;
    c.local("createwallet", PASS)?;
    assert!(c.local("desktopstake", request).is_err());
    drop(c);
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let host = listener.local_addr()?.to_string();
    let c = core_client(&d, Network::Main, Some(&host), false)?;
    c.local("walletpassphrase", PASS)?;
    c.local("desktopstake", request)?;
    let v = c.local("desktopinfo", "[]")?;
    assert_eq!(v["locked"], true);
    assert_eq!(v["mint"]["active"], true);
    assert_eq!(v["mint"]["state"], "sync");
    assert_eq!(v["mint"]["required"], 3);
    assert_eq!(v["mint"]["depth"], 150);
    assert!(c.new_address().is_err());
    assert_eq!(
        c.local("walletpassphrase", PASS).unwrap_err(),
        "Staking only"
    );
    c.local("walletlock", "[]")?;
    assert_eq!(c.local("desktopinfo", "[]")?["mint"]["active"], false);
    c.local("desktopstake", request)?;
    drop(c);
    let c = core_client(&d, Network::Main, None, false)?;
    let v = c.local("desktopinfo", "[]")?;
    assert_eq!(v["mint"]["active"], false);
    assert_eq!(v["locked"], true);
    Ok(())
}

#[test]
fn core_upgrades_stake_journal_and_backs_up_extra_inputs() -> Result {
    let dir = Temp::new();
    let c = core_client(&dir, Network::Test, None, false)?;
    c.local("createwallet", PASS)?;
    drop(c);
    let wallet = || rusqlite::Connection::open(dir.0.join("walletsql.dat"));
    // Simulate a 0.17 wallet with one older (single-input) candidate.
    wallet()?.execute_batch(
        "DROP TABLE mint_extra;
        INSERT INTO minted VALUES(zeroblob(32),randomblob(32),1,randomblob(32),0,1,100,x'00');",
    )?;
    let c = core_client(&dir, Network::Test, None, false)?;
    assert_eq!(c.local("desktopinfo", "[]")?["mint"]["last"]["inputs"], 1);
    drop(c);
    wallet()?.execute_batch(
        "INSERT INTO mint_extra VALUES(zeroblob(32),randomblob(32),1,1);
        INSERT INTO mint_extra VALUES(zeroblob(32),randomblob(32),2,1);",
    )?;
    let c = core_client(&dir, Network::Test, None, false)?;
    let copy = dir.0.join("manual.sqlite");
    c.local("desktopbackup", &json!([copy]).to_string())?;
    drop(c);
    let restored = Temp::new();
    fs::copy(copy, restored.0.join("chain.sqlite"))?;
    let c = core_client(&restored, Network::Test, None, true)?;
    let info = c.local("desktopinfo", "[]")?;
    assert_eq!(info["mint"]["last"]["inputs"], 3);
    assert_eq!(info["mint"]["active"], false);
    assert_eq!(info["locked"], true);
    Ok(())
}

#[test]
fn core_p2p_preference_is_per_profile_and_offline_never_listens() -> Result {
    let d = Temp::new();
    let core = core_client(&d, Network::Test, None, false)?;
    core.local("desktoplisten", r#"["off"]"#)?;
    let info = core.local("desktopinfo", "[]")?;
    assert_eq!(info["p2p"]["disabled"], true);
    assert!(info["p2p"]["listen"].is_null());
    drop(core);
    let core = core_client(&d, Network::Test, None, false)?;
    assert_eq!(core.local("desktopinfo", "[]")?["p2p"]["disabled"], true);
    core.local("desktoplisten", r#"["on"]"#)?;
    assert!(core.local("desktopinfo", "[]")?["p2p"]["listen"].is_null());
    drop(core);
    let core = core_client(&d, Network::Test, None, false)?;
    assert_eq!(core.local("desktopinfo", "[]")?["p2p"]["disabled"], false);
    Ok(())
}
