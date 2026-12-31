#[cfg(feature = "gui")]
mod core;
mod desktop;
pub(super) mod lists;
#[cfg(target_os = "linux")]
mod seed;
use super::{
    Node, Result,
    discovery::legacy as peer_files,
    sync::{self, Shared, lock},
    wallet::{DEFAULT_AGG, money, random},
};
use crate::{Network, display_hash, parse_hash, rpc::Client};
#[cfg(feature = "gui")]
pub(crate) use core::Core;
use serde_json::{Value, json};
use std::{
    fs::{self, File, OpenOptions},
    io::{BufReader, IsTerminal, Read, Write},
    net::{SocketAddr, TcpListener, TcpStream, ToSocketAddrs},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    thread,
    time::Duration,
};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

const HELP: &str = "SorachanCoin Rust 4.15.17 (experimental)
soracoind [--testnet] [--datadir DIR] [--rpcport PORT]
          [--connect HOST:PORT ... | --offline] [--listen IP:PORT | --no-listen]
          [--import FILE ...] [--import-cpp DIR] [--import-peers FILE ...] [--reindex] [--once]
          [--check-wallet FILE | --import-wallet FILE | --load-qai-history FILE]
--load-qai-history stages exact signed v4 transfers from C++ or same-wallet Rust backups.
Pipe a JSON array containing only the current Rust password for history mode.
C++ wallet migration requires --offline --once and an empty Rust wallet.
Pipe a JSON array of the old and new passphrases on stdin. See WALLET-MIGRATION.md.
Stores a new database and SorachanCoin.conf under DIR/{mainnet,testnet}.
--import-cpp reads a stopped C++ data directory and validates through its indexed tip.
--import-peers reads Mainnet peers.dat or peers_sql.dat. Add --offline --once to import only.
Mainnet discovers peers from imports, DNS seeds and getaddr unless --connect or --offline is set.
--once imports and synchronizes, then exits without opening an RPC server.
P2P listens on TCP 21587 (Testnet 31587) by default. RPC stays local.
Use --offline to avoid all outbound connections. Test with isolated data first.";

#[derive(Default)]
struct Options {
    test: bool,
    once: bool,
    gui: bool,
    reindex: bool,
    offline: bool,
    peers: Vec<String>,
    peer_files: Vec<PathBuf>,
    imports: Vec<PathBuf>,
    cpp: Option<PathBuf>,
    migration: Option<(PathBuf, bool)>,
    history: bool,
    root: Option<PathBuf>,
    listen: Option<SocketAddr>,
    no_listen: bool,
    port: Option<u16>,
}
pub(super) fn private_file(path: &Path) -> Result<File> {
    let mut options = OpenOptions::new();
    options.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    Ok(options.open(path)?)
}
fn directory(options: &Options) -> Result<PathBuf> {
    let root = match &options.root {
        Some(path) => path.clone(),
        None => PathBuf::from(
            std::env::var_os(if cfg!(windows) { "APPDATA" } else { "HOME" })
                .ok_or("specify --datadir")?,
        )
        .join(".sorachan-rust"),
    };
    let path = root.join(if options.test { "testnet" } else { "mainnet" });
    let mut create = fs::DirBuilder::new();
    create.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        create.mode(0o700);
    }
    create.create(&path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if path.metadata()?.permissions().mode() & 0o077 != 0 {
            return Err("data directory must be private (chmod 700)".into());
        }
    }
    Ok(std::path::absolute(path)?)
}
fn config(dir: &Path, net: Network, port: Option<u16>) -> Result<Client> {
    let path = dir.join("SorachanCoin.conf");
    if !path.try_exists()? {
        let mut out = private_file(&path)?;
        writeln!(
            out,
            "rpcuser=sora\nrpcpassword={}\nrpcport={}\ntestnet={}",
            display_hash(&random()?),
            port.unwrap_or(net.rpc_port()),
            u8::from(net == Network::Test)
        )?;
        out.sync_all()?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if path.metadata()?.permissions().mode() & 0o077 != 0 {
            return Err("config must be private (chmod 600)".into());
        }
    }
    let client = Client::load(net, &path)?;
    if port.is_some_and(|p| p != client.port) {
        return Err("rpcport differs from existing SorachanCoin.conf".into());
    }
    Ok(client)
}
fn string(params: &[Value], i: usize) -> Result<&str> {
    params
        .get(i)
        .and_then(Value::as_str)
        .ok_or_else(|| "expected string".into())
}
fn number(params: &[Value], i: usize) -> Result<u64> {
    params
        .get(i)
        .and_then(Value::as_u64)
        .ok_or_else(|| "expected integer".into())
}
fn dispatch(node: &mut Node, dir: &Path, method: &str, args: &mut [Value]) -> Result<Value> {
    node.expire_pool();
    let (height, hash) = node.tip();
    match method {
        "getpeerinfo" if args.is_empty() => Ok(node.network.live.peers()),
        "getconnectioncount" if args.is_empty() => Ok(json!(node.connections)),
        "getrawmempool" if args.is_empty() => Ok(json!(
            node.pool.ids().iter().map(display_hash).collect::<Vec<_>>()
        )),
        "getmempoolinfo" if args.is_empty() => {
            Ok(json!({"size":node.pool.ids().len(),"bytes":node.pool.bytes()}))
        }
        "getinfo" | "getwalletinfo" => {
            let (balance, immature) = node.balance()?;
            let message_funds = node.message_funds()?;
            let choice_funds = node.choice_funds()?;
            let pending: u32 = node
                .db
                .query_row("SELECT count(*) FROM pending", [], |r| r.get(0))?;
            let has_wallet = node.db.prepare("SELECT 1 FROM vault")?.exists([])?;
            let stake:i64=node.db.query_row("SELECT coalesce(sum(m.value),0) FROM mine m JOIN blocks b USING(height) WHERE b.kernel IS NOT NULL AND m.reward AND m.spent IS NULL AND m.height+?>?",rusqlite::params![super::MATURITY,height+1],|r|r.get(0))?;
            Ok(
                json!({"testnet":node.net==Network::Test,"balance":money(balance),"messagefunds":money(message_funds),"choicefunds":money(choice_funds),"automaticbalance":money(balance-message_funds-choice_funds),"held":money(node.held()?),"immature":money(immature),"stake":money(stake),
            "discovery":node.network.book.as_ref().map(super::discovery::Book::info),
            "p2p":node.network.live.info(),"pooledtx":node.pool.ids().len(),"blocks":height,"bestblockhash":display_hash(&hash),"connections":node.connections,"pending":pending,
            "wallet":has_wallet,"locked":node.wallet.locked(),"version":env!("CARGO_PKG_VERSION")}),
            )
        }
        "listqaimigration" if args.len() <= 1 => node.qai_migration_list(if args.is_empty() {
            0
        } else {
            number(args, 0)?.try_into()?
        }),
        "previewqaimigration" | "migrateqaitov4" | "previewqaiall" | "migrateqaiall" => {
            let execute = method.starts_with("migrate");
            if args.len() != if execute { 4 } else { 2 } {
                return Err("expected txid, vout (null for signed backup), and for execution plan ID and consent".into());
            }
            let id = parse_hash(string(args, 0)?)?;
            let index = if args[1].is_null() {
                None
            } else {
                Some(number(args, 1)?.try_into()?)
            };
            let confirm = if execute {
                Some((parse_hash(string(args, 2)?)?, string(args, 3)?))
            } else {
                None
            };
            if method.ends_with("all") {
                node.migration_at(id, index, true, confirm, super::now()?)
            } else {
                node.qai_migration(id, index, confirm)
            }
        }
        "getbalance" => Ok(money(node.balance()?.0)),
        "getblockcount" => Ok(json!(height)),
        "getbestblockhash" => Ok(json!(display_hash(&hash))),
        "getblockhash" => Ok(json!(display_hash(
            &node
                .index
                .get(usize::try_from(number(args, 0)?)?)
                .ok_or("height out of range")?
                .hash
        ))),
        "getblock" => {
            let hash = parse_hash(string(args, 0)?)?;
            let (h, raw): (u32, Vec<u8>) =
                node.db
                    .query_row("SELECT height,raw FROM blocks WHERE hash=?", [hash], |r| {
                        Ok((r.get(0)?, r.get(1)?))
                    })?;
            let block = crate::block::Block::decode(node.net, &raw)?;
            Ok(
                json!({"hash":display_hash(&hash),"height":h,"confirmations":height-h+1,"previousblockhash":display_hash(&block.header.previous),
            "time":block.header.time,"bits":format!("{:08x}",block.header.bits),"nonce":block.header.nonce,"proof":if block.is_stake(){"PoS"}else{"PoW"},
            "tx":block.transactions.iter().map(|tx|display_hash(&tx.id)).collect::<Vec<_>>()}),
            )
        }
        "createwallet" | "walletpassphrase" => {
            let password = match args.get_mut(0).map(Value::take) {
                Some(Value::String(pass)) => Zeroizing::new(pass),
                _ => return Err("expected passphrase".into()),
            };
            if method == "createwallet" {
                node.create_wallet(password.as_bytes())?;
            } else {
                node.unlock(password.as_bytes(), number(args, 1)?)?;
            }
            Ok(Value::Null)
        }
        "walletlock" => {
            node.lock();
            Ok(Value::Null)
        }
        "backupwallet" => {
            let path = dir.join(format!("backup-{}.sqlite", &display_hash(&random()?)[..16]));
            drop(private_file(&path)?);
            node.db.execute(
                "VACUUM INTO ?",
                [path.to_str().ok_or("non-UTF8 backup path")?],
            )?;
            Ok(json!(path))
        }
        "gethdwalletinfo" if args.is_empty() => node.hd_info(),
        "getnewhdaddress" if args.is_empty() => Ok(json!(node.new_hd_address()?)),
        "getnewaddress" => Ok(json!(node.new_address()?)),
        "listaddresses" => node.addresses(),
        "gettransaction" => node.transaction_info(parse_hash(string(args, 0)?)?),
        "getnewqaiaddress" | "getnewfips204address" => {
            if !args.is_empty() {
                return Err("expected no parameters".into());
            }
            let address = if method == "getnewqaiaddress" {
                node.new_qai_address()?
            } else {
                node.new_fips204_address()?
            };
            Ok(json!(address))
        }
        "getnewschnorraddress" => {
            let n = match args {
                [] => DEFAULT_AGG,
                [Value::String(name)] if name.is_empty() => DEFAULT_AGG,
                [_] => u32::try_from(number(args, 0)?)?,
                [Value::String(name), _] if name.is_empty() => u32::try_from(number(args, 1)?)?,
                _ => return Err("expected optional aggregation size (empty account only)".into()),
            };
            Ok(json!(node.new_schnorr_address(n)?))
        }
        "getnewcipheraddress" | "prepareciphermessage" => {
            if args.is_empty() && method == "getnewcipheraddress" {
                return Ok(json!(node.cipher_address()?));
            }
            let stealth =
                match args {
                    [_, _] => false,
                    [_, _, Value::Bool(b)] => *b,
                    [_, _, _] => match number(args, 2)? {
                        0 => false,
                        1 => true,
                        _ => return Err("invalid stealth flag".into()),
                    },
                    _ => return Err(
                        "expected no parameters or recipient, message and optional stealth flag"
                            .into(),
                    ),
                };
            let text = match args[1].take() {
                Value::String(text) => Zeroizing::new(text),
                _ => return Err("expected a message".into()),
            };
            Ok(json!(node.new_message_address(
                string(args, 0)?,
                &text,
                stealth
            )?))
        }
        "listcipheraddresses" if args.is_empty() => node.drafts(),
        "fundciphermessage" if args.len() == 1 => {
            let source = string(args, 0)?;
            if node.address_info(source)?["qaiversion"] != 3 {
                return Err("expected an owned v3 address".into());
            }
            Ok(json!(display_hash(&node.send(source, "0.10".parse()?)?)))
        }
        "sendciphermessage" if args.len() == 1 => Ok(json!(display_hash(
            &node.send_cipher_message(string(args, 0)?)?
        ))),
        "getciphermessages" | "getmysentmessages" => {
            let sent = method == "getmysentmessages";
            let i = usize::from(sent);
            if args.len() < i || args.len() > i + 2 {
                return Err("invalid message query".into());
            }
            let recipient = if sent { Some(string(args, 0)?) } else { None };
            let param = |i, default| -> Result<u32> {
                if args.len() > i {
                    Ok(number(args, i)?.try_into()?)
                } else {
                    Ok(default)
                }
            };
            node.cipher_messages(recipient, param(i, 168)?, param(i + 1, 0)?)
        }
        "validateaddress" => node.address_info(string(args, 0)?),
        "listunspent" => node.unspent(),
        "listtransactions" => {
            node.history(args.get(1).and_then(Value::as_u64).unwrap_or(10).min(1000) as usize)
        }
        "listpending" => {
            let mut stmt = node
                .db
                .prepare("SELECT txid,dest,amount,fee,time FROM pending ORDER BY time")?;
            let mut list = vec![];
            let mut rows = stmt.query([])?;
            while let Some(row) = rows.next()? {
                list.push(
                    json!({"txid":display_hash(&row.get(0)?),"address":row.get::<_,String>(1)?,
                "amount":money(row.get(2)?),"fee":money(row.get(3)?),"time":row.get::<_,u32>(4)?,
                "relay":node.network.delivery(&row.get(0)?)}),
                );
            }
            Ok(Value::Array(list))
        }
        "sendtoaddress" | "sendfromaddress" => {
            let from = method == "sendfromaddress";
            let i = usize::from(from);
            if args.len() != i + 2 {
                return Err("expected [source,] destination and amount".into());
            }
            let dest = string(args, i)?;
            let amount = match args.get(i + 1) {
                Some(Value::Number(n)) => n.to_string().parse()?,
                Some(Value::String(s)) => s.parse()?,
                _ => return Err("amount required".into()),
            };
            let id = if from {
                node.send_from_address(string(args, 0)?, dest, amount)?
            } else {
                node.send(dest, amount)?
            };
            Ok(json!(display_hash(&id)))
        }
        "stop" => Ok(json!("stopping")),
        _ => Err("unknown method".into()),
    }
}
fn rpc(stream: TcpStream, client: &Client, node: &Shared, dir: &Path) -> Result<bool> {
    let mut stream = crate::wire::Socket::from_stream(stream, Duration::from_secs(5));
    let mut reader = BufReader::new(&mut stream);
    let mut header = Zeroizing::new(Vec::new());
    while !header.ends_with(b"\r\n\r\n") {
        if header.len() >= 8192 {
            return Err("oversize request header".into());
        }
        let mut byte = [0];
        reader.read_exact(&mut byte)?;
        header.push(byte[0]);
    }
    let mut lines = std::str::from_utf8(&header)?.lines();
    if !matches!(lines.next(), Some("POST / HTTP/1.1" | "POST / HTTP/1.0")) {
        return Err("POST required".into());
    }
    let mut length = None;
    let mut auth = false;
    for line in lines.filter(|s| !s.is_empty()) {
        let (key, value) = line.split_once(':').ok_or("invalid header")?;
        match key.to_ascii_lowercase().as_str() {
            "content-length" if length.is_none() => length = Some(value.trim().parse::<usize>()?),
            "authorization" => {
                auth = value
                    .trim()
                    .strip_prefix("Basic ")
                    .is_some_and(|b| bool::from(b.as_bytes().ct_eq(client.auth.as_bytes())))
            }
            "transfer-encoding" | "content-length" => return Err("invalid body framing".into()),
            _ => {}
        }
    }
    if !auth {
        stream.write_all(
            b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        )?;
        return Ok(false);
    }
    let mut data = Zeroizing::new(vec![
        0;
        length
            .filter(|n| *n <= 65536)
            .ok_or("invalid length")?
    ]);
    reader.read_exact(&mut data)?;
    let mut call: Value = serde_json::from_slice(&data)?;
    if !call.is_object() {
        return Err("RPC object required".into());
    }
    let id = call["id"].take();
    let mut args = call["params"].take();
    let method = call["method"].as_str().ok_or("missing method")?;
    let outcome = dispatch(
        &mut *lock(node)?,
        dir,
        method,
        args.as_array_mut().ok_or("expected params array")?,
    );
    let stop = method == "stop" && outcome.is_ok();
    let body = match outcome {
        Ok(result) => json!({"result":result,"error":null,"id":id}),
        Err(e) => {
            let message = e.to_string();
            let code = match message.as_str() {
                "wallet locked" => -13,
                "insufficient mature funds" => -6,
                "unknown method" => -32601,
                _ => -3,
            };
            json!({"result":null,"error":{"code":code,"message":message},"id":id})
        }
    }
    .to_string();
    // Keep the 5-second request deadline. Time spent on authenticated
    // wallet operations must not consume the response write budget.
    stream.renew();
    write!(
        stream,
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    )?;
    Ok(stop)
}
fn round(node: &Shared, peers: &[String]) -> Result<()> {
    if peers.is_empty() {
        return super::discovery::round(node);
    }
    let mut ok = false;
    let mut first_error = None;
    for host in peers {
        if lock(node)?.network.stopped {
            return Err("sync stopped".into());
        }
        lock(node)?.network.stage("dns");
        let attempt = (|| -> Result<()> {
            let addr = host
                .to_socket_addrs()?
                .next()
                .ok_or("host has no address")?;
            let count = sync::download(node, addr)?;
            if count != 0 {
                eprintln!("{addr} +{count} blocks, height {}", lock(node)?.tip().0);
            }
            Ok(())
        })();
        match attempt {
            Ok(()) => ok = true,
            Err(err) => {
                let category = sync::problem(&*err);
                let mut n = lock(node)?;
                let h = n.tip().0;
                if n.network.phase == "dns" {
                    n.network.failed("dns", h);
                }
                first_error.get_or_insert(category);
                eprintln!("{host}: {err}");
            }
        }
    }
    let mut n = lock(node)?;
    n.sync_result = Some(ok);
    n.network.problem = if ok { None } else { first_error };
    if !ok {
        return Err("no peer synchronized".into());
    }
    Ok(())
}
pub fn run() -> Result<()> {
    run_with_accelerator(None)
}
pub fn run_with_accelerator(_driver: Option<crate::paiq::compute::work::Factory>) -> Result<()> {
    #[cfg(target_os = "linux")]
    if std::env::args().skip(1).any(|s| s.starts_with("--l2-")) {
        return seed::run(std::env::args().skip(1).collect(), _driver);
    }
    let mut args = std::env::args().skip(1);
    let mut opt = Options::default();
    while let Some(flag) = args.next() {
        let mut value = || args.next().ok_or("missing option value");
        match flag.as_str() {
            "-h" | "--help" => {
                println!("{HELP}");
                #[cfg(target_os = "linux")]
                println!("Public L2 seed service (Linux, isolated): soracoind --l2-seed --help");
                return Ok(());
            }
            "--testnet" => opt.test = true,
            "--gui" => opt.gui = true,
            "--once" => opt.once = true,
            "--reindex" => opt.reindex = true,
            "--offline" => opt.offline = true,
            "--check-wallet" | "--import-wallet" | "--load-qai-history"
                if opt.migration.is_none() =>
            {
                opt.history = flag == "--load-qai-history";
                opt.migration = Some((value()?.into(), flag == "--check-wallet"));
            }
            "--datadir" => opt.root = Some(value()?.into()),
            "--import-peers" => opt.peer_files.push(value()?.into()),
            "--import-cpp" if opt.cpp.is_none() => opt.cpp = Some(value()?.into()),
            "--import" => opt.imports.push(value()?.into()),
            "--connect" => opt.peers.push(value()?),
            "--no-listen" => opt.no_listen = true,
            "--listen" => opt.listen = Some(value()?.parse()?),
            "--rpcport" => opt.port = Some(value()?.parse()?),
            _ => return Err("unknown option, see --help".into()),
        }
    }
    if !opt.peer_files.is_empty()
        && (opt.test || opt.gui || opt.migration.is_some() || !opt.peers.is_empty())
    {
        return Err(
            "--import-peers requires Mainnet without --connect, --gui or wallet migration".into(),
        );
    }
    if opt.gui
        && (opt.once
            || opt.migration.is_some()
            || opt.listen.is_some()
            || opt.port.is_some()
            || opt.reindex
            || opt.cpp.is_some()
            || !opt.imports.is_empty()
            || std::io::stdin().is_terminal())
    {
        return Err("GUI requires a private pipe".into());
    }
    if opt.migration.is_some() && !(opt.offline && opt.once) {
        return Err("wallet migration requires --offline --once".into());
    }
    if opt.offline && !opt.peers.is_empty()
        || opt
            .listen
            .is_some_and(|a| (opt.offline && !a.ip().is_loopback()) || opt.once || opt.no_listen)
        || opt.peers.len() > 16
        || opt.port == Some(0)
    {
        return Err("conflicting options, more than 16 peers or invalid port".into());
    }
    let net = if opt.test {
        Network::Test
    } else {
        Network::Main
    };
    let dir = directory(&opt)?;
    if let Some((source, _)) = &opt.migration {
        let path = source.canonicalize()?;
        if !path.is_file() || path.starts_with(dir.canonicalize()?) {
            return Err("use a standalone backup outside the Rust network directory".into());
        }
        if std::io::stdin().is_terminal() {
            return Err("refusing echoed passwords, use import-wallet.py or a private pipe".into());
        }
    }
    let guard = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(dir.join("node.lock"))?;
    guard.try_lock().map_err(|_| "data directory is in use")?;
    if !opt.peer_files.is_empty() {
        let result = peer_files::import(&dir, &opt.peer_files)?;
        eprintln!("Mainnet peers {result}");
    }
    let path = dir.join("node.sqlite");
    if !path.try_exists()? {
        drop(private_file(&path)?);
    }
    let mut node = Node::open(net, &path)?;
    if opt.reindex {
        node.reindex()?;
        eprintln!("Chain revalidated to height {}", node.tip().0);
    }
    if let Some(path) = &opt.cpp {
        let (count, height, hash) = node.import_cpp(path)?;
        eprintln!(
            "C++ validated +{count} blocks through height={height} hash={}",
            display_hash(&hash)
        );
    }
    for path in &opt.imports {
        let count = node.import_file(path)?;
        eprintln!("{} +{count} validated blocks", path.display());
    }
    if let Some((source, preview)) = opt.migration {
        let mut input = Zeroizing::new(Vec::with_capacity(32769));
        std::io::stdin().take(32769).read_to_end(&mut input)?;
        if input.len() > 32768 {
            return Err("wallet input too long".into());
        }
        if opt.history {
            let [password]: [String; 1] = serde_json::from_slice(&input)
                .map_err(|_| "expected current Rust passphrase on stdin")?;
            let password = Zeroizing::new(password);
            node.unlock(password.as_bytes(), 60)?;
            let result = node.load_qai_history(&source)?;
            node.lock();
            println!("{result}");
            return Ok(());
        }
        let [old, new]: [String; 2] =
            serde_json::from_slice(&input).map_err(|_| "expected two passphrases on stdin")?;
        let (old, new) = (Zeroizing::new(old), Zeroizing::new(new));
        let result = node.import_legacy(&source, old.as_bytes(), new.as_bytes(), preview)?;
        println!("{result}");
        return Ok(());
    }
    let node = Arc::new(Mutex::new(node));
    if !opt.offline && opt.peers.is_empty() {
        if net == Network::Main {
            lock(&node)?.network.book = Some(super::discovery::Book::open(&dir)?);
        } else {
            opt.peers = super::discovery::SEEDS
                .into_iter()
                .chain(["202.229.98.202"])
                .flat_map(|name| [net.p2p_port(), 16350].map(|port| format!("{name}:{port}")))
                .collect();
        }
    }
    if opt.once {
        if !opt.offline {
            round(&node, &opt.peers)?;
        }
        let (h, id) = lock(&node)?.tip();
        println!("{} height={h} hash={}", net.name(), display_hash(&id));
        return Ok(());
    }
    let listening = sync::live::Binding::options(opt.listen, opt.no_listen || opt.offline);
    if opt.gui {
        let _network = sync::live::Service::start(&node, opt.peers, listening, opt.offline)?;
        return desktop::serve(&node, &dir, opt.offline);
    }
    let client = config(&dir, net, opt.port)?;
    let listener = TcpListener::bind(("127.0.0.1", client.port))?;
    listener.set_nonblocking(true)?;
    let _network = sync::live::Service::start(&node, opt.peers, listening, opt.offline)?;
    println!(
        "{} RPC 127.0.0.1:{}  {}",
        net.name(),
        client.port,
        dir.join("SorachanCoin.conf").display()
    );
    loop {
        lock(&node)?.wallet.expire();
        match listener.accept() {
            Ok((s, _)) => {
                if rpc(s, &client, &node, &dir).unwrap_or(false) {
                    break;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(30))
            }
            Err(e) => return Err(e.into()),
        }
    }
    lock(&node)?.lock();
    Ok(())
}
