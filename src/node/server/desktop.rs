//! Private GUI transport. No socket, configuration file or HTTP methods
//! for offline restore, file selection, and payment review.
use super::*;
use std::io::BufRead;

fn progress(height: u32) -> Result<()> {
    writeln!(
        std::io::stdout().lock(),
        "{}",
        json!({"height_progress":height})
    )?;
    Ok(())
}
fn secret(args: &mut [Value], i: usize) -> Result<Zeroizing<String>> {
    match args.get_mut(i).map(Value::take) {
        Some(Value::String(s)) => Ok(Zeroizing::new(s)),
        _ => Err("missing passphrase".into()),
    }
}
pub(super) fn operation(
    n: &mut Node,
    dir: &Path,
    offline: bool,
    method: &str,
    a: &mut [Value],
) -> Result<Value> {
    if n.net == Network::Main
        && matches!(
            method,
            "desktopquote" | "desktoppay" | "fundciphermessage" | "sendciphermessage"
        )
        && (offline || !n.ready())
    {
        return Err("mainnet not ready".into());
    }
    match method {
        // One bounded read of the active branch under the same node lock as
        // next_bits. Not part of public RPC or any network message.
        "desktoppow" if a.is_empty() => {
            let (height, hash) = n.tip();
            let mut stmt = n.db.prepare(
                "SELECT time,bits FROM blocks WHERE height>? AND kernel IS NULL
                 ORDER BY height DESC LIMIT 73",
            )?;
            let history = stmt
                .query_map([height.saturating_sub(2048)], |row| {
                    Ok([row.get::<_, u32>(0)?, row.get::<_, u32>(1)?])
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok(json!({"height":height,"hash":display_hash(&hash),
                "ready":!offline && n.ready(),
                "next":n.branch.next_bits(crate::chain::Proof::Work),
                "history":history}))
        }
        "desktopinfo" => {
            let mut v = dispatch(n, dir, "getwalletinfo", &mut [])?;
            v["offline"] = json!(offline);
            v["peerlist"] = n.network.live.peers();
            v["sync"] = n.network.diagnostics(n.tip().0, n.ready(), offline);
            if offline && n.net == Network::Main {
                v["cpppeers"] = json!(peer_files::saved(dir).ok().map(|list| list.len()));
            }
            #[cfg(all(feature = "gui", feature = "storage"))]
            {
                v["blockindex"] = json!(if n.block_index.is_some() {
                    super::super::block_index::ENGINE
                } else {
                    "SQLite"
                });
            }
            v["peerheight"] = json!(n.peer_height);
            v["syncerror"] = json!(n.network.problem);
            v["verifiedpeer"] = json!(n.network.peer());
            v["tiptime"] = json!(n.index.last().map(|b| b.time));
            v["ready"] = json!(!offline && n.ready());
            v["v4funds"] = money(n.v4_funds()?);
            lists::balances(n, &mut v)?;
            v["mint"] = n.mint_info()?;
            v["lastsync"] = json!(n.sync_result);
            v["isolated"] = json!(n.batch_active() && n.net == Network::Test);
            Ok(v)
        }
        #[cfg(feature = "gui")]
        "desktoplisten" if a.len() == 1 => {
            let enabled = match string(a, 0)? {
                "on" => true,
                "off" => false,
                _ => return Err("invalid listening preference".into()),
            };
            let file = dir.join("p2p-no-listen");
            if !enabled && !file.try_exists()? {
                private_file(&file)?.sync_all()?;
            } else if enabled && file.try_exists()? {
                let meta = fs::symlink_metadata(&file)?;
                if !meta.is_file() || meta.len() != 0 {
                    return Err("invalid listening preference".into());
                }
                fs::remove_file(file)?;
            }
            n.network.live.disabled = !enabled;
            Ok(Value::Null)
        }
        "desktopstake" if a.len() == 2 && !offline => {
            let pass = secret(a, 0)?;
            let seconds = string(a, 1)?.parse()?;
            if n.net == Network::Test && n.batch_active() {
                return Err("isolated test chain".into());
            }
            n.start_minting(pass.as_bytes(), seconds)?;
            Ok(Value::Null)
        }
        "desktoplist" if a.len() == 2 => lists::page(n, string(a, 0)?, number(a, 1)?),
        "desktoplabel" if a.len() == 3 => {
            lists::label(n, string(a, 0)?, string(a, 1)?, string(a, 2)?)
        }
        "desktopaddresses" => {
            let offset = i64::try_from(number(a, 0)?)?;
            let mut q=n.db.prepare("SELECT q.address FROM qai_keys q JOIN keys k USING(address)
              WHERE q.version=4 AND NOT EXISTS (SELECT 1 FROM qai_keys x WHERE x.change_address=q.address)
              ORDER BY k.rowid DESC LIMIT 7 OFFSET ?")?;
            let list = q
                .query_map([offset], |r| r.get::<_, String>(0))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok(json!(list))
        }
        "desktopbackup" => {
            if !n.db.prepare("SELECT 1 FROM vault")?.exists([])? {
                return Err("no wallet".into());
            }
            let name = string(a, 0)?;
            let path = Path::new(name);
            if !path.is_absolute() {
                return Err("absolute path required".into());
            }
            // Reserve with O_EXCL. Never overwrite a wallet or previous backup.
            let file = private_file(path)?;
            n.snapshot(name)?;
            file.sync_all()?;
            Ok(json!(file.metadata()?.len()))
        }
        "desktopimportpeers" if offline && n.net == Network::Main && a.len() == 1 => {
            let source = PathBuf::from(string(a, 0)?);
            if !source.is_absolute() {
                return Err("absolute path required".into());
            }
            peer_files::import(dir, &[source])
        }
        "desktopclearpeers" if offline && n.net == Network::Main && a.is_empty() => {
            peer_files::clear(dir)?;
            Ok(Value::Null)
        }
        "desktopcpp" if offline && a.len() == 1 => {
            let path = Path::new(string(a, 0)?);
            if !path.is_absolute() {
                return Err("absolute path required".into());
            }
            n.progress = Some(progress);
            let result = n.import_cpp(path);
            n.progress = None;
            let (added, height, hash) = result?;
            Ok(json!({"added":added,"height":height,"hash":display_hash(&hash)}))
        }
        "desktopimport" if offline => {
            let file = Path::new(string(a, 0)?);
            if !file.is_file() {
                return Err("expected block archive".into());
            }
            n.progress = Some(progress);
            let result = n.import_file(file);
            n.progress = None;
            Ok(json!(result?))
        }
        "desktopverify" if offline => {
            let pass = secret(a, 0)?;
            if n.db
                .prepare("SELECT 1 FROM pragma_database_list WHERE name='wallet'")?
                .exists([])?
                && (n.db.query_row("PRAGMA wallet.quick_check(1)", [], |r| {
                    r.get::<_, String>(0)
                })? != "ok"
                    || n.db
                        .prepare("PRAGMA wallet.foreign_key_check")?
                        .exists([])?
                    || n.db
                        .prepare("SELECT 1 FROM wallet.sqlite_schema WHERE type='trigger'")?
                        .exists([])?)
            {
                return Err("invalid wallet backup".into());
            }
            if n.db
                .query_row("PRAGMA quick_check(1)", [], |r| r.get::<_, String>(0))?
                != "ok"
                || n.db
                    .prepare("SELECT 1 FROM sqlite_schema WHERE type='trigger'")?
                    .exists([])?
                || n.db.prepare("PRAGMA foreign_key_check")?.exists([])?
            {
                return Err("invalid backup".into());
            }
            n.unlock(pass.as_bytes(), 120)?;
            let check = n.verify_v4_keys().and_then(|_| n.verify_paiq_wallet());
            n.lock();
            check?;
            n.progress = Some(progress);
            let checked = n.reindex();
            n.progress = None;
            checked?;
            Ok(json!(n.tip().0))
        }
        "desktoplegacy" if offline => {
            let old = secret(a, 1)?;
            let new = secret(a, 2)?;
            let file = Path::new(string(a, 0)?).canonicalize()?;
            if !file.is_file() || file.starts_with(dir.canonicalize()?) {
                return Err("invalid backup path".into());
            }
            n.import_legacy(&file, old.as_bytes(), new.as_bytes(), false)
        }
        "desktopquote" | "desktoppay" => {
            let confirm = if method == "desktopquote" {
                ""
            } else {
                string(a, 2)?
            };
            if method == "desktoppay" {
                parse_hash(confirm)?;
            }
            let extra = if method == "desktopquote" { 2 } else { 3 };
            let v4_only = match a.get(extra).and_then(Value::as_str) {
                Some("v4") if a.len() == extra + 1 => true,
                Some("auto") if a.len() == extra + 1 => false,
                None if a.len() == extra && n.net == Network::Test => false,
                _ => return Err("missing input mode".into()),
            };
            let (id, quote) = n.payment_at(
                None,
                string(a, 0)?,
                string(a, 1)?.parse()?,
                crate::node::now()?,
                Some(confirm),
                v4_only,
            )?;
            if let Some(id) = id {
                Ok(json!(display_hash(&id)))
            } else {
                Ok(quote)
            }
        }
        "walletpassphrase" => {
            let pass = secret(a, 0)?;
            if n.wallet.minter.active() {
                return Err("staking only".into());
            }
            n.unlock(pass.as_bytes(), 120)?;
            Ok(Value::Null)
        }
        "createwallet" => {
            let pass = secret(a, 0)?;
            n.create_wallet(pass.as_bytes())?;
            n.lock();
            Ok(Value::Null)
        }
        "getblockhash"
        | "getinfo"
        | "getwalletinfo"
        | "walletlock"
        | "validateaddress"
        | "listtransactions"
        | "listpending"
        | "getnewaddress"
        | "getnewqaiaddress"
        | "getnewfips204address"
        | "getnewschnorraddress"
        | "getnewcipheraddress"
        | "prepareciphermessage"
        | "sendciphermessage"
        | "fundciphermessage"
        | "getciphermessages"
        | "getmysentmessages"
        | "listcipheraddresses" => dispatch(n, dir, method, a),
        _ => Err("not a desktop operation".into()),
    }
}

pub(super) fn code(method: &str, e: &str) -> &'static str {
    match e {
        "staking only" => "staking",
        "wallet locked" => "locked",
        "insufficient mature funds" => "funds",
        "insufficient ML-DSA funds" => "v4funds",
        "mainnet not ready" => "notready",
        "payment changed" => "quote",
        "no usable Mainnet peers" => "nopeers",
        "invalid wallet" | "incorrect passphrase or damaged wallet" => "password",
        "wallet already exists" => "create",
        _ => match method {
            "desktopbackup" => "backup",
            "desktoplegacy" | "desktopverify" => "restore",
            "desktopimportpeers" | "desktopclearpeers" => "peers",
            "desktopcpp" => "cpp",
            "desktopimport" => "archive",
            _ => "rejected",
        },
    }
}

pub(super) fn serve(node: &Shared, dir: &Path, offline: bool) -> Result<()> {
    let mut input = std::io::stdin().lock();
    let weak = Arc::downgrade(node);
    thread::spawn(move || {
        loop {
            thread::sleep(Duration::from_secs(1));
            let Some(n) = weak.upgrade() else { break };
            if let Ok(mut n) = n.lock() {
                n.wallet.expire();
            }
        }
    });
    loop {
        let mut bytes = Zeroizing::new(Vec::with_capacity(65536));
        if (&mut input).take(65537).read_until(b'\n', &mut bytes)? == 0 {
            break;
        }
        if bytes.len() > 65536 || bytes.last() != Some(&b'\n') {
            return Err("bad GUI frame".into());
        }
        let (method, mut params): (String, Vec<Value>) = serde_json::from_slice(&bytes)?;
        drop(bytes);
        let outcome = operation(&mut *lock(node)?, dir, offline, &method, &mut params);
        let reply = match outcome {
            Ok(result) => json!({"result":result}),
            Err(e) => json!({"error":code(&method,&e.to_string())}),
        };
        writeln!(std::io::stdout().lock(), "{reply}")?;
    }
    lock(node)?.lock();
    Ok(())
}

#[test]
fn pow_snapshot_reads_only_verified_work() -> Result<()> {
    let mut n = Node::open(Network::Main, Path::new(":memory:"))?;
    let empty = operation(&mut n, Path::new("."), true, "desktoppow", &mut [])?;
    assert_eq!(empty["history"], json!([]));
    assert_eq!(empty["ready"], false);
    assert_eq!(
        n.import(include_bytes!("../../../tests/data/cpp-chain/blk0001.dat").as_slice())?,
        501
    );
    assert_eq!(
        n.import(include_bytes!("../../../tests/data/mainnet-502-1001.dat").as_slice())?,
        500
    );
    let prior = n.tip();
    let snapshot = operation(&mut n, Path::new("."), true, "desktoppow", &mut [])?;
    assert_eq!(snapshot["height"], 1001);
    assert_eq!(snapshot["hash"], display_hash(&prior.1));
    assert_eq!(
        snapshot["next"],
        n.branch.next_bits(crate::chain::Proof::Work).unwrap()
    );
    let times: Vec<_> = n
        .index
        .iter()
        .rev()
        .filter(|e| e.kernel.is_none())
        .take(73)
        .map(|e| e.time)
        .collect();
    let pairs: Vec<[u32; 2]> = serde_json::from_value(snapshot["history"].clone())?;
    assert_eq!(pairs.len(), 73);
    assert_eq!(pairs.iter().map(|pair| pair[0]).collect::<Vec<_>>(), times);
    assert_eq!(prior, n.tip());
    assert!(dispatch(&mut n, Path::new("."), "desktoppow", &mut []).is_err());
    Ok(())
}
