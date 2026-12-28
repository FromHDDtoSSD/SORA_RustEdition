#![forbid(unsafe_code)]
use sorachan::{
    Network,
    block::{self, Block},
    display_hash,
    payment::{Qr, uri},
    wire,
};
use std::{
    env,
    fs::File,
    io::{BufReader, Read, Write},
    process::ExitCode,
};

const HELP: &str = "SorachanCoin Rust
sora [--testnet] COMMAND
  genesis                         rebuild and check the genesis block
  check ADDRESS                   show address type and output script
  uri ADDRESS [AMOUNT [LABEL [MESSAGE]]]
  qr FILE.svg ADDRESS [AMOUNT [LABEL [MESSAGE]]]
  tx FILE                         inspect a serialized transaction
  block FILE                      inspect a serialized CBlock
  scan blk0001.dat                scan framed blocks, Merkle roots and PoW
  audit FILE [FILE...]            inspect one ordered branch from genesis
  watch ADDRESS FILE [FILE...]    track matching unspent outputs from genesis
  fetch IP:PORT HASH FILE         retrieve one raw block from a SORA peer
  peer IP:PORT                    exchange version/verack with one SORA peer";
#[cfg(feature = "rpc")]
const RPC_HELP: &str = "  info [CONF]                     local soracoind wallet and node summary
  history [CONF]                  last ten transactions
  new-address [CONF]              create a receiving address in soracoind
  new-schnorr-address [CONF]     create a single-use aggregate address (QAI v2)
  cipher-address [CONF]           show or create the v3 message receiving address
  new-fips204-address [CONF]      create an ML-DSA-44 receiving address (QAI v4)
  new-qai-address [CONF]          create a single-use Lamport address (QAI v1)
  qai-migration [CONF]            list imported QAI v1–3 migration candidates
  migrate-qai-all TXID N [CONF]   review all unspent siblings for one SQM1 migration
  migrate-qai TXID N|signed [CONF] review a v4 migration, confirm on a terminal
  rpc METHOD [CONF]               explicit RPC call, JSON argument array on stdin";
#[cfg(feature = "storage")]
const DB_HELP: &str = "  sqlite-info blkmainchain.dat    read index metadata
  level-info txleveldb            inspect a temporary copy with daemon stopped";
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

fn read_raw(file: &str) -> Result<Vec<u8>> {
    let mut data = vec![];
    File::open(file)?
        .take(block::MAX_BLOCK as u64 + 1)
        .read_to_end(&mut data)?;
    Ok(data)
}
fn show(net: Network, b: &Block) -> Result<()> {
    let hash = b.header.hash(net);
    let proof = if b.is_stake() {
        "PoS (signature and kernel unchecked)"
    } else {
        if !sorachan::bignum::pow_target(b.header.bits)
            .is_some_and(|t| sorachan::bignum::BigUint::from_bytes_le(&hash) <= t)
        {
            return Err("proof of work mismatch".into());
        }
        "PoW"
    };
    println!(
        "{} {} {} tx={} time={} bits={:08x} merkle={}",
        net.name(),
        display_hash(&hash),
        proof,
        b.transactions.len(),
        b.header.time,
        b.header.bits,
        display_hash(&b.header.merkle)
    );
    Ok(())
}
#[cfg(feature = "rpc")]
fn review_migration(
    client: &sorachan::rpc::Client,
    net: Network,
    id: &str,
    choice: &str,
    all: bool,
) -> Result<()> {
    use serde_json::json;
    use std::io::{IsTerminal, Write};
    sorachan::parse_hash(id)?;
    let n = if !all && choice == "signed" {
        None
    } else {
        Some(choice.parse::<u32>()?)
    };
    let review = client.command(
        if all {
            "previewqaiall"
        } else {
            "previewqaimigration"
        },
        &serde_json::to_vec(&json!([id, n]))?,
    )?;
    let digest = review["planid"].as_str().ok_or("missing plan ID")?;
    sorachan::parse_hash(digest)?;
    let consent = review["required_consent"]
        .as_str()
        .ok_or("missing confirmation")?;
    if review["status"] != "preview"
        || review["testnet"] != (net == Network::Test)
        || review["version"] != 4
        || (review["mode"] == "sqm1") != all
        || consent.starts_with("MIGRATE-ALL") != all
        || (review["mode"] == "relay_exact") != n.is_none()
        || consent.starts_with("RELAY-EXACT") != n.is_none()
        || (n.is_none()
            && (review["signed_txid"] != id.to_ascii_lowercase()
                || review["lamport_signatures"] != 0))
        || (review["signed_batch"] == true
            && (review["full_coverage"] != true || review["can_submit"] != true))
        || !matches!(
            consent,
            "SIGN-ONCE"
                | "SIGN-ONCE-PUBLISH-V3"
                | "RELAY-EXACT"
                | "RELAY-EXACT-PUBLISH-V3"
                | "MIGRATE-ALL"
                | "MIGRATE-ALL-PUBLISH-V3"
        )
    {
        return Err("invalid migration preview".into());
    }
    println!("{}", serde_json::to_string_pretty(&review)?);
    eprintln!(
        "{}  手数料 {} SORA / v4 着金額 {} SORA / 移行後の保留額 {} SORA",
        net.name(),
        review["fee"],
        review["receive"],
        review["remaining_held"]
    );
    if all {
        eprintln!(
            "全 {} 入力 / 合計 {} SORA / Lamport 署名 1 回",
            review["inputs"].as_array().ok_or("missing inputs")?.len(),
            review["total"]
        );
        if review["can_submit"] != true {
            eprintln!("このチェーンでは一括移行が有効化されていません。見積もりのみです。");
            return Ok(());
        }
    }
    if !all && n.is_some() && review["remaining_outputs"].as_u64().is_some_and(|n| n > 0) {
        eprintln!(
            "警告　この操作は 1 出力のみです。残りを一括移行する機会も失います。全額移行の見積もりには migrate-qai-all を使ってください。"
        );
    }
    if review["increases_held"] == true {
        eprintln!("警告　この選択で保留額が増えます。ほかの出力の着金額と比較してください。");
    }
    if n.is_some() {
        eprintln!(
            "共有鍵の署名機会を使い切ります。別の複製での署名や履歴の欠落がある場合は中止してください。"
        );
    } else {
        if review["signed_batch"] == true {
            eprintln!("署名済みの一括移行です。既知の未使用出力をすべて含みます。");
        } else if review["full_coverage"] != true {
            eprintln!("注意　この署名では残りの出力を移行できません。");
        }
        eprintln!("保存済みの取引を変更せず送信待ちに入れます。新規の Lamport 署名は 0 回です。");
    }
    if review["publishes_v3"] == true {
        eprintln!("v3 のメッセージ暗号文が公開されます。");
    }
    let stdin = std::io::stdin();
    if !(stdin.is_terminal() && std::io::stdout().is_terminal() && std::io::stderr().is_terminal())
    {
        eprintln!("対話端末以外では確認のみです。");
        return Ok(());
    }
    eprint!("実行する場合は {consent} と入力してください。空欄で中止します > ");
    std::io::stderr().flush()?;
    let mut reply = String::new();
    stdin.read_line(&mut reply)?;
    if reply.trim() != consent {
        eprintln!("中止しました。");
        return Ok(());
    }
    let result = client.command(
        if all {
            "migrateqaiall"
        } else {
            "migrateqaitov4"
        },
        &serde_json::to_vec(&json!([id, n, digest, consent]))?,
    )?;
    println!("{}", serde_json::to_string_pretty(&result)?);
    Ok(())
}

fn run() -> Result<()> {
    let mut args = env::args().skip(1).peekable();
    let net = if args.next_if(|s| s == "--testnet").is_some() {
        Network::Test
    } else {
        Network::Main
    };
    let cmd = args.next().unwrap_or_else(|| "--help".into());
    let args: Vec<String> = args.collect();
    let get = |i: usize| args.get(i).map_or("", String::as_str);
    match (cmd.as_str(), args.len()) {
        ("--help" | "help" | "-h", 0) => {
            println!("{HELP}");
            #[cfg(feature = "rpc")]
            println!("{RPC_HELP}");
            #[cfg(feature = "storage")]
            println!("{DB_HELP}");
        }
        ("genesis", 0) => show(net, &Block::decode(net, &block::genesis(net))?)?,
        ("check", 1) => {
            let a = net.address(get(0))?;
            print!("{} {:?}\nscriptPubKey ", net.name(), a);
            for byte in a.script_pubkey() {
                print!("{byte:02x}");
            }
            println!();
        }
        ("uri", 1..=4) => println!("{}", uri(net, get(0), get(1), get(2), get(3))?),
        ("qr", 2..=5) => {
            let request = uri(net, get(1), get(2), get(3), get(4))?;
            let svg = Qr::new(&request)?.svg();
            File::create_new(get(0))?.write_all(svg.as_bytes())?;
            println!("{request}");
        }
        ("tx", 1) => {
            let tx = block::Transaction::decode(net, &read_raw(get(0))?)?;
            println!(
                "{} time={} inputs={} outputs={} value={} SORA",
                display_hash(&tx.id),
                tx.time,
                tx.inputs.len(),
                tx.outputs.len(),
                sorachan::payment::format_units(tx.value as i64)
            );
        }
        ("block", 1) => show(net, &Block::decode(net, &read_raw(get(0))?)?)?,
        ("scan", 1) => {
            let mut r = BufReader::new(File::open(get(0))?);
            let mut count = 0;
            while let Some(b) = Block::read_disk(net, &mut r)? {
                show(net, &b)?;
                count += 1;
            }
            eprintln!("Inspected {count} records. No chain, script or PoS validation.");
        }
        ("audit", 1..) | ("watch", 2..) => {
            let mut watch = if cmd == "watch" {
                Some(sorachan::watch::Watch::new(net.address(get(0))?))
            } else {
                None
            };
            let mut branch = sorachan::chain::Branch::new(net);
            for file in &args[usize::from(watch.is_some())..] {
                let mut r = BufReader::new(File::open(file)?);
                while let Some(b) = Block::read_disk(net, &mut r)? {
                    branch.append(&b)?;
                    if let Some(w) = watch.as_mut() {
                        for tx in &b.transactions {
                            w.observe(tx);
                        }
                    }
                }
            }
            let (height, hash) = branch.tip().ok_or("empty branch")?;
            println!(
                "{} height={height} tip={} trust={} next_pow={:08x} next_pos={:08x}",
                net.name(),
                display_hash(&hash),
                branch.trust(),
                branch
                    .next_bits(sorachan::chain::Proof::Work)
                    .ok_or("invalid work target")?,
                branch
                    .next_bits(sorachan::chain::Proof::Stake)
                    .ok_or("invalid stake target")?
            );
            if let Some(w) = watch {
                let total = w.total().ok_or("sum outside money range")?;
                println!(
                    "matched unspent outputs={} total={} SORA (includes immature and locked outputs)",
                    w.unspent.len(),
                    sorachan::payment::format_units(total as i64)
                );
            }
            eprintln!("No UTXO, script, signature or PoS kernel verification.");
        }
        ("fetch", 3) => {
            let data = wire::fetch(net, get(0).parse()?, sorachan::parse_hash(get(1))?)?;
            show(net, &Block::decode(net, &data)?)?;
            File::create_new(get(2))?.write_all(&data)?;
        }
        ("peer", 1) => println!("{:?}", wire::handshake(net, get(0).parse()?)?),
        #[cfg(feature = "storage")]
        ("sqlite-info" | "level-info", 1) => {
            use sorachan::storage::{Store, inspect_leveldb};
            let path = std::path::Path::new(get(0));
            let meta = if cmd == "sqlite-info" {
                Store::read_sqlite(path)?.metadata(net)?
            } else {
                inspect_leveldb(net, path)?
            };
            if let Some(n) = meta.version {
                println!("version {n}");
            }
            if let Some(hash) = meta.best {
                println!("hashBestChain {}", display_hash(&hash));
            }
            if let Some(h) = meta.height {
                println!("height {h}");
            }
            if meta.version.is_none() && meta.best.is_none() {
                return Err("no SORA metadata found".into());
            }
        }
        #[cfg(feature = "rpc")]
        (
            "info"
            | "history"
            | "new-address"
            | "new-qai-address"
            | "new-fips204-address"
            | "new-schnorr-address"
            | "qai-migration"
            | "cipher-address",
            0..=1,
        )
        | ("migrate-qai" | "migrate-qai-all", 2..=3)
        | ("rpc", 1..=2) => {
            use sorachan::rpc::{self, Client};
            let conf = args
                .get(match cmd.as_str() {
                    "rpc" => 1,
                    "migrate-qai" | "migrate-qai-all" => 2,
                    _ => 0,
                })
                .map(Into::into)
                .or_else(rpc::default_conf)
                .ok_or("missing config path")?;
            let client = Client::load(net, &conf)?;
            match cmd.as_str() {
                "info" => {
                    let v = client.info()?;
                    println!(
                        "{} height={} peers={} balance={} SORA stake={} SORA",
                        net.name(),
                        v.height,
                        v.peers,
                        v.balance,
                        v.stake
                    );
                }
                "qai-migration" => println!(
                    "{}",
                    serde_json::to_string_pretty(&client.command("listqaimigration", b"[]")?)?
                ),
                "migrate-qai" | "migrate-qai-all" => {
                    review_migration(&client, net, get(0), get(1), cmd == "migrate-qai-all")?
                }
                "new-address" => println!("{}", client.new_address()?),
                "new-qai-address" => {
                    eprintln!(
                        "QAI v1: receive only one output per address. Back up the wallet before use."
                    );
                    println!("{}", client.new_qai_address()?);
                }
                "new-schnorr-address" => {
                    eprintln!(
                        "QAI v2: receive only one output per address. Back up the wallet before use."
                    );
                    println!("{}", client.new_schnorr_address()?);
                }
                "cipher-address" => println!("{}", client.cipher_address()?),
                "new-fips204-address" => println!("{}", client.new_fips204_address()?),
                "history" => {
                    for t in client.history()? {
                        println!("{t}");
                    }
                }
                _ => {
                    let mut data = vec![];
                    std::io::stdin().take(2_097_153).read_to_end(&mut data)?;
                    let result = client.command(get(0), &data)?;
                    println!("{}", serde_json::to_string_pretty(&result)?);
                }
            }
        }
        _ => return Err("Invalid command or arguments. Use sora --help".into()),
    }
    Ok(())
}
fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("sora: {e}");
            ExitCode::FAILURE
        }
    }
}
