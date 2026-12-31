#![cfg_attr(windows, windows_subsystem = "windows")]
#![deny(unsafe_op_in_unsafe_fn)]
//! Native UI. The UI thread owns every widget. RPC workers only exchange
//! owned Rust values with the UI and never call into GTK, AppKit or Win32.
#[cfg(any(target_os = "linux", target_os = "macos"))]
const SORA_LOGO: &[u8] = include_bytes!("../../../resources/SorachanCoin.png");
const CORE: bool = cfg!(all(windows, feature = "daemon"));
const CHAIN_FILE: &str = if CORE { "chain.sqlite" } else { "node.sqlite" };
#[macro_use]
mod lang;
mod actions;
#[cfg(any(windows, test))]
#[cfg_attr(not(windows), allow(dead_code))]
mod ai;
mod desktop;
#[cfg(windows)]
mod lists;
use desktop::{Profile, Secret, State, Storage, Worker};
use serde_json::Value;
use std::sync::{Arc, atomic::Ordering};
use std::time::{Duration, Instant};
#[cfg(target_os = "linux")]
#[path = "gtk.rs"]
mod platform;
#[cfg(target_os = "macos")]
#[path = "macos.rs"]
mod platform;
#[cfg(windows)]
#[path = "win32.rs"]
mod platform;
use sorachan::{
    Network,
    payment::{self, Amount, Qr},
    rpc::{Client, Summary},
};
use std::{
    path::PathBuf,
    sync::mpsc::{self, Receiver, TryRecvError},
};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Event {
    Tick,
    Close,
    Edited,
    Refresh,
    History,
    New,
    NewQai,
    NewMlDsa,
    NewV2,
    Toggle,
    Identity,
    Draft,
    Fund,
    Publish,
    Inbox,
    SentMail,
    Resume,
    Generate,
    Send,
    Sync,
    Create,
    Restore,
    Lock,
    Addresses,
    #[cfg(windows)]
    Destinations,
    #[cfg(windows)]
    Stake,
    #[cfg(windows)]
    LocalAi,
    Backup,
    Settings,
}
const SIDE: usize = 224;
const INITIAL: lang::Text = lang::INTRO;
const FIELDS: [lang::Text; 3] = [lang::ADDRESS_SORA, lang::AMOUNT, lang::QR_LABEL];
const CIPHER_FIELDS: [lang::Text; 3] = [lang::CIPHER_TO, lang::BODY, lang::CIPHER_DRAFT];
const BUTTONS: [(Event, lang::Text); if cfg!(windows) { 26 } else { 23 }] = [
    (
        Event::Refresh,
        if CORE {
            lang::SYNC_DETAIL
        } else {
            lang::CONNECT
        },
    ),
    (Event::History, lang::HISTORY),
    (Event::New, lang::Text::fixed("ECDSA")),
    (Event::Generate, lang::MAKE_QR),
    (Event::Send, lang::REVIEW),
    (Event::NewQai, lang::Text::fixed("PQC v1")),
    (
        Event::NewMlDsa,
        if CORE {
            lang::Text::fixed("ML-DSA-44")
        } else {
            lang::Text::fixed("ML-DSA")
        },
    ),
    (Event::NewV2, lang::Text::fixed("PQC v2")),
    (Event::Toggle, lang::MESSAGES),
    (Event::Identity, lang::MY_ADDRESS),
    (Event::Draft, lang::ENCRYPT),
    (Event::Fund, lang::FUND),
    (Event::Publish, lang::PUBLISH),
    (Event::Inbox, lang::INBOX),
    (Event::SentMail, lang::SENT_MAIL),
    (Event::Resume, lang::RESUME),
    (Event::Sync, lang::SYNC),
    (Event::Create, lang::CREATE),
    (Event::Restore, lang::RESTORE),
    (Event::Lock, lang::UNLOCK),
    (Event::Addresses, lang::RECEIVE),
    (Event::Backup, lang::BACKUP),
    (Event::Settings, lang::SETTINGS),
    #[cfg(windows)]
    (Event::Destinations, lang::CONTACTS),
    #[cfg(windows)]
    (Event::Stake, lang::STAKE),
    #[cfg(windows)]
    (Event::LocalAi, lang::LOCAL_AI),
];

struct Options {
    net: Option<Network>,
    path: Option<PathBuf>,
    address: String,
}
impl Options {
    fn parse() -> Result<Self, &'static str> {
        let mut opts = Self {
            net: None,
            path: None,
            address: String::new(),
        };
        let mut args = std::env::args_os().skip(1);
        while let Some(arg) = args.next() {
            match arg.to_str() {
                Some("--testnet") => opts.net = Some(Network::Test),
                Some("--conf") if !CORE => {
                    opts.path = Some(args.next().ok_or("--conf FILE")?.into())
                }
                Some("--address") => {
                    opts.address = args
                        .next()
                        .ok_or("--address ADDRESS")?
                        .into_string()
                        .map_err(|_| "Invalid address")?
                }
                _ if CORE => return Err("SorachanCoin-Core.exe [--testnet] [--address ADDRESS]"),
                _ => return Err("sora-gui [--testnet] [--conf FILE] [--address ADDRESS]"),
            }
        }
        Ok(opts)
    }
}

enum Job {
    Poll,
    Open(Profile),
    Connect(Option<String>),
    Restore(Profile, PathBuf, Option<Secret>, Secret),
    Import(PathBuf),
    ImportCpp(PathBuf),
    ImportPeers(PathBuf),
    ClearPeers,
    #[cfg(windows)]
    Listen(bool),
    Access(Option<Secret>, bool),
    Backup(PathBuf),
    Addresses(usize),
    #[cfg(windows)]
    Mint(Secret, u64),
    #[cfg(windows)]
    List(lists::Page),
    #[cfg(windows)]
    Pow,
    #[cfg(windows)]
    Label(lists::Page, &'static str, String, String),
    Pending,
    Receive(Option<Secret>, bool),
    Quote(String, Amount, bool),
    Confirm(String, Amount, String, bool, Option<Secret>),
    Refresh,
    History,
    New,
    NewQai,
    NewMlDsa,
    NewV2,
    Identity,
    Draft(String, String, bool),
    Fund(String),
    Publish(String),
    Mail(Option<String>),
    Resume,
    Send(String, Amount),
}
#[cfg(all(windows, feature = "daemon"))]
type WalletLink = Option<(
    (sorachan::node::Layer2, sorachan::paiq::mesh::Mesh),
    sorachan::node::anchor::Payer,
)>;
#[cfg(all(windows, not(feature = "daemon")))]
type WalletLink = ();
enum Update {
    Nothing,
    Switched,
    Restored,
    Done(&'static str),
    Notice(String),
    #[cfg(windows)]
    List(lists::Page, Value),
    #[cfg(windows)]
    Pow(Value, WalletLink),
    Addresses(Vec<String>, usize),
    Quote(String, Amount, Value),
    Summary(Summary),
    History(Vec<String>),
    Address(String),
    Identity(String),
    Draft(String, bool),
    Mail(Vec<String>),
    Funded(String),
    Sent(String),
}
type Reply = Result<Update, &'static str>;

fn execute(client: &Client, job: Job) -> Reply {
    match job {
        Job::Refresh => client.info().map(Update::Summary),
        Job::History => client.history().map(Update::History),
        Job::New => client.new_address().map(Update::Address),
        Job::NewQai => client.new_qai_address().map(Update::Address),
        Job::NewV2 => client.new_schnorr_address().map(Update::Address),
        Job::Identity => client.cipher_address().map(Update::Identity),
        Job::Draft(addr, text, stealth) => client
            .prepare_cipher(&addr, &text, stealth)
            .map(|a| Update::Draft(a, false)),
        Job::Resume => client.latest_draft().map(|a| Update::Draft(a, true)),
        Job::Fund(addr) => client.cipher_payment(&addr, false).map(Update::Funded),
        Job::Publish(addr) => client.cipher_payment(&addr, true).map(Update::Sent),
        Job::Mail(to) => client.messages(to.as_deref()).map(Update::Mail),
        Job::NewMlDsa => client.new_fips204_address().map(Update::Address),
        Job::Send(address, amount) => client.send(&address, amount).map(Update::Sent),
        _ => Err("unknown desktop job"),
    }
}

// Use whole pixels for modules and keep the four-module quiet zone.
fn pixels(qr: &Qr) -> Vec<u8> {
    let side = qr.side() as usize;
    let scale = SIDE / side;
    let offset = (SIDE - scale * side) / 2;
    let mut bytes = vec![255; SIDE * SIDE * 3];
    for y in 0..side * scale {
        for x in 0..side * scale {
            if qr.dark((x / scale) as i32, (y / scale) as i32) {
                let i = ((offset + y) * SIDE + offset + x) * 3;
                bytes[i..i + 3].fill(0);
            }
        }
    }
    bytes
}

type Ui = platform::Window;
fn generate(ui: &Ui, net: Network) -> Result<(), &'static str> {
    let [address, amount, label] = ui.input();
    let uri = payment::uri(net, &address, &amount, &label, "")?;
    ui.preview(&uri, Some(&pixels(&Qr::new(&uri)?)));
    ui.status(lang::QR_DONE.get());
    Ok(())
}

fn send_job(
    ui: &Ui,
    net: Network,
    managed: bool,
    state: Option<&State>,
) -> Result<Option<Job>, &'static str> {
    let [address, amount, _] = ui.input();
    net.address(&address)?;
    let amount = amount.parse::<Amount>()?;
    if managed {
        let info = &state.ok_or("Desktop node disconnected")?.info;
        if info["mint"]["active"] == true {
            return Err("Staking only");
        }
        if net == Network::Main && info["ready"] != true {
            return Err("Mainnet not ready");
        }
        let v4_only = if net == Network::Main || info["v4funds"].as_f64().is_some_and(|v| v > 0.) {
            let first = tf!(ONLY_BALANCE, info["v4funds"]);
            match ui.choose(lang::SOURCE.get(), &[&first, lang::AUTOMATIC_ALL.get()]) {
                Some(0) => true,
                Some(_) => false,
                None => return Ok(None),
            }
        } else {
            false
        };
        return Ok(Some(Job::Quote(address, amount, v4_only)));
    }
    let message = tf!(RPC_PROMPT, address, amount, net.name());
    Ok(ui.confirm(&message).then_some(Job::Send(address, amount)))
}

fn message(error: &'static str) -> &'static str {
    match error {
        "Staking only" => lang::STAKE_ONLY.get(),
        "Invalid wallet passphrase" => lang::WRONG_PASS.get(),
        "Desktop node disconnected" => lang::OFFLINE_NODE.get(),
        "Missing sibling soracoind" => lang::MISSING_NODE.get(),
        "Mismatched soracoind" => lang::MISMATCH_NODE.get(),
        "Restore failed" => lang::RESTORE_ERROR.get(),
        "Mainnet not ready" => lang::TIP_ERROR.get(),
        "Insufficient ML-DSA funds" => lang::INSUFFICIENT_ML.get(),
        "Payment changed" => lang::CHANGED.get(),
        "Insufficient mature funds" => lang::INSUFFICIENT.get(),
        "Wallet exists" => lang::EXISTS.get(),
        "Backup failed" => lang::SAVE_FAIL.get(),
        "No usable peers" => lang::NO_PEERS.get(),
        "Peer import failed" => lang::PEER_FAIL.get(),
        "Core in use" => lang::CORE_BUSY.get(),
        "Core pair missing" => lang::WRONG_PAIR.get(),
        "Core database error" => lang::DB_FAIL.get(),
        "C++ import failed" => lang::CPP_FAIL.get(),
        "Block import failed" => lang::IMPORT_FAIL.get(),
        "RPC request rejected. Check wallet, balance and minimum amount." => lang::REJECTED.get(),
        "Check SorachanCoin.conf and local RPC settings" => lang::RPC_CONFIG.get(),
        "Local RPC connection failed" => lang::RPC_FAIL.get(),
        "RPC authentication failed" => lang::AUTH_FAIL.get(),
        "Invalid QAI address length or case"
        | "Invalid QAI checksum"
        | "Invalid QAI payload"
        | "Expected a SORA QAI address"
        | "Invalid address length or network"
        | "Invalid address checksum or network"
        | "Invalid Base58 address"
        | "Unsupported address prefix" => lang::BAD_ADDRESS.get(),
        "Use a positive amount with up to 6 decimals" | "Amount out of range" => lang::RANGE.get(),
        "Send status unknown. Check transaction history before retrying." => {
            lang::UNKNOWN_SEND.get()
        }
        "RPC genesis mismatch" | "RPC network mismatch" | "Network configuration mismatch" => {
            lang::NETWORK_ERROR.get()
        }
        "Wallet locked. Unlock it in soracoind." => lang::LOCKED_ERROR.get(),
        other => other,
    }
}

fn run(opts: Options) -> Result<(), &'static str> {
    let storage = Arc::new(Storage::discover()?);
    #[cfg(windows)]
    lang::init(&storage.home);
    let managed = opts.path.is_none();
    let initial = storage.initial(if managed {
        opts.net
    } else {
        Some(opts.net.unwrap_or(Network::Main))
    });
    let mut net = initial.net;
    let ui = Ui::open(net)?;
    let worker = Worker::start(storage.clone(), initial.clone(), opts.path);
    let mut state: Option<State> = None;
    let mut pending = false;
    let mut polling = false;
    let mut refresh = Instant::now();
    let mut messaging = false;
    ui.status(INITIAL.get());
    if managed {
        ui.network(net, lang::OPENING.get(), true);
        ui.busy(true);
        ui.status(lang::LOADING.get());
        worker
            .jobs
            .send(Job::Open(initial))
            .map_err(|_| "node worker")?;
        pending = true;
    } else {
        ui.network(net, lang::EXTERNAL.get(), true);
    }
    if !opts.address.is_empty() {
        ui.set_address(&opts.address);
        if let Err(e) = generate(&ui, net) {
            ui.status(message(e))
        }
    }
    loop {
        let event = ui.next();
        if event == Event::Close {
            break;
        }
        let mut follow = None;
        if pending || polling {
            match worker.reports.try_recv() {
                Err(TryRecvError::Disconnected) => return Err("RPC worker stopped"),
                Err(TryRecvError::Empty) => {
                    if pending {
                        let h = storage.progress.load(Ordering::Relaxed);
                        if h > 0 {
                            ui.status(&tf!(VERIFYING, h));
                        }
                        continue;
                    }
                }
                Ok(report) => {
                    let silent = report.silent;
                    if silent {
                        polling = false
                    } else {
                        pending = false;
                        ui.busy(false)
                    }
                    refresh = Instant::now();
                    if let Some(next) = report.state {
                        net = next.profile.net;
                        actions::render(&ui, &next);
                        if state.is_none() {
                            ui.status(if next.info["wallet"] == false {
                                lang::WELCOME.get()
                            } else if CORE {
                                lang::READY.get()
                            } else {
                                INITIAL.get()
                            });
                        }
                        state = Some(next);
                    } else if managed {
                        state = None;
                        ui.network(net, lang::STARTUP_ERROR.get(), true);
                        #[cfg(windows)]
                        ui.diagnostics(&Value::Null, lang::SYNC_ERROR.get());
                        ui.summary(&std::array::from_fn(|_| "—".into()));
                    }
                    match report.result {
                        Ok(Update::Nothing) => {}
                        Ok(Update::Done(s)) => ui.status(s),
                        Ok(Update::Notice(s)) => {
                            ui.status(lang::DONE.get());
                            ui.notice(&s)
                        }
                        Ok(Update::Addresses(list, offset)) => {
                            ui.status(INITIAL.get());
                            follow = actions::addresses(&ui, net, list, offset)
                        }
                        #[cfg(windows)]
                        Ok(Update::Pow(snapshot, link)) => {
                            ui.status(lang::REFRESHED.get());
                            if let Some(data) = ai::Snapshot::parse(&snapshot) {
                                ui.local_ai(net, &storage.home, &data, link);
                            } else {
                                ui.status(lang::SYNC_ERROR.get());
                            }
                        }
                        #[cfg(windows)]
                        Ok(Update::List(page, data)) => {
                            ui.status(lang::REFRESHED.get());
                            if let Some(s) = state.as_ref() {
                                follow = lists::show(&ui, s, page, &data);
                            }
                        }
                        Ok(Update::Quote(addr, amt, q)) => {
                            ui.status(lang::PLEASE_REVIEW.get());
                            follow = actions::confirm(&ui, state.as_ref(), addr, amt, &q);
                            if follow.is_none() {
                                ui.status(lang::CANCELLED.get())
                            }
                        }
                        Ok(kind @ (Update::Switched | Update::Restored)) => {
                            messaging = false;
                            ui.messages(false);
                            ui.set_address("");
                            ui.preview("", None);
                            ui.clear_mail();
                            if matches!(kind, Update::Restored) {
                                ui.notice(lang::RESTORED.get());
                            }
                            ui.status(
                                if state.as_ref().is_some_and(|s| s.info["offline"] == false) {
                                    lang::AUTO_SYNC.get()
                                } else {
                                    lang::OPENED_OFFLINE.get()
                                },
                            );
                        }
                        Ok(Update::Summary(s)) => {
                            ui.summary(&[
                                format!("{} SORA", s.balance),
                                format!("{} SORA", s.stake),
                                s.height.to_string(),
                                s.peers.to_string(),
                            ]);
                            ui.status(lang::RPC_LOADED.get());
                        }
                        Ok(Update::Address(s)) => {
                            ui.set_address(&s);
                            if let Err(e) = generate(&ui, net) {
                                ui.status(message(e));
                            } else {
                                ui.status(lang::ISSUED.get());
                            }
                        }
                        Ok(Update::History(rows)) => {
                            ui.status(lang::FETCHED.get());
                            let text = rows.join("\n");
                            ui.notice(if rows.is_empty() {
                                lang::NO_HISTORY.get()
                            } else {
                                &text
                            });
                        }
                        Ok(Update::Identity(key)) => {
                            ui.preview(&key, None);
                            ui.status(lang::IDENTITY.get());
                        }
                        Ok(Update::Draft(addr, resumed)) => {
                            ui.set_draft(&addr);
                            ui.status(if resumed {
                                lang::DRAFT.get()
                            } else {
                                lang::ENCRYPTED.get()
                            });
                        }
                        Ok(Update::Funded(id)) => {
                            ui.status(lang::WAIT_FUNDING.get());
                            ui.notice(&tf!(FUND_ID, id));
                        }
                        Ok(Update::Mail(rows)) => {
                            ui.status(lang::UNVERIFIED.get());
                            if rows.is_empty() {
                                ui.notice(lang::NO_MAIL.get());
                            }
                            for (i, row) in rows.iter().enumerate() {
                                if i + 1 == rows.len() {
                                    ui.notice(row);
                                } else if !ui.confirm(&tf!(NEXT_MAIL, row)) {
                                    break;
                                }
                            }
                        }
                        Ok(Update::Sent(txid)) => {
                            if messaging {
                                ui.set_draft("");
                            } else {
                                ui.set_address("");
                                ui.preview("", None);
                            }
                            if !managed {
                                ui.summary(&["—".into(), "—".into(), "—".into(), "—".into()]);
                            }
                            ui.status(lang::SIGNED.get());
                            ui.notice(&tf!(TXID, txid));
                        }
                        Err(e) => ui.status(message(e)),
                    }
                    if !silent && follow.is_none() {
                        continue;
                    }
                }
            }
        }
        if event == Event::Tick && follow.is_none() {
            if managed
                && !polling
                && state.is_some()
                && refresh.elapsed() >= Duration::from_secs(if CORE { 1 } else { 3 })
            {
                worker.jobs.send(Job::Poll).map_err(|_| "node worker")?;
                polling = true;
            }
            continue;
        }
        #[cfg(windows)]
        if managed
            && follow.is_none()
            && matches!(
                event,
                Event::Stake | Event::History | Event::Addresses | Event::Destinations
            )
        {
            if state.is_none() {
                ui.status(lang::CANNOT_OPEN.get());
                continue;
            }
            if messaging && matches!(event, Event::Addresses | Event::Destinations) {
                messaging = false;
                ui.messages(false);
                ui.preview("", None);
            }
            let kind = match event {
                Event::Addresses => "receive",
                Event::Destinations => "send",
                Event::Stake => "stake",
                _ => "history",
            };
            follow = Some(Job::List(lists::Page::new(kind)));
        }
        let job = if let Some(next) = follow {
            next
        } else if matches!(
            event,
            Event::Sync
                | Event::Create
                | Event::Restore
                | Event::Lock
                | Event::Backup
                | Event::Addresses
                | Event::Settings
        ) || (CORE && event == Event::New)
            || managed && matches!(event, Event::NewMlDsa | Event::History | Event::Refresh)
        {
            if !managed {
                ui.status(lang::RPC_MODE.get());
                continue;
            }
            match actions::choose(&ui, &storage, state.as_ref(), net, event) {
                Some(job) => job,
                None => continue,
            }
        } else {
            match event {
                #[cfg(windows)]
                Event::LocalAi if managed => Job::Pow,
                #[cfg(windows)]
                Event::LocalAi => {
                    ui.status(lang::RPC_MODE.get());
                    continue;
                }
                Event::Toggle => {
                    messaging = !messaging;
                    ui.preview("", None);
                    ui.messages(messaging);
                    ui.status(if messaging {
                        lang::CIPHER_WARNING.get()
                    } else {
                        INITIAL.get()
                    });
                    continue;
                }
                Event::Identity => Job::Identity,
                Event::Inbox => Job::Mail(None),
                Event::SentMail => Job::Mail(Some(ui.cipher_input()[0].clone())),
                Event::Resume => Job::Resume,
                Event::Draft => {
                    let [recipient, text, _] = ui.cipher_input();
                    if recipient.is_empty() || text.is_empty() {
                        ui.status(lang::ENTER_BODY.get());
                        continue;
                    }
                    if !ui.confirm(&tf!(ENCRYPT_PROMPT, recipient)) {
                        continue;
                    }
                    let stealth = !ui.confirm(lang::REPLY.get());
                    Job::Draft(recipient, text, stealth)
                }
                Event::Fund | Event::Publish => {
                    let [_, _, addr] = ui.cipher_input();
                    if !matches!(net.address(&addr), Ok(payment::Address::Qai(_))) {
                        ui.status(lang::CHECK_DRAFT.get());
                        continue;
                    }
                    let fund = event == Event::Fund;
                    let action = if fund {
                        lang::DEPOSIT.get()
                    } else {
                        lang::SEND_DRAFT.get()
                    };
                    if !ui.confirm(&format!("{}\n{action}\n\n{addr}", net.name())) {
                        continue;
                    }
                    if fund {
                        Job::Fund(addr)
                    } else {
                        Job::Publish(addr)
                    }
                }
                Event::NewV2 => {
                    if !ui.confirm(lang::V2_WARNING.get()) {
                        continue;
                    }
                    Job::NewV2
                }
                Event::Edited => {
                    ui.preview("", None);
                    ui.status(lang::CHECK_PAY.get());
                    continue;
                }
                Event::Refresh => {
                    ui.summary(&["—".into(), "—".into(), "—".into(), "—".into()]);
                    Job::Refresh
                }
                Event::New => Job::New,
                Event::NewQai => {
                    if !ui.confirm(lang::V1_WARNING.get()) {
                        continue;
                    }
                    Job::NewQai
                }
                Event::NewMlDsa => Job::NewMlDsa,
                Event::History => Job::History,
                Event::Generate => {
                    if let Err(e) = generate(&ui, net) {
                        ui.preview("", None);
                        ui.status(message(e));
                    }
                    continue;
                }
                Event::Send => match send_job(&ui, net, managed, state.as_ref()) {
                    Ok(Some(job)) => job,
                    Ok(None) => continue,
                    Err(e) => {
                        ui.status(message(e));
                        continue;
                    }
                },
                _ => continue,
            }
        };
        ui.busy(true);
        storage.progress.store(0, Ordering::Relaxed);
        ui.status(match job {
            Job::ImportPeers(_) | Job::ClearPeers => lang::CHECK_PEERS.get(),
            Job::ImportCpp(_) => lang::CHECK_CPP.get(),
            Job::Import(_) | Job::Restore(..) => lang::CHECKING.get(),
            Job::Receive(..) => lang::ISSUING.get(),
            Job::Backup(_) => lang::SAVING.get(),
            Job::Connect(_) => lang::SWITCHING.get(),
            _ => lang::BUSY.get(),
        });
        worker.jobs.send(job).map_err(|_| "node worker")?;
        pending = true;
    }
    storage.progress.store(u64::MAX, Ordering::Relaxed);
    worker.shutdown();
    Ok(())
}

fn backup_name() -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    format!("SORA-backup-{now}.sqlite")
}
fn main() -> std::process::ExitCode {
    match Options::parse().and_then(run) {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            #[cfg(windows)]
            platform::fatal(message(e));
            #[cfg(not(windows))]
            eprintln!("{e}");
            std::process::ExitCode::FAILURE
        }
    }
}
