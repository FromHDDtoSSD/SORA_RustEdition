//! Explicit L2 actions. The local chat and L1 relay never open these sockets.
use super::*;
#[path = "ledger.rs"]
mod ledger;
use base64::{Engine, engine::general_purpose::STANDARD};
use sorachan::{
    display_hash,
    node::{
        Layer2,
        anchor::{Payer, Quote},
    },
    paiq::{
        compute::{self, Participant, Projection, Session},
        mesh::{self, Mesh},
        transaction as tx,
    },
};
use std::net::{SocketAddr, TcpListener};

type Outcome<T> = Result<T, &'static str>;
fn account_number(ctl: HWND) -> Outcome<u32> {
    get(ctl)
        .parse::<u32>()
        .ok()
        .filter(|n| *n < 1 << 31)
        .ok_or(lang::L2_INPUT.get())
}
fn unlock(d: &Dialog<'_>, wallet: &Layer2, status: HWND) {
    if let Some(pass) = d.app.prompt(lang::TIMED_PASS.get(), "", true) {
        set(
            status,
            if wallet.unlock(pass.as_bytes()).is_ok() {
                lang::DONE.get()
            } else {
                lang::L2_LOCK.get()
            },
        );
    }
}
fn identity(d: &Dialog<'_>) -> (HWND, HWND) {
    d.label([24, 56, 35, 36], "HD", 1);
    let index = d.edit(605, [57, 56, 98, 36], 10, false);
    set(index, "0");
    d.button(93, [165, 54, 127, 40], lang::L2_DERIVE.get());
    let own = d.edit(606, [302, 56, 534, 36], 80, true);
    (index, own)
}
enum Action {
    Derive,
    Sign(String, String),
    Verify(String),
    Accept(String),
    History(u32),
}
struct Entry {
    address: Option<String>,
    data: Option<(String, String)>,
    position: Option<u32>,
    status: &'static str,
}
fn perform(wallet: &Layer2, net: Network, index: u32, job: Action) -> Outcome<Entry> {
    let fail = || {
        if wallet.authorized() {
            lang::L2_INPUT.get()
        } else {
            lang::L2_LOCK.get()
        }
    };
    let mut reply = Entry {
        address: None,
        data: None,
        position: None,
        status: lang::L2_BACKUP.get(),
    };
    if matches!(job, Action::Derive) {
        reply.address = Some(wallet.account(index).map_err(|_| fail())?.encode(net));
        return Ok(reply);
    }
    let raw = match job {
        Action::Sign(to, text) => {
            let body = text.replace("\r\n", "\n");
            if body.len() > tx::MAX_TEXT || body.trim().is_empty() {
                return Err(lang::L2_INPUT.get());
            }
            tx::Address::parse(net, to.trim()).map_err(|_| lang::BAD_ADDRESS.get())?;
            reply.status = lang::L2_SIGNED.get();
            reply.position = Some(0);
            wallet.sign(index, to.trim(), &body).map_err(|_| fail())?
        }
        Action::History(offset) => {
            let (incoming, raw) = wallet.history(index, offset).map_err(|_| {
                if wallet.authorized() {
                    lang::NO_HISTORY.get()
                } else {
                    lang::L2_LOCK.get()
                }
            })?;
            reply.status = if incoming {
                lang::L2_RECEIVED.get()
            } else {
                lang::L2_SIGNED.get()
            };
            reply.position = Some(offset);
            raw
        }
        Action::Verify(ref s) | Action::Accept(ref s) => {
            let raw = STANDARD
                .decode(s.split_ascii_whitespace().collect::<String>())
                .map_err(|_| lang::L2_INVALID.get())?;
            tx::verify(net, &raw).map_err(|_| lang::L2_INVALID.get())?;
            reply.status = lang::L2_VALID.get();
            if matches!(job, Action::Accept(_)) {
                wallet.accept(index, &raw).map_err(|_| {
                    if wallet.authorized() {
                        lang::L2_ORDER.get()
                    } else {
                        lang::L2_LOCK.get()
                    }
                })?;
                reply.status = lang::L2_RECEIVED.get();
                reply.position = Some(0);
            }
            raw
        }
        Action::Derive => unreachable!(),
    };
    let v = tx::verify(net, &raw).map_err(|_| lang::L2_INVALID.get())?;
    let info = ledger::preview(net, &v);
    reply.data = Some((STANDARD.encode(raw), info));
    Ok(reply)
}

pub(crate) fn transactions(
    app: &Window,
    owner: HWND,
    net: Network,
    wallet: Layer2,
    mesh: Mesh,
    payer: Payer,
) {
    let Some(d) = Dialog::new(app, owner, "PAIQ L2") else {
        return;
    };
    d.label(
        [24, 6, 278, 41],
        &format!("PAIQ L2    /    {}", net.name()),
        4,
    );
    d.label(
        [300, 9, 536, 34],
        "Schnorr OR   +   SHA3 / SLH-DSA   +   ML-DSA-65",
        3,
    );
    let (index, own) = identity(&d);
    d.label([24, 100, 118, 32], lang::L2_TO.get(), 0);
    let to = d.edit(607, [145, 100, 691, 34], 80, false);
    d.label([24, 141, 812, 26], lang::L2_PLAIN.get(), 3);
    let body = d.edit(608, [24, 170, 812, 62], 1024, false);
    d.button(94, [24, 241, 192, 37], lang::L2_CREATE.get());
    d.button(95, [226, 241, 124, 37], lang::L2_VERIFY.get());
    d.button(96, [360, 241, 155, 37], lang::L2_ACCEPT.get());
    d.label([530, 241, 306, 37], "Base64   ·   Ctrl+A / C / V", 3);
    let raw = d.edit(609, [24, 287, 812, 74], 32767, false);
    let info = d.edit(610, [24, 370, 812, 112], 4096, true);
    let status = d.label([24, 487, 812, 34], lang::L2_HINT.get(), 0);
    d.button(97, [24, 528, 163, 40], lang::HISTORY.get());
    d.button(98, [197, 528, 115, 40], lang::PREV.get());
    d.button(99, [322, 528, 115, 40], lang::NEXT.get());
    d.button(100, [447, 528, 191, 40], lang::L2_PROOFS.get());
    d.button(101, [648, 528, 188, 40], lang::UNLOCK.get());
    d.button(207, [24, 577, 255, 40], lang::M_LEDGER.get());
    d.label([296, 579, 365, 36], "PAIQTX01   /   walletsql.dat", 3);
    d.button(2, [675, 577, 161, 40], lang::CLOSE.get());
    if !d.show(index) {
        return;
    }
    let (send, receive) = mpsc::channel();
    let (result, replies) = mpsc::channel();
    let service = wallet.clone();
    if std::thread::Builder::new()
        .stack_size(8 << 20)
        .name("paiq-wallet".into())
        .spawn(move || {
            for (index, job) in receive {
                if result.send(perform(&service, net, index, job)).is_err() {
                    break;
                }
            }
        })
        .is_err()
    {
        app.status(lang::CANNOT_OPEN.get());
        return;
    }
    let mut busy = false;
    let mut verified = false;
    let mut offset = None::<u32>;
    loop {
        if busy {
            match replies.try_recv() {
                Ok(outcome) => {
                    busy = false;
                    match outcome {
                        Ok(entry) => {
                            if let Some(address) = entry.address {
                                set(own, &address);
                            }
                            if let Some((encoded, decoded)) = entry.data {
                                set(raw, &encoded);
                                set(info, &decoded);
                                verified = true;
                                offset = entry.position;
                            }
                            set(status, entry.status)
                        }
                        Err(reason) => set(status, reason),
                    }
                }
                Err(TryRecvError::Disconnected) => break,
                Err(TryRecvError::Empty) => {}
            }
        }
        for id in (93..=101).chain([207, 605, 607, 608, 609]) {
            d.enable(id, !busy)
        }
        d.enable(96, verified && !busy);
        d.enable(98, offset.is_some_and(|i| i > 0) && !busy);
        d.enable(99, offset.is_some() && !busy);
        let event = d.event(null_mut());
        if event == 2 {
            break;
        }
        if busy {
            continue;
        }
        let job = match event {
            93 => Action::Derive,
            94 => Action::Sign(get(to), get(body)),
            95 => Action::Verify(get(raw)),
            96 if verified => Action::Accept(get(raw)),
            97 => Action::History(0),
            98 => Action::History(offset.unwrap_or(0).saturating_sub(1)),
            99 => Action::History(offset.unwrap_or(0).saturating_add(1)),
            100 => {
                proofs(app, d.handle, net);
                continue;
            }
            101 => {
                unlock(&d, &wallet, status);
                continue;
            }
            207 => {
                let proposal = if verified {
                    STANDARD
                        .decode(get(raw).split_ascii_whitespace().collect::<String>())
                        .ok()
                } else {
                    None
                };
                ledger::dialog(app, d.handle, net, &wallet, &mesh, &payer, proposal);
                continue;
            }
            605 | 607 | 608 | 609 => {
                if event != 609 {
                    set(raw, "")
                }
                if event == 605 {
                    set(own, "")
                }
                set(info, "");
                set(status, "");
                verified = false;
                offset = None;
                continue;
            }
            _ => continue,
        };
        let i = match account_number(index) {
            Ok(i) => i,
            Err(reason) => {
                set(status, reason);
                continue;
            }
        };
        if send.send((i, job)).is_err() {
            break;
        }
        set(status, lang::AI_RUNNING.get());
        busy = true;
    }
}

fn reason(e: compute::Error) -> &'static str {
    use compute::Error::*;
    match e {
        Offline => lang::M_OFFLINE.get(),
        NoProviders => lang::M_NONE.get(),
        Configuration => lang::AI_PEERS.get(),
        Locked => lang::L2_LOCK.get(),
        Consent | Integrity | Crypto => lang::AI_REJECT.get(),
        Model => lang::CHAT_BAD.get(),
        Io => lang::AI_LINK.get(),
        Limit => lang::AI_LIMIT.get(),
        Cancelled => lang::CANCELLED.get(),
    }
}
fn load_head(path: &std::path::Path, stop: &AtomicBool) -> Outcome<(Chat, Projection)> {
    // A separate quantized copy of at most 512 MiB plus verification buffers.
    let budget = chat::ram_budget(memory().2).saturating_sub(544 * chat::MIB);
    let model = Chat::load(path, budget, stop).map_err(error)?;
    let head = Projection::from_chat(&model, stop).map_err(reason)?;
    Ok((model, head))
}
fn session_title(session: &Session, device: &str) -> String {
    format!(
        "3/3   ·   {device} + L2 FP32   ·   {}/{}   ·   {}",
        session.completed(),
        compute::JOBS,
        &display_hash(&session.id())[..16]
    )
}
enum Route<T> {
    Manual(Participant, T),
    Auto(Mesh),
}
fn distributed(
    route: Route<[SocketAddr; 2]>,
    gpu: bool,
    stop: Arc<AtomicBool>,
    jobs: Receiver<Request>,
    tx: mpsc::Sender<Reply>,
) {
    let mut loaded: Option<(Chat, Session)> = None;
    let mut accelerator = None;
    let mut device = "CPU";
    loop {
        let job = match jobs.recv_timeout(Duration::from_millis(500)) {
            Ok(job) => job,
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
            Err(mpsc::RecvTimeoutError::Timeout) => {
                if let Some((_, session)) = &loaded
                    && let Err(e) = session.ready(&stop)
                {
                    drop(loaded.take());
                    accelerator = None;
                    let _ = tx.send(Reply::Fault(reason(e)));
                }
                continue;
            }
        };
        let response = (|| -> Outcome<Reply> {
            if let Request::Open(path) = job {
                drop(loaded.take());
                accelerator = None;
                let (model, head) = load_head(&path, &stop)?;
                if gpu {
                    accelerator = ai::gpu::Projector::open(model.params()).ok()
                }
                device = if accelerator.is_some() {
                    "GPU"
                } else if gpu {
                    "GPU → CPU"
                } else {
                    "CPU"
                };
                let session = match &route {
                    Route::Manual(member, peers) => {
                        Session::connect(member.clone(), head, *peers, &stop)
                    }
                    Route::Auto(mesh) => mesh.discover_approved(head, &stop, |addresses| {
                        let (reply, rx) = mpsc::channel();
                        if tx.send(Reply::Approve(addresses, reply)).is_err() {
                            return false;
                        }
                        loop {
                            if stop.load(Ordering::Acquire) {
                                return false;
                            }
                            match rx.recv_timeout(Duration::from_millis(100)) {
                                Ok(ok) => return ok,
                                Err(mpsc::RecvTimeoutError::Timeout) => continue,
                                Err(mpsc::RecvTimeoutError::Disconnected) => return false,
                            }
                        }
                    }),
                }
                .map_err(reason)?;
                let title = session_title(&session, device);
                loaded = Some((model, session));
                return Ok(Reply::Ready(title));
            }
            let (model, session) = loaded.as_mut().ok_or(lang::AI_LINK.get())?;
            session.ready(&stop).map_err(reason)?;
            let Request::Ask(text) = job else {
                model.reset();
                return Ok(Reply::Ready(session_title(session, device)));
            };
            let start = Instant::now();
            let limit = (compute::JOBS - session.completed()).min(160);
            let mut cpu = chat::Cpu;
            let local: &mut dyn Backend = match &mut accelerator {
                Some(engine) => engine,
                None => &mut cpu,
            };
            let mut backend = session.backend(local, &stop);
            let answer = model.answer(&text, limit as usize, &mut backend, &stop, |s| {
                let _ = tx.send(Reply::Text(s.replace('\0', "�")));
            });
            if let Some(e) = backend.error {
                return Err(reason(e));
            }
            match answer {
                Ok(n) => Ok(Reply::Done(
                    session_title(session, device),
                    format!(
                        "ML-KEM-768   ·   3/3   ·   {n} tokens / {:.1} s",
                        start.elapsed().as_secs_f64()
                    ),
                )),
                Err(chat::Error::Compute) => Err(lang::AI_REJECT.get()),
                Err(e) => Ok(Reply::Failed(e)),
            }
        })();
        let reply = response.unwrap_or_else(|why| {
            drop(loaded.take());
            accelerator = None;
            Reply::Fault(why)
        });
        if tx.send(reply).is_err() {
            break;
        }
    }
}

fn endpoint(w: HWND) -> Outcome<SocketAddr> {
    get(w)
        .trim()
        .parse::<SocketAddr>()
        .ok()
        .filter(|a| a.port() != 0 && !a.ip().is_multicast())
        .ok_or(lang::AI_PEERS.get())
}
fn provider(
    route: Route<SocketAddr>,
    path: PathBuf,
    use_gpu: bool,
    stop: Arc<AtomicBool>,
    tx: mpsc::Sender<(bool, String)>,
) {
    let work = (|| -> Outcome<u32> {
        let (model, head) = load_head(&path, &stop)?;
        drop(model);
        let head = head.with_device(use_gpu.then_some(ai::gpu::mining_device));
        if stop.load(Ordering::Relaxed) {
            return Err(lang::CANCELLED.get());
        }
        let progress = |id, n| {
            let _ = tx.send((
                false,
                format!(
                    "3/3    ·    FP32   {n}/{}    ·    {}",
                    compute::JOBS,
                    &display_hash(&id)[..24]
                ),
            ));
        };
        match route {
            Route::Auto(mesh) => {
                let _ = tx.send((
                    false,
                    format!("{}    ·    L2 P2P    ·    0/3", lang::AI_LISTEN.get()),
                ));
                mesh.provide(head, &stop, progress)
            }
            Route::Manual(member, bind) => {
                let listener = TcpListener::bind(bind).map_err(|_| lang::AI_LINK.get())?;
                let _ = tx.send((
                    false,
                    format!("{}    ·    {bind}    ·    0/3", lang::AI_LISTEN.get()),
                ));
                member.serve(head, listener, &stop, progress)
            }
        }
        .map_err(reason)
    })();
    let text = match work {
        Ok(n) => format!("{}   ·   FP32   {n}/{}", lang::DONE.get(), compute::JOBS),
        Err(msg) => msg.into(),
    };
    let _ = tx.send((true, text));
}

pub(crate) fn settings(
    app: &Window,
    owner: HWND,
    net: Network,
    wallet: Layer2,
    mesh: Mesh,
    payer: Payer,
    gpu: bool,
) {
    let Some(d) = Dialog::new(app, owner, lang::CHAIN_AI.get()) else {
        return;
    };
    d.label([24, 7, 362, 40], lang::CHAIN_AI.get(), 4);
    d.label(
        [394, 8, 240, 36],
        &format!("{}  ·  ML-KEM-768", net.name()),
        3,
    );
    let (index, own) = identity(&d);
    d.button(207, [640, 7, 196, 38], lang::M_LEDGER.get());
    let roles = [
        lang::AI_CLIENT.get(),
        lang::AI_A.get(),
        lang::AI_B.get(),
        lang::M_FIND.get(),
        lang::M_OFFER.get(),
    ];
    let ids = [202, 203, 204, 210, 211];
    let buttons = std::array::from_fn::<_, 5, _>(|i| {
        d.button(ids[i], [24 + 164 * i as i32, 108, 156, 41], roles[i])
    });
    let labels = [160, 210].map(|y| d.label([24, y, 156, 36], "", 0));
    let other = [0, 1].map(|i| d.edit(611 + i, [184, 160 + i as i32 * 50, 652, 36], 80, false));
    let loc = d.label([24, 258, 401, 28], "", 3);
    let right = d.label([435, 258, 401, 28], "", 3);
    let sockets = [0, 1].map(|i| d.edit(613 + i, [24 + i as i32 * 411, 291, 401, 37], 80, false));
    let warning = d.label([24, 340, 812, 29], lang::AI_VOTE.get(), 0);
    d.label([24, 375, 812, 31], lang::AI_SHARED.get(), 0);
    d.label([24, 410, 812, 31], lang::AI_WARN.get(), 1);
    d.label([24, 448, 812, 29], lang::AI_BOUNDS.get(), 3);
    let status = d.label([24, 493, 812, 49], lang::L2_HINT.get(), 0);
    let start = d.button(205, [24, 568, 289, 45], "");
    d.button(206, [324, 568, 146, 45], lang::CHAT_STOP.get());
    d.button(101, [481, 568, 178, 45], lang::UNLOCK.get());
    d.button(2, [670, 568, 166, 45], lang::CLOSE.get());
    if !d.show(index) {
        return;
    }
    let switch = |r: usize| {
        let mut who = (0..3).filter(|i| *i != r);
        for (i, b) in buttons.iter().enumerate() {
            set(
                *b,
                &format!("{}{}", if r == i { "◆  " } else { "" }, roles[i]),
            );
        }
        for i in 0..2 {
            set(labels[i], roles[who.next().unwrap()]);
            set(other[i], "");
            set(sockets[i], "");
        }
        set(
            warning,
            if r >= 3 {
                lang::M_AUTO_WARN.get()
            } else {
                lang::AI_VOTE.get()
            },
        );
        if r >= 3 {
            set(labels[0], "L2 P2P");
            set(labels[1], "FP32");
            set(loc, "ML-KEM-768");
            set(right, "PAIQ 3/3");
            set(
                start,
                if r == 3 {
                    lang::AI_JOIN.get()
                } else {
                    lang::AI_OFFER.get()
                },
            );
            return;
        }
        set(
            loc,
            if r == 0 {
                "A   ·   IP:port"
            } else {
                lang::AI_BIND.get()
            },
        );
        set(right, if r == 0 { "B   ·   IP:port" } else { "" });
        if r != 0 {
            set(
                sockets[0],
                if r == 1 {
                    "127.0.0.1:41581"
                } else {
                    "127.0.0.1:41582"
                },
            )
        }
        set(
            start,
            if r == 0 {
                lang::AI_JOIN.get()
            } else {
                lang::AI_OFFER.get()
            },
        );
    };
    let mut role = if mesh.status().is_ok() { 3 } else { 0 };
    let mut refresh = None::<Instant>;
    switch(role);
    if role >= 3 {
        set(status, lang::M_AUTO_HINT.get())
    }
    let mut work = None::<(Arc<AtomicBool>, Receiver<(bool, String)>)>;
    loop {
        if let Some((_, rx)) = &work {
            loop {
                match rx.try_recv() {
                    Ok((done, text)) => {
                        set(status, &text);
                        if done {
                            work = None;
                            break;
                        }
                    }
                    Err(TryRecvError::Empty) => break,
                    Err(TryRecvError::Disconnected) => {
                        set(status, lang::AI_LINK.get());
                        work = None;
                        break;
                    }
                }
            }
        }
        let free = work.is_none();
        for id in (202..=205).chain([101, 207, 210, 211]) {
            d.enable(id, free)
        }
        for id in [93, 605, 611, 612, 613] {
            d.enable(id, free && role < 3)
        }
        if role >= 3 && refresh.is_none_or(|t| t.elapsed().as_millis() >= 600) {
            refresh = Some(Instant::now());
            if let Ok(s) = mesh.status() {
                if get(index) != s.account.to_string() {
                    set(index, &s.account.to_string())
                }
                let addr = s.own.encode(net);
                if get(own) != addr {
                    set(own, &addr)
                }
                set(
                    other[0],
                    &format!(
                        "{}    ·    {} {}    ·    {} {}    ·    {}",
                        s.bind,
                        lang::PEERS.get(),
                        s.connected,
                        lang::D_KNOWN.get(),
                        s.known,
                        if s.unlocked {
                            lang::UNLOCKED.get()
                        } else {
                            lang::LOCKED.get()
                        }
                    ),
                );
                set(
                    other[1],
                    &format!(
                        "{} {}    ·    {} {}    ·    GGUF",
                        lang::M_PROVIDERS.get(),
                        s.providers,
                        lang::D_RELAY.get(),
                        s.remote_providers
                    ),
                );
                set(
                    sockets[0],
                    &format!("L2    {}", &display_hash(&s.group)[..28]),
                );
                set(sockets[1], "A + B    ·    FP32   /   CPU · GPU");
            } else {
                set(own, "");
                set(other[0], lang::M_OFFLINE.get());
                for field in [other[1], sockets[0], sockets[1]] {
                    set(field, "")
                }
            }
        }
        d.enable(614, free && role == 0);
        d.enable(206, !free);
        let event = d.event(null_mut());
        if event == 2 || event == 206 {
            if let Some((flag, _)) = &work {
                flag.store(true, Ordering::Relaxed)
            }
            if event == 2 {
                break;
            }
            continue;
        }
        if !free {
            continue;
        }
        let result = (|| -> Outcome<()> {
            match event {
                605 if role < 3 => set(own, ""),
                93 => {
                    let key = wallet
                        .account(account_number(index)?)
                        .map_err(|_| lang::L2_LOCK.get())?;
                    set(own, &key.encode(net));
                    set(status, lang::L2_BACKUP.get());
                }
                101 => unlock(&d, &wallet, status),
                207 => {
                    ledger::dialog(app, d.handle, net, &wallet, &mesh, &payer, None);
                    refresh = None;
                }
                202..=204 | 210 | 211 => {
                    role = ids.iter().position(|id| *id == event).unwrap();
                    switch(role);
                    refresh = None;
                    set(
                        status,
                        if role < 3 {
                            lang::L2_HINT.get()
                        } else {
                            lang::M_AUTO_HINT.get()
                        },
                    );
                }
                205 => {
                    let route = if role >= 3 {
                        let s = mesh.status().map_err(|_| lang::M_OFFLINE.get())?;
                        if !s.unlocked {
                            return Err(lang::L2_LOCK.get());
                        }
                        if !s.active || s.leaving {
                            return Err(lang::D_JOINING.get());
                        }
                        if s.public && role == 4 && !app.confirm(lang::P_SHARE.get()) {
                            return Ok(());
                        }
                        if !s.public && s.members < 3 {
                            return Err(lang::D_SMALL.get());
                        }
                        Route::Auto(mesh.clone())
                    } else {
                        let i = account_number(index)?;
                        if get(own).is_empty() {
                            return Err(lang::L2_HINT.get());
                        }
                        let m = Participant::new(
                            wallet.clone(),
                            i,
                            net,
                            role,
                            get(other[0]).trim(),
                            get(other[1]).trim(),
                        )
                        .map_err(reason)?;
                        Route::Manual(m, endpoint(sockets[0])?)
                    };
                    if role == 0 || role == 3 {
                        let client = match route {
                            Route::Manual(m, first) => {
                                let pair = [first, endpoint(sockets[1])?];
                                if pair[0] == pair[1]
                                    || pair.iter().any(|p| p.ip().is_unspecified())
                                {
                                    return Err(lang::AI_PEERS.get());
                                }
                                Route::Manual(m, pair)
                            }
                            Route::Auto(m) => Route::Auto(m),
                        };
                        conversation(
                            app,
                            d.handle,
                            gpu,
                            lang::AI_WARN.get(),
                            "PAIQ   /   L2 FP32",
                            move |stop, jobs, tx| distributed(client, gpu, stop, jobs, tx),
                        );
                        set(
                            status,
                            if role >= 3 {
                                lang::M_AUTO_HINT.get()
                            } else {
                                lang::L2_HINT.get()
                            },
                        );
                    } else if let Some(path) =
                        Window::file_for(d.handle, lang::CHAT_LOAD.get(), false)
                    {
                        let Some(device) =
                            app.choose("GGUF  ·  FP32", &["CPU", "GPU  ·  OpenGL 4.3"])
                        else {
                            return Ok(());
                        };
                        let (tx, rx) = mpsc::channel();
                        let stop = Arc::new(AtomicBool::new(false));
                        let flag = stop.clone();
                        std::thread::Builder::new()
                            .name("paiq-fp32".into())
                            .stack_size(8 << 20)
                            .spawn(move || provider(route, path, device == 1, flag, tx))
                            .map_err(|_| lang::CANNOT_OPEN.get())?;
                        work = Some((stop, rx));
                        set(status, lang::AI_RUNNING.get());
                    }
                }
                _ => {}
            }
            Ok(())
        })();
        if let Err(text) = result {
            set(status, text)
        }
    }
}
