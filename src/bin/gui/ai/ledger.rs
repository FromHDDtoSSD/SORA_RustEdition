//! Explicit consent to start the validator and separate consent for each
//! transaction. Only the bytes previewed here may leave the private log.
use super::*;
use mesh::{Error, Record, Settings};

fn read_model(path: &std::path::Path, stop: &AtomicBool) -> Outcome<Projection> {
    Projection::load_transformer(path, chat::ram_budget(memory().2), stop).map_err(reason)
}

fn restore_models(mesh: &Mesh) {
    for (profile, loaded) in compute::gguf::PROFILES
        .into_iter()
        .zip(mesh.verified_models())
    {
        if loaded {
            continue;
        }
        let file = mesh.transformer_preference(profile);
        if file.is_symlink()
            || !file
                .metadata()
                .is_ok_and(|m| m.is_file() && m.len() <= 32768)
        {
            continue;
        }
        let Ok(name) = std::fs::read_to_string(file) else {
            continue;
        };
        let path = std::path::Path::new(&name);
        if !path.is_absolute() || name.starts_with(r"\\") || name.starts_with("//") {
            continue;
        }
        if let Ok(head) = read_model(path, &AtomicBool::new(false))
            && head.profile() == Some(profile)
        {
            let _ = mesh.register_transformer(&head);
        }
    }
}

struct PublicJob {
    stop: Arc<AtomicBool>,
    updates: std::sync::mpsc::Receiver<(bool, String)>,
}
impl Drop for PublicJob {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release)
    }
}
impl PublicJob {
    fn start(mesh: Mesh, choice: usize, path: PathBuf) -> std::io::Result<Self> {
        let stop = Arc::new(AtomicBool::new(false));
        let flag = stop.clone();
        let (tx, updates) = mpsc::channel();
        std::thread::Builder::new()
            .name("gguf-l2".into())
            .stack_size(8 << 20)
            .spawn(move || {
                let task = || -> Outcome<u32> {
                    let mut head = read_model(&path, &flag)?;
                    let profile = head.profile().ok_or(lang::CHAT_BAD.get())?;
                    mesh.register_transformer(&head).map_err(message)?;
                    let file = mesh.transformer_preference(profile);
                    if !file.is_symlink()
                        && let Some(name) = path.to_str()
                    {
                        std::fs::write(file, name).map_err(|_| lang::M_STORAGE.get())?;
                    }
                    if choice == 5 {
                        let _ = tx.send((false, profile.name.into()));
                        return Ok(0);
                    }
                    let mut device = "CPU";
                    if choice == 4 {
                        let mut gpu = ai::gpu::mining_device().ok_or(lang::AI_REJECT.get())?;
                        if !compute::gguf::self_test(gpu.as_mut()) {
                            return Err(lang::AI_REJECT.get());
                        }
                        device = if gpu.software() { "GL (CPU)" } else { "GPU" };
                        head = head.with_device(Some(ai::gpu::mining_device));
                    }
                    let progress = |n, token: Option<usize>| {
                        let next = token.map_or_else(String::new, |t| format!("    token {t}"));
                        let _ = tx.send((
                            false,
                            format!(
                                "{}   ·   SFP4   ·   {device}   ·   {}+{}   ·   {n}/256{next}",
                                profile.name,
                                profile.layers() / 2,
                                profile.layers() / 2
                            ),
                        ));
                    };
                    progress(0, None);
                    if choice == 2 {
                        mesh.transformer_work(head, &flag, |_, n, t| progress(n, t))
                            .map_err(reason)
                    } else {
                        mesh.share_work(head, &flag, |_, n| progress(n, None))
                            .map_err(reason)
                    }
                };
                let msg = match task() {
                    Ok(_) if choice == 5 => format!(
                        "{}  ·  {}  ·  {}/2",
                        lang::P_VERIFY.get(),
                        lang::DONE.get(),
                        mesh.verified_models().into_iter().filter(|x| *x).count()
                    ),
                    Ok(n) => format!("{}  ·  SFP4  × {n}", lang::DONE.get()),
                    Err(e) => e.to_owned(),
                };
                let _ = tx.send((true, msg));
            })?;
        Ok(Self { stop, updates })
    }
}

fn message(e: Error) -> &'static str {
    match e {
        Error::Config => lang::M_CONFIG.get(),
        Error::Storage => lang::M_STORAGE.get(),
        Error::Order | Error::Conflict => lang::M_ORDER.get(),
        Error::Offline => lang::M_OFFLINE.get(),
        Error::Locked => lang::L2_LOCK.get(),
        Error::Io => lang::M_IO.get(),
        Error::Invalid => lang::L2_INVALID.get(),
        Error::Limit => lang::AI_LIMIT.get(),
        Error::Missing => lang::NO_HISTORY.get(),
        Error::Weights(p) => p.name,
    }
}
enum Job {
    Start(Settings),
    Stop,
    Leave,
    Publish(Vec<u8>),
    Accept(u32, Vec<u8>),
    Anchor(Payer, Quote),
}
fn execute(net: Network, service: &Mesh, job: Job) -> mesh::Result<String> {
    let result: mesh::Result<&'static str> = match job {
        Job::Anchor(payer, q) => {
            let id = service.anchor_send(&payer, &q)?;
            return Ok(format!("{}  {}", lang::A_TXID.get(), display_hash(&id)));
        }
        Job::Start(c) => {
            let public = c.members == mesh::PUBLIC;
            if public {
                restore_models(service);
            }
            service.start(c)?;
            Ok(if public {
                lang::P_ACTIVE.get()
            } else {
                lang::M_RUNNING.get()
            })
        }
        Job::Leave => {
            service.leave()?;
            Ok(lang::D_LEAVING.get())
        }
        Job::Stop => {
            service.stop();
            Ok(lang::STOPPED.get())
        }
        Job::Publish(bytes) => {
            service.publish(&bytes)?;
            Ok(if service.status()?.public {
                lang::P_SENT.get()
            } else {
                lang::M_RELEASED.get()
            })
        }
        Job::Accept(account, bytes) => {
            let state = service.status()?;
            if state.account != account || !state.unlocked {
                return Err(Error::Locked);
            }
            let v = tx::verify(net, &bytes).map_err(|_| Error::Invalid)?;
            let record = service.record(v.id)?;
            if !record.finalized() || record.raw != bytes {
                return Err(Error::Order);
            }
            service.accept_confirmed(account, &bytes)?;
            Ok(lang::L2_RECEIVED.get())
        }
    };
    Ok(result?.to_owned())
}
pub(super) fn preview(net: Network, v: &tx::Verified<'_>) -> String {
    format!(
        "#{}   {}  →\r\n{} \r\nID   {}\r\n{}",
        v.sequence,
        v.sender.encode(net),
        v.recipient.encode(net),
        display_hash(&v.id),
        v.text.replace('\n', "\r\n")
    )
}
pub(super) fn dialog(
    app: &Window,
    owner: HWND,
    net: Network,
    wallet: &Layer2,
    mesh: &Mesh,
    payer: &Payer,
    proposal: Option<Vec<u8>>,
) {
    let Some(d) = Dialog::new(app, owner, lang::M_LEDGER.get()) else {
        return;
    };
    let mut config = mesh.settings();
    let mut open =
        config.members == mesh::PUBLIC || config.members.is_empty() && config.peers.is_empty();
    if open && config.members.is_empty() {
        config.members = mesh::PUBLIC.into();
        config.bind = mesh::public_bind(net);
    }
    let draft = proposal
        .as_deref()
        .and_then(|raw| tx::verify(net, raw).ok());
    let mut selected = draft.is_some();
    let mut offset = 0usize;
    d.label([24, 5, 308, 40], lang::M_LEDGER.get(), 4);
    let mode = d.label([326, 8, 170, 33], net.name(), 3);
    let change = d.button(218, [499, 7, 165, 36], lang::P_PUBLIC.get());
    d.button(217, [671, 7, 165, 36], lang::D_MEMBERS.get());
    d.label([24, 53, 33, 34], "HD", 1);
    let account = d.edit(615, [57, 52, 80, 35], 10, false);
    set(account, &config.account.to_string());
    d.label([148, 53, 89, 34], lang::M_BIND.get(), 0);
    let bind = d.edit(616, [239, 52, 203, 35], 80, false);
    set(bind, &config.bind);
    d.label([453, 53, 90, 34], lang::M_SEEDS.get(), 0);
    let seeds = d.edit(617, [544, 52, 292, 35], 960, false);
    set(seeds, &config.peers);
    let hint = d.label([24, 95, 812, 27], lang::D_HINT.get(), 3);
    let roster = d.edit(618, [24, 126, 634, 73], 1024, false);
    let saved = |cfg: &Settings| {
        set(
            roster,
            if cfg.members == mesh::PUBLIC {
                lang::P_INFO.get()
            } else if cfg.members.starts_with('@') {
                lang::D_SAVED.get()
            } else {
                &cfg.members
            },
        )
    };
    saved(&config);
    let code = d.button(215, [671, 125, 165, 34], lang::D_CODE.get());
    let leave = d.button(216, [671, 165, 165, 34], lang::D_LEAVE.get());
    d.button(220, [671, 203, 165, 34], lang::P_VERIFY.get());
    let notice = d.label([24, 205, 640, 30], lang::M_NOTICE.get(), 1);
    d.button(219, [671, 348, 165, 34], lang::A_WRITE.get());
    d.button(208, [24, 243, 233, 39], lang::M_START.get());
    d.button(209, [267, 243, 126, 39], lang::CHAT_STOP.get());
    d.button(101, [403, 243, 171, 39], lang::UNLOCK.get());
    let toggle = d.button(213, [584, 243, 252, 39], lang::M_HISTORY.get());
    let summary = d.label([24, 289, 812, 28], "", 0);
    let hashes = d.label([24, 318, 812, 26], "", 3);
    let caption = d.label([24, 350, 634, 29], "", 1);
    let detail = d.edit(619, [24, 385, 812, 124], 4096, true);
    let status = d.label(
        [24, 514, 812, 35],
        if open {
            if mesh.status().is_ok() {
                lang::P_ACTIVE.get()
            } else {
                lang::P_HINT.get()
            }
        } else if mesh.status().is_ok() {
            lang::M_RUNNING.get()
        } else {
            lang::D_NEW.get()
        },
        0,
    );
    d.button(212, [24, 564, 220, 43], lang::M_PUBLISH.get());
    d.button(214, [254, 564, 133, 43], lang::L2_ACCEPT.get());
    d.button(98, [397, 564, 108, 43], lang::PREV.get());
    d.button(99, [515, 564, 108, 43], lang::NEXT.get());
    d.button(2, [633, 564, 203, 43], lang::CLOSE.get());
    if !d.show(account) {
        return;
    }
    let (tx, rx) = mpsc::channel();
    let (done, result) = mpsc::channel();
    let service = mesh.clone();
    if std::thread::Builder::new()
        .name("paiq-ledger".into())
        .stack_size(8 << 20)
        .spawn(move || {
            for job in rx {
                if done.send(execute(net, &service, job)).is_err() {
                    break;
                }
            }
        })
        .is_err()
    {
        app.status(lang::CANNOT_OPEN.get());
        return;
    }
    let mut gguf: Option<PublicJob> = None;
    let mut busy = false;
    let mut tick = None::<Instant>;
    let mut current = None::<Record>;
    let mut shown = None;
    let mut recipient = None;
    let mut may_publish = false;
    let mut accept = None;
    loop {
        if let Some(job) = &gguf {
            match job.updates.try_recv() {
                Ok((done, text)) => {
                    set(status, &text);
                    if done {
                        gguf = None;
                        tick = None;
                    }
                }
                Err(TryRecvError::Disconnected) => {
                    gguf = None;
                    set(status, lang::AI_LINK.get());
                }
                Err(TryRecvError::Empty) => {}
            }
        }
        if busy {
            match result.try_recv() {
                Ok(reply) => {
                    if reply.is_ok() {
                        config = mesh.settings();
                        saved(&config);
                    }
                    set(status, &reply.unwrap_or_else(|e| message(e).to_owned()));
                    busy = false;
                    tick = None;
                }
                Err(TryRecvError::Empty) => {}
                Err(TryRecvError::Disconnected) => break,
            }
        }
        if !busy && tick.is_none_or(|t| t.elapsed().as_millis() >= 650) {
            tick = Some(Instant::now());
            let state = mesh.status().ok();
            let live = state.is_some();
            for id in [615, 616, 617, 618, 208] {
                d.enable(id, !live)
            }
            d.enable(618, !live && !open);
            d.enable(218, !live && gguf.is_none());
            d.enable(220, open && gguf.is_none());
            d.enable(208, !live && gguf.is_none());
            if open
                && gguf.is_none()
                && let Some(p) = mesh.required_model()
            {
                set(
                    status,
                    &format!("{}    ·    {}", lang::P_VERIFY.get(), p.name),
                );
            }
            set(
                change,
                if open {
                    lang::P_PRIVATE.get()
                } else {
                    lang::P_PUBLIC.get()
                },
            );
            set(
                mode,
                &format!(
                    "{}   ·   {}",
                    net.name(),
                    if open { "AI PoW + L1" } else { "> 2/3 + L1" }
                ),
            );
            set(
                code,
                if open {
                    if gguf.is_some() || state.as_ref().is_some_and(|s| s.mining) {
                        lang::P_OFF.get()
                    } else {
                        lang::P_ON.get()
                    }
                } else {
                    lang::D_CODE.get()
                },
            );
            set(
                leave,
                if open {
                    lang::P_DETAILS.get()
                } else {
                    lang::D_LEAVE.get()
                },
            );
            set(
                notice,
                if open {
                    lang::P_WARN.get()
                } else {
                    lang::M_NOTICE.get()
                },
            );
            d.enable(
                219,
                state
                    .as_ref()
                    .is_some_and(|s| s.unlocked && s.finality.is_some_and(|f| f.eligible > 0)),
            );
            d.enable(209, live);
            d.enable(217, live);
            let dynamic = state.as_ref().filter(|s| s.height.is_some());
            d.enable(
                215,
                dynamic.is_some_and(|s| s.unlocked && s.active && !s.leaving),
            );
            d.enable(
                216,
                dynamic.is_some_and(|s| s.unlocked && s.active && !s.leaving && s.members > 1),
            );
            if open {
                d.enable(215, live);
                d.enable(216, live);
                if let Some(s) = &state {
                    let discovery = mesh.discovery().unwrap_or_default();
                    let dns = if !get(seeds).trim().is_empty() || s.bind.ip().is_loopback() {
                        "—".to_string()
                    } else if discovery.resolving {
                        format!("{}…", discovery.dns)
                    } else if discovery.fallback {
                        "0 → IP".to_string()
                    } else {
                        discovery.dns.to_string()
                    };
                    let phase = if s.connected > 0 {
                        lang::P_LINKED.get()
                    } else {
                        lang::P_SEEK.get()
                    };
                    let forecast = match s.ai {
                        Some(a) if a.failed => "OpenGL 4.3  /  FP32   ERROR".to_owned(),
                        Some(a) if a.logits.is_some() => {
                            a.forecast_ms().map_or_else(String::new, |[lo, hi]| {
                                format!(
                                    "AI PoW  × {}     ·    P50  {lo} ms     ·    P90  {hi} ms",
                                    a.blocks
                                )
                            })
                        }
                        _ => "AI PoW    ·    FP32 + SHA3-256".to_owned(),
                    };
                    set(
                        roster,
                        &format!(
                            "{}\r\nDNS  {}    ·    TCP  {}    ·    {}  {}    ·    FP32  {}\r\n{forecast}",
                            phase,
                            dns,
                            mesh::public_port(net),
                            lang::PEERS.get(),
                            s.connected,
                            s.providers
                        ),
                    );
                    set(
                        hint,
                        &format!(
                            "{}  ·  #{}    {} {}    AI PoW {}    {} {}",
                            lang::P_PUBLIC.get(),
                            s.height.unwrap_or_default(),
                            lang::D_KNOWN.get(),
                            s.known,
                            s.ai.filter(|a| s.mining || a.failed)
                                .map_or("OFF", |a| a.device()),
                            lang::P_REORG.get(),
                            s.reorgs
                        ),
                    );
                } else {
                    set(roster, lang::P_INFO.get());
                    set(hint, lang::P_HINT.get())
                }
            } else if let Some(s) = dynamic {
                let phase = match (s.active, s.leaving) {
                    (false, true) => {
                        if get(status) == lang::D_LEAVING.get() {
                            set(status, lang::D_LEFT.get())
                        }
                        lang::D_LEFT.get()
                    }
                    (true, true) => lang::D_LEAVING.get(),
                    (false, false) => lang::D_JOINING.get(),
                    (true, false) if s.members < 3 => lang::D_SMALL.get(),
                    _ => lang::D_ACTIVE.get(),
                };
                set(
                    hint,
                    &format!(
                        "{}    ·    {} {}    ·    {} {}    ·    #{}  R{}",
                        phase,
                        lang::D_MEMBERS.get(),
                        s.members,
                        lang::D_KNOWN.get(),
                        s.known,
                        s.height.unwrap_or(0),
                        s.round
                    ),
                );
            } else {
                set(
                    hint,
                    if live {
                        lang::M_MEMBERS.get()
                    } else {
                        lang::D_HINT.get()
                    },
                )
            }
            d.enable(2, true);
            d.enable(101, true);
            let history = if open {
                lang::P_HISTORY.get()
            } else {
                lang::M_HISTORY.get()
            };
            set(
                toggle,
                if !selected && draft.is_some() {
                    lang::M_SELECTED.get()
                } else {
                    history
                },
            );
            let n = state.as_ref().map_or(0, |s| s.committed);
            offset = offset.min(n.saturating_sub(1));
            if let Some(s) = &state {
                set(
                    summary,
                    &format!(
                        "{} {}    ·    {}    ·    {} {}    ·    {} {}    ·    FP32 {}    ·    {}",
                        lang::PEERS.get(),
                        s.connected,
                        if open {
                            format!("L2 ≥ {}   ·   L1 ≥ {}", s.required, mesh::l1_depth(net))
                        } else {
                            format!("{} {}/{}", lang::M_QUORUM.get(), s.required, s.members)
                        },
                        history,
                        n,
                        lang::M_PENDING.get(),
                        s.pending,
                        s.providers,
                        if s.unlocked {
                            lang::UNLOCKED.get()
                        } else {
                            lang::LOCKED.get()
                        }
                    ),
                );
                let mut line = format!(
                    "L2 {}    ·    SHA3 {}    ·    {}",
                    &display_hash(&s.group)[..16],
                    &display_hash(&s.root)[..20],
                    s.bind
                );
                if let Some(f) = s.finality {
                    let chain = f
                        .chain
                        .map_or_else(|| "—".to_string(), |t| format!("#{}", t.0));
                    line = format!(
                        "L1 {chain}    ·    {} L2 #{}    ·    {} {}    ·    SHA3 {}",
                        lang::M_FINAL.get(),
                        f.through,
                        lang::A_WAIT.get(),
                        f.eligible,
                        &display_hash(&s.root)[..12]
                    );
                    if let (Some(waiting), Some((h, _))) = (f.waiting, f.chain) {
                        line.push_str(&format!(
                            "    ·    L1 {}/{}",
                            waiting.depth(h),
                            mesh::l1_depth(net)
                        ));
                    }
                }
                if let Some(e) = s.fault {
                    line.push_str(&format!("   ·   {e:?}"))
                }
                set(hashes, &line);
            } else {
                set(
                    summary,
                    if open {
                        lang::STOPPED.get()
                    } else {
                        lang::M_OFFLINE.get()
                    },
                );
                set(
                    hashes,
                    "IP:port    ·    127.0.0.1 = localhost    ·    IPv4 / IPv6",
                );
            }
            current = if selected {
                draft.as_ref().and_then(|v| mesh.record(v.id).ok())
            } else {
                mesh.confirmed(offset).ok()
            };
            let id = current
                .as_ref()
                .map(|v| v.id)
                .or_else(|| draft.as_ref().filter(|_| selected).map(|v| v.id));
            if id != shown {
                shown = id;
                let entry = if selected {
                    None
                } else {
                    current.as_ref().and_then(|r| tx::verify(net, &r.raw).ok())
                };
                let v = if selected {
                    draft.as_ref()
                } else {
                    entry.as_ref()
                };
                let info = v.map(|v| preview(net, v));
                recipient = v.map(|v| v.recipient);
                set(detail, info.as_deref().unwrap_or(""));
            }
            let finalized = current.as_ref().is_some_and(Record::finalized);
            let position = if selected {
                lang::M_SELECTED.get().to_string()
            } else {
                format!("{}  {}/{}", history, (offset + 1).min(n), n)
            };
            let label = if let Some(r) = &current {
                format!(
                    "{position}   ·   {}  {}/{}   ·   L1  {}/{}   ·   {}",
                    if open { "L2" } else { lang::M_QUORUM.get() },
                    r.votes,
                    r.required,
                    r.l1,
                    r.l1_required,
                    if finalized {
                        lang::M_FINAL.get()
                    } else {
                        lang::M_PENDING.get()
                    }
                )
            } else if selected {
                format!("{position}    ·    {}", lang::M_PRIVATE.get())
            } else {
                position
            };
            set(caption, &label);
            may_publish = selected
                && current.is_none()
                && state.as_ref().is_some_and(|s| {
                    s.unlocked
                        && s.active
                        && !s.leaving
                        && (s.public || s.members >= 3)
                        && draft.as_ref().is_some_and(|v| v.sender == s.own)
                });
            accept = state
                .as_ref()
                .filter(|s| s.unlocked && finalized && Some(s.own) == recipient)
                .map(|s| s.account);
            d.enable(212, may_publish);
            d.enable(214, accept.is_some());
            d.enable(98, !selected && offset > 0);
            d.enable(99, !selected && offset + 1 < n);
            d.enable(213, live && (draft.is_some() || offset > 0));
        }
        let event = d.event(null_mut());
        if busy {
            continue;
        }
        tick = if event == 0 { tick } else { None };
        let job = match event {
            2 => break,
            218 if mesh.status().is_err() => {
                open = !open;
                let same = open == (config.members == mesh::PUBLIC);
                if same {
                    saved(&config);
                    set(bind, &config.bind);
                    set(seeds, &config.peers);
                } else if open {
                    set(roster, lang::P_INFO.get());
                    set(bind, &mesh::public_bind(net));
                    set(seeds, "");
                } else {
                    set(roster, "");
                    set(bind, "127.0.0.1:41580");
                    set(seeds, "");
                }
                set(
                    status,
                    if open {
                        lang::P_HINT.get()
                    } else {
                        lang::D_NEW.get()
                    },
                );
                continue;
            }
            208 => {
                let Ok(i) = account_number(account) else {
                    set(status, lang::L2_INPUT.get());
                    continue;
                };
                if open
                    && !app.confirm(&format!(
                        "{}\n\n{}    {}\n{}    {}",
                        lang::P_JOIN.get(),
                        lang::M_BIND.get(),
                        get(bind),
                        lang::M_SEEDS.get(),
                        get(seeds)
                    ))
                {
                    continue;
                }
                let value = if open {
                    mesh::PUBLIC.to_string()
                } else {
                    get(roster)
                };
                let members =
                    if value.trim() == lang::D_SAVED.get() && config.members.starts_with('@') {
                        config.members.clone()
                    } else {
                        value
                    };
                Job::Start(Settings {
                    account: i,
                    bind: get(bind),
                    peers: get(seeds),
                    members,
                })
            }
            209 => {
                gguf = None;
                Job::Stop
            }
            220 if open && gguf.is_none() => {
                if let Some(path) = Window::file_for(d.handle, lang::P_VERIFY.get(), false) {
                    match PublicJob::start(mesh.clone(), 5, path) {
                        Ok(job) => {
                            gguf = Some(job);
                            set(status, lang::AI_RUNNING.get());
                        }
                        Err(_) => set(status, lang::CANNOT_OPEN.get()),
                    }
                }
                continue;
            }
            215 if open => {
                if let Some(job) = &gguf {
                    job.stop.store(true, Ordering::Release);
                    set(status, lang::CANCELLED.get());
                    continue;
                }
                if let Ok(s) = mesh.status() {
                    let result = if s.mining {
                        mesh.mine(false)
                    } else {
                        let Some(choice) = app.choose(
                            "L2 AI PoW  ·  FP32",
                            &[
                                "CPU  ·  FP32",
                                "GPU  ·  OpenGL 4.3",
                                lang::P_GGUF_MINE.get(),
                                &format!("{}    ·    CPU", lang::P_GGUF_SHARE.get()),
                                &format!("{}    ·    GPU  /  OpenGL 4.3", lang::P_GGUF_SHARE.get()),
                            ],
                        ) else {
                            continue;
                        };
                        if choice >= 2 {
                            if !s.unlocked {
                                set(status, lang::L2_LOCK.get());
                                continue;
                            }
                            if !app.confirm(&format!(
                                "{}\n\nSmolLM2-135M-Instruct Q4_K_M\nQwen2.5-0.5B-Instruct Q4_K_M",
                                lang::P_GGUF_OK.get()
                            )) {
                                continue;
                            }
                            if let Some(path) =
                                Window::file_for(d.handle, lang::CHAT_LOAD.get(), false)
                            {
                                match PublicJob::start(mesh.clone(), choice, path) {
                                    Ok(job) => {
                                        gguf = Some(job);
                                        set(status, lang::AI_RUNNING.get())
                                    }
                                    Err(_) => set(status, lang::CANNOT_OPEN.get()),
                                }
                            }
                            continue;
                        }
                        if !app.confirm(if choice == 0 {
                            lang::P_CPU.get()
                        } else {
                            lang::P_GPU.get()
                        }) {
                            continue;
                        }
                        if choice == 0 {
                            mesh.mine(true)
                        } else {
                            mesh.mine_gpu(ai::gpu::mining_device)
                        }
                    };
                    match result {
                        Ok(()) => set(status, lang::P_ACTIVE.get()),
                        Err(e) => set(status, message(e)),
                    }
                }
                continue;
            }
            219 => {
                let q = match mesh.anchor_quote(payer) {
                    Ok(q) => q,
                    Err(e) => {
                        set(
                            status,
                            match e {
                                Error::Missing => lang::A_FUNDS.get(),
                                Error::Offline => lang::A_SYNC.get(),
                                Error::Conflict | Error::Order => lang::A_ALREADY.get(),
                                _ => message(e),
                            },
                        );
                        continue;
                    }
                };
                let note = format!(
                    "{}\n\n{}    ·    L2 #{}\nSHA3   {}\n\n{}    ·    {} SORA",
                    lang::A_REVIEW.get(),
                    net.name(),
                    q.point.height,
                    display_hash(&q.point.root),
                    if q.ml_dsa { "ML-DSA-44" } else { "ECDSA" },
                    q.fee
                );
                if !app.confirm(&note) {
                    continue;
                }
                Job::Anchor(payer.clone(), q)
            }
            216 if open => {
                if let Ok(s) = mesh.status() {
                    let mut view = String::new();
                    if let Some(f) = s.finality {
                        if let Some((height, hash)) = f.chain {
                            view.push_str(&format!("L1    #{height}    {}\n", display_hash(&hash)));
                        } else {
                            view.push_str(&format!("{}\n", lang::A_SYNC.get()));
                        }
                        view.push_str(&format!(
                            "{}  L2 #{}     ·     {} {}\n",
                            lang::M_FINAL.get(),
                            f.through,
                            lang::A_WAIT.get(),
                            f.eligible
                        ));
                        for (label, r) in [
                            (lang::M_FINAL.get(), f.anchor),
                            (lang::M_PENDING.get(), f.waiting),
                        ] {
                            if let Some(r) = r {
                                view.push_str(&format!("\n{label}    L1 #{}  ({}/{})  →  L2 #{}\nTX   {}\nL1    {}\nL2    {}\n",r.height,r.depth(f.chain.unwrap().0),s.required,r.point.height,display_hash(&r.txid),display_hash(&r.block),display_hash(&r.point.root)));
                            }
                        }
                    }
                    if let Some(a) = s.ai {
                        let device = if s.mining || a.failed {
                            a.device()
                        } else {
                            "OFF"
                        };
                        view.push_str(&format!(
                            "\nAI PoW   × {}    ·    FP32   1 + 8    ·    {}\n",
                            a.blocks, device
                        ));
                        view.push_str(&format!(
                            "GGUF v3   × {}    ·    PoW +{}\nTransformer v4   × {}    ·    PoW +{}\n",
                            a.gguf_blocks - a.transformer_blocks,
                            a.gguf_work - a.transformer_work,
                            a.transformer_blocks,a.transformer_work
                        ));
                        if let Some(p) = a.tip_profile {
                            view.push_str(p.name);
                            if let Some(t) = a.transformer_token {
                                view.push_str(&format!(
                                    "   ·   {} + {}   ·   token {t}",
                                    p.layers() / 2,
                                    p.layers() / 2
                                ));
                            }
                            view.push('\n');
                        }
                        if let (Some([x, y]), Some([lo, hi])) = (a.logits, a.forecast_ms()) {
                            view.push_str(&format!(
                                "P50   {lo} ms    ·    P90   {hi} ms    ·    Q12   {x} / {y}\n"
                            ));
                        }
                        view.push_str(&format!(
                            "Model   {}\n",
                            display_hash(&sorachan::paiq::compute::work::fingerprint())
                        ));
                    }
                    app.report(
                        lang::P_DETAILS.get(),
                        &format!(
                            "{}    L2 #{}\nSHA3   {}\nPoW   {}\nL2 / L1   {}   {}\n{}   {}\n\n{view}\n{}",
                            net.name(),
                            s.height.unwrap_or_default(),
                            display_hash(&s.root),
                            s.work,
                            lang::P_DEPTH.get(),
                            s.required,
                            lang::P_REORG.get(),
                            s.reorgs,
                            lang::P_SAFETY.get()
                        ),
                    )
                }
                continue;
            }
            215 => {
                match mesh.invitation() {
                    Ok(code) => app.report(lang::D_SECRET.get(), &code),
                    Err(e) => set(status, message(e)),
                }
                continue;
            }
            216 => {
                if !app.confirm(lang::D_LEAVE_CONFIRM.get()) {
                    continue;
                }
                Job::Leave
            }
            217 => {
                match mesh.participants() {
                    Ok(rows) => {
                        let mut body = String::new();
                        if let Ok(s) = mesh.status() {
                            body.push_str(&format!(
                                "L2   {}\nSHA3   {}\n\n",
                                display_hash(&s.group),
                                display_hash(&s.root)
                            ));
                        }
                        for row in rows {
                            let hop = match row.hops {
                                Some(0) => "HD".into(),
                                Some(n) => format!("{n} hop"),
                                None => "—".into(),
                            };
                            body.push_str(&format!(
                                "{}   {}\n{}\n\n",
                                hop,
                                if row.offering { "FP32" } else { "" },
                                row.address.encode(net)
                            ));
                        }
                        app.report(lang::D_MEMBERS.get(), &body)
                    }
                    Err(e) => set(status, message(e)),
                }
                continue;
            }
            101 => {
                unlock(&d, wallet, status);
                continue;
            }
            212 if may_publish => {
                if open && !app.confirm(&format!("{}\n\n{}", lang::P_RELEASE.get(), get(detail))) {
                    continue;
                }
                Job::Publish(proposal.clone().unwrap())
            }
            213 => {
                selected = !selected && draft.is_some();
                offset = 0;
                continue;
            }
            214 if accept.is_some() => {
                Job::Accept(accept.unwrap(), current.as_ref().unwrap().raw.clone())
            }
            98 => {
                offset = offset.saturating_sub(1);
                continue;
            }
            99 => {
                offset += 1;
                continue;
            }
            _ => continue,
        };
        for id in [
            2, 98, 99, 101, 208, 209, 212, 213, 214, 215, 216, 217, 218, 219, 220, 615, 616, 617,
            618,
        ] {
            d.enable(id, false)
        }
        set(status, lang::AI_RUNNING.get());
        busy = true;
        if tx.send(job).is_err() {
            break;
        }
    }
}
