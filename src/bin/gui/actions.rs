//! Shared dialog flows. No wallet or network I/O on the window thread.
use super::*;
use sorachan::payment::Address;

fn password(ui: &Ui) -> Option<Secret> {
    let pass = ui.prompt(lang::PASSWORD_NEW.get(), "", true)?;
    if !(12..=1024).contains(&pass.len()) {
        ui.notice(lang::LENGTH.get());
        return None;
    }
    if pass != ui.prompt(lang::REPEAT.get(), "", true)? {
        ui.notice(lang::NO_MATCH.get());
        return None;
    }
    Some(pass)
}
fn name(ui: &Ui, net: Network) -> Option<Profile> {
    let name = ui.prompt(lang::PROFILE_NAME.get(), "", false)?;
    Some(Profile {
        net,
        name: name.trim().to_owned(),
    })
}
fn backup(ui: &Ui) -> Option<PathBuf> {
    let path = ui.file(lang::SAVE_BACKUP.get(), true)?;
    if path.exists() {
        ui.notice(lang::NO_OVERWRITE.get());
        return None;
    }
    Some(path)
}
fn sync(ui: &Ui, s: &State) -> Option<Job> {
    let offline = s.info["offline"] == true;
    if !offline && CORE {
        return match ui.choose(
            lang::SYNC_TITLE.get(),
            &[
                lang::STOP_SYNC.get(),
                if s.profile.net == Network::Main {
                    lang::RETRY.get()
                } else {
                    lang::TEST_RETRY.get()
                },
                lang::SYNC_HASH.get(),
            ],
        )? {
            0 => Some(Job::Connect(None)),
            1 => {
                if s.info["pending"] != 0 && !ui.confirm(lang::RECONNECT.get()) {
                    return None;
                }
                Some(Job::Connect(Some(String::new())))
            }
            _ => {
                details(ui, s);
                None
            }
        };
    }
    if !offline {
        return ui
            .confirm(lang::DISCONNECT.get())
            .then_some(Job::Connect(None));
    }
    let main = s.profile.net == Network::Main;
    let imported = s.info["cpppeers"].as_u64().unwrap_or_default();
    let mut choices = vec![
        if main {
            lang::DISCOVER.get()
        } else {
            lang::DEFAULT_PEER.get()
        },
        lang::MANUAL_PEER.get(),
        lang::CPP_CHAIN.get(),
        lang::BLOCK_FILE.get(),
    ];
    if main {
        choices.push(lang::CPP_PEERS.get());
        if imported > 0 {
            choices.push(lang::CLEAR_PEERS.get());
        }
    }
    let peer = match ui.choose(lang::SYNC_TITLE.get(), &choices)? {
        2 => {
            let path = ui.file(lang::CPP_FILE.get(), false)?;
            return ui
                .confirm(&tf!(IMPORT_CONFIRM, s.profile.net.name(), path.display()))
                .then_some(Job::ImportCpp(path));
        }
        4 if main => {
            let path = ui.file(lang::PEER_FILE.get(), false)?;
            return ui
                .confirm(&tf!(PEER_CONFIRM, path.display()))
                .then_some(Job::ImportPeers(path));
        }
        5 if main => {
            return ui
                .confirm(&tf!(CLEAR_PROMPT, imported))
                .then_some(Job::ClearPeers);
        }
        0 => String::new(),
        1 => {
            let p = ui.prompt(
                lang::PEER_ADDRESS.get(),
                if main { sorachan::MAINNET_PEERS[0] } else { "" },
                false,
            )?;
            let addr = p.trim();
            if addr.split(',').count() > 16
                || !addr.split(',').all(|peer| {
                    peer.trim().rsplit_once(':').is_some_and(|(h, p)| {
                        !h.is_empty()
                            && h.len() <= 255
                            && h.bytes()
                                .all(|b| b.is_ascii_alphanumeric() || b".-:[]".contains(&b))
                            && p.parse::<u16>().is_ok_and(|n| n > 0)
                    })
                })
            {
                ui.notice(&tf!(EXAMPLE, s.profile.net.p2p_port()));
                return None;
            }
            addr.to_owned()
        }
        _ => {
            return Some(Job::Import(ui.file(lang::BLOCKS.get(), false)?));
        }
    };
    let peers = tf!(IMPORTS, imported, sorachan::MAINNET_PEERS.join("\n"));
    let display = if peer.is_empty() && main {
        &peers
    } else if peer.is_empty() {
        lang::DEFAULTS.get()
    } else {
        &peer
    };
    let prompt = tf!(
        PEER_PROMPT,
        display,
        s.profile.net.name(),
        s.info["pending"]
    );
    ui.confirm(&prompt).then_some(Job::Connect(Some(peer)))
}

pub(super) fn choose(
    ui: &Ui,
    store: &Storage,
    s: Option<&State>,
    net: Network,
    event: Event,
) -> Option<Job> {
    if event == Event::Settings {
        let mut choices = vec![
            lang::SWITCH_PROFILE.get(),
            lang::NEW_PROFILE.get(),
            if net == Network::Test {
                lang::USE_MAIN.get()
            } else {
                lang::USE_TEST.get()
            },
            lang::LOCATIONS.get(),
            lang::SYNC_HASH.get(),
        ];
        let language_option = format!("{}    /    Language", lang::LANGUAGE.get());
        if CORE {
            choices.push(lang::FOLDER.get());
            choices.push(if lang::LANGUAGE.get() == "Language" {
                "Language"
            } else {
                language_option.as_str()
            });
        }
        #[cfg(windows)]
        let disabled = s.is_some_and(|s| s.info["p2p"]["disabled"] == true);
        #[cfg(windows)]
        if CORE && s.is_some() {
            choices.push(if disabled {
                lang::ALLOW_PEERS.get()
            } else {
                lang::STOP_LISTEN.get()
            });
        }
        return match ui.choose(lang::PREFERENCES.get(), &choices)? {
            #[cfg(windows)]
            7 => Some(Job::Listen(disabled)),
            0 => {
                let names = store.profiles(net);
                if names.is_empty() {
                    ui.notice(lang::NO_PROFILE.get());
                    return None;
                }
                let mut at = 0;
                loop {
                    let mut page: Vec<_> =
                        names.iter().skip(at).take(6).map(String::as_str).collect();
                    if at + 6 < names.len() {
                        page.push(lang::NEXT_PAGE.get())
                    }
                    let i = ui.choose(lang::SELECT_PROFILE.get(), &page)?;
                    if i == 6 {
                        at += 6;
                        continue;
                    }
                    return Some(Job::Open(Profile {
                        net,
                        name: names[at + i].clone(),
                    }));
                }
            }
            1 => {
                let p = name(ui, net)?;
                if store.db(&p).exists() {
                    ui.notice(lang::IN_USE.get());
                    return None;
                }
                Some(Job::Open(p))
            }
            2 => {
                let net = if net == Network::Test {
                    Network::Main
                } else {
                    Network::Test
                };
                if net == Network::Main && !ui.confirm(lang::WARN_MAIN.get()) {
                    return None;
                }
                Some(Job::Open(Profile {
                    net,
                    name: "default".into(),
                }))
            }
            4 => {
                if let Some(s) = s {
                    details(ui, s);
                } else {
                    ui.notice(lang::SYNC_STOPPED.get());
                }
                None
            }
            #[cfg(windows)]
            6 => {
                let mut names = vec![lang::AUTOMATIC.get()];
                names.extend(lang::NAMES);
                let selected = ui.choose(lang::LANGUAGE.get(), &names)?;
                if lang::choose(&store.home, selected).is_err() {
                    ui.notice(lang::SAVE_FAIL.get());
                    return None;
                }
                ui.relabel();
                if let Some(state) = s {
                    render(ui, state);
                } else {
                    ui.network(net, lang::STARTUP_ERROR.get(), true);
                    ui.diagnostics(&Value::Null, lang::SYNC_ERROR.get());
                }
                None
            }
            #[cfg(windows)]
            5 => {
                let path = s
                    .map(|s| store.db(&s.profile))
                    .and_then(|p| p.parent().map(|p| p.to_owned()))
                    .unwrap_or_else(|| store.home.clone());
                ui.open_dir(&path);
                None
            }
            _ => {
                if let Some(state) = s {
                    let v = &state.info;
                    let path = store.db(&state.profile);
                    let location = if CORE {
                        let wallet = path.with_file_name("walletsql.dat");
                        let size = |p: &std::path::Path| {
                            p.metadata()
                                .map(|m| format!("{:.2} MB", m.len() as f64 / 1e6))
                                .unwrap_or_else(|_| lang::UNAVAILABLE.get().into())
                        };
                        tf!(
                            LOCATION,
                            size(&path),
                            path.display(),
                            size(&wallet),
                            wallet.display()
                        )
                    } else {
                        path.display().to_string()
                    };
                    let mut info = tf!(CURRENCY, net.name(), state.profile.name);
                    for (label, kind, available) in [
                        ("ECDSA", "classic", "ecdsa"),
                        ("PQC - PAIQ (v1–v4)", "hybrid", "pqc"),
                    ] {
                        info += &tf!(
                            BREAKDOWN,
                            label,
                            v[available],
                            v[kind]["balance"],
                            v[kind]["immature"],
                            v[kind]["held"]
                        );
                    }
                    info += &tf!(
                        PQC_INFO,
                        location,
                        v["v4funds"],
                        v["choicefunds"],
                        v["messagefunds"]
                    );
                    #[cfg(windows)]
                    ui.report(lang::LOCATIONS.get(), &info);
                    #[cfg(not(windows))]
                    ui.notice(&info);
                } else {
                    ui.notice(&store.home.to_string_lossy())
                }
                None
            }
        };
    }
    if event == Event::Refresh {
        if CORE && let Some(state) = s {
            details(ui, state);
            return None;
        }
        return Some(Job::Refresh);
    }
    if event == Event::Restore {
        let legacy = ui.choose(
            lang::RESTORE_TO.get(),
            &[lang::RUST_BACKUP.get(), lang::LEGACY_BACKUP.get()],
        )? == 1;
        let path = ui.file(lang::TRUSTED.get(), false)?;
        let profile = name(ui, net)?;
        if !ui.confirm(&tf!(
            RESTORE_CONFIRM,
            net.name(),
            profile.name,
            path.display()
        )) {
            return None;
        }
        let old = if legacy {
            Some(ui.prompt(lang::OLD_PASS.get(), "", true)?)
        } else {
            None
        };
        let pass = if legacy {
            password(ui)?
        } else {
            ui.prompt(lang::BACKUP_PASS.get(), "", true)?
        };
        return Some(Job::Restore(profile, path, old, pass));
    }
    let Some(s) = s else {
        ui.notice(if CORE {
            lang::RETRY_OPEN.get()
        } else {
            lang::RETRY_NODE.get()
        });
        return None;
    };
    if event == Event::Sync {
        return sync(ui, s);
    }
    if event == Event::Create {
        if s.info["wallet"] == true {
            ui.notice(lang::EXISTING_WALLET.get());
            return None;
        }
        return Some(Job::Access(Some(password(ui)?), true));
    }
    if s.info["wallet"] != true {
        ui.notice(lang::CREATE_FIRST.get());
        return None;
    }
    if s.info["mint"]["active"] == true {
        if event == Event::Lock {
            return Some(Job::Access(None, false));
        }
        if matches!(event, Event::NewMlDsa | Event::New) {
            ui.notice(lang::STOP_FIRST.get());
            return None;
        }
    }
    let locked = s.info["locked"] == true;
    match event {
        Event::Lock if locked => Some(Job::Access(
            Some(ui.prompt(lang::TIMED_PASS.get(), "", true)?),
            false,
        )),
        Event::Lock => Some(Job::Access(None, false)),
        Event::Backup => Some(Job::Backup(backup(ui)?)),
        Event::NewMlDsa | Event::New => {
            let pass = if locked {
                Some(ui.prompt(lang::NEW_RECEIVING.get(), "", true)?)
            } else {
                None
            };
            Some(Job::Receive(pass, event == Event::NewMlDsa))
        }
        Event::Addresses => Some(Job::Addresses(0)),
        Event::History => Some(
            if ui.choose(
                lang::HISTORY.get(),
                &[lang::RECENT.get(), lang::OUTBOX.get()],
            )? == 0
            {
                Job::History
            } else {
                Job::Pending
            },
        ),
        _ => None,
    }
}
pub(super) fn addresses(ui: &Ui, net: Network, list: Vec<String>, offset: usize) -> Option<Job> {
    if list.is_empty() {
        ui.notice(lang::NO_ADDRESS.get());
        return None;
    }
    let mut names: Vec<_> = list.iter().take(6).map(String::as_str).collect();
    if list.len() > 6 {
        names.push(lang::NEXT_PAGE.get())
    }
    let choice = ui.choose(lang::V4_ADDRESSES.get(), &names)?;
    if choice == 6 {
        return Some(Job::Addresses(offset + 6));
    }
    let address = &list[choice];
    if matches!(net.address(address), Ok(Address::Qai(_))) {
        ui.set_address(address);
        if let Err(e) = generate(ui, net) {
            ui.status(message(e))
        }
    }
    None
}
pub(super) fn confirm(
    ui: &Ui,
    state: Option<&State>,
    addr: String,
    amount: Amount,
    q: &Value,
) -> Option<Job> {
    let s = state?;
    let digest = q["plan"].as_str()?;
    sorachan::parse_hash(digest).ok()?;
    let warn = if q["onetime"] == true {
        lang::SINGLE_WARNING.get()
    } else {
        ""
    };
    let relay = if s.info["offline"] == true {
        lang::OFFLINE_QUEUE.get()
    } else {
        lang::IRREVERSIBLE.get()
    };
    let mode = if q["v4only"] == true {
        lang::ONLY_ML.get()
    } else {
        lang::AUTO_SELECT.get()
    };
    if !ui.confirm(&tf!(
        PAYMENT_PROMPT,
        addr,
        amount,
        mode,
        relay,
        warn,
        s.profile.net.name(),
        s.profile.name,
        q["fee"].as_number()?,
        q["total"].as_number()?,
        q["inputs"],
        q["v4"]
    )) {
        return None;
    }
    let pass = if s.info["locked"] == true {
        Some(ui.prompt(lang::SIGN_PASS.get(), "", true)?)
    } else {
        None
    };
    Some(Job::Confirm(
        addr,
        amount,
        digest.to_owned(),
        q["v4only"].as_bool()?,
        pass,
    ))
}
pub(super) fn render(ui: &Ui, s: &State) {
    let v = &s.info;
    let key = if v["wallet"] != true {
        lang::MISSING_WALLET.get()
    } else if v["mint"]["active"] == true {
        match v["mint"]["state"].as_str() {
            Some("search") => lang::STAKE_SEARCH.get(),
            Some("peers") => lang::STAKE_PEER.get(),
            Some("inputs") => lang::STAKE_INPUTS.get(),
            Some("pending") => lang::STAKE_PENDING.get(),
            _ => lang::STAKE_WAIT.get(),
        }
    } else if v["mint"]["state"] == "error" {
        lang::STAKE_FAIL.get()
    } else if v["mint"]["state"] == "expired" {
        lang::EXPIRED.get()
    } else if v["locked"] == true {
        lang::LOCKED.get()
    } else {
        lang::UNLOCKED.get()
    };
    let sync = sync_label(v);
    #[cfg(windows)]
    ui.diagnostics(v, &diagnostic_line(v));
    ui.network(
        s.profile.net,
        &tf!(
            SUMMARY,
            key,
            sync,
            s.profile.name,
            v["pending"],
            if CORE {
                tf!(TOTAL_BALANCE, v["automaticbalance"])
            } else {
                String::new()
            }
        ),
        v["locked"] == true && v["mint"]["active"] != true,
    );
    ui.summary(&[
        format!(
            "{} SORA",
            if CORE {
                &v["ecdsa"]
            } else {
                &v["automaticbalance"]
            }
        ),
        format!("{} SORA", if CORE { &v["pqc"] } else { &v["stake"] }),
        v["blocks"].to_string(),
        v["connections"].to_string(),
    ]);
}

fn sync_label(v: &Value) -> String {
    if v["offline"] == true {
        return if v["isolated"] == true {
            lang::ISOLATED.get()
        } else {
            lang::OFFLINE.get()
        }
        .into();
    }
    if v["sync"]["phase"] == "retry" {
        return lang::RETRYING.get().into();
    }
    if v["discovery"]["resolving"].as_u64().is_some_and(|n| n > 0) && v["connections"] == 0 {
        return lang::DISCOVERY.get().into();
    }
    if v["lastsync"] == false && v["connections"] == 0 {
        return match v["syncerror"].as_str() {
            Some("refused") => lang::REFUSED.get(),
            Some("timeout") => lang::NO_RESPONSE.get(),
            Some("closed") => lang::DISCONNECTED.get(),
            _ => lang::UNMATCHED.get(),
        }
        .into();
    }
    let h = v["blocks"].as_u64().unwrap_or_default();
    if let Some(t) = v["peerheight"].as_u64() {
        if t > h {
            return tf!(
                SYNCING,
                h,
                t,
                format_args!("{:.1}", h as f64 * 100. / t as f64)
            );
        }
        if v["ready"] == true {
            return tf!(MATCHED, t);
        }
        if v["lastsync"] == true {
            return lang::STALE.get().into();
        }
        return lang::CHECKING_PEERS.get().into();
    }
    lang::CONNECTING.get().into()
}

fn details(ui: &Ui, state: &State) {
    let net = state.profile.net;
    let v = &state.info;
    let diagnostic = diagnostic_line(v);
    let last = v["verifiedpeer"].as_str().unwrap_or(lang::UNKNOWN.get());
    let target = v["peerheight"]
        .as_u64()
        .map(|h| h.to_string())
        .unwrap_or(lang::NOT_FETCHED.get().into());
    let status = sync_label(v);
    let d = &v["discovery"];
    let mut extra = if d.is_object() {
        tf!(
            SOURCES,
            d["candidates"],
            d["imported"],
            d["learned"],
            d["cached"],
            d["dns"],
            d["attempts"],
            d["resolving"]
        )
    } else if let Some(count) = v["cpppeers"].as_u64() {
        tf!(IMPORTED_COUNT, count)
    } else {
        String::new()
    };
    let p2p = &v["p2p"];
    if p2p.is_object() {
        let listener = if p2p["binderror"] == true {
            lang::BIND_FAIL.get()
        } else {
            p2p["listen"].as_str().unwrap_or("—")
        };
        let mut lines = tf!(
            P2P_STATE,
            p2p["outbound"],
            p2p["inbound"],
            listener,
            p2p["txsent"],
            p2p["blockssent"]
        );
        if let Some(peers) = v["peerlist"].as_array() {
            for p in peers {
                lines.push_str(if p["inbound"] == true {
                    "
←  "
                } else {
                    "
→  "
                });
                lines.push_str(p["addr"].as_str().unwrap_or("—"));
            }
        }
        extra.insert_str(0, &lines);
    }
    let time = v["tiptime"].as_u64().unwrap_or_default();
    let age = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
        - time as i64;
    let elapsed = if v["blocks"] == 0 {
        lang::GENESIS.get().to_string()
    } else if age < 0 {
        tf!(FUTURE, -age)
    } else if age >= 86400 {
        tf!(DAYS_AGO, age / 86400, age / 3600 % 24)
    } else {
        tf!(HOURS_AGO, age / 3600, age / 60 % 60)
    };
    if let Some(n) = v["sync"]["lastblock"].as_u64() {
        extra.push_str(&tf!(LAST_SAVED, n));
    }
    if v["sync"]["phase"] != "retry" && v["sync"]["failure"].is_object() {
        extra.push_str(&tf!(LAST_FAIL, failure_line(&v["sync"]["failure"])));
    }
    if let Some(index) = v["blockindex"].as_str() {
        extra.push_str(&tf!(INDEX, index));
    }
    let body = tf!(
        SYNC_REPORT,
        status,
        diagnostic,
        last,
        target,
        elapsed,
        extra,
        net.name(),
        v["blocks"],
        v["bestblockhash"].as_str().unwrap_or(""),
        v["v4funds"]
    );
    #[cfg(windows)]
    ui.report(lang::SYNC_DETAIL.get(), &body);
    #[cfg(not(windows))]
    ui.notice(&body);
}
fn step(p: &str) -> &'static str {
    match p {
        "dns" => lang::RESOLUTION.get(),
        "tcp" => lang::TCP.get(),
        "handshake" => lang::HANDSHAKE.get(),
        "inventory" => lang::INVENTORY.get(),
        "blocks" => lang::DOWNLOAD.get(),
        "verify" => lang::VALIDATION.get(),
        "peers" => lang::CANDIDATES.get(),
        "tip" => lang::TIP_CHECK.get(),
        "relay" => lang::RELAY_CHECK.get(),
        _ => lang::FIND_PEERS.get(),
    }
}
fn failure_line(f: &Value) -> String {
    let why = match f["problem"].as_str().unwrap_or("") {
        "dns" => lang::DNS_FAIL.get(),
        "refused" => lang::CONNECTION_REFUSED.get(),
        "unreachable" => lang::UNREACHABLE.get(),
        "denied" => lang::ACCESS_DENIED.get(),
        "closed" => lang::PEER_CLOSED.get(),
        "timeout" => lang::TIMEOUT.get(),
        "protocol" => lang::PROTOCOL.get(),
        "clock" => lang::CLOCK.get(),
        "database" => lang::DATABASE.get(),
        "validation" => lang::INVALID_BLOCK.get(),
        "behind" => lang::BEHIND.get(),
        "empty" => lang::NO_BLOCK.get(),
        "mismatch" => lang::TIP_MISMATCH.get(),
        _ => lang::NOT_VERIFIED.get(),
    };
    let at = step(f["phase"].as_str().unwrap_or(""));
    let addr = f["peer"].as_str().unwrap_or("");
    let height = if f["phase"] == "verify" {
        tf!(VERIFIED, f["height"])
    } else {
        String::new()
    };
    tf!(
        HALTED,
        at,
        why,
        height,
        addr,
        f["age"].as_u64().unwrap_or(0)
    )
}
fn diagnostic_line(v: &Value) -> String {
    let s = &v["sync"];
    let phase = s["phase"].as_str().unwrap_or("discovery");
    let peer = s["peer"].as_str().unwrap_or("");
    let delay = s["elapsed"].as_u64().unwrap_or(0);
    match phase {
        "offline" => lang::OFFLINE_HELP.get().into(),
        "retry" => {
            let cause = failure_line(&s["failure"]);
            match v["discovery"]["due"].as_u64() {
                Some(due) if due > 15 => tf!(RETRY_AFTER, cause, due),
                _ => tf!(RETRY_AUTO, cause),
            }
        }
        "matched" if s["held"].as_u64().unwrap_or_default() > 0 => lang::HELD_QUEUE.get().into(),
        "matched" => tf!(WAITING, v["verifiedpeer"].as_str().unwrap_or("")),
        "stale" => lang::STALE_HELP.get().into(),
        "discovery" if v["discovery"].is_object() => tf!(
            FOUND_PEERS,
            v["discovery"]["dns"],
            v["discovery"]["candidates"]
        ),
        _ => tf!(PHASE, step(phase), peer, delay),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn visible_sync_stages_and_failure() {
        let mut v = json!({"blocks": 501, "peerheight": 1002, "connections": 1,
            "sync": {"phase": "blocks","peer":"127.0.0.1:21587","elapsed":6}});
        assert!(sync_label(&v).contains("50.0%"));
        assert!(diagnostic_line(&v).contains("受信中　127.0.0.1:21587　6 秒経過"));
        v["sync"] = json!({"phase":"retry","failure":{"phase":"handshake",
            "problem":"timeout","peer":"127.0.0.1:21587","age":11}});
        let line = diagnostic_line(&v);
        for part in [
            "接続交渉",
            "応答なし",
            "127.0.0.1:21587",
            "11 秒前",
            "自動再試行",
        ] {
            assert!(line.contains(part));
        }
        v["sync"]["phase"] = json!("stale");
        assert!(diagnostic_line(&v).contains("送金停止中"));
    }
}
