//! Windows wallet lists. Pages come from the same locked node as the balances.
use super::*;
use serde_json::json;
const SIZE: usize = 7;

#[derive(Clone, Copy)]
pub(super) struct Page {
    kind: &'static str,
    offset: usize,
}
impl Page {
    pub(super) fn new(kind: &'static str) -> Self {
        Self { kind, offset: 0 }
    }
}
pub(super) struct Table {
    pub title: String,
    pub subtitle: String,
    pub columns: Vec<&'static str>,
    pub empty: &'static str,
    pub rows: Vec<String>,
    pub action: Option<&'static str>,
    pub previous: bool,
    pub next: bool,
    pub staking: bool,
}
pub(super) fn load(client: &Client, p: Page) -> Reply {
    let data = client.local("desktoplist", &json!([p.kind, p.offset]).to_string())?;
    Ok(Update::List(p, data))
}
fn text<'a>(v: &'a Value, key: &str) -> &'a str {
    v[key].as_str().unwrap_or("—")
}
fn category(v: &Value) -> &'static str {
    match text(v, "category") {
        "stake" => lang::STAKE.get(),
        "mining" => lang::MINING.get(),
        "send" => lang::SEND.get(),
        _ => lang::CREDIT.get(),
    }
}
fn status(v: &Value) -> String {
    match text(v, "state") {
        "pending" => match text(v, "relay") {
            "held" => lang::HELD.get(),
            "sent" => lang::SENT.get(),
            "echoed" => lang::RECEIVED.get(),
            _ => lang::QUEUED.get(),
        }
        .into(),
        "conflicted" => lang::CONFLICT.get().into(),
        _ if v["remaining"] != 0 => tf!(REMAINING, v["remaining"]),
        _ => tf!(CONFIRMATIONS, v["confirmations"]),
    }
}
fn value(v: &Value) -> String {
    if v["net"].is_number() {
        v["net"].to_string()
    } else {
        format!("−{}", v["amount"])
    }
}
fn mint_state(m: &Value) -> &'static str {
    match text(m, "state") {
        "sync" => lang::WAITING_TIP.get(),
        "peers" => lang::WAITING_PEERS.get(),
        "inputs" => lang::WAITING_COINS.get(),
        "search" => lang::SEARCHING.get(),
        "pending" => lang::AWAIT_ACCEPT.get(),
        "clock" => lang::WAITING_TIME.get(),
        "expired" => lang::EXPIRED_LOCK.get(),
        "error" => lang::STOPPED_ERROR.get(),
        _ => lang::STOPPED.get(),
    }
}
fn last_mint(m: &Value) -> String {
    let last = &m["last"];
    let status = match text(last, "state") {
        "pending" => lang::AWAIT_ACCEPT.get(),
        "orphan" => lang::ORPHAN.get(),
        "accepted" => lang::ACCEPTED.get(),
        _ => return lang::NONE.get().into(),
    };
    tf!(
        LAST_MINT,
        last["height"],
        status,
        last["reward"],
        last["inputs"]
    )
}
fn staking_detail(ui: &Ui, data: &Value) {
    let m = &data["mint"];
    let st = &data["stake"];
    let last = st["last"]
        .as_u64()
        .map(|h| h.to_string())
        .unwrap_or_else(|| lang::NOT_SEEN.get().into());
    let included = m["last"]["transactions"]
        .as_u64()
        .map(|n| n.to_string())
        .unwrap_or_else(|| "—".into());
    let pool = tf!(POOL, m["mempool"], m["poolbytes"], included);
    let detail = tf!(
        STAKE_DETAIL,
        mint_state(m),
        m["peers"],
        m["required"],
        st["height"],
        last,
        last_mint(m),
        text(&m["last"], "hash")
    );
    ui.report(lang::STAKE_DETAILS.get(), &format!("{pool}\n\n{detail}"));
}
fn table(s: &State, p: Page, v: &Value, rows: &[Value]) -> Table {
    let info = &s.info;
    let book = matches!(p.kind, "receive" | "send");
    let (title, subtitle, empty, action) = match p.kind {
        "receive" => (
            lang::RECEIVERS.get(),
            lang::RECEIVER_NOTE.get().into(),
            lang::NO_RECEIVERS.get(),
            None,
        ),
        "send" => (
            lang::DESTINATIONS.get(),
            lang::CONTACT_NOTE.get().into(),
            lang::NO_CONTACTS.get(),
            Some(lang::ADD_CONTACT.get()),
        ),
        "stake" => {
            let st = &v["stake"];
            let mint = &v["mint"];
            let active = mint["active"] == true;
            let seconds = mint["seconds"].as_u64().unwrap_or(0);
            let remain = if active {
                tf!(MINUTES_LEFT, seconds.div_ceil(60))
            } else {
                String::new()
            };
            (
                lang::STAKE_HISTORY.get(),
                tf!(
                    STAKE_OVERVIEW,
                    mint_state(mint),
                    remain,
                    mint["peers"],
                    mint["required"],
                    mint["attempts"],
                    st["height"],
                    st["count"],
                    st["eligible"],
                    mint["depth"],
                    st["age_hours"],
                    st["waiting"],
                    info["stake"],
                    st["maturity"],
                    last_mint(mint)
                ),
                lang::NO_STAKE.get(),
                Some(if active {
                    lang::STOP_STAKE.get()
                } else {
                    lang::START_STAKE.get()
                }),
            )
        }
        "pending" => (
            lang::OUTBOX.get(),
            tf!(PENDING_NOTE, info["pending"]),
            lang::NO_PENDING.get(),
            Some(lang::SHOW_ALL.get()),
        ),
        _ => (
            lang::TX_HISTORY.get(),
            tf!(HISTORY_NOTE, info["blocks"], info["pending"]),
            lang::NO_TRANSACTIONS.get(),
            Some(lang::FILTER_PENDING.get()),
        ),
    };
    let items = rows
        .iter()
        .take(SIZE)
        .map(|row| {
            if book {
                let kind = text(row, "kind");
                let label = row["label"]
                    .as_str()
                    .filter(|s| !s.is_empty())
                    .unwrap_or(lang::NO_LABEL.get());
                let extra = if row["used"] == true {
                    lang::USED.get()
                } else {
                    ""
                };
                format!("{kind}{extra}\t{label}\t{}", text(row, "address"))
            } else {
                let id = text(row, "txid");
                let time = text(row, "time");
                format!(
                    "{}\t{}\t{}\t{}\t{}…{}",
                    time.get(..16).unwrap_or(time),
                    category(row),
                    value(row),
                    status(row),
                    id.get(..10).unwrap_or(""),
                    id.get(56..).unwrap_or("")
                )
            }
        })
        .collect();
    Table {
        title: tf!(PAGE, title, s.profile.net.name(), p.offset / SIZE + 1),
        subtitle,
        empty,
        action,
        previous: p.offset > 0,
        next: rows.len() > SIZE,
        staking: p.kind == "stake",
        rows: items,
        columns: if book {
            vec![lang::KIND.get(), lang::LABEL.get(), lang::ADDRESS.get()]
        } else {
            vec![
                lang::DATE.get(),
                lang::TX.get(),
                lang::NET_VALUE.get(),
                lang::STATUS.get(),
                lang::TX_ID.get(),
            ]
        },
    }
}
fn detail(ui: &Ui, r: &Value) {
    let mut body = tf!(
        TX_HEADER,
        category(r),
        text(r, "time"),
        status(r),
        text(r, "txid")
    );
    if let Some(h) = r["height"].as_u64() {
        body += &tf!(
            TX_SUMMARY,
            h,
            r["confirmations"],
            r["net"],
            text(r, "block")
        );
    }
    if r["amount"].is_number() {
        body += &tf!(PAYMENT, r["amount"], r["fee"], text(r, "address"));
    } else if let Some(a) = r["address"].as_str() {
        body += &tf!(RECEIVER, a, r["recipients"]);
    }
    if r["remaining"] != 0 {
        body += &tf!(MATURE_IN, r["remaining"]);
    }
    ui.report(lang::TRANSACTION_DETAIL.get(), &body);
}
fn edit_label(ui: &Ui, p: Page, address: &str, initial: &str) -> Option<Job> {
    let label = ui.prompt(lang::EDIT_LABEL.get(), initial, false)?;
    if label.chars().count() > 40 || label.chars().any(char::is_control) {
        ui.notice(lang::LABEL_ERROR.get());
        return None;
    }
    Some(Job::Label(
        Page::new(p.kind),
        p.kind,
        address.into(),
        label.to_string(),
    ))
}

pub(super) fn show(ui: &Ui, s: &State, p: Page, data: &Value) -> Option<Job> {
    let rows = data["rows"].as_array()?;
    let list = table(s, p, data, rows);
    let net = s.profile.net;
    loop {
        let choice = ui.table(&list)?;
        let row = match choice {
            40 if list.previous => {
                return Some(Job::List(Page {
                    offset: p.offset - SIZE,
                    ..p
                }));
            }
            41 if list.next => {
                return Some(Job::List(Page {
                    offset: p.offset + SIZE,
                    ..p
                }));
            }
            43 if p.kind == "stake" => return Some(Job::List(p)),
            44 if p.kind == "stake" => {
                staking_detail(ui, data);
                continue;
            }
            42 if p.kind == "stake" => {
                if data["mint"]["active"] == true {
                    return Some(Job::Access(None, false));
                }
                if s.info["wallet"] != true {
                    ui.report(lang::START_TITLE.get(), lang::NEED_WALLET.get());
                    continue;
                }
                if s.info["offline"] == true {
                    ui.report(lang::START_TITLE.get(), lang::NEED_SYNC.get());
                    continue;
                }
                let choice = ui.choose(
                    lang::STAKE_DURATION.get(),
                    &[
                        lang::ONE_HOUR.get(),
                        lang::EIGHT_HOURS.get(),
                        lang::DAY.get(),
                    ],
                )?;
                let seconds = *([3600, 28800, 86400].get(choice)?);
                let confirm = tf!(STAKE_CONFIRM, net.name(), seconds / 3600);
                ui.choose(lang::MINT_NOTE.get(), &[&confirm])?;
                return Some(Job::Mint(
                    ui.prompt(lang::STAKE_PASS.get(), "", true)?,
                    seconds,
                ));
            }
            42 if p.kind == "send" => {
                if s.info["wallet"] != true {
                    ui.notice(lang::NEED_WALLET.get());
                    continue;
                }
                let initial = ui.input();
                let Some(addr) = ui.prompt(lang::RECIPIENT.get(), &initial[0], false) else {
                    continue;
                };
                if net.address(addr.trim()).is_err() {
                    ui.notice(lang::INVALID_ADDRESS.get());
                    continue;
                }
                if let Some(job) = edit_label(ui, p, addr.trim(), "") {
                    return Some(job);
                }
                continue;
            }
            42 => {
                return Some(Job::List(Page::new(match p.kind {
                    "history" => "pending",
                    "pending" => "history",
                    _ => "stake",
                })));
            }
            30..=36 => rows.get(choice - 30)?,
            _ => return None,
        };
        if !matches!(p.kind, "send" | "receive") {
            detail(ui, row);
            continue;
        }
        let a = text(row, "address");
        let kind = text(row, "kind");
        let send = p.kind == "send";
        let restricted = !send && (row["used"] == true || kind == "PQC v3");
        let mut options = vec![
            if send {
                lang::USE_FOR_SEND.get()
            } else if restricted {
                lang::UNUSABLE.get()
            } else {
                lang::SHOW_QR.get()
            },
            lang::COPY.get(),
            lang::CHANGE_LABEL.get(),
        ];
        if send {
            options.push(lang::REMOVE.get());
        }
        match ui.choose(a, &options) {
            Some(0) if restricted => ui.notice(lang::NO_DEPOSIT.get()),
            Some(0) => {
                if net.address(a).is_err() {
                    ui.notice(lang::INVALID_TARGET.get());
                    continue;
                }
                if send {
                    ui.set_recipient(a);
                    ui.status(lang::FILLED.get());
                } else {
                    if matches!(kind, "PQC v1" | "PQC v2") && !ui.confirm(lang::SINGLE_QR.get()) {
                        continue;
                    }
                    ui.set_address(a);
                    match generate(ui, net) {
                        Ok(()) => ui.status(lang::SHOW_RECEIVE.get()),
                        Err(e) => ui.status(message(e)),
                    }
                }
                return None;
            }
            Some(1) => ui.report(
                lang::ADDRESS_DETAIL.get(),
                &tf!(COPY_PROMPT, kind, a, text(row, "label")),
            ),
            Some(2) => {
                if let Some(job) = edit_label(ui, p, a, text(row, "label")) {
                    return Some(job);
                }
            }
            Some(3) if send && ui.confirm(&tf!(CONFIRM_REMOVE, a)) => {
                return Some(Job::Label(
                    Page::new("send"),
                    "hide",
                    a.into(),
                    String::new(),
                ));
            }
            _ => {}
        }
    }
}
