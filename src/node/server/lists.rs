//! Local wallet views. Addresses and labels never go to a public RPC or peer.
use super::{Node, Result, Value, display_hash, json, money};
use crate::{
    Hash,
    node::{CENT, MATURITY, now, stake::MIN_AGE, wallet::mint::DEPTH},
    payment::MAX_MONEY,
};
use rusqlite::params;

pub(in crate::node) fn balances(n: &Node, result: &mut Value) -> Result<()> {
    // Apply the same maturity, timestamp and one-time-key rules as automatic
    // input selection. Do not count the message budget or shared choices twice.
    let mut classic = 0;
    let mut pqc = 0;
    let mut stmt = n.db.prepare(
        "WITH funds AS (
           SELECT w.version<>0 AS hybrid, w.value, w.usable,
              (NOT w.reward OR w.height+?2<=?3) AS mature,
              w.time<=?1 AND w.version<>3 AND NOT EXISTS(
                SELECT 1 FROM legacy_once x JOIN shared_choice g USING(family)
                WHERE x.address=w.address) AS automatic
           FROM wallet_coins w)
         SELECT hybrid,
           coalesce(sum(CASE WHEN usable AND mature AND automatic THEN value END),0),
           coalesce(sum(CASE WHEN usable AND mature THEN value END),0),
           coalesce(sum(CASE WHEN usable AND NOT mature THEN value END),0),
           coalesce(sum(CASE WHEN NOT usable THEN value END),0)
         FROM funds GROUP BY hybrid",
    )?;
    let mut rows = stmt.query(params![now()?, MATURITY, n.tip().0 + 1])?;
    let mut split = [[0i64; 3]; 2];
    while let Some(r) = rows.next()? {
        let hybrid: bool = r.get(0)?;
        if hybrid {
            pqc = r.get(1)?;
        } else {
            classic = r.get(1)?;
        }
        split[usize::from(hybrid)] = [r.get(2)?, r.get(3)?, r.get(4)?];
    }
    for (name, [balance, immature, held]) in ["classic", "hybrid"].into_iter().zip(split) {
        result[name] =
            json!({"balance":money(balance),"immature":money(immature),"held":money(held)});
    }
    result["ecdsa"] = money(classic);
    result["pqc"] = money(pqc);
    result["automaticbalance"] = money(classic + pqc);
    Ok(())
}

pub(in crate::node) fn label(n: &Node, mode: &str, address: &str, label: &str) -> Result<Value> {
    if !n.db.prepare("SELECT 1 FROM vault")?.exists([])?
        || n.net.address(address)?.encode(n.net) != address
        || label.chars().count() > 40
        || label
            .chars()
            .any(|c| c.is_control() || matches!(c,'\u{202a}'..='\u{202e}'|'\u{2066}'..='\u{2069}'))
    {
        return Err("invalid address book entry".into());
    }
    let (destination, hidden) = match mode {
        "receive"
            if n.db
                .prepare("SELECT 1 FROM keys WHERE address=?")?
                .exists([address])? =>
        {
            (false, false)
        }
        "send" => (true, false),
        "hide" => (true, true),
        _ => return Err("invalid contact type".into()),
    };
    n.db.execute("INSERT INTO address_book(address,label,destination,hidden) VALUES(?,?,?,?)
        ON CONFLICT(address) DO UPDATE SET label=CASE WHEN excluded.hidden AND
        EXISTS(SELECT 1 FROM keys WHERE address=excluded.address) THEN address_book.label ELSE excluded.label END,
        destination=max(address_book.destination,excluded.destination),
        hidden=CASE WHEN excluded.destination THEN excluded.hidden ELSE address_book.hidden END",
        params![address,label.trim(),destination,hidden])?;
    Ok(Value::Null)
}

pub(in crate::node) fn page(n: &Node, kind: &str, offset: u64) -> Result<Value> {
    let offset = i64::try_from(offset)?;
    let rows = match kind {
        "receive" | "send" => addresses(n, kind == "send", offset)?,
        "history" | "pending" | "stake" => ledger(n, kind, offset)?,
        _ => return Err("invalid wallet page".into()),
    };
    let mut v = json!({"rows":rows});
    if kind == "stake" {
        let (count, amount, wait): (i64, i64, i64) = n.db.query_row(
            "SELECT count(CASE WHEN max(c.time,b.time)+?1<=?2 THEN 1 END),
                coalesce(sum(CASE WHEN max(c.time,b.time)+?1<=?2 THEN c.value END),0),
                coalesce(sum(CASE WHEN max(c.time,b.time)+?1>?2 THEN c.value END),0)
            FROM stake_inputs c JOIN blocks b USING(height)
            WHERE c.value>=?5 AND c.value<?6 AND c.height+?3<=?4",
            params![
                MIN_AGE,
                now()?,
                DEPTH,
                n.tip().0 + 1,
                CENT as i64,
                MAX_MONEY as i64
            ],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )?;
        v["mint"] = n.mint_info()?;
        let last = n.index.iter().rposition(|b| b.kernel.is_some());
        v["stake"] = json!({"height":n.tip().0,"last":last,"eligible":money(amount),"count":count,
            "waiting":money(wait),"age_hours":MIN_AGE/3600,"maturity":MATURITY});
    }
    Ok(v)
}

fn addresses(n: &Node, send: bool, offset: i64) -> Result<Vec<Value>> {
    let sql = if send {
        "WITH recipients(address) AS (
             SELECT dest FROM outbox UNION SELECT address FROM address_book WHERE destination)
         SELECT r.address, coalesce(a.label,''), q.version, 0
         FROM recipients r LEFT JOIN address_book a USING(address) LEFT JOIN qai_keys q USING(address)
         WHERE coalesce(a.hidden,0)=0
         ORDER BY a.rowid DESC, r.address LIMIT 8 OFFSET ?"
    } else {
        "SELECT k.address,coalesce(a.label,''),coalesce(q.version,0),
          (q.version IN(1,2) AND (
             EXISTS(SELECT 1 FROM retired_once t WHERE t.address=k.address)
             OR EXISTS(SELECT 1 FROM once_scripts s JOIN coins c USING(script) WHERE s.address=k.address)
             OR EXISTS(SELECT 1 FROM pending p WHERE p.dest=k.address)
             OR EXISTS(SELECT 1 FROM legacy_once x JOIN legacy_once y USING(family)
                   JOIN pending p ON p.dest IN (y.address,y.alias) WHERE x.address=k.address)
          )) IS TRUE
         FROM keys k LEFT JOIN address_book a USING(address) LEFT JOIN qai_keys q USING(address)
         WHERE NOT EXISTS(SELECT 1 FROM qai_keys x WHERE x.change_address=k.address)
         ORDER BY k.rowid DESC LIMIT 8 OFFSET ?"
    };
    let mut stmt = n.db.prepare(sql)?;
    let mut rows = stmt.query([offset])?;
    let mut list = Vec::new();
    while let Some(row) = rows.next()? {
        let address: String = row.get(0)?;
        let parsed = n.net.address(&address)?;
        let kind = match row.get::<_, Option<u8>>(2)? {
            Some(0) => "ECDSA",
            Some(1) => "PQC v1",
            Some(2) => "PQC v2",
            Some(3) => "PQC v3",
            Some(4) => "ML-DSA-44",
            _ => match parsed {
                crate::payment::Address::Key(_) => "ECDSA",
                crate::payment::Address::Qai(_) => "PQC",
                crate::payment::Address::Script(_) => "P2SH",
            },
        };
        list.push(json!({"address":address,"label":row.get::<_,String>(1)?,
            "kind":kind,"used":row.get::<_,bool>(3)?}));
    }
    Ok(list)
}

fn ledger(n: &Node, kind: &str, offset: i64) -> Result<Vec<Value>> {
    // Only local outputs contribute to net change. A coinstake also spends
    // the principal. Never present its full returned principal as earnings.
    let mut stmt = n.db.prepare(
        "WITH changes AS (
            SELECT txid,height,value AS delta,reward,time,address FROM mine
            UNION ALL SELECT spender,spent,-value,0,NULL,NULL FROM mine WHERE spent IS NOT NULL),
         confirmed AS (
            SELECT txid,height,sum(delta) AS delta,max(reward) AS reward,max(time) AS time,
                min(address) AS receive,count(DISTINCT address) AS recipients
            FROM changes GROUP BY txid,height),
         ledger AS (
            SELECT c.txid,c.height,c.delta,c.reward,b.kernel IS NOT NULL AS pos,
                coalesce(c.time,o.time,b.time) AS stamp,coalesce(o.dest,c.receive) AS address,
                c.recipients,o.amount,o.fee,'confirmed' AS state
            FROM confirmed c JOIN blocks b ON b.height=c.height LEFT JOIN outbox o ON o.txid=c.txid
            UNION ALL SELECT o.txid,NULL,NULL,0,0,o.time,o.dest,0,o.amount,o.fee,
                CASE WHEN EXISTS(SELECT 1 FROM pending p WHERE p.txid=o.txid)
                     THEN 'pending' ELSE 'conflicted' END
            FROM outbox o WHERE NOT EXISTS(SELECT 1 FROM confirmed c WHERE c.txid=o.txid))
         SELECT txid,height,delta,reward,pos,strftime('%Y-%m-%d %H:%M:%S',stamp,'unixepoch'),
            address,recipients,amount,fee,state FROM ledger
         WHERE ?1='history' OR (?1='pending' AND state='pending') OR (?1='stake' AND reward AND pos)
         ORDER BY (state='pending') DESC,stamp DESC,height DESC,txid LIMIT 8 OFFSET ?2",
    )?;
    let mut rows = stmt.query(params![kind, offset])?;
    let mut list = vec![];
    while let Some(r) = rows.next()? {
        let id: Hash = r.get(0)?;
        let h: Option<u32> = r.get(1)?;
        let delta: Option<i64> = r.get(2)?;
        let reward: bool = r.get(3)?;
        let pos: bool = r.get(4)?;
        let amount: Option<i64> = r.get(8)?;
        let fee: Option<i64> = r.get(9)?;
        let state: String = r.get(10)?;
        let confirmations = h.map_or(0, |height| n.tip().0 + 1 - height);
        let category = if reward {
            if pos { "stake" } else { "mining" }
        } else if amount.is_some() || delta.is_some_and(|x| x < 0) {
            "send"
        } else {
            "receive"
        };
        list.push(json!({"txid":display_hash(&id),"height":h,
            "block":h.map(|i|display_hash(&n.index[i as usize].hash)),
            "time":r.get::<_,String>(5)?,"category":category,"state":state,
            "net":delta.map(money),"address":r.get::<_,Option<String>>(6)?,
            "recipients":r.get::<_,u32>(7)?,"amount":amount.map(money),"fee":fee.map(money),
            "confirmations":confirmations,"remaining":if reward {MATURITY.saturating_sub(confirmations)} else {0},
            "relay":if n.network.pause_relay.contains(&id) {"held"} else {n.network.delivery(&id)}
        }));
    }
    Ok(list)
}
