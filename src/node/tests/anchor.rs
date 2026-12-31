//! Two real L2 peers, a funded Testnet wallet, L1 validation and branch replacement.
use super::*;
use crate::{
    node::{anchor::Payer, sync::lock},
    paiq::mesh::{Error, Mesh, PUBLIC, Settings},
};
use std::{
    fs,
    time::{Duration, Instant},
};

fn wait(mut f: impl FnMut() -> bool) {
    let start = Instant::now();
    while !f() {
        assert!(start.elapsed() < Duration::from_secs(30));
        thread::sleep(Duration::from_millis(50));
    }
}

// Real proof of work, including the wallet's reviewed OP_RETURN transaction.
fn work(n: &mut Node, time: u32, extra: Option<&[u8]>) -> Result<Vec<u8>> {
    let (height, previous) = n.tip();
    let mut script_height = height_prefix(height + 1);
    script_height.push(0x51);
    let cb = script::encode(
        time,
        &[OutPoint {
            txid: [0; 32],
            index: u32::MAX,
        }],
        &[script_height],
        &[Output {
            amount: work_reward(NET, height, 0).unwrap(),
            script: Address::Key([22; 20]).script_pubkey(),
        }],
    );
    let mut ids = vec![NET.hash(&cb)];
    if let Some(tx) = extra {
        ids.push(NET.hash(tx));
    }
    let count = ids.len() as u8;
    let bits = n.branch.next_bits(Proof::Work).unwrap();
    let mut header = Header {
        version: 6,
        previous,
        time,
        bits,
        merkle: merkle_root(NET, ids).unwrap(),
        nonce: 0,
    }
    .encode();
    let threshold = crate::bignum::pow_target(bits).unwrap().to_bytes_le();
    let mut target = [0; 32];
    target[..threshold.len()].copy_from_slice(&threshold);
    for nonce in 0..=u32::MAX {
        header[76..].copy_from_slice(&nonce.to_le_bytes());
        if NET.hash(&header).iter().rev().le(target.iter().rev()) {
            let mut raw = header.to_vec();
            raw.push(count);
            raw.extend(cb);
            raw.extend(extra.unwrap_or_default());
            raw.push(0);
            n.accept(&raw, None)?;
            return Ok(raw);
        }
    }
    Err("no nonce".into())
}

#[test]
fn public_anchor_requires_both_chains_and_rolls_back() -> Result<()> {
    let dir =
        std::env::temp_dir().join(format!("sora-anchors-{}", display_hash(&wallet::random()?)));
    let mut nodes = Vec::new();
    let mut meshes = Vec::new();
    let mut links = Vec::new();
    let mut peer: Option<String> = None;
    for i in 0..2 {
        let path = dir.join(i.to_string());
        fs::create_dir_all(&path)?;
        let mut n = Node::open(NET, &path.join("node.sqlite"))?;
        n.import(DATA)?;
        n.create_wallet(PASS)?;
        if i == 0 {
            n.store_key(&[1; 32])?;
        }
        let node = Arc::new(Mutex::new(n));
        let link = Layer2::wallet(Arc::downgrade(&node));
        let m = Mesh::new(NET, path, link.clone());
        let addr = m
            .start(Settings {
                account: 0,
                bind: format!("127.0.{}.1:0", 91 + i),
                members: PUBLIC.into(),
                peers: peer.unwrap_or_default(),
            })
            .unwrap();
        peer = Some(addr.to_string());
        nodes.push(node);
        links.push(link);
        meshes.push(m);
    }
    let (a, b) = (&meshes[0], &meshes[1]);
    let payer = Payer(Arc::downgrade(&nodes[0]));
    wait(|| a.status().unwrap().connected == 1);
    let msg = links[0].sign(
        0,
        &links[1].account(0)?.encode(NET),
        "confirmed only via L1",
    )?;
    let id = a.publish(&msg).unwrap();
    a.mine(true).unwrap();
    wait(|| a.status().unwrap().finality.unwrap().eligible == 1);
    a.mine(false).unwrap();
    wait(|| b.status().unwrap().root == a.status().unwrap().root);
    assert_eq!(a.status().unwrap().committed, 0);
    assert!(!a.record(id).unwrap().finalized());
    assert!(matches!(a.anchor_quote(&payer), Err(Error::Offline)));
    mint::peer_once(&nodes[0], &nodes[1])?;
    let mut quote = a.anchor_quote(&payer).unwrap();
    assert_eq!(quote.fee, "0.02");
    assert!(!quote.ml_dsa);
    assert!(lock(&nodes[0])?.outgoing()?.is_empty());
    quote.plan[0] ^= 1;
    assert_eq!(a.anchor_send(&payer, &quote), Err(Error::Conflict));
    quote.plan[0] ^= 1;
    let txid = a.anchor_send(&payer, &quote).unwrap();
    assert!(a.anchor_send(&payer, &quote).is_err());
    let tx = lock(&nodes[0])?.outgoing()?.pop().unwrap();
    let decoded = Transaction::decode(NET, &tx)?;
    assert_eq!(txid, decoded.id);
    assert_eq!(decoded.outputs[0].script, quote.point.script(NET));
    assert_eq!(decoded.outputs[0].amount, 0);
    assert!(lock(&nodes[1])?.receive_tx(tx.clone())?);
    assert!(!b.record(id).unwrap().finalized());
    let t = decoded.time;
    for i in 0..6 {
        let raw = work(&mut *lock(&nodes[0])?, t + i, (i == 0).then_some(&tx))?;
        lock(&nodes[1])?.accept(&raw, None)?;
        assert_eq!(a.record(id).unwrap().l1, i + 1);
        if i < 5 {
            assert!(b.confirmed(0).is_err());
            assert!(b.accept_confirmed(0, &msg).is_err());
        }
    }
    for m in [a, b] {
        let state = m.status().unwrap();
        assert_eq!(state.committed, 1);
        assert_eq!(state.finality.unwrap().anchor.unwrap().txid, txid);
        assert_eq!(m.confirmed(0).unwrap().id, id);
        assert!(m.record(id).unwrap().finalized());
    }
    let cfg = b.settings();
    b.stop();
    b.start(cfg.clone()).unwrap();
    assert!(b.record(id).unwrap().finalized());
    // Roll back the actual L1 database atomically to a heavier validated fork.
    let mut fork = memory()?;
    fork.import(&include_bytes!("../../../tests/data/interop-work.dat")[..])?;
    let replacement = fork
        .db
        .prepare("SELECT hash,raw FROM blocks WHERE height BETWEEN 20 AND 32 ORDER BY height")?
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    for n in &nodes {
        assert!(lock(n)?.replace(19, &replacement)?);
    }
    for m in [a, b] {
        assert_eq!(m.status().unwrap().committed, 0);
        assert!(m.confirmed(0).is_err());
        assert!(!m.record(id).unwrap().finalized());
    }
    assert!(b.accept_confirmed(0, &msg).is_err());
    assert_eq!(lock(&nodes[0])?.outgoing()?, vec![tx.clone()]);
    b.stop();
    b.start(cfg).unwrap();
    assert_eq!(b.status().unwrap().committed, 0);
    for i in 0..6 {
        work(&mut *lock(&nodes[1])?, t + 10 + i, (i == 0).then_some(&tx))?;
        assert_eq!(b.record(id).unwrap().finalized(), i == 5);
    }
    assert_eq!(b.accept_confirmed(0, &msg).unwrap(), id);
    assert_eq!(a.status().unwrap().committed, 0);
    #[cfg(target_os = "linux")]
    {
        let path = dir.join("1/node.sqlite");
        let crate::node::anchor::Update::Replace(snapshot) =
            crate::node::anchor::read_chain(&path, NET, None)?
        else {
            panic!()
        };
        assert_eq!(snapshot.records.len(), 1);
        assert_eq!(snapshot.records[0].txid, txid);
        assert!(crate::node::anchor::read_chain(&path, Network::Main, None).is_err());
    }
    for m in &meshes {
        m.stop();
    }
    drop((meshes, nodes));
    fs::remove_dir_all(&dir)?;
    Ok(())
}

#[test]
fn committee_anchor_and_invitation_anchor() -> Result<()> {
    for dynamic in [false, true] {
        let dir = std::env::temp_dir().join(format!(
            "sora-committee-{}",
            display_hash(&wallet::random()?)
        ));
        let mut nodes = vec![];
        let mut links = vec![];
        let mut meshes = vec![];
        let mut addresses = vec![];
        for i in 0..3 {
            let path = dir.join(i.to_string());
            fs::create_dir_all(&path)?;
            let mut n = memory()?;
            n.create_wallet(PASS)?;
            if i == 0 {
                n.store_key(&[1; 32])?;
            }
            let n = Arc::new(Mutex::new(n));
            let w = Layer2::wallet(Arc::downgrade(&n));
            addresses.push(w.account(0)?.encode(NET));
            meshes.push(Mesh::new(NET, path, w.clone()));
            nodes.push(n);
            links.push(w);
        }
        let a = &meshes[0];
        let mut via = String::new();
        for (i, m) in meshes.iter().enumerate() {
            let members = if dynamic {
                if i == 0 {
                    String::new()
                } else {
                    a.invitation().unwrap().to_string()
                }
            } else {
                addresses
                    .iter()
                    .enumerate()
                    .filter(|(j, _)| *j != i)
                    .map(|(_, s)| s.clone())
                    .collect::<Vec<_>>()
                    .join(",")
            };
            let addr = m
                .start(Settings {
                    account: 0,
                    members,
                    bind: "127.0.0.1:0".into(),
                    peers: via.clone(),
                })
                .unwrap();
            if i == 0 {
                via = addr.to_string();
            }
            if dynamic {
                wait(|| m.status().unwrap().active && a.status().unwrap().members == i + 1);
            }
        }
        let raw = links[0].sign(0, &addresses[1], "sealed group")?;
        let id = a.publish(&raw).unwrap();
        wait(|| {
            meshes
                .iter()
                .all(|m| m.status().unwrap().finality.unwrap().eligible == 1)
        });
        let b = &meshes[1];
        assert!(b.accept_confirmed(0, &raw).is_err());
        mint::peer_once(&nodes[0], &nodes[1])?;
        let payer = Payer(Arc::downgrade(&nodes[0]));
        let q = a.anchor_quote(&payer).unwrap();
        assert_eq!(q.point.root, b.status().unwrap().root);
        a.anchor_send(&payer, &q).unwrap();
        let tx = lock(&nodes[0])?.outgoing()?.pop().unwrap();
        let t = Transaction::decode(NET, &tx)?.time;
        for i in 0..6 {
            let block = work(&mut *lock(&nodes[0])?, t + i, (i == 0).then_some(&tx))?;
            lock(&nodes[1])?.accept(&block, None)?;
            assert_eq!(b.record(id).unwrap().finalized(), i == 5);
        }
        assert_eq!(b.confirmed(0).unwrap().id, id);
        assert_eq!(b.accept_confirmed(0, &raw).unwrap(), id);
        assert!(meshes[2].confirmed(0).is_err());
        for m in meshes {
            m.stop()
        }
        fs::remove_dir_all(dir)?;
    }
    Ok(())
}
