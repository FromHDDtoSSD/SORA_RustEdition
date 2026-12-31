//! Isolated testnet fork. No DNS lookups, no real keys or public peers.
mod anchor;
#[cfg(target_os = "linux")]
mod interop;
mod live;
mod mint;
mod paiq;
pub(super) mod pool;
use super::*;
use crate::{
    block::{Header, Output, merkle_root},
    payment::Address,
    wire::{read_frame, write_frame},
};
use secp256k1::{Message, SecretKey};
use std::{
    net::TcpListener,
    sync::{Arc, Mutex},
    thread,
};

const NET: Network = Network::Test;
const DATA: &[u8] = include_bytes!("../../tests/data/testnet.dat");
const STAKE_TIME: u32 = 1785385353;
const PASS: &[u8] = b"local test wallet only";

pub(super) fn memory() -> Result<Node> {
    let mut node = Node::open(NET, Path::new(":memory:"))?;
    assert_eq!(node.import(DATA)?, 19);
    Ok(node)
}
fn signed_stake(
    node: &Node,
    source: u32,
    time: u32,
    reward: u64,
    extra: &[Vec<u8>],
) -> Result<Vec<u8>> {
    let h = node.tip().0 + 1;
    let mut prefix = height_prefix(h);
    prefix.push(0);
    let marker = || Output {
        amount: 0,
        script: vec![],
    };
    let coinbase = script::encode(
        time,
        &[OutPoint {
            txid: [0; 32],
            index: u32::MAX,
        }],
        &[prefix],
        &[marker()],
    );
    let prev: Hash = node.db.query_row(
        "SELECT txid FROM coins WHERE height=? AND n=0",
        [source],
        |r| r.get(0),
    )?;
    let point = OutPoint {
        txid: prev,
        index: 0,
    };
    let coin = Coin::lookup(&node.db, &point)?;
    let outputs = [
        marker(),
        Output {
            amount: coin.value + reward,
            script: coin.script.clone(),
        },
    ];
    let mut tx = Transaction::decode(NET, &script::encode(time, &[point], &[vec![]], &outputs))?;
    let ctx = Secp256k1::new();
    let secret = SecretKey::from_byte_array([1; 32]).unwrap();
    let sig = ctx
        .sign_ecdsa(script::sighash(NET, &tx, 0, &coin.script, 1)?, &secret)
        .serialize_der();
    tx.scripts[0].push((sig.len() + 1) as u8);
    tx.scripts[0].extend(sig.as_ref());
    tx.scripts[0].push(1);
    let mut txs = vec![
        coinbase,
        script::encode(time, &[point], &tx.scripts, &outputs),
    ];
    txs.extend_from_slice(extra);
    let header = Header {
        version: 6,
        previous: node.tip().1,
        merkle: merkle_root(NET, txs.iter().map(|raw| NET.hash(raw)).collect()).unwrap(),
        time,
        bits: node.branch.next_bits(Proof::Stake).unwrap(),
        nonce: 0,
    };
    let mut raw = header.encode().to_vec();
    script::compact(&mut raw, txs.len());
    for bytes in txs {
        raw.extend(bytes);
    }
    let signature = ctx
        .sign_ecdsa(Message::from_digest(header.hash(NET)), &secret)
        .serialize_der();
    raw.push(signature.len() as u8);
    raw.extend(signature.as_ref());
    Ok(raw)
}

#[test]
fn stake_vectors_rollback_and_chain_selection() -> Result<()> {
    let mut node = memory()?;
    let old = node.tip();
    assert_eq!(
        node.index.iter().map(|e| e.modifier).collect::<Vec<_>>(),
        [
            0, 0, 2, 2, 14, 14, 30, 30, 55, 55, 13, 13, 19, 19, 52, 52, 13, 13, 35, 35
        ]
    );
    let valid = signed_stake(&node, 3, STAKE_TIME, 1000, &[])?;
    let mut bad = valid.clone();
    *bad.last_mut().unwrap() ^= 1;
    assert!(node.accept(&bad, None).is_err());
    for (time, reward, reason) in [
        (STAKE_TIME + 1, 0, "insufficient proof"),
        (STAKE_TIME, 3 * COIN, "excessive stake"),
        (1777195800 + 20 * 3600, 0, "insufficient proof"),
    ] {
        let raw = signed_stake(&node, 3, time, reward, &[])?;
        assert!(
            node.accept(&raw, None)
                .unwrap_err()
                .to_string()
                .contains(reason)
        );
        assert_eq!(node.tip(), old);
    }
    let last: Vec<u8> = node
        .db
        .query_row("SELECT raw FROM blocks WHERE height=19", [], |r| r.get(0))?;
    assert!(!node.replace(18, &[(old.1, last.clone())])?);
    assert!(node.replace(18, &[(old.1, bad)]).is_err());
    assert_eq!(node.tip(), old);
    let hash = NET.hash(&valid[..80]);
    assert!(node.replace(18, &[(old.1, last), (hash, valid)])?);
    assert_eq!(node.tip(), (20, hash));
    assert_eq!(
        display_hash(&node.index[20].kernel.unwrap()),
        "00000217010fc874d0fbe09a930c8cd3b82945714bc80a52b998c2911dc40988"
    );
    Ok(())
}

#[test]
fn standalone_transfer_and_return_change() -> Result<()> {
    let mut alice = memory()?;
    let mut bob = memory()?;
    alice.create_wallet(PASS)?;
    let alice_address = alice.store_key(&[1; 32])?;
    bob.create_wallet(PASS)?;
    let bob_address = bob.new_address()?;
    assert_eq!(alice.balance()?, (12_000_000, 42_000_000));
    assert!(
        alice
            .send_at(&bob_address, "12".parse()?, STAKE_TIME)
            .is_err()
    );
    let payment = alice.send_at(&bob_address, "1.25".parse()?, STAKE_TIME)?;
    let pending = alice.outgoing()?;
    assert_eq!(pending.len(), 1);
    assert_eq!(alice.transaction_info(payment)?["status"], "pending");
    assert_eq!(NET.hash(&pending[0]), payment);
    assert_eq!(alice.balance()?.0, 9_000_000);
    let mut altered = pending.clone();
    let n = altered[0].len();
    altered[0][n - 7] ^= 1;
    let invalid = signed_stake(&alice, 3, STAKE_TIME, 0, &altered)?;
    assert!(
        alice
            .accept(&invalid, None)
            .unwrap_err()
            .to_string()
            .contains("signature")
    );
    assert_eq!(alice.outgoing()?, pending);
    let valid = signed_stake(&alice, 3, STAKE_TIME, 1000, &pending)?;
    for n in [&mut alice, &mut bob] {
        n.accept(&valid, None)?;
    }
    assert!(alice.outgoing()?.is_empty());
    alice.reindex()?;
    assert_eq!(alice.transaction_info(payment)?["status"], "confirmed");
    assert_eq!(bob.transaction_info(payment)?["status"], "confirmed");
    assert_eq!(
        alice
            .history(10)?
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["txid"] == display_hash(&payment))
            .unwrap()["confirmations"],
        1
    );
    assert_eq!(bob.balance()?, (1_250_000, 0));
    let later = 1787124880;
    bob.send_at(&alice_address, "0.75".parse()?, later)?;
    let reply = signed_stake(&bob, 4, later, 1000, &bob.outgoing()?)?;
    for n in [&mut alice, &mut bob] {
        n.accept(&reply, None)?;
    }
    assert_eq!(bob.balance()?, (490_000, 0));
    assert_eq!(alice.tip(), bob.tip());
    assert_eq!(bob.history(1)?[0]["category"], "send");
    Ok(())
}

#[test]
fn wallet_restart_and_relay() -> Result<()> {
    let path =
        std::env::temp_dir().join(format!("sora-{}.sqlite", display_hash(&wallet::random()?)));
    let mut node = Node::open(NET, &path)?;
    node.create_wallet(PASS)?;
    let addr = node.store_key(&[1; 32])?;
    node.import(DATA)?;
    let dest = Address::Key([5; 20]).encode(NET);
    let txid = node.send_at(&dest, "2.9".parse()?, STAKE_TIME)?;
    node.lock();
    assert!(node.new_address().is_err());
    drop(node);
    assert!(Node::open(Network::Main, &path).is_err());
    let mut node = Node::open(NET, &path)?;
    assert!(node.wallet.locked());
    assert_eq!(node.addresses()?[0], addr);
    assert_eq!(node.balance()?.0, 9_000_000);
    assert!(node.unlock(b"wrong password", 60).is_err());
    node.unlock(PASS, 60)?;
    let old = node.new_address()?;
    assert_ne!(old, addr);
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?;
    let id = node.tip().1;
    let fake = thread::spawn(move || -> Result<()> {
        let (mut socket, _) = listener.accept()?;
        socket.set_read_timeout(Some(std::time::Duration::from_secs(5)))?;
        assert_eq!(read_frame(NET, &mut socket, 1024)?.0, "version");
        let mut version = crate::wire::version(addr);
        let end = version.len();
        version[end - 4..].copy_from_slice(&19u32.to_le_bytes());
        write_frame(NET, &mut socket, "version", &version)?;
        read_frame(NET, &mut socket, 0)?;
        write_frame(NET, &mut socket, "verack", &[])?;
        assert_eq!(read_frame(NET, &mut socket, 4096)?.0, "getblocks");
        let mut inv = vec![1, 2, 0, 0, 0];
        inv.extend(id);
        write_frame(NET, &mut socket, "inv", &inv)?;
        let (kind, bytes) = read_frame(NET, &mut socket, 4096)?;
        assert_eq!(kind, "tx");
        assert_eq!(Transaction::decode(NET, &bytes)?.id, txid);
        Ok(())
    });
    let shared = Arc::new(Mutex::new(node));
    assert_eq!(sync::download(&shared, addr)?, 0);
    fake.join().unwrap()?;
    drop(shared);
    std::fs::remove_file(path)?;
    Ok(())
}

#[test]
fn two_nodes_over_loopback() -> Result<()> {
    let mut source = memory()?;
    let valid = signed_stake(&source, 3, STAKE_TIME, 0, &[])?;
    source.accept(&valid, None)?;
    let expected = source.tip();
    let server = Arc::new(Mutex::new(source));
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?;
    let t = thread::spawn(move || {
        let _ = sync::serve_blocks(&server, listener.accept().unwrap().0);
    });
    let sink = Arc::new(Mutex::new(Node::open(NET, Path::new(":memory:"))?));
    assert_eq!(sync::download(&sink, addr)?, 20);
    assert_eq!(sync::lock(&sink)?.tip(), expected);
    t.join().unwrap();
    Ok(())
}

#[test]
fn reject_pow_corruption_and_truncated_records() -> Result<()> {
    let mut node = Node::open(NET, Path::new(":memory:"))?;
    let mut bad = DATA.to_vec();
    bad[8 + 76] ^= 1;
    assert!(
        node.import(&bad[..])
            .unwrap_err()
            .to_string()
            .contains("proof of work")
    );
    assert_eq!(node.tip().0, 0);
    assert!(node.import(&DATA[..DATA.len() - 1]).is_err());
    assert_eq!(node.tip().0, 18);
    assert_eq!(node.import(DATA)?, 1);
    assert_eq!(node.import(DATA)?, 0);
    Ok(())
}

#[test]
fn p2sh_multisig_and_rejection_of_unknown_programs() -> Result<()> {
    let ctx = Secp256k1::new();
    let secret = SecretKey::from_byte_array([7; 32]).unwrap();
    let mut redeem = vec![81, 33];
    redeem.extend(secret.public_key(&ctx).serialize());
    redeem.extend([81, 174]);
    let prev = Address::Script(script::hash160(&redeem)).script_pubkey();
    let points = [OutPoint {
        txid: [4; 32],
        index: 0,
    }];
    let outputs = [Output {
        amount: COIN,
        script: prev.clone(),
    }];
    let mut tx = Transaction::decode(
        NET,
        &script::encode(STAKE_TIME, &points, &[vec![]], &outputs),
    )?;
    let signature = ctx
        .sign_ecdsa(script::sighash(NET, &tx, 0, &redeem, 1)?, &secret)
        .serialize_der();
    let mut sig = vec![0, (signature.len() + 1) as u8];
    sig.extend(signature.as_ref());
    sig.extend([1, redeem.len() as u8]);
    sig.extend(redeem);
    tx.scripts[0] = sig;
    let verify = Secp256k1::verification_only();
    assert_eq!(script::spend(&verify, NET, &tx, 0, &prev, COIN)?, 1);
    assert!(script::spend(&verify, Network::Main, &tx, 0, &prev, COIN).is_err());
    assert!(script::spend(&verify, NET, &tx, 0, &[0x51], COIN).is_err());
    tx.scripts[0][5] ^= 1;
    assert!(script::spend(&verify, NET, &tx, 0, &prev, COIN).is_err());
    Ok(())
}

#[test]
fn age_maturity_and_reindex_rollback() -> Result<()> {
    let mut node = memory()?;
    let point = OutPoint {
        txid: node
            .db
            .query_row("SELECT txid FROM coins WHERE height=3", [], |r| r.get(0))?,
        index: 0,
    };
    let coin = Coin::lookup(&node.db, &point)?;
    assert!(
        stake::check(
            NET,
            &node.index,
            0x1d1fffff,
            &coin,
            coin.time + stake::MIN_AGE - 1
        )
        .unwrap_err()
        .to_string()
        .contains("minimum age")
    );
    let early = signed_stake(&node, 19, STAKE_TIME, 0, &[])?;
    assert!(
        node.accept(&early, None)
            .unwrap_err()
            .to_string()
            .contains("premature spend")
    );
    let tip = node.tip();
    node.db
        .execute("UPDATE blocks SET raw=zeroblob(110) WHERE height=17", [])?;
    assert!(node.reindex().is_err());
    assert_eq!(node.tip(), tip);
    assert_eq!(Coin::lookup(&node.db, &point)?.value, 3 * COIN);
    Ok(())
}

#[test]
fn archive_forks_and_resume() -> Result<()> {
    let path = std::env::temp_dir().join(format!("sora-{}.dat", display_hash(&wallet::random()?)));
    let mut entries = Vec::new();
    let mut input = DATA;
    while !input.is_empty() {
        let n = u32::from_le_bytes(input[4..8].try_into()?) as usize;
        let (entry, remaining) = input.split_at(8 + n);
        entries.push(entry.to_vec());
        input = remaining;
    }
    let mut side = entries[3].clone();
    side[84] ^= 1;
    let mut mixed = entries.clone();
    mixed.insert(5, side.clone());
    mixed.insert(6, entries[3].clone());
    mixed.swap(2, 7);
    std::fs::write(&path, mixed.concat())?;
    let mut node = Node::open(NET, Path::new(":memory:"))?;
    let reference = memory()?;
    node.import(entries[..3].concat().as_slice())?;
    node.import_file(&path)?;
    assert_eq!(node.tip(), reference.tip());
    assert_eq!(node.import_file(&path)?, 0);
    let bad = mixed[6].len() - 1;
    mixed[6][bad] ^= 1;
    std::fs::write(&path, mixed.concat())?;
    assert!(node.import_file(&path).is_err());
    let mut gap = entries.clone();
    gap.remove(5);
    std::fs::write(&path, gap.concat())?;
    assert!(node.import_file(&path).is_err());
    let mut other = entries.last().unwrap().clone();
    other[84] ^= 1;
    std::fs::write(&path, [DATA, other.as_slice()].concat())?;
    assert!(node.import_file(&path).is_err());
    std::fs::write(&path, &DATA[..DATA.len() - 1])?;
    assert!(node.import_file(&path).is_err());
    assert_eq!(node.tip(), reference.tip());
    let mut broken = entries.clone();
    broken[3] = side;
    std::fs::write(&path, broken.concat())?;
    let mut fresh = Node::open(NET, Path::new(":memory:"))?;
    assert!(fresh.import_file(&path).is_err());
    assert_eq!(fresh.tip().0, 3);
    std::fs::write(&path, DATA)?;
    fresh.import_file(&path)?;
    assert_eq!(fresh.tip(), reference.tip());
    std::fs::remove_file(path)?;
    Ok(())
}

#[test]
fn hybrid_payments_confirm_and_return_ml_dsa_change() -> Result<()> {
    let mut alice = memory()?;
    let mut bob = memory()?;
    alice.create_wallet(PASS)?;
    let return_to = alice.store_key(&[1; 32])?;
    bob.create_wallet(PASS)?;
    let v1 = bob.new_qai_address()?;
    let v4 = bob.new_fips204_address()?;
    let change = bob.address_info(&v1)?["changeaddress"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(bob.address_info(&change)?["ischange"], true);
    assert_eq!(bob.address_info(&change)?["qaiversion"], 4);
    for dest in [&v1, &v4] {
        assert!(dest.starts_with("sora2hash1"));
        assert!(Network::Main.address(dest).is_err());
        let Address::Qai(id) = NET.address(dest)? else {
            panic!("wrong address type")
        };
        assert_eq!(
            bob.address_info(&Address::Script(id).encode(NET))?["ismine"],
            true
        );
        alice.send_at(dest, "1.25".parse()?, STAKE_TIME)?;
    }
    // Restore a backup made *before* receiving anything. It must contain
    // both signing keys and the preallocated ML-DSA change address.
    let backup = std::env::temp_dir().join(format!(
        "sora-hybrid-{}.sqlite",
        display_hash(&wallet::random()?)
    ));
    bob.db
        .execute("VACUUM INTO ?", [backup.to_str().unwrap()])?;
    drop(bob);
    let mut bob = Node::open(NET, &backup)?;
    assert!(bob.wallet.locked());
    assert_eq!(bob.address_info(&v1)?["changeaddress"], change);
    let funding = signed_stake(&alice, 3, STAKE_TIME, 1000, &alice.outgoing()?)?;
    for node in [&mut alice, &mut bob] {
        node.accept(&funding, None)?;
    }
    assert_eq!(bob.balance()?, (2_500_000, 0));
    let time = 1787124880;
    let pay = |node: &mut Node, addr: &str| {
        node.pay_at(Some(addr), &return_to, "0.75".parse().unwrap(), time)
    };
    assert!(pay(&mut bob, &v1).is_err());
    assert!(pay(&mut bob, &v4).is_err());
    bob.unlock(PASS, 120)?;
    assert!(bob.send_at(&v1, "0.1".parse()?, time).is_err());
    // Neither failed authentication nor a failed SQLite commit may expose a
    // pending signature or retire a Lamport key.
    let key: Vec<u8> = bob
        .db
        .query_row("SELECT sealed FROM keys WHERE address=?", [&v4], |r| {
            r.get(0)
        })?;
    let mut corrupted = key.clone();
    corrupted[32] ^= 1;
    bob.db.execute(
        "UPDATE keys SET sealed=? WHERE address=?",
        params![corrupted, v4],
    )?;
    assert!(pay(&mut bob, &v4).is_err());
    bob.db
        .execute("UPDATE keys SET sealed=? WHERE address=?", params![key, v4])?;
    bob.db.execute_batch("CREATE TEMP TRIGGER reject_payment BEFORE INSERT ON reserved BEGIN SELECT RAISE(ABORT,'test rollback'); END;")?;
    assert!(pay(&mut bob, &v1).is_err());
    bob.db.execute_batch("DROP TRIGGER reject_payment;")?;
    assert!(bob.outgoing()?.is_empty());
    assert_eq!(bob.address_info(&v1)?["retired"], false);
    let first = pay(&mut bob, &v1)?;
    let second = pay(&mut bob, &v4)?;
    assert_eq!(bob.address_info(&v1)?["retired"], true);
    assert!(pay(&mut bob, &v1).is_err());
    assert_eq!(bob.balance()?.0, 0);
    let replies = bob.outgoing()?;
    assert_eq!(replies.len(), 2);
    for raw in &replies {
        let tx = Transaction::decode(NET, raw)?;
        let script = &tx.scripts[0];
        let v = script[script.len() - 34];
        let (dest, fee) = match v {
            1 => (&change, 10_000),
            4 => (&v4, 50_000),
            _ => panic!("unexpected QAI version {v}"),
        };
        assert_eq!(tx.outputs[1].script, NET.address(dest)?.script_pubkey());
        assert_eq!(tx.outputs[1].amount, 500_000 - fee);
        assert_eq!(fee, (1 + raw.len() as u64 / 1000) * CENT);
        let mut tampered = raw.clone();
        tampered[70] ^= 1;
        assert!(alice.receive_tx(tampered.clone()).is_err());
        assert!(alice.receive_tx(raw.clone())?);
        assert!(
            alice
                .accept(&signed_stake(&alice, 4, time, 1000, &[tampered])?, None)
                .is_err()
        );
        assert_eq!(alice.tip().0, 20);
    }
    assert_eq!(alice.pool.ids().len(), 2);
    let settled = signed_stake(&alice, 4, time, 1000, &replies)?;
    for node in [&mut alice, &mut bob] {
        node.accept(&settled, None)?;
        assert!(node.pool.ids().is_empty());
        node.reindex()?;
        for id in [first, second] {
            assert_eq!(node.transaction_info(id)?["confirmations"], 1);
        }
    }
    assert!(bob.outgoing()?.is_empty());
    assert_eq!(bob.balance()?.0, 940_000);
    assert_eq!(bob.address_info(&v1)?["retired"], true);
    // Simulate an older backup that lacks the local retirement marker.
    bob.db.execute(
        "UPDATE qai_keys SET signed_txid=NULL WHERE address=?",
        [&v1],
    )?;
    assert_eq!(bob.address_info(&v1)?["retired"], true);
    // A repeated external deposit to a one-time address remains visible and held.
    bob.db.execute("INSERT INTO coins(txid,n,height,time,pos,reward,value,script) VALUES(?,0,21,?,1,0,123456,?)",params![[91u8;32],time,NET.address(&v1)?.script_pubkey()])?;
    assert_eq!(bob.held()?, 123456);
    assert_eq!(bob.balance()?.0, 940_000);
    assert!(
        bob.pay_at(Some(&v1), &return_to, "0.02".parse()?, time)
            .is_err()
    );
    bob.send_at(&return_to, "0.80".parse()?, time)?;
    let tx = Transaction::decode(NET, &bob.outgoing()?[0])?;
    assert_eq!(tx.inputs.len(), 2);
    assert_eq!(tx.value, 850_000);
    drop(bob);
    std::fs::remove_file(backup)?;
    Ok(())
}

#[test]
fn schnorr_and_encrypted_message_round_trip() -> Result<()> {
    let mut alice = memory()?;
    let mut bob = memory()?;
    alice.create_wallet(PASS)?;
    let dest = alice.store_key(&[1; 32])?;
    let recipient = alice.cipher_address()?;
    bob.create_wallet(PASS)?;
    let reply = bob.cipher_address()?;
    let v2 = bob.new_schnorr_address(50)?;
    let message = "SORA です。🌙 [data] ".repeat(80);
    let v3 = bob.new_message_address(&recipient, &message, false)?;
    assert_eq!(bob.address_info(&v2)?["aggregation"], 50);
    assert_eq!(bob.address_info(&v3)?["aggregation"], 5000);
    assert_eq!(bob.address_info(&v3)?["explicitonly"], true);
    assert!(bob.address_info(&v3)?["aisize"].as_u64().unwrap() > 520);
    assert_eq!(bob.addresses()?, serde_json::json!([v2]));
    assert_eq!(bob.drafts()?[0]["address"], v3);
    let backup = std::env::temp_dir().join(format!(
        "sora-v3-{}.sqlite",
        display_hash(&wallet::random()?)
    ));
    bob.db
        .execute("VACUUM INTO ?", [backup.to_str().unwrap()])?;
    drop(bob);
    assert!(
        !std::fs::read(&backup)?
            .windows(message.len())
            .any(|w| w == message.as_bytes())
    );
    let mut bob = Node::open(NET, &backup)?;
    for dest in [&v2, &v3] {
        alice.send_at(dest, "1.25".parse()?, STAKE_TIME)?;
    }
    let funding = signed_stake(&alice, 3, STAKE_TIME, 1000, &alice.outgoing()?)?;
    for node in [&mut alice, &mut bob] {
        node.accept(&funding, None)?;
    }
    assert_eq!(bob.balance()?.0, 2_500_000);
    assert_eq!(bob.message_funds()?, 1_250_000);
    let time = 1787124880;
    assert!(bob.publish_at(&v3, time).is_err());
    assert!(bob.cipher_messages(None, 0, 0).is_err());
    bob.unlock(PASS, 180)?;
    assert_eq!(bob.cipher_address()?, reply);
    assert!(bob.send_at(&dest, "1.30".parse()?, time).is_err());
    assert!(bob.send_at(&v2, "0.05".parse()?, time).is_err());
    assert!(bob.publish_at(&v2, time).is_err());
    let first = bob.pay_at(Some(&v2), &dest, "0.75".parse()?, time)?;
    assert!(bob.send_at(&dest, "0.01".parse()?, time).is_err());
    let second = bob.pay_at(Some(&v3), &dest, "0.75".parse()?, time)?;
    for addr in [&v2, &v3] {
        assert_eq!(bob.address_info(addr)?["retired"], true);
        assert!(
            bob.pay_at(Some(addr), &dest, "0.05".parse()?, time)
                .is_err()
        );
    }
    assert_eq!(bob.drafts()?[0]["txid"], display_hash(&second));
    let payments = bob.outgoing()?;
    assert_eq!(payments.len(), 2);
    for raw in &payments {
        let tx = Transaction::decode(NET, raw)?;
        assert_eq!(tx.inputs.len(), 1);
        let code = &tx.scripts[0];
        let v = code[code.len() - 34];
        let addr = match v {
            2 => &v2,
            3 => &v3,
            _ => panic!("wrong script version"),
        };
        let change = bob.address_info(addr)?["changeaddress"]
            .as_str()
            .unwrap()
            .to_owned();
        assert_eq!(tx.outputs[1].script, NET.address(&change)?.script_pubkey());
        assert_eq!(tx.value, 1_250_000 - CENT * (1 + raw.len() as u64 / 1000));
        assert!(!raw.windows(message.len()).any(|w| w == message.as_bytes()));
        let mut altered = raw.clone();
        altered[70] ^= 1;
        assert!(alice.receive_tx(altered.clone()).is_err());
        assert!(alice.receive_tx(raw.clone())?);
        let bad = signed_stake(&alice, 4, time, 1000, &[altered])?;
        assert!(alice.accept(&bad, None).is_err());
        assert_eq!(alice.tip().0, 20);
    }
    assert_eq!(alice.cipher_messages(None, 0, 0)?, serde_json::json!([]));
    let block = signed_stake(&alice, 4, time, 1000, &payments)?;
    for node in [&mut alice, &mut bob] {
        node.accept(&block, None)?;
        node.reindex()?;
        for id in [first, second] {
            assert_eq!(node.transaction_info(id)?["confirmations"], 1);
        }
    }
    let inbox = alice.cipher_messages(None, 0, 0)?;
    assert_eq!(inbox[0]["message"], message);
    assert_eq!(inbox[0]["reply"], reply);
    assert_eq!(inbox[0]["txid"], display_hash(&second));
    assert_eq!(bob.cipher_messages(Some(&recipient), 0, 0)?, inbox);
    for empty in [
        bob.cipher_messages(None, 0, 0)?,
        bob.cipher_messages(Some(&reply), 0, 0)?,
        alice.cipher_messages(None, 0, 1)?,
    ] {
        assert_eq!(empty, serde_json::json!([]));
    }
    assert_eq!(bob.message_funds()?, 0);
    drop(bob);
    std::fs::remove_file(backup)?;
    Ok(())
}

#[test]
fn stealth_message_publication_and_limits() -> Result<()> {
    let mut alice = memory()?;
    let mut bob = memory()?;
    alice.create_wallet(PASS)?;
    alice.store_key(&[1; 32])?;
    let recipient = alice.cipher_address()?;
    bob.create_wallet(PASS)?;
    for bad in [String::new(), "a\0b".to_string(), "x".repeat(6700)] {
        assert!(bob.new_message_address(&recipient, &bad, false).is_err());
    }
    assert!(bob.new_message_address("cipher1bad", "hi", true).is_err());
    assert_eq!(
        bob.db
            .query_row("SELECT count(*) FROM keys", [], |r| r.get::<_, u32>(0))?,
        0
    );
    let addr = bob.new_message_address(&recipient, "stealth 🐈", true)?;
    assert_eq!(
        bob.db
            .query_row("SELECT count(*) FROM cipher_identity", [], |r| r
                .get::<_, u32>(0))?,
        0
    );
    alice.send_at(&addr, "0.10".parse()?, STAKE_TIME)?;
    let funding = signed_stake(&alice, 3, STAKE_TIME, 1000, &alice.outgoing()?)?;
    for node in [&mut alice, &mut bob] {
        node.accept(&funding, None)?;
    }
    let time = 1787124880;
    let id = bob.publish_at(&addr, time)?;
    assert!(bob.publish_at(&addr, time).is_err());
    let packets = bob.outgoing()?;
    let tx = Transaction::decode(NET, &packets[0])?;
    assert_eq!(tx.outputs.len(), 1);
    assert_eq!(tx.outputs[0].amount, 90_000);
    let settled = signed_stake(&alice, 4, time, 1000, &packets)?;
    for node in [&mut alice, &mut bob] {
        node.accept(&settled, None)?;
    }
    let inbox = alice.cipher_messages(None, 0, 0)?;
    assert_eq!(inbox[0]["txid"], display_hash(&id));
    assert_eq!(inbox[0]["message"], "stealth 🐈");
    assert!(inbox[0]["reply"].is_null());
    assert_eq!(bob.balance()?.0, 90_000);
    assert_eq!(bob.cipher_messages(Some(&recipient), 0, 0)?, inbox);
    Ok(())
}

/// Optional read-only interoperability check against the December snapshot.
/// No wallet keys are loaded and no RPC or P2P connection is used.
#[test]
#[ignore = "requires SORA_SNAPSHOT_DB at height 1414743"]
fn verify_snapshot_qai_inputs() -> Result<()> {
    let path = std::env::var("SORA_SNAPSHOT_DB")?;
    let db = Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let net = Network::Main;
    let ctx = Secp256k1::verification_only();
    let (height, hash): (u32, Hash) = db.query_row(
        "SELECT height,hash FROM blocks ORDER BY height DESC LIMIT 1",
        [],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    assert_eq!(height, 1414743);
    assert_eq!(
        display_hash(&hash),
        "e9ff342ea8a70bebf708722804b296d4904a62f706072b137f5a7fc8a4a12056"
    );
    let mut count = [0usize; 4];
    let mut stmt = db.prepare(
        "SELECT height,raw FROM blocks WHERE instr(raw,x'ffffffffffffffffffffff53ae')>0",
    )?;
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        let h: u32 = row.get(0)?;
        let block = Block::decode(net, row.get_ref(1)?.as_blob()?)?;
        for tx in &block.transactions {
            for (i, input) in tx.scripts.iter().enumerate() {
                if input.len() < 105 {
                    continue;
                }
                let code = &input[input.len() - 105..];
                if !qai::matches(code) {
                    continue;
                }
                let point = &tx.inputs[i];
                let (prev, value): (Vec<u8>, i64) = db.query_row(
                    "SELECT script,value FROM coins WHERE txid=? AND n=? AND spent=? AND spender=?",
                    params![point.txid, point.index, h, tx.id],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )?;
                assert_eq!(prev, Address::Qai(script::hash160(code)).script_pubkey());
                script::spend(&ctx, net, tx, i, &prev, value.try_into()?)?;
                count[usize::from(code[71] - 1)] += 1;
                if code[71] == 3 {
                    println!("QAI v3 {h} {}:{i}", display_hash(&tx.id));
                }
            }
        }
    }
    println!("Verified QAI v1..4: {count:?}");
    assert_eq!(count, [10, 406, 7, 1]);
    Ok(())
}

#[test]
fn mainnet_wallet_schnorr_signatures_and_ai_binding() -> Result<()> {
    let net = Network::Main;
    let mut node = Node::open(net, Path::new(":memory:"))?;
    node.create_wallet(PASS)?;
    let recipient = node.cipher_address()?;
    let to = node.new_fips204_address()?;
    let inputs = [
        node.new_schnorr_address(80000)?,
        node.new_message_address(&recipient, "SORA 🔐", false)?,
    ];
    for (n, address) in inputs.iter().enumerate() {
        let prev = net.address(address)?.script_pubkey();
        node.db.execute("INSERT INTO coins(txid,n,height,time,pos,reward,value,script) VALUES(?,0,0,1,1,0,1000000,?)",params![[n as u8+11;32],prev])?;
        let id = node.pay_at(Some(address), &to, "0.50".parse()?, STAKE_TIME)?;
        let raw: Vec<u8> =
            node.db
                .query_row("SELECT raw FROM pending WHERE txid=?", [id], |r| r.get(0))?;
        let tx = Transaction::decode(net, &raw)?;
        let mut data = &tx.scripts[0][..];
        let mut parts = vec![];
        while !data.is_empty() {
            parts.push(script::next(&mut data)?.1);
        }
        assert_eq!(parts.len(), 8 + 13 * n);
        let code = parts.pop().unwrap();
        let ai_size = node.address_info(address)?["aisize"].as_u64().unwrap() as usize;
        let ai = &tx.scripts[0][..ai_size];
        let p = &parts[n * 13..];
        assert_eq!(code[71] as usize, n + 2);
        assert!(p[3].is_empty() && p[5].is_empty());
        let digest = script::sighash(net, &tx, 0, code, 1)?;
        let msg = qai::signing_hash(net, code, p[6], digest.as_ref(), 1, ai);
        let sig = secp256k1::schnorr::Signature::from_byte_array(p[0].try_into()?);
        let pk = secp256k1::XOnlyPublicKey::from_byte_array(p[1].try_into()?).unwrap();
        node.verifier.verify_schnorr(&sig, &msg, &pk).unwrap();
        let mut bad = tx;
        bad.scripts[0][ai_size + 1] ^= 1;
        assert!(script::spend(&node.verifier, net, &bad, 0, &prev, 1_000_000).is_err());
    }
    Ok(())
}

#[test]
fn upgrade_v04_preserves_retired_keys() -> Result<()> {
    let path = std::env::temp_dir().join(format!(
        "sora-04-{}.sqlite",
        display_hash(&wallet::random()?)
    ));
    let mut node = Node::open(NET, &path)?;
    node.create_wallet(PASS)?;
    let old = node.new_qai_address()?;
    let change = node.address_info(&old)?["changeaddress"].clone();
    let retired = [37u8; 32];
    node.db.execute(
        "UPDATE qai_keys SET signed_txid=? WHERE address=?",
        params![retired, old],
    )?;
    node.db.execute_batch("DROP VIEW stake_inputs; DROP VIEW wallet_coins;
      ALTER TABLE qai_keys RENAME TO tmp_keys;
      CREATE TABLE qai_keys(address TEXT PRIMARY KEY REFERENCES keys(address),
      version INTEGER NOT NULL CHECK(version IN (1,4)),change_address TEXT UNIQUE REFERENCES keys(address),
      signed_txid BLOB CHECK(signed_txid IS NULL OR length(signed_txid)=32),
      CHECK((version=1 AND change_address IS NOT NULL) OR (version=4 AND change_address IS NULL AND signed_txid IS NULL)));
      INSERT INTO qai_keys SELECT address,version,change_address,signed_txid FROM tmp_keys;
      DROP TABLE tmp_keys;
      CREATE VIEW wallet_coins AS SELECT * FROM available;")?;
    drop(node);
    let mut restored = Node::open(NET, &path)?;
    let info = restored.address_info(&old)?;
    assert_eq!(info["retired"], true);
    assert_eq!(info["changeaddress"], change);
    assert_eq!(
        restored.db.query_row(
            "SELECT signed_txid FROM qai_keys WHERE address=?",
            [old],
            |r| r.get::<_, Hash>(0)
        )?,
        retired
    );
    restored.unlock(PASS, 60)?;
    restored.new_schnorr_address(50)?;
    restored.balance()?;
    drop(restored);
    std::fs::remove_file(path)?;
    Ok(())
}

mod migration;

#[test]
fn desktop_payment_quote_is_exact_and_has_no_signing_side_effect() -> Result<()> {
    let mut alice = memory()?;
    let mut bob = memory()?;
    alice.create_wallet(PASS)?;
    let dest = alice.store_key(&[1; 32])?;
    bob.create_wallet(PASS)?;
    let addr = bob.new_fips204_address()?;
    alice.send_at(&addr, "1.25".parse()?, STAKE_TIME)?;
    let block = signed_stake(&alice, 3, STAKE_TIME, 1000, &alice.outgoing()?)?;
    for node in [&mut alice, &mut bob] {
        node.accept(&block, None)?;
    }
    // Optional local UI fixture contains only random Testnet keys. No
    // overwrite, no export of a real wallet or any private key in logs.
    if let Ok(path) = std::env::var("SORA_TEST_GUI_FIXTURE") {
        let _file = std::fs::File::create_new(&path)?;
        bob.db.execute("VACUUM INTO ?", [path])?;
        eprintln!("Testnet recipient {dest}");
    }
    let when = 1787124880;
    let payment = "0.75".parse()?;
    let (id, review) = bob.payment_at(None, &dest, payment, when, Some(""), true)?;
    assert!(id.is_none());
    assert_eq!(review["v4"], 1);
    assert_eq!(review["fee"].as_f64(), Some(0.05));
    assert_eq!(review["total"].as_f64(), Some(0.80));
    assert_eq!(review["onetime"], false);
    let plan = review["plan"].as_str();
    assert!(
        bob.payment_at(None, &addr, payment, when, plan, true)
            .is_err()
    );
    assert!(
        bob.payment_at(None, &dest, "0.74".parse()?, when, plan, true)
            .is_err()
    );
    bob.lock();
    assert!(
        bob.payment_at(None, &dest, payment, when, plan, true)
            .is_err()
    );
    assert_eq!(bob.balance()?.0, 1_250_000);
    assert!(bob.outgoing()?.is_empty());
    bob.unlock(PASS, 120)?;
    let (id, confirmed) = bob.payment_at(None, &dest, payment, when, plan, true)?;
    assert_eq!(confirmed, review);
    assert!(id.is_some());
    assert!(
        bob.payment_at(None, &dest, payment, when, plan, true)
            .is_err()
    );
    let block = signed_stake(&alice, 4, when, 1000, &bob.outgoing()?)?;
    for node in [&mut alice, &mut bob] {
        node.accept(&block, None)?;
    }
    assert_eq!(bob.balance()?.0, 450_000);
    assert!(bob.outgoing()?.is_empty());
    assert_eq!(bob.transaction_info(id.unwrap())?["confirmations"], 1);
    Ok(())
}
// Synthetic, unspendable parent. No private keys or network operations.
#[test]
fn mainnet_v4_only_review_change_and_receipt() -> Result<()> {
    let net = Network::Main;
    let mut sender = Node::open(net, Path::new(":memory:"))?;
    let mut receiver = Node::open(net, Path::new(":memory:"))?;
    sender.create_wallet(PASS)?;
    receiver.create_wallet(PASS)?;
    let dest = receiver.new_fips204_address()?;
    let v4 = sender.new_fips204_address()?;
    let normal = sender.new_address()?;
    let outputs = [
        Output {
            amount: 1_250_000,
            script: net.address(&v4)?.script_pubkey(),
        },
        Output {
            amount: 8_000_000,
            script: net.address(&normal)?.script_pubkey(),
        },
    ];
    let parent = script::encode(
        STAKE_TIME,
        &[OutPoint {
            txid: [42; 32],
            index: 0,
        }],
        &[vec![0]],
        &outputs,
    );
    let id = Transaction::decode(net, &parent)?.id;
    for (i, o) in outputs.iter().enumerate() {
        sender.db.execute(
            "INSERT INTO coins(txid,n,height,time,pos,reward,value,script) VALUES(?,?,0,?,1,0,?,?)",
            params![id, i as u32, STAKE_TIME, o.amount as i64, o.script],
        )?;
    }
    sender.lock();
    assert_eq!(sender.v4_funds()?, 1_250_000);
    let amount = "0.75".parse()?;
    let when = STAKE_TIME + 1;
    let (_, review) = sender.payment_at(None, &dest, amount, when, Some(""), true)?;
    assert_eq!(review["v4only"], true);
    assert_eq!(review["v4"], 1);
    assert_eq!(review["fee"], serde_json::json!(0.05));
    assert!(
        sender
            .payment_at(None, &dest, "2".parse()?, when, Some(""), true)
            .is_err()
    );
    let plan = review["plan"].as_str();
    sender.unlock(PASS, 60)?;
    assert!(
        sender
            .payment_at(None, &dest, amount, when, plan, false)
            .is_err()
    );
    assert!(sender.outgoing()?.is_empty());
    let (spent, _) = sender.payment_at(None, &dest, amount, when, plan, true)?;
    let raw = sender.outgoing()?.pop().unwrap();
    let tx = Transaction::decode(net, &raw)?;
    assert_eq!(Some(tx.id), spent);
    assert_eq!(tx.inputs.len(), 1);
    assert_eq!(tx.inputs[0].index, 0);
    assert_eq!(tx.outputs[0].script, net.address(&dest)?.script_pubkey());
    assert_eq!(tx.outputs[0].amount, 750_000);
    assert_eq!(tx.outputs[1].amount, 450_000);
    assert_eq!(tx.outputs[1].script, outputs[0].script);
    script::spend(
        &receiver.verifier,
        net,
        &tx,
        0,
        &outputs[0].script,
        outputs[0].amount,
    )?;
    assert_eq!(sender.v4_funds()?, 0);
    assert_eq!(sender.balance()?.0, 8_000_000);
    receiver.lock();
    receiver.db.execute(
        "INSERT INTO coins(txid,n,height,time,pos,reward,value,script) VALUES(?,0,0,?,1,0,?,?)",
        params![
            tx.id,
            tx.time,
            tx.outputs[0].amount as i64,
            tx.outputs[0].script
        ],
    )?;
    assert_eq!(receiver.v4_funds()?, 750_000);
    if let Ok(path) = std::env::var("SORA_TEST_V4_PAIR") {
        use std::io::Write;
        let mut file = std::fs::File::create_new(path)?;
        file.write_all(&parent)?;
        file.write_all(&raw)?;
    }
    Ok(())
}

#[test]
fn wallet_pages_stake_and_separate_balances() -> Result<()> {
    use super::server::lists;
    use serde_json::json;
    let mut node = memory()?;
    node.create_wallet(PASS)?;
    node.store_key(&[1; 32])?;
    let target = node.new_fips204_address()?;
    let mut info = json!({});
    lists::balances(&node, &mut info)?;
    assert_eq!(info["ecdsa"], wallet::money(12_000_000));
    assert_eq!(info["pqc"], wallet::money(0));
    let tx = node.send_at(&target, "1.25".parse()?, STAKE_TIME)?;
    lists::balances(&node, &mut info)?;
    assert_eq!(info["ecdsa"], wallet::money(9_000_000));
    assert_eq!(
        lists::page(&node, "pending", 0)?["rows"][0]["txid"],
        display_hash(&tx)
    );
    assert_eq!(lists::page(&node, "send", 0)?["rows"][0]["address"], target);
    let block = signed_stake(&node, 3, STAKE_TIME, 1000, &node.outgoing()?)?;
    node.accept(&block, None)?;
    lists::balances(&node, &mut info)?;
    assert_eq!(info["pqc"], wallet::money(1_250_000));
    assert_eq!(info["automaticbalance"], wallet::money(node.balance()?.0));
    assert_eq!(lists::page(&node, "pending", 0)?["rows"], json!([]));
    let stake = lists::page(&node, "stake", 0)?;
    assert_eq!(stake["stake"]["last"], 20);
    assert_eq!(stake["rows"][0]["net"], wallet::money(1000));
    assert_eq!(stake["rows"][0]["remaining"], MATURITY - 1);
    let history = lists::page(&node, "history", 0)?;
    let record = history["rows"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["txid"] == display_hash(&tx))
        .unwrap();
    assert_eq!(record["address"], target);
    assert_eq!(record["confirmations"], 1);
    assert_eq!(record["state"], "confirmed");
    assert_eq!(
        lists::page(&node, "history", 7)?["rows"]
            .as_array()
            .unwrap()
            .len(),
        8
    );
    Ok(())
}
