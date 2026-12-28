//! Deterministic public keys only, see tests/reference/wallet.py.
use super::*;
use serde_json::json;
use std::fs;
const OLD: &[u8] = b"public test only";
const SQL: &str = "tests/data/legacy-test.sqlite";
const BTREE: &str = "tests/data/legacy-main.bdb";
fn temporary() -> Result<std::path::PathBuf> {
    Ok(std::env::temp_dir().join(format!(
        "sora-migration-{}.sqlite",
        display_hash(&wallet::random()?)
    )))
}
fn hybrid(node: &Node, v: u8) -> Result<String> {
    Ok(node.db.query_row("SELECT address FROM qai_keys q WHERE version=? AND NOT EXISTS(SELECT 1 FROM qai_keys p WHERE q.address=p.change_address)",[v],|r|r.get(0))?)
}
#[test]
fn main_btree_hd_preview_reopen_and_uncompressed_spend() -> Result<()> {
    let backup = Path::new(BTREE);
    let before = fs::read(backup)?;
    let dst = temporary()?;
    let mut node = Node::open(Network::Main, &dst)?;
    let preview = node.import_legacy(backup, OLD, PASS, true)?;
    assert_eq!(preview["backend"], "Berkeley DB");
    assert_eq!(preview["children"], 500);
    assert_eq!(preview["ecdsa"], 503);
    assert_eq!(preview["qai"], json!({"v1":1,"v2":1,"v3":1,"v4":1}));
    assert!(!node.db.prepare("SELECT 1 FROM vault")?.exists([])?);
    let report = node.import_legacy(backup, OLD, PASS, false)?;
    assert_eq!(report["imported"], true);
    assert!(node.import_legacy(backup, OLD, PASS, false).is_err());
    assert!(node.new_hd_address().is_err());
    assert_eq!(fs::read(backup)?, before);
    node.unlock(PASS, 120)?;
    let hd = node.new_hd_address()?;
    let cipher = node.cipher_address()?;
    let orig: String =
        node.db
            .query_row("SELECT address FROM keys WHERE length(pub)=65", [], |r| {
                r.get(0)
            })?;
    let prev = Network::Main.address(&orig)?.script_pubkey();
    node.db.execute("INSERT INTO coins(txid,n,height,time,pos,reward,value,script) VALUES(?,0,0,1,1,0,1000000,?)",params![[14u8;32],prev])?;
    node.pay_at(Some(&orig), &hd, "0.25".parse()?, STAKE_TIME)?;
    let tx = Transaction::decode(Network::Main, &node.outgoing()?[0])?;
    script::spend(&node.verifier, Network::Main, &tx, 0, &prev, 1_000_000)?;
    drop(node);
    let mut node = Node::open(Network::Main, &dst)?;
    assert_eq!(node.hd_info()?["next_child"], 5502);
    assert_eq!(node.address_info(&hd)?["ismine"], true);
    node.unlock(PASS, 120)?;
    assert_ne!(node.new_hd_address()?, hd);
    assert_eq!(node.cipher_address()?, cipher);
    drop(node);
    let bytes = fs::read(&dst)?;
    for secret in [&[1u8; 32][..], PASS, OLD] {
        assert!(!bytes.windows(secret.len()).any(|w| w == secret));
    }
    fs::remove_file(dst)?;
    Ok(())
}

#[test]
fn testnet_confirm_migrated_qai_and_hd_payments() -> Result<()> {
    let backup = Path::new(SQL);
    let before = fs::read(backup)?;
    let mut node = memory()?;
    let report = node.import_legacy(backup, OLD, PASS, false)?;
    assert_eq!(report["backend"], "SQLite");
    assert_eq!(report["balance"].as_f64(), Some(12.0));
    assert_eq!(node.balance()?, (12_000_000, 42_000_000));
    assert_eq!(node.hd_info()?["used"], 4);
    assert_eq!(report["ecdsa"], 7);
    assert_eq!(fs::read(backup)?, before);
    let path = temporary()?;
    node.db.execute("VACUUM INTO ?", [path.to_str().unwrap()])?;
    drop(node);
    for v in 1..=4 {
        // Each case starts with the same pristine backup. A real wallet
        // retires all three once-only addresses together on the first use.
        let copy = temporary()?;
        fs::copy(&path, &copy)?;
        let mut node = Node::open(NET, &copy)?;
        node.unlock(PASS, 180)?;
        let source = hybrid(&node, v)?;
        let key = SecretKey::from_byte_array([1; 32]).unwrap();
        let pk = key.public_key(&Secp256k1::new()).serialize();
        let from = Address::Key(script::hash160(&pk)).encode(NET);
        let dest = node.new_hd_address()?;
        let Address::Qai(hash) = NET.address(&source)? else {
            panic!("expected QAI")
        };
        let alias = Address::Script(hash).encode(NET);
        assert_eq!(node.address_info(&alias)?["address"], source);
        node.pay_at(Some(&from), &alias, "1.25".parse()?, STAKE_TIME)?;
        if v == 4 {
            node.pay_at(Some(&from), &dest, "0.50".parse()?, STAKE_TIME)?;
        }
        let block = signed_stake(&node, 3, STAKE_TIME, 1000, &node.outgoing()?)?;
        node.accept(&block, None)?;
        assert!(node.outgoing()?.is_empty());
        assert!(
            node.unspent()?
                .as_array()
                .unwrap()
                .iter()
                .any(|r| r["address"] == source && r["spendable"] == true)
        );
        let time = 1787124880;
        let id = node.pay_at(Some(&alias), &dest, "0.75".parse()?, time)?;
        if v == 4 {
            node.pay_at(Some(&dest), &from, "0.20".parse()?, time)?;
        }
        for one in 1..=3 {
            assert_eq!(node.address_info(&hybrid(&node, one)?)?["retired"], v != 4);
        }
        let payments = node.outgoing()?;
        let block = signed_stake(&node, 4, time, 1000, &payments)?;
        node.accept(&block, None)?;
        node.reindex()?;
        assert_eq!(node.transaction_info(id)?["confirmations"], 1);
        if v == 3 {
            let inbox = node.cipher_messages(None, 0, 0)?;
            assert_eq!(inbox[0]["message"], "legacy message");
            let recipient = node.cipher_address()?;
            assert_eq!(node.cipher_messages(Some(&recipient), 0, 0)?, inbox);
        }
        drop(node);
        fs::remove_file(copy)?;
    }
    fs::remove_file(path)?;
    Ok(())
}

#[test]
fn failed_migrations_are_atomic_and_plaintext_hd_works() -> Result<()> {
    let path = temporary()?;
    fs::copy(SQL, &path)?;
    let mut node = memory()?;
    assert!(node.import_legacy(&path, b"wrong", PASS, false).is_err());
    let db = Connection::open(&path)?;
    db.execute("DELETE FROM key_value WHERE substr(key,2,6)=?", [b"aitx03"])?;
    drop(db);
    let err = node.import_legacy(&path, OLD, PASS, false).unwrap_err();
    assert!(err.to_string().contains("AI transaction missing"));
    for table in [
        "keys",
        "vault",
        "legacy_hd",
        "cipher_identity",
        "owned",
        "qai_keys",
    ] {
        assert!(
            !node
                .db
                .prepare(&format!("SELECT 1 FROM {table}"))?
                .exists([])?
        );
    }
    fs::copy(SQL, &path)?;
    let db = Connection::open(&path)?;
    db.execute(
        "DELETE FROM key_value WHERE substr(key,2,4) IN (?,?)",
        params![b"mkey", b"ckey"],
    )?;
    let mut plain = vec![74];
    plain.extend([0; 9]);
    plain.extend(0..32);
    plain.extend([0; 29]);
    plain.extend(98765u32.to_be_bytes());
    plain.extend(4u32.to_le_bytes());
    plain.push(32);
    plain.extend([0; 36]);
    let pk: Vec<u8> = db.query_row(
        "SELECT substr(key,6) FROM key_value WHERE substr(key,2,3)=?",
        [b"key"],
        |r| r.get(0),
    )?;
    let code = [&[81u8, 33][..], &pk, &[81, 174]].concat();
    let id = script::hash160(&code);
    db.execute(
        "INSERT INTO key_value VALUES(?,?)",
        params![
            [b"\x07cscript".as_slice(), &id].concat(),
            [&[37u8][..], &code].concat()
        ],
    )?;
    db.execute(
        "UPDATE key_value SET value=? WHERE substr(key,2,9)=?",
        params![plain, b"hdkeyseed"],
    )?;
    drop(db);
    let result = node.import_legacy(&path, b"", PASS, false)?;
    assert_eq!(result["encrypted_source"], false);
    assert_eq!(result["ecdsa"], 6);
    assert_eq!(result["single_key_p2sh"], 1);
    assert_eq!(node.balance()?, (0, 0));
    let address = Address::Script(id);
    node.db.execute("INSERT INTO coins(txid,n,height,time,pos,reward,value,script) VALUES(?,0,0,1,1,0,1000000,?)",params![[11u8;32],address.script_pubkey()])?;
    node.unlock(PASS, 120)?;
    let dest = node.new_hd_address()?;
    node.pay_at(
        Some(&address.encode(NET)),
        &dest,
        "0.25".parse()?,
        STAKE_TIME,
    )?;
    let tx = Transaction::decode(NET, &node.outgoing()?[0])?;
    script::spend(
        &node.verifier,
        NET,
        &tx,
        0,
        &address.script_pubkey(),
        1_000_000,
    )?;
    fs::remove_file(path)?;
    Ok(())
}

#[test]
fn shared_lamport_group_and_prior_cpp_transactions() -> Result<()> {
    let mut node = Node::open(NET, Path::new(":memory:"))?;
    node.import_legacy(Path::new(SQL), OLD, PASS, false)?;
    node.unlock(PASS, 120)?;
    let (v1, v2, v3) = (hybrid(&node, 1)?, hybrid(&node, 2)?, hybrid(&node, 3)?);
    for (i, a) in [&v1, &v2, &v3].iter().enumerate() {
        let prev = NET.address(a)?.script_pubkey();
        node.db.execute(
            "INSERT INTO coins(txid,n,height,time,pos,reward,value,script) VALUES(?,0,0,1,1,0,?,?)",
            params![[i as u8 + 11; 32], (i as u32 + 1) * 1_000_000, prev],
        )?;
    }
    assert_eq!(node.balance()?.0, 3_000_000);
    assert_eq!(node.held()?, 3_000_000);
    let dest = node.new_hd_address()?;
    assert!(
        node.pay_at(Some(&v2), &dest, "0.25".parse()?, STAKE_TIME)
            .is_err()
    );
    let id = node.pay_at(Some(&v3), &dest, "0.25".parse()?, STAKE_TIME)?;
    assert_eq!(node.balance()?.0, 0);
    assert_eq!(node.held()?, 3_000_000);
    let path = temporary()?;
    fs::copy(SQL, &path)?;
    let db = Connection::open(&path)?;
    let mut raw = node.outgoing()?[0].clone();
    raw.extend([0; 128]); // CMerkleTx and CWalletTx metadata is not trusted.
    db.execute(
        "INSERT INTO key_value VALUES(?,?)",
        params![[b"\x02tx".as_slice(), &id].concat(), raw],
    )?;
    drop(db);
    let mut restored = Node::open(NET, Path::new(":memory:"))?;
    let res = restored.import_legacy(&path, OLD, PASS, false)?;
    assert_eq!(res["wallet_transactions_checked"], 1);
    for a in [&v1, &v2, &v3] {
        assert_eq!(restored.address_info(a)?["retired"], true);
    }
    assert!(restored.outgoing()?.is_empty());
    assert_eq!(restored.balance()?, (0, 0));
    fs::remove_file(path)?;
    Ok(())
}

mod sweep;

// C++ saves redeem scripts learned from blocks in the same table as our own.
#[test]
fn cached_foreign_pqc_is_not_owned_and_partial_key_matches_are_errors() -> Result<()> {
    let path = temporary()?;
    let foreign_pk = SecretKey::from_byte_array([117; 32])
        .unwrap()
        .public_key(&Secp256k1::new())
        .serialize();
    for (other_ec, other_pqc) in [(true, true), (true, false), (false, true)] {
        fs::copy(SQL, &path)?;
        let db = Connection::open(&path)?;
        let mut code: Vec<u8> = db.query_row(
            "SELECT substr(value,2,105) FROM key_value
            WHERE substr(value,1,3)=X'695121' AND substr(value,73,1)=X'04' LIMIT 1",
            [],
            |r| r.get(0),
        )?;
        if other_ec {
            code[2..35].copy_from_slice(&foreign_pk);
        }
        if other_pqc {
            code[37..57].fill(87);
        }
        let hash = script::hash160(&code);
        db.execute(
            "INSERT INTO key_value VALUES(?,?)",
            params![
                [b"\x0ecscriptethsora".as_slice(), &hash].concat(),
                [
                    &[105u8][..],
                    &code,
                    &script::hash160(&code[2..35]),
                    &[0; 20]
                ]
                .concat()
            ],
        )?;
        drop(db);
        let mut n = memory()?;
        let result = n.import_legacy(&path, OLD, PASS, false);
        if other_ec && other_pqc {
            let report = result?;
            assert_eq!(report["skipped_foreign_qai"], 1);
            let newest: String = n.db.query_row(
                "SELECT address FROM keys ORDER BY rowid DESC LIMIT 1",
                [],
                |r| r.get(0),
            )?;
            assert_ne!(n.address_info(&newest)?["qaiversion"], 0);
            assert_eq!(report["qai"]["v4"], 1);
            let foreign = Address::Qai(hash).encode(NET);
            assert_eq!(n.address_info(&foreign)?["ismine"], false);
            assert_eq!(n.address_info(&hybrid(&n, 4)?)?["ismine"], true);
        } else {
            let reason = result.unwrap_err().to_string();
            assert!(
                reason.contains(if other_ec {
                    "ECDSA key missing"
                } else {
                    "commitment does not match"
                }),
                "{reason}"
            );
            assert_eq!(n.hd_info()?["hd"], false);
            assert!(
                !n.db
                    .prepare("SELECT 1 FROM vault UNION ALL SELECT 1 FROM keys")?
                    .exists([])?
            );
        }
    }
    fs::remove_file(path)?;
    Ok(())
}
