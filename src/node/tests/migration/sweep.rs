//! Isolated PoS branch, using only published test keys.
use super::*;
use crate::parse_hash;
use serde_json::Value;
const WHEN: u32 = 1787124880;
const DEMO: &str = "tests/data/qai-migration.dat";

fn setup() -> Result<(Node, Hash)> {
    let mut node = memory()?;
    node.import_legacy(Path::new(SQL), OLD, PASS, false)?;
    let txid: Hash =
        node.db
            .query_row("SELECT txid FROM coins WHERE height=2 AND n=0", [], |r| {
                r.get(0)
            })?;
    let point = OutPoint { txid, index: 0 };
    let coin = Coin::lookup(&node.db, &point)?;
    let mut outputs = Vec::new();
    for (v, amount) in [(1, 750_000), (2, 1_250_000), (3, 990_000)] {
        outputs.push(Output {
            amount,
            script: NET.address(&hybrid(&node, v)?)?.script_pubkey(),
        });
    }
    let mut tx = Transaction::decode(
        NET,
        &script::encode(STAKE_TIME, &[point], &[vec![]], &outputs),
    )?;
    let hash = script::sighash(NET, &tx, 0, &coin.script, 1)?;
    let key = SecretKey::from_byte_array([1; 32]).unwrap();
    let mut signature = Secp256k1::new()
        .sign_ecdsa(hash, &key)
        .serialize_der()
        .to_vec();
    signature.push(1);
    qai::push(&mut tx.scripts[0], &signature);
    let raw = script::encode(STAKE_TIME, &[point], &tx.scripts, &outputs);
    let id = NET.hash(&raw);
    let block = signed_stake(&node, 3, STAKE_TIME, 1000, &[raw])?;
    node.accept(&block, None)?;
    let mut archive = DATA.to_vec();
    archive.extend(NET.magic());
    archive.extend((block.len() as u32).to_le_bytes());
    archive.extend(block);
    assert_eq!(fs::read(DEMO)?, archive);
    Ok((node, id))
}

fn token(review: &Value) -> Result<(Hash, &str)> {
    Ok((
        parse_hash(review["planid"].as_str().unwrap())?,
        review["required_consent"].as_str().unwrap(),
    ))
}

#[test]
fn choose_one_held_input_confirm_and_spend_v4() -> Result<()> {
    let (mut node, id) = setup()?;
    let list = node.qai_migration_list(0)?;
    assert_eq!(list["outputs"].as_array().unwrap().len(), 3);
    assert_eq!(list["outputs"][0]["version"], 2);
    assert_eq!(node.held()?, 1_740_000);
    assert_eq!(node.choice_funds()?, 1_250_000);
    assert!(node.qai_migration_at(id, Some(0), None, WHEN).is_err());
    node.unlock(PASS, 120)?;
    for n in 0..3 {
        let review = node.qai_migration_at(id, Some(n), None, WHEN)?;
        assert_eq!(review["inputs"][0]["held"], n != 1);
        assert_eq!(review["remaining_outputs"], 2);
        assert_eq!(review["publishes_v3"], n == 2);
        assert_eq!(
            node.address_info(review["destination"].as_str().unwrap())?["qaiversion"],
            4
        );
    }
    let review = node.qai_migration_at(id, Some(0), None, WHEN)?;
    assert_eq!(review["receive"].as_f64(), Some(0.74));
    assert_eq!(review["remaining_held"].as_f64(), Some(2.24));
    let consent = token(&review)?;
    assert!(
        node.qai_migration_at(id, Some(1), Some(consent), WHEN)
            .is_err()
    );
    assert!(
        node.qai_migration_at(id, Some(0), Some(([0; 32], consent.1)), WHEN)
            .is_err()
    );
    assert!(node.outgoing()?.is_empty());
    node.db.execute_batch("CREATE TEMP TRIGGER refuse BEFORE INSERT ON reserved BEGIN SELECT RAISE(ABORT,'test rollback'); END;")?;
    assert!(
        node.qai_migration_at(id, Some(0), Some(consent), WHEN)
            .is_err()
    );
    assert_eq!(node.held()?, 1_740_000);
    assert!(node.outgoing()?.is_empty());
    node.db.execute_batch("DROP TRIGGER refuse;")?;
    let result = node.qai_migration_at(id, Some(0), Some(consent), WHEN)?;
    assert_eq!(result["status"], "pending");
    assert_eq!(node.held()?, 2_240_000);
    assert!(
        node.qai_migration_at(id, Some(0), Some(consent), WHEN)
            .is_err()
    );
    for i in 1..3 {
        assert!(node.qai_migration_at(id, Some(i), None, WHEN).is_err());
    }
    let dest = review["destination"].as_str().unwrap();
    let transfer = node.outgoing()?;
    let tx = Transaction::decode(NET, &transfer[0])?;
    assert_eq!(tx.inputs, vec![OutPoint { txid: id, index: 0 }]);
    assert_eq!(tx.outputs.len(), 1);
    assert_eq!(tx.outputs[0].script, NET.address(dest)?.script_pubkey());
    assert_eq!(tx.value, 740_000);
    let settled = signed_stake(&node, 4, WHEN, 1000, &transfer)?;
    node.accept(&settled, None)?;
    node.reindex()?;
    assert_eq!(node.transaction_info(tx.id)?["confirmations"], 1);
    assert_eq!(node.held()?, 2_240_000);
    assert!(node.outgoing()?.is_empty());
    let other = node.new_hd_address()?;
    node.pay_at(Some(dest), &other, "0.30".parse()?, WHEN)?;
    let spend = Transaction::decode(NET, &node.outgoing()?[0])?;
    assert_eq!(spend.inputs[0].txid, tx.id);
    script::spend(
        &node.verifier,
        NET,
        &spend,
        0,
        &tx.outputs[0].script,
        tx.value,
    )?;
    Ok(())
}

#[test]
fn explicit_v3_publication_destination_check_and_automatic_selection() -> Result<()> {
    let (mut node, id) = setup()?;
    node.unlock(PASS, 120)?;
    let dest = node.new_fips204_address()?;
    node.send_at(&dest, "0.10".parse()?, WHEN)?;
    let other = Transaction::decode(NET, &node.outgoing()?[0])?;
    assert!(other.inputs.iter().all(|p| p.txid != id));
    let review = node.qai_migration_at(id, Some(2), None, WHEN)?;
    let (digest, consent) = token(&review)?;
    assert_eq!(consent, "SIGN-ONCE-PUBLISH-V3");
    assert!(
        node.qai_migration_at(id, Some(2), Some((digest, "SIGN-ONCE")), WHEN)
            .is_err()
    );
    let address = review["destination"].as_str().unwrap();
    let blob: Vec<u8> =
        node.db
            .query_row("SELECT sealed FROM keys WHERE address=?", [address], |r| {
                r.get(0)
            })?;
    node.db.execute(
        "UPDATE keys SET sealed=zeroblob(length(sealed)) WHERE address=?",
        [address],
    )?;
    assert!(
        node.qai_migration_at(id, Some(2), Some((digest, consent)), WHEN)
            .is_err()
    );
    node.db.execute(
        "UPDATE keys SET sealed=? WHERE address=?",
        params![blob, address],
    )?;
    node.qai_migration_at(id, Some(2), Some((digest, consent)), WHEN)?;
    let tx = node
        .outgoing()?
        .into_iter()
        .find(|raw| Transaction::decode(NET, raw).unwrap().inputs[0].txid == id)
        .unwrap();
    let settlement = signed_stake(&node, 4, WHEN, 1000, &[tx])?;
    node.accept(&settlement, None)?;
    assert_eq!(
        node.cipher_messages(None, 0, 0)?[0]["message"],
        "legacy message"
    );
    Ok(())
}

fn history(raw: &[u8]) -> Result<std::path::PathBuf> {
    let path = temporary()?;
    fs::copy(SQL, &path)?;
    let db = Connection::open(&path)?;
    let mut value = raw.to_vec();
    value.extend([0; 128]);
    db.execute(
        "INSERT INTO key_value VALUES(?,?)",
        params![[b"\x02tx".as_slice(), &NET.hash(raw)].concat(), value],
    )?;
    Ok(path)
}

#[test]
fn recover_exact_signed_v4_transfer_without_resigning() -> Result<()> {
    let (mut source, id) = setup()?;
    source.unlock(PASS, 120)?;
    let dest = hybrid(&source, 4)?;
    let txid = source.pay_at(Some(&hybrid(&source, 2)?), &dest, "1.24".parse()?, WHEN)?;
    let bytes = source.outgoing()?[0].clone();
    let path = history(&bytes)?;
    let mut restored = memory()?;
    let report = restored.import_legacy(&path, OLD, PASS, false)?;
    assert_eq!(report["signed_v4_staged"], 1);
    assert!(restored.outgoing()?.is_empty());
    restored.unlock(PASS, 120)?;
    assert!(restored.qai_migration_at(txid, None, None, WHEN).is_err());
    restored.import_file(Path::new(DEMO))?;
    assert_eq!(restored.held()?, 2_990_000);
    assert!(restored.qai_migration_at(id, Some(1), None, WHEN).is_err());
    let review = restored.qai_migration_at(txid, None, None, WHEN)?;
    assert_eq!(review["mode"], "relay_exact");
    assert_eq!(review["signed_batch"], false);
    assert_eq!(review["full_coverage"], false);
    assert_eq!(review["remaining_outputs"], 2);
    assert_eq!(review["lamport_signatures"], 0);
    assert_eq!(review["receive"].as_f64(), Some(1.24));
    assert_eq!(review["destination"], dest);
    let (mut prior, _) = setup()?;
    assert!(prior.load_qai_history(&path).is_err());
    prior.unlock(PASS, 120)?;
    assert_eq!(prior.load_qai_history(&path)?["signed_v4_staged"], 1);
    assert_eq!(prior.load_qai_history(&path)?["signed_v4_staged"], 0);
    fs::remove_file(path)?;
    for node in [&mut restored, &mut prior] {
        assert!(node.outgoing()?.is_empty());
        assert_eq!(
            node.qai_migration_list(0)?["signed_candidates"],
            json!([display_hash(&txid)])
        );
        let result = node.qai_migration_at(txid, None, Some(token(&review)?), WHEN)?;
        assert_eq!(result["txid"], display_hash(&txid));
        assert_eq!(node.outgoing()?, vec![bytes.clone()]);
        assert!(
            node.qai_migration_at(txid, None, Some(token(&review)?), WHEN)
                .is_err()
        );
        let block = signed_stake(node, 4, WHEN, 1000, &node.outgoing()?)?;
        node.accept(&block, None)?;
        assert_eq!(node.held()?, 1_740_000);
        assert_eq!(node.transaction_info(txid)?["confirmations"], 1);
    }
    let mut bad = bytes;
    bad[70] ^= 1;
    let path = history(&bad)?;
    let (mut damaged, _) = setup()?;
    damaged.unlock(PASS, 120)?;
    damaged.load_qai_history(&path)?;
    fs::remove_file(path)?;
    assert!(
        damaged
            .qai_migration_at(NET.hash(&bad), None, None, WHEN)
            .is_err()
    );
    assert!(damaged.outgoing()?.is_empty());
    Ok(())
}

#[test]
fn backfill_retires_siblings_missing_from_old_backup() -> Result<()> {
    let (mut sender, id) = setup()?;
    sender.unlock(PASS, 120)?;
    let review = sender.qai_migration_at(id, Some(1), None, WHEN)?;
    assert_eq!(review["increases_held"], false);
    sender.qai_migration_at(id, Some(1), Some(token(&review)?), WHEN)?;
    let block = signed_stake(&sender, 4, WHEN, 1000, &sender.outgoing()?)?;

    // Even an older C++ file missing the address that signed must not
    // let the wallet sign a second time using a sibling's address.
    let old = temporary()?;
    fs::copy(SQL, &old)?;
    let db = Connection::open(&old)?;
    let Address::Qai(hash) = NET.address(&hybrid(&sender, 2)?)? else {
        unreachable!()
    };
    assert_eq!(
        db.execute("DELETE FROM key_value WHERE substr(key,-20)=?", [hash])?,
        1
    );
    drop(db);
    let path = temporary()?;
    let mut observer = Node::open(NET, &path)?;
    observer.import_file(Path::new(DEMO))?;
    observer.accept(&block, None)?;
    observer.import_legacy(&old, OLD, PASS, false)?;
    assert_eq!(observer.held()?, 1_740_000);
    observer.db.execute_batch("DROP TABLE seen_lamport;")?;
    drop(observer);
    let mut observer = Node::open(NET, &path)?;
    observer.unlock(PASS, 120)?;
    assert_eq!(observer.held()?, 1_740_000);
    assert!(observer.qai_migration_at(id, Some(2), None, WHEN).is_err());
    assert!(observer.outgoing()?.is_empty());
    drop(observer);
    fs::remove_file(path)?;
    fs::remove_file(old)?;
    Ok(())
}

#[test]
fn stale_plan_and_unavailable_outputs_are_refused() -> Result<()> {
    let (mut node, id) = setup()?;
    node.unlock(PASS, 120)?;
    let plan = node.qai_migration_at(id, Some(0), None, WHEN)?;
    assert_eq!(plan["increases_held"], true);
    assert_eq!(plan["held_before"].as_f64(), Some(1.74));
    assert!(
        node.qai_migration_at(id, Some(0), None, STAKE_TIME - 1)
            .is_err()
    );
    assert!(node.qai_migration_at(id, Some(99), None, WHEN).is_err());
    node.db
        .execute("UPDATE coins SET reward=1 WHERE txid=? AND n=0", [id])?;
    assert!(node.qai_migration_at(id, Some(0), None, WHEN).is_err());
    node.db
        .execute("UPDATE coins SET reward=0 WHERE txid=? AND n=0", [id])?;
    let next = signed_stake(&node, 4, WHEN, 1000, &[])?;
    node.accept(&next, None)?;
    assert!(
        node.qai_migration_at(id, Some(0), Some(token(&plan)?), WHEN)
            .is_err()
    );
    let new = node.qai_migration_at(id, Some(0), None, WHEN)?;
    assert_ne!(new["planid"], plan["planid"]);
    node.db
        .execute("UPDATE coins SET value=10000 WHERE txid=? AND n=0", [id])?;
    assert!(node.qai_migration_at(id, Some(0), None, WHEN).is_err());
    assert!(node.outgoing()?.is_empty());
    Ok(())
}

mod batch_tests;
