use super::*;

fn preview(node: &mut Node, id: Hash) -> Result<Value> {
    node.migration_at(id, Some(0), true, None, WHEN)
}
fn submit(node: &mut Node, id: Hash, review: &Value) -> Result<Value> {
    node.migration_at(id, Some(0), true, Some(token(review)?), WHEN)
}
fn coins(node: &Node, tx: &Transaction) -> Result<Vec<u8>> {
    let mut prev = vec![];
    for point in &tx.inputs {
        let coin = Coin::lookup(&node.db, point)?;
        prev.extend(coin.value.to_le_bytes());
        prev.extend(coin.script);
    }
    Ok(prev)
}

#[test]
fn batch_all_versions_settle_reindex_and_spend() -> Result<()> {
    let (mut node, id) = setup()?;
    assert!(node.batch_active());
    assert!(preview(&mut node, id).is_err());
    node.unlock(PASS, 120)?;
    let plan = preview(&mut node, id)?;
    assert_eq!(plan["inputs"].as_array().unwrap().len(), 3);
    assert_eq!(plan["mode"], "sqm1");
    assert_eq!(plan["total"].as_f64(), Some(2.99));
    assert_eq!(plan["remaining_held"].as_f64(), Some(0.0));
    assert_eq!(plan["remaining_outputs"], 0);
    assert_eq!(plan["lamport_signatures"], 1);
    assert_eq!(plan["required_consent"], "MIGRATE-ALL-PUBLISH-V3");
    assert_eq!(node.migration_at(id, Some(2), true, None, WHEN)?, plan);
    assert!(
        node.migration_at(
            id,
            Some(1),
            true,
            Some((token(&plan)?.0, "MIGRATE-ALL")),
            WHEN
        )
        .is_err()
    );
    assert!(
        node.qai_migration_at(id, Some(0), Some(token(&plan)?), WHEN)
            .is_err()
    );
    assert!(node.outgoing()?.is_empty());
    let done = submit(&mut node, id, &plan)?;
    assert_eq!(done["status"], "pending");
    assert!(submit(&mut node, id, &plan).is_err());
    assert!(node.qai_migration_at(id, Some(1), None, WHEN).is_err());
    assert_eq!(node.held()?, 0);
    assert_eq!(
        node.db
            .query_row("SELECT count(*) FROM reserved", [], |r| r.get::<_, u32>(0))?,
        3
    );
    assert_eq!(
        node.db
            .query_row("SELECT count(*) FROM seen_lamport", [], |r| r
                .get::<_, u32>(0))?,
        1
    );
    let raw = node.outgoing()?.pop().unwrap();
    let tx = Transaction::decode(NET, &raw)?;
    let prev = coins(&node, &tx)?;
    assert_eq!(tx.inputs.len(), 3);
    assert_eq!(tx.outputs.len(), 1);
    assert_eq!(tx.value + batch::fee(raw.len()), 2_990_000);
    assert_eq!(
        raw.windows(128)
            .filter(|x| *x == &tx.scripts[0][2..130])
            .count(),
        1
    );
    let dest = plan["destination"].as_str().unwrap();
    assert_eq!(tx.outputs[0].script, NET.address(dest)?.script_pubkey());
    let block = signed_stake(&node, 4, WHEN, 1000, std::slice::from_ref(&raw))?;
    assert_eq!(raw.len(), 1529);
    assert_eq!(tx.value, 2_970_000);
    batch::validate(NET, 21, Some(node.tip().1), &raw, &prev)?;
    node.accept(&block, None)?;
    node.reindex()?;
    assert_eq!(node.held()?, 0);
    assert!(node.outgoing()?.is_empty());
    assert_eq!(node.transaction_info(tx.id)?["confirmations"], 1);
    assert_eq!(
        node.cipher_messages(None, 0, 0)?[0]["message"],
        "legacy message"
    );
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
fn batch_no_partial_no_inactive_no_stale() -> Result<()> {
    let (mut node, id) = setup()?;
    node.unlock(PASS, 120)?;
    let anchor = node.index[20].hash;
    node.index[20].hash = [1; 32];
    let plan = preview(&mut node, id)?;
    assert_eq!(plan["can_submit"], false);
    assert!(submit(&mut node, id, &plan).is_err());
    node.index[20].hash = anchor;
    assert!(submit(&mut node, id, &plan).is_err());
    node.db
        .execute("UPDATE coins SET reward=1 WHERE txid=? AND n=2", [id])?;
    assert!(preview(&mut node, id).is_err());
    node.db
        .execute("UPDATE coins SET reward=0 WHERE txid=? AND n=2", [id])?;
    let review = preview(&mut node, id)?;
    node.db
        .execute("UPDATE coins SET value=value+1 WHERE txid=? AND n=2", [id])?;
    assert!(submit(&mut node, id, &review).is_err());
    node.db
        .execute("UPDATE coins SET value=value-1 WHERE txid=? AND n=2", [id])?;
    let b = signed_stake(&node, 4, WHEN, 1000, &[])?;
    node.accept(&b, None)?;
    assert!(submit(&mut node, id, &review).is_err());
    node.db.execute(
        "UPDATE keys SET sealed=zeroblob(length(sealed)) WHERE address=?",
        [hybrid(&node, 2)?],
    )?;
    assert!(preview(&mut node, id).is_err());
    assert!(node.outgoing()?.is_empty());
    assert_eq!(node.held()?, 1_740_000);
    Ok(())
}

#[test]
fn batch_signature_and_transaction_mutations() -> Result<()> {
    let (mut node, id) = setup()?;
    node.unlock(PASS, 120)?;
    let plan = preview(&mut node, id)?;
    submit(&mut node, id, &plan)?;
    let raw = node.outgoing()?.pop().unwrap();
    let tx = Transaction::decode(NET, &raw)?;
    let prev = coins(&node, &tx)?;
    let anchor = Some(node.tip().1);
    for (net, h, a) in [
        (NET, 20, anchor),
        (NET, 21, None),
        (NET, 21, Some([0; 32])),
        (Network::Main, 21, anchor),
    ] {
        assert!(batch::validate(net, h, a, &raw, &prev).is_err());
    }
    assert!(script::spend(&node.verifier, NET, &tx, 0, &prev[8..31], 750000).is_err());
    let mut other_script = prev.clone();
    other_script[20] ^= 1;
    assert!(batch::validate(NET, 21, anchor, &raw, &other_script).is_err());
    let mut wrong = prev.clone();
    wrong[31] += 1;
    wrong[62] -= 1;
    assert!(batch::validate(NET, 21, anchor, &raw, &wrong).is_err());
    let mut changed = raw.clone();
    changed[4] ^= 1;
    let block = signed_stake(&node, 4, WHEN, 1000, &[changed])?;
    assert!(node.accept(&block, None).is_err());
    assert_eq!(node.tip().0, 20);
    for i in 0..tx.scripts.len() {
        let mut b = tx.scripts[i].as_slice();
        while !b.is_empty() {
            let data = script::next(&mut b)?.1;
            if data.is_empty() {
                continue;
            }
            let mut mutated = Transaction::decode(NET, &raw)?;
            let at = tx.scripts[i].len() - b.len() - data.len();
            mutated.scripts[i][at] ^= 1;
            assert!(batch::verify(&node.verifier, NET, &mutated, &prev).is_err());
        }
    }
    let mut changed = Transaction::decode(NET, &raw)?;
    changed.inputs.swap(1, 2);
    assert!(batch::verify(&node.verifier, NET, &changed, &prev).is_err());
    let mut changed = Transaction::decode(NET, &raw)?;
    changed.scripts[2].push(0);
    assert!(batch::verify(&node.verifier, NET, &changed, &prev).is_err());
    assert_eq!(coins(&node, &tx)?, prev);
    Ok(())
}

#[test]
fn batch_cpp_vector_and_late_import() -> Result<()> {
    let mut node = Node::open(NET, Path::new(":memory:"))?;
    assert_eq!(node.import_file(Path::new("tests/data/sqm1.dat"))?, 21);
    node.reindex()?;
    let report = node.import_legacy(Path::new(SQL), OLD, PASS, false)?;
    assert_eq!(report["held"].as_f64(), Some(0.0));
    let id = parse_hash("5b7b3d57916bc76cb8c9b2d935ac248bb168cde8fc251e63727b27f76fd35ea6")?;
    let coin = Coin::lookup(&node.db, &OutPoint { txid: id, index: 0 })?;
    assert_eq!(coin.value, 2_970_000);
    for version in 1..=3 {
        assert_eq!(
            node.address_info(&hybrid(&node, version)?)?["retired"],
            true
        );
    }
    node.unlock(PASS, 120)?;
    assert_eq!(
        node.cipher_messages(None, 0, 0)?[0]["message"],
        "legacy message"
    );
    Ok(())
}

#[test]
fn batch_same_address_dust_and_limit() -> Result<()> {
    let (mut node, id) = setup()?;
    node.unlock(PASS, 120)?;
    // Simulate repeated arrivals at the same v1 address including a small
    // amount which could never cover a standalone fee.
    node.db
        .execute("DELETE FROM coins WHERE txid=? AND n>0", [id])?;
    assert!(preview(&mut node, id).is_err());
    let addr = NET.address(&hybrid(&node, 1)?)?.script_pubkey();
    let add = |node: &Node, n: u32| -> Result<()> {
        node.db.execute(
            "INSERT INTO coins(txid,n,height,time,pos,reward,value,script) VALUES(?,?,1,1,1,0,1,?)",
            params![[8u8; 32], n, &addr],
        )?;
        Ok(())
    };
    add(&node, 0)?;
    let plan = preview(&mut node, id)?;
    assert_eq!(plan["required_consent"], "MIGRATE-ALL");
    assert_eq!(plan["inputs"].as_array().unwrap().len(), 2);
    assert_eq!(plan["total"].as_f64(), Some(0.750001));
    for i in 1..=499 {
        add(&node, i)?;
    }
    assert!(preview(&mut node, id).is_err());
    assert!(submit(&mut node, id, &plan).is_err());
    node.db
        .execute("DELETE FROM coins WHERE txid=? AND n>0", [[8u8; 32]])?;
    submit(&mut node, id, &plan)?;
    assert_eq!(node.held()?, 0);
    let raw = node.outgoing()?.pop().unwrap();
    let tx = Transaction::decode(NET, &raw)?;
    batch::validate(NET, 21, Some(node.tip().1), &raw, &coins(&node, &tx)?)?;
    Ok(())
}

#[test]
fn batch_failed_commit_exposes_no_payment() -> Result<()> {
    let (mut node, id) = setup()?;
    node.unlock(PASS, 120)?;
    let review = preview(&mut node, id)?;
    node.db.execute_batch("CREATE TEMP TRIGGER refuse BEFORE INSERT ON reserved WHEN NEW.n=2 BEGIN SELECT RAISE(ABORT,'full'); END;")?;
    assert!(submit(&mut node, id, &review).is_err());
    assert!(node.outgoing()?.is_empty());
    assert_eq!(
        node.db
            .query_row("SELECT count(*) FROM reserved", [], |r| r.get::<_, u32>(0))?,
        0
    );
    assert_eq!(node.held()?, 1_740_000);
    assert_eq!(node.balance()?.0, 10_250_000);
    Ok(())
}

fn snapshot(node: &Node) -> Result<std::path::PathBuf> {
    let path = temporary()?;
    node.db.execute("VACUUM INTO ?", [path.to_str().unwrap()])?;
    Ok(path)
}

#[test]
fn recover_signed_batch_from_rust_backup_without_source_secrets() -> Result<()> {
    let (mut signer, id) = setup()?;
    let before = snapshot(&signer)?;
    signer.unlock(PASS, 120)?;
    let original = preview(&mut signer, id)?;
    submit(&mut signer, id, &original)?;
    let raw = signer.outgoing()?.pop().unwrap();
    let txid = NET.hash(&raw);
    let after = snapshot(&signer)?;
    let saved = fs::read(&after)?;
    drop(signer);
    let mut node = Node::open(NET, &before)?;
    assert!(node.load_qai_history(&after).is_err());
    node.unlock(PASS, 120)?;
    let report = node.load_qai_history(&after)?;
    assert_eq!(report["backend"], "Rust SQLite");
    assert_eq!(report["signed_v4_staged"], 1);
    assert_eq!(node.load_qai_history(&after)?["signed_v4_staged"], 0);
    assert_eq!(fs::read(&after)?, saved);
    fs::remove_file(after)?;
    assert_eq!(node.held()?, 2_990_000);
    assert!(node.outgoing()?.is_empty());
    assert!(preview(&mut node, id).is_err());
    assert!(node.qai_migration_at(id, Some(0), None, WHEN).is_err());
    // Destroy the test copies of all legacy signing material. The only
    // secret needed for the relay is access to the destination wallet.
    node.db.execute(
        "UPDATE keys SET sealed=zeroblob(length(sealed))
        WHERE address IN (SELECT address FROM legacy_once)",
        [],
    )?;
    let review = node.qai_migration_at(txid, None, None, WHEN)?;
    assert_eq!(review["full_coverage"], true);
    assert_eq!(review["signed_batch"], true);
    assert_eq!(review["lamport_signatures"], 0);
    assert_eq!(review["required_consent"], "RELAY-EXACT-PUBLISH-V3");
    assert_eq!(review["receive"].as_f64(), Some(2.97));
    assert_eq!(review["destination"], original["destination"]);
    assert!(
        node.qai_migration_at(txid, None, Some((token(&review)?.0, "RELAY-EXACT")), WHEN)
            .is_err()
    );
    assert!(node.outgoing()?.is_empty());
    let result = node.qai_migration_at(txid, None, Some(token(&review)?), WHEN)?;
    assert_eq!(result["txid"], display_hash(&txid));
    assert_eq!(node.outgoing()?, vec![raw.clone()]);
    assert!(node.qai_migration_at(txid, None, None, WHEN).is_err());
    let block = signed_stake(&node, 4, WHEN, 1000, &[raw])?;
    node.accept(&block, None)?;
    node.reindex()?;
    assert_eq!(node.held()?, 0);
    assert_eq!(node.transaction_info(txid)?["confirmations"], 1);
    let other = node.new_hd_address()?;
    node.pay_at(
        review["destination"].as_str(),
        &other,
        "0.30".parse()?,
        WHEN,
    )?;
    let spend = Transaction::decode(NET, &node.outgoing()?[0])?;
    assert_eq!(spend.inputs[0].txid, txid);
    let coin = Coin::lookup(&node.db, &spend.inputs[0])?;
    script::spend(&node.verifier, NET, &spend, 0, &coin.script, coin.value)?;
    drop(node);
    fs::remove_file(before)?;
    Ok(())
}

#[test]
fn signed_batch_rejects_conflict_inactive_fork_and_late_receipt() -> Result<()> {
    let (mut signer, id) = setup()?;
    let before = snapshot(&signer)?;
    signer.unlock(PASS, 120)?;
    let plan = preview(&mut signer, id)?;
    submit(&mut signer, id, &plan)?;
    let mut raw = signer.outgoing()?.pop().unwrap();
    let txid = NET.hash(&raw);
    let cpp = history(&raw)?;
    let mut node = Node::open(NET, &before)?;
    node.unlock(PASS, 120)?;
    assert_eq!(node.load_qai_history(&cpp)?["signed_v4_staged"], 1);
    fs::remove_file(cpp)?;
    let review = node.qai_migration_at(txid, None, None, WHEN)?;
    let anchor = node.index[20].hash;
    node.index[20].hash = [2; 32];
    assert!(
        node.qai_migration_at(txid, None, Some(token(&review)?), WHEN)
            .is_err()
    );
    node.index[20].hash = anchor;
    node.db.execute(
        "INSERT INTO coins(txid,n,height,time,pos,reward,value,script)
        SELECT ?,0,1,1,1,0,1,script FROM coins WHERE txid=? AND n=1",
        params![[8u8; 32], id],
    )?;
    assert!(
        node.qai_migration_at(txid, None, Some(token(&review)?), WHEN)
            .is_err()
    );
    node.db
        .execute("DELETE FROM coins WHERE txid=?", [[8u8; 32]])?;
    node.db
        .execute("UPDATE coins SET value=value+1 WHERE txid=? AND n=0", [id])?;
    assert!(node.qai_migration_at(txid, None, None, WHEN).is_err());
    node.db
        .execute("UPDATE coins SET value=value-1 WHERE txid=? AND n=0", [id])?;
    assert_eq!(node.qai_migration_at(txid, None, None, WHEN)?, review);
    // Conflicting history must retire the family even across restart.
    raw[70] ^= 1;
    let other = history(&raw)?;
    node.load_qai_history(&other)?;
    fs::remove_file(other)?;
    drop(node);
    let mut node = Node::open(NET, &before)?;
    node.unlock(PASS, 120)?;
    assert!(node.qai_migration_at(txid, None, None, WHEN).is_err());
    assert!(
        node.qai_migration_at(NET.hash(&raw), None, None, WHEN)
            .is_err()
    );
    assert!(preview(&mut node, id).is_err());
    assert!(node.outgoing()?.is_empty());
    drop(node);
    fs::remove_file(before)?;
    Ok(())
}

#[test]
fn rust_history_rejects_wrong_vault_and_corrupt_raw_atomically() -> Result<()> {
    let (mut signer, id) = setup()?;
    let before = snapshot(&signer)?;
    signer.unlock(PASS, 120)?;
    let plan = preview(&mut signer, id)?;
    submit(&mut signer, id, &plan)?;
    let after = snapshot(&signer)?;
    let (mut other, _) = setup()?;
    other.unlock(PASS, 120)?;
    assert!(other.load_qai_history(&after).is_err());
    let mut node = Node::open(NET, &before)?;
    node.unlock(PASS, 120)?;
    let db = Connection::open(&after)?;
    let mut raw = signer.outgoing()?.pop().unwrap();
    raw[70] ^= 1;
    db.execute("UPDATE outbox SET raw=?", [&raw])?;
    drop(db);
    assert!(node.load_qai_history(&after).is_err());
    assert!(!node.db.prepare("SELECT 1 FROM seen_lamport")?.exists([])?);
    assert!(node.outgoing()?.is_empty());
    fs::remove_file(after)?;
    drop(node);
    fs::remove_file(before)?;
    Ok(())
}
