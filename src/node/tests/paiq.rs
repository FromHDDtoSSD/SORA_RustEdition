use super::*;
use crate::paiq::transaction;
#[cfg(feature = "gui")]
use std::fs;

#[test]
fn imported_root_survives_child_issuance_and_reimport() -> Result<()> {
    let mut n = memory()?;
    let mut other = memory()?;
    let file = Path::new("tests/data/legacy-test.sqlite");
    for x in [&mut n, &mut other] {
        x.import_legacy(file, b"public test only", PASS, false)?;
        x.unlock(PASS, 120)?;
    }
    let id = n.paiq_account(0)?;
    let prior = n.hd_info()?;
    let different = n.paiq_account(1)?;
    assert_ne!(id, different);
    assert_eq!(prior, n.hd_info()?);
    n.new_hd_address()?;
    assert_eq!(n.paiq_account(0)?, id);
    other.new_hd_address()?;
    assert_eq!(other.paiq_account(0)?, id);
    let raw = n.paiq_sign(0, &different.encode(NET), "署名検証")?;
    assert_eq!(transaction::verify(NET, &raw)?.sender, id);
    Ok(())
}

#[test]
fn full_unlock_required_and_replay_safe() -> Result<()> {
    let (mut a, mut b) = (memory()?, memory()?);
    a.create_wallet(PASS)?;
    b.create_wallet(PASS)?;
    let first = a.paiq_account(0)?;
    let target = b.paiq_account(0)?.encode(NET);
    let l1 = (a.tip(), a.balance()?, b.tip(), b.balance()?);
    let t1 = a.paiq_sign(0, &target, "one")?;
    let t2 = a.paiq_sign(0, &target, "two")?;
    assert!(a.paiq_accept(0, &t1).is_err());
    assert!(b.paiq_accept(0, &t2).is_err());
    b.paiq_accept(0, &t1)?;
    assert!(b.paiq_accept(0, &t1).is_err());
    b.lock();
    assert!(b.paiq_accept(0, &t2).is_err());
    b.unlock(PASS, 90)?;
    b.paiq_accept(0, &t2)?;
    let t3 = b.paiq_sign(0, &first.encode(NET), "reply")?;
    a.paiq_accept(0, &t3)?;
    assert_eq!(a.paiq_history(0, 2)?, (false, t1));
    assert_eq!(b.paiq_history(0, 1)?, (true, t2));
    a.verify_paiq_wallet()?;
    a.start_minting(PASS, 120)?;
    assert!(a.paiq_account(0).is_err());
    assert!(a.paiq_sign(0, &target, "forbidden").is_err());
    assert!(a.paiq_history(0, 0).is_err());
    assert_eq!(l1, (a.tip(), a.balance()?, b.tip(), b.balance()?));
    b.db.execute("DELETE FROM paiq_log WHERE position=3", [])?;
    assert!(b.verify_paiq_wallet().is_err());
    assert!(b.paiq_sign(0, &first.encode(NET), "fork").is_err());
    Ok(())
}

#[cfg(feature = "gui")]
#[test]
fn standalone_and_snapshot() -> Result<()> {
    let home = std::env::temp_dir().join(format!("paiq-test-{}", display_hash(&wallet::random()?)));
    fs::create_dir(&home)?;
    let mut n = Node::open_core(NET, &home, false)?;
    n.create_wallet(PASS)?;
    let address = n.paiq_account(0)?;
    let to = address.encode(NET);
    let first = n.paiq_sign(0, &to, "private fixture")?;
    n.paiq_accept(0, &first)?;
    assert!(
        !n.db
            .prepare("SELECT 1 FROM main.sqlite_schema WHERE name LIKE 'paiq_%'")?
            .exists([])?
    );
    n.reserve_ballot(0, [7; 32], [9; 32])?;
    let backup = home.join("backup");
    n.snapshot(backup.to_str().unwrap())?;
    drop(n);
    let wallet = home.join("walletsql.dat");
    let prior = fs::read(&wallet)?;
    assert!(!prior.windows(15).any(|p| p == b"private fixture"));
    for (label, file) in [("cold", &wallet), ("complete", &backup)] {
        let staging = home.join(label);
        fs::create_dir(&staging)?;
        fs::copy(file, staging.join("chain.sqlite"))?;
        let core = Core::open(
            NET,
            &staging,
            None,
            Arc::new(std::sync::atomic::AtomicU64::new(0)),
            true,
            false,
        )?;
        assert!(
            core.request("desktopverify", r#"["wrong password"]"#)
                .is_err()
        );
        core.request("desktopverify", r#"["local test wallet only"]"#)?;
        let link = core.layer2();
        assert!(!link.authorized());
        link.unlock(PASS)?;
        assert_eq!(address, link.account(0)?);
        drop(core);
        assert!(!link.authorized());
        let mut restored = Node::open_core(NET, &staging, false)?;
        assert!(restored.unlock(b"wrong password", 90).is_err());
        restored.unlock(PASS, 120)?;
        restored.verify_paiq_wallet()?;
        restored.reserve_ballot(0, [7; 32], [9; 32])?;
        assert!(restored.reserve_ballot(0, [7; 32], [8; 32]).is_err());
        assert_eq!(address, restored.paiq_account(0)?);
        assert_eq!(&restored.paiq_history(0, 0)?.1, &first);
        assert!(restored.paiq_accept(0, &first).is_err());
        let second = restored.paiq_sign(0, &to, "next")?;
        assert_eq!(transaction::verify(NET, &second)?.sequence, 2);
        restored.paiq_accept(0, &second)?;
        drop(restored);
        let mut again = Node::open_core(NET, &staging, false)?;
        again.unlock(PASS, 120)?;
        again.verify_paiq_wallet()?;
        again
            .db
            .execute("UPDATE paiq_root SET sealed=zeroblob(length(sealed))", [])?;
        assert!(again.paiq_account(0).is_err());
    }
    assert_eq!(prior, fs::read(&wallet)?);
    fs::remove_dir_all(home)?;
    Ok(())
}
