//! A Core profile has a chain database and a separate encrypted Rust wallet.
//! Keep rollback journals for SQLite's multi-file atomic commit protocol.
//! The C++ key_value format is read only via the explicit import operation.
use super::{Node, Result};
#[cfg(feature = "gui")]
use crate::Network;
#[cfg(feature = "gui")]
use rusqlite::{Connection, OptionalExtension};
#[cfg(feature = "gui")]
use std::path::Path;

const TABLES: [&str; 18] = [
    "vault",
    "keys",
    "owned",
    "outbox",
    "reserved",
    "qai_keys",
    "legacy_hd",
    "legacy_once",
    "seen_lamport",
    "legacy_v4_signed",
    "cipher_identity",
    "address_book",
    "minted",
    "mint_extra",
    "paiq_root",
    "paiq_accounts",
    "paiq_log",
    "paiq_ballots",
];

fn wallet_schema(name: &str) -> String {
    include_str!("schema_wallet.sql").replace("IF NOT EXISTS ", &format!("IF NOT EXISTS {name}."))
}

impl Node {
    #[cfg(feature = "gui")]
    pub(super) fn open_core(net: Network, dir: &Path, restoring: bool) -> Result<Self> {
        let chain = dir.join("chain.sqlite");
        let wallet = dir.join("walletsql.dat");
        for path in [&chain, &wallet] {
            if path.is_symlink() || (path.try_exists()? && !path.is_file()) {
                return Err("invalid Core data path".into());
            }
        }
        let fresh = !wallet.try_exists()?;
        if fresh && chain.try_exists()? && !restoring {
            return Err("missing paired wallet".into());
        }
        if !fresh && (!chain.try_exists()? || restoring) {
            return Err("missing paired chain".into());
        }
        if restoring {
            // Only the private staging copy may be converted.
            let source = super::readonly::immutable(&chain)?;
            if !source
                .prepare("SELECT 1 FROM sqlite_schema WHERE type='table' AND name='vault'")?
                .exists([])?
                || source
                    .prepare("SELECT 1 FROM sqlite_schema WHERE type='trigger'")?
                    .exists([])?
            {
                return Err("expected a complete Rust backup".into());
            }
            // The desktop has copied the selected file into a private staging directory.
            // A cold copy of the Rust wallet has a pair ID and no chain. A live
            // profile still requires its exact matching pair and is never converted.
            let detached = source
                .prepare("SELECT 1 FROM sqlite_schema WHERE type='table' AND name='core_pair'")?
                .exists([])?;
            if detached
                && (source
                    .prepare("SELECT 1 FROM sqlite_schema WHERE name IN ('blocks','coins')")?
                    .exists([])?
                    || source.query_row(
                        "SELECT count(*) FROM core_pair WHERE network=? AND length(id)=32",
                        [net.name()],
                        |r| r.get::<_, i64>(0),
                    )? != 1)
            {
                return Err("invalid standalone wallet".into());
            }
            drop(source);
            if detached {
                let copy = Connection::open(&chain)?;
                copy.execute_batch("PRAGMA trusted_schema=OFF; DROP TABLE core_pair;")?;
            }
            drop(Self::open(net, &chain)?);
        }
        let mut db = Connection::open(&chain)?;
        db.execute_batch("PRAGMA temp_store=MEMORY; PRAGMA trusted_schema=OFF; PRAGMA foreign_keys=ON; PRAGMA secure_delete=ON; PRAGMA cache_size=-196608;")?;
        if fresh {
            drop(super::server::private_file(&wallet)?);
        }
        db.execute(
            "ATTACH DATABASE ? AS wallet",
            [wallet.to_str().ok_or("wallet path")?],
        )?;
        if !fresh {
            let id: Option<Vec<u8>> = db.query_row(
                "SELECT main.core_pair.id FROM main.core_pair JOIN wallet.core_pair USING(id,network) WHERE network=?",
                [net.name()],|r|r.get(0)
            ).optional()?;
            if id.is_none_or(|id| id.len()!=32) || db.prepare(
                "SELECT 1 FROM main.sqlite_schema WHERE name IN ('vault','keys','qai_keys','paiq_root','paiq_accounts','paiq_log','paiq_ballots')"
            )?.exists([])? {
                return Err("mismatched wallet and chain".into());
            }
        }
        for name in ["main", "wallet"] {
            let mode: String =
                db.query_row(&format!("PRAGMA {name}.journal_mode=DELETE"), [], |r| {
                    r.get(0)
                })?;
            if mode != "delete" {
                return Err("rollback journal unavailable".into());
            }
            db.execute_batch(&format!("PRAGMA {name}.synchronous=FULL;"))?;
        }
        let tx = db.transaction()?;
        // Also create newly introduced wallet tables on existing Core profiles.
        tx.execute_batch(&wallet_schema("wallet"))?;
        if fresh {
            tx.execute_batch(include_str!("schema.sql"))?;
            let id = super::wallet::random::<32>()?;
            for name in ["main", "wallet"] {
                tx.execute_batch(&format!(
                    "CREATE TABLE {name}.core_pair(id BLOB PRIMARY KEY, network TEXT NOT NULL);"
                ))?;
                tx.execute(
                    &format!("INSERT INTO {name}.core_pair VALUES(?,?)"),
                    rusqlite::params![id, net.name()],
                )?;
            }
            if restoring {
                for view in [
                    "stake_inputs",
                    "wallet_coins",
                    "retired_once",
                    "once_scripts",
                    "shared_choice",
                    "available",
                    "pending",
                    "mine",
                ] {
                    tx.execute_batch(&format!("DROP VIEW IF EXISTS main.{view};"))?;
                }
                for t in TABLES {
                    tx.execute_batch(&format!("INSERT INTO wallet.{t} SELECT * FROM main.{t};"))?;
                }
                for t in TABLES.into_iter().rev() {
                    tx.execute_batch(&format!("DROP TABLE main.{t};"))?;
                }
            }
        }
        // Cross-database views must belong to this connection, not either file.
        tx.execute_batch(
            &include_str!("schema_views.sql").replace("CREATE VIEW", "CREATE TEMP VIEW"),
        )?;
        tx.commit()?;
        let node = Self::load_index(net, db)?;
        #[cfg(feature = "storage")]
        let node = {
            let mut node = node;
            node.open_block_index(dir);
            node
        };
        Ok(node)
    }
    pub(super) fn snapshot(&self, name: &str) -> Result<()> {
        // Called with the exclusive node mutex. No chain or wallet write can
        // interleave between the two phases. Only a complete file is restorable.
        let split = self
            .db
            .prepare("SELECT 1 FROM pragma_database_list WHERE name='wallet'")?
            .exists([])?;
        self.db.execute("VACUUM main INTO ?", [name])?;
        if !split {
            return Ok(());
        }
        self.db.execute("ATTACH DATABASE ? AS snapshot", [name])?;
        let result = (|| -> Result<()> {
            let tx = self.db.unchecked_transaction()?;
            tx.execute_batch(&wallet_schema("snapshot"))?;
            for t in TABLES {
                tx.execute_batch(&format!(
                    "INSERT INTO snapshot.{t} SELECT * FROM wallet.{t};"
                ))?;
            }
            tx.execute_batch("DROP TABLE snapshot.core_pair;")?;
            tx.commit()?;
            Ok(())
        })();
        self.db.execute_batch("DETACH DATABASE snapshot;")?;
        result
    }
}
