CREATE TABLE IF NOT EXISTS vault(id INTEGER PRIMARY KEY CHECK(id=1), salt BLOB NOT NULL, checktag BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS keys(address TEXT PRIMARY KEY, pub BLOB UNIQUE NOT NULL, sealed BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS owned(script BLOB PRIMARY KEY,address TEXT REFERENCES keys(address));
CREATE TABLE IF NOT EXISTS outbox(txid BLOB PRIMARY KEY, raw BLOB NOT NULL, dest TEXT NOT NULL,
 amount INTEGER NOT NULL, fee INTEGER NOT NULL, time INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS reserved(payment BLOB REFERENCES outbox(txid), prev BLOB NOT NULL,n INTEGER NOT NULL,
 PRIMARY KEY(payment,prev,n));
CREATE INDEX IF NOT EXISTS pending_prev ON reserved(prev,n);
-- Independent of the block index. Signing a v1–3 input retires that key even
-- if its transaction is unconfirmed, conflicted, or later disconnected.
CREATE TABLE IF NOT EXISTS qai_keys(
 address TEXT PRIMARY KEY REFERENCES keys(address),
 version INTEGER NOT NULL CHECK(version IN (1,2,3,4)),
 change_address TEXT UNIQUE REFERENCES keys(address),
 signed_txid BLOB CHECK(signed_txid IS NULL OR length(signed_txid)=32),
 agg_size INTEGER NOT NULL DEFAULT 0,
 ai_size INTEGER NOT NULL DEFAULT 0,
 CHECK((version IN (2,3) AND agg_size BETWEEN 50 AND 80000) OR (version IN (1,4) AND agg_size=0)),
 CHECK((version=3 AND ai_size BETWEEN 1 AND 6760) OR (version<>3 AND ai_size=0)),
 CHECK((version IN (1,2,3) AND change_address IS NOT NULL) OR
       (version=4 AND change_address IS NULL AND signed_txid IS NULL))
);
-- SORA C++ derives one compact Lamport key per HD root. Imported
-- addresses sharing that key must consume the same one-use permission.
CREATE TABLE IF NOT EXISTS legacy_hd(
 id INTEGER PRIMARY KEY CHECK(id=1), public BLOB NOT NULL, sealed BLOB NOT NULL,
 children INTEGER NOT NULL, used INTEGER NOT NULL, next_child INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS legacy_once(
 address TEXT PRIMARY KEY REFERENCES keys(address), family BLOB NOT NULL, alias TEXT NOT NULL
);
-- Keep evidence of one-time signatures across disconnects. A newer
-- C++ backup can omit an address that exposed the same public key.
CREATE TABLE IF NOT EXISTS seen_lamport(
 family BLOB NOT NULL CHECK(length(family)=20), txid BLOB NOT NULL CHECK(length(txid)=32),
 PRIMARY KEY(family,txid)
) WITHOUT ROWID;
-- Original, unmodified signed transaction bytes (sealed). Not part of the relay queue.
CREATE TABLE IF NOT EXISTS legacy_v4_signed(
 txid BLOB PRIMARY KEY CHECK(length(txid)=32), sealed BLOB NOT NULL
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS family_id ON legacy_once(family);
CREATE INDEX IF NOT EXISTS owned_address ON owned(address);
-- One long-lived message key per wallet/network. It never signs payments.
CREATE TABLE IF NOT EXISTS cipher_identity(
 id INTEGER PRIMARY KEY CHECK(id=1), public BLOB NOT NULL CHECK(length(public)=32), sealed BLOB NOT NULL
);
-- User labels and manually saved destinations, scoped to this wallet.
CREATE TABLE IF NOT EXISTS address_book(
 address TEXT PRIMARY KEY, label TEXT NOT NULL, destination INTEGER NOT NULL CHECK(destination IN (0,1)),
 hidden INTEGER NOT NULL DEFAULT 0 CHECK(hidden IN (0,1))
);
-- A signed candidate is committed before relay. Never sign two children
-- of one parent, including after restart. Backups preserve this record.
CREATE TABLE IF NOT EXISTS minted(
 parent BLOB PRIMARY KEY CHECK(length(parent)=32),
 hash BLOB NOT NULL UNIQUE CHECK(length(hash)=32), height INTEGER NOT NULL,
 prev BLOB NOT NULL CHECK(length(prev)=32), n INTEGER NOT NULL, time INTEGER NOT NULL,
 reward INTEGER NOT NULL, sealed BLOB NOT NULL, UNIQUE(prev,n,time)
);
-- Keep the 0.17 kernel in minted. Additional inputs are reserved in
-- the same transaction and released by the same active-tip predicate.
CREATE TABLE IF NOT EXISTS mint_extra(
 parent BLOB NOT NULL REFERENCES minted(parent), prev BLOB NOT NULL CHECK(length(prev)=32),
 n INTEGER NOT NULL, time INTEGER NOT NULL, PRIMARY KEY(parent,prev,n), UNIQUE(prev,n,time)
) WITHOUT ROWID;

-- PAIQ never references coins, reserved, mine or the L1 relay queue.
CREATE TABLE IF NOT EXISTS paiq_root(
 id INTEGER PRIMARY KEY CHECK(id=1), source INTEGER NOT NULL CHECK(source IN(0,1)), sealed BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS paiq_accounts(
 account INTEGER PRIMARY KEY CHECK(account BETWEEN 0 AND 2147483647),
 address BLOB UNIQUE NOT NULL CHECK(length(address)=32), cursor BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS paiq_log(
 account INTEGER NOT NULL REFERENCES paiq_accounts(account),
 position INTEGER NOT NULL CHECK(position>0), incoming INTEGER NOT NULL CHECK(incoming IN(0,1)),
 peer BLOB NOT NULL CHECK(length(peer)=32), sequence INTEGER NOT NULL CHECK(sequence>0),
 txid BLOB NOT NULL CHECK(length(txid)=32), sealed BLOB NOT NULL,
 PRIMARY KEY(account,position), UNIQUE(account,incoming,peer,sequence), UNIQUE(account,incoming,txid)
) WITHOUT ROWID;

-- A validator cannot reserve the same committee / stream slot for two IDs.
CREATE TABLE IF NOT EXISTS paiq_ballots(
 account INTEGER NOT NULL REFERENCES paiq_accounts(account),
 scope BLOB NOT NULL CHECK(length(scope)=32),
 sealed BLOB NOT NULL,
 PRIMARY KEY(account,scope)
) WITHOUT ROWID;
