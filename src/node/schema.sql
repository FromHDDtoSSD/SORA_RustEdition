CREATE TABLE IF NOT EXISTS blocks(
 height INTEGER PRIMARY KEY, hash BLOB UNIQUE NOT NULL, version INTEGER NOT NULL,
 time INTEGER NOT NULL, bits INTEGER NOT NULL, kernel BLOB,
 modifier BLOB NOT NULL, generated INTEGER NOT NULL, raw BLOB NOT NULL
);
-- Spent rows are also the undo data. Reorgs and active outputs share a transaction.
CREATE TABLE IF NOT EXISTS coins(
 txid BLOB NOT NULL, n INTEGER NOT NULL, height INTEGER NOT NULL,
 time INTEGER NOT NULL, pos INTEGER NOT NULL, reward INTEGER NOT NULL,
 value INTEGER NOT NULL, script BLOB NOT NULL, spent INTEGER, spender BLOB,
 PRIMARY KEY(txid,n,height)
) WITHOUT ROWID;
CREATE UNIQUE INDEX IF NOT EXISTS live ON coins(txid,n) WHERE spent IS NULL;
CREATE INDEX IF NOT EXISTS received ON coins(height);
CREATE INDEX IF NOT EXISTS consumed ON coins(spent) WHERE spent IS NOT NULL;
CREATE INDEX IF NOT EXISTS byscript ON coins(script);
CREATE TABLE IF NOT EXISTS anchors(hash BLOB PRIMARY KEY);
