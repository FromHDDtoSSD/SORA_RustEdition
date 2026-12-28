CREATE VIEW IF NOT EXISTS mine AS SELECT coins.*, owned.address FROM owned CROSS JOIN coins ON coins.script=owned.script;
-- A confirmed or conflicting spend deactivates the reservation. Disconnecting
-- that block automatically restores it if the inputs are still on this branch.
CREATE VIEW IF NOT EXISTS pending AS SELECT * FROM outbox o WHERE NOT EXISTS(
 SELECT 1 FROM reserved r WHERE r.payment=o.txid AND NOT EXISTS(
 SELECT 1 FROM coins c WHERE c.txid=r.prev AND c.n=r.n AND c.spent IS NULL));
CREATE VIEW IF NOT EXISTS available AS SELECT * FROM mine m WHERE spent IS NULL AND NOT EXISTS(
 SELECT 1 FROM reserved r JOIN pending p ON p.txid=r.payment WHERE r.prev=m.txid AND r.n=m.n);
-- Avoid consuming the only remaining signature automatically while the
-- owner still has a choice of which output to migrate.
CREATE VIEW IF NOT EXISTS shared_choice AS
 SELECT x.family FROM legacy_once x JOIN owned o USING(address)
 JOIN coins c ON c.script=o.script AND c.spent IS NULL
 GROUP BY x.family HAVING count(*)>1;
CREATE VIEW IF NOT EXISTS once_scripts AS
 SELECT address,script FROM owned
 UNION ALL
 SELECT x.address,o.script FROM legacy_once x JOIN legacy_once y USING(family)
 JOIN owned o ON o.address=y.address WHERE x.address<>y.address;
CREATE VIEW IF NOT EXISTS retired_once AS
 SELECT address FROM qai_keys q WHERE q.version IN (1,2,3) AND
 (q.signed_txid IS NOT NULL OR EXISTS(
    SELECT 1 FROM keys k JOIN seen_lamport l ON l.family=substr(k.pub,38,20) WHERE k.address=q.address)
  OR EXISTS(SELECT 1 FROM once_scripts s JOIN coins c ON c.script=s.script
  WHERE s.address=q.address AND c.spent IS NOT NULL));
DROP VIEW IF EXISTS stake_inputs;
DROP VIEW IF EXISTS wallet_coins;
-- These reservations live only on this connection and are never backed up.
CREATE TEMP TABLE IF NOT EXISTS pool_spent(
 prev BLOB NOT NULL, n INTEGER NOT NULL, spender BLOB NOT NULL,
 PRIMARY KEY(prev,n)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS temp.pool_by_spender ON pool_spent(spender);
CREATE TEMP VIEW wallet_coins AS
 SELECT a.*, coalesce(q.version,0) AS version,q.change_address,coalesce(q.ai_size,0) AS ai_size,
 CASE WHEN EXISTS(SELECT 1 FROM temp.pool_spent t WHERE t.prev=a.txid AND t.n=a.n) THEN 0
 WHEN EXISTS(SELECT 1 FROM minted m WHERE m.parent=(SELECT hash FROM blocks ORDER BY height DESC LIMIT 1)
    AND ((m.prev=a.txid AND m.n=a.n) OR EXISTS(
        SELECT 1 FROM mint_extra x WHERE x.parent=m.parent AND x.prev=a.txid AND x.n=a.n))) THEN 0
 WHEN q.version IN (1,2,3) THEN NOT EXISTS(SELECT 1 FROM retired_once WHERE address=a.address)
   AND NOT EXISTS(SELECT 1 FROM once_scripts s JOIN coins c ON c.script=s.script
     WHERE s.address=a.address AND c.spent IS NULL AND (c.value,c.txid,c.n)>(a.value,a.txid,a.n))
 ELSE 1 END AS usable
 FROM available a LEFT JOIN qai_keys q ON q.address=a.address;
-- C++ FillMap only considers regular, spendable P2PK and P2PKH.
CREATE TEMP VIEW stake_inputs AS
 SELECT c.*,b.time AS blocktime FROM wallet_coins c
 JOIN blocks b USING(height) JOIN keys k USING(address)
 WHERE c.version=0 AND c.usable AND length(k.pub) IN(33,65)
 AND length(c.script) IN(25,35,67);
