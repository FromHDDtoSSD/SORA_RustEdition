//! Encrypted wallet. Imported v1–3 addresses can share one Lamport key.
//! Back up after issuance and after spending a one-time key.
mod aggregate;
#[cfg(any(feature = "gui", test))]
mod anchor;
mod cipher;
mod hybrid;
mod layer2;
mod legacy;
pub(super) mod mint;
mod sweep;
use super::{CENT, Coin, MATURITY, Node, Result, now, script};
use crate::{
    Hash, Network,
    block::{Output, Transaction},
    display_hash,
    payment::{Address, Amount, format_units},
};
pub(super) use sweep::{backfill_signatures, observe_signature};
pub(super) const DEFAULT_AGG: u32 = aggregate::DEFAULT;
use chacha20poly1305::{
    KeyInit, XChaCha20Poly1305, XNonce,
    aead::{Aead, Payload},
};
use rusqlite::{OptionalExtension, params};
use secp256k1::{Secp256k1, SecretKey};
use serde_json::{Value, json};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

type Key = Zeroizing<[u8; 32]>;
#[derive(Default)]
pub(super) struct Wallet {
    open: Option<(Key, Instant)>,
    // Spending paths can only call key(), which never exposes the staking key.
    pub(super) minter: mint::Minter,
}
impl Wallet {
    pub fn expire(&mut self) {
        self.minter.expire();
        if self
            .open
            .as_ref()
            .is_some_and(|(_, until)| Instant::now() >= *until)
        {
            self.open = None;
        }
    }
    pub fn locked(&mut self) -> bool {
        self.expire();
        self.open.is_none()
    }
    fn key(&mut self) -> Result<&Key> {
        self.expire();
        self.open
            .as_ref()
            .map(|(k, _)| k)
            .ok_or_else(|| "wallet locked".into())
    }
}
pub(super) fn random<const N: usize>() -> Result<[u8; N]> {
    let mut buf = [0; N];
    getrandom::fill(&mut buf).map_err(|_| "OS randomness unavailable")?;
    Ok(buf)
}
fn derive(password: &[u8], salt: &[u8]) -> Result<Key> {
    if !(12..=1024).contains(&password.len()) || salt.len() != 32 {
        return Err("expected 12 to 1024 passphrase bytes and 32-byte salt".into());
    }
    let params = scrypt::Params::new(16, 8, 1).map_err(|_| "scrypt parameters")?;
    let mut key = Zeroizing::new([0; 32]);
    scrypt::scrypt(password, salt, &params, &mut *key).map_err(|_| "scrypt failed")?;
    Ok(key)
}
fn seal(key: &Key, aad: &[u8], data: &[u8]) -> Result<Vec<u8>> {
    let nonce = random::<24>()?;
    let cipher = XChaCha20Poly1305::new((&**key).into());
    let mut blob = nonce.to_vec();
    blob.extend(
        cipher
            .encrypt(XNonce::from_slice(&nonce), Payload { msg: data, aad })
            .map_err(|_| "encryption failed")?,
    );
    Ok(blob)
}
fn decrypt(key: &Key, aad: &[u8], data: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let (nonce, msg) = data.split_at_checked(24).ok_or("truncated wallet record")?;
    let cipher = XChaCha20Poly1305::new((&**key).into());
    cipher
        .decrypt(XNonce::from_slice(nonce), Payload { msg, aad })
        .map(Zeroizing::new)
        .map_err(|_| "incorrect passphrase or damaged wallet".into())
}
fn binding(net: Network, pubkey: &[u8]) -> Vec<u8> {
    [&net.magic()[..], pubkey].concat()
}
pub(super) fn money(units: i64) -> Value {
    serde_json::from_str(&format_units(units)).expect("fixed decimal")
}
struct Private(SecretKey);
impl Drop for Private {
    fn drop(&mut self) {
        self.0.non_secure_erase();
    }
}
fn signer() -> Result<Secp256k1<secp256k1::All>> {
    let mut ctx = Secp256k1::new();
    let seed = Zeroizing::new(random::<32>()?);
    ctx.seeded_randomize(&seed);
    Ok(ctx)
}
fn insert_key(
    db: &rusqlite::Connection,
    net: Network,
    key: &Key,
    public: &[u8],
    secret: &[u8; 32],
) -> Result<String> {
    let addr = Address::Key(script::hash160(public));
    let text = addr.encode(net);
    let sealed = seal(key, &binding(net, public), secret)?;
    db.execute(
        "INSERT INTO keys VALUES(?,?,?)",
        params![text, public, sealed],
    )?;
    for code in [addr.script_pubkey(), script::p2pk(public)] {
        db.execute("INSERT INTO owned VALUES(?,?)", params![code, text])?;
    }
    Ok(text)
}
impl Node {
    pub fn create_wallet(&mut self, password: &[u8]) -> Result<()> {
        if self.db.prepare("SELECT 1 FROM vault")?.exists([])? {
            return Err("wallet already exists".into());
        }
        let salt = random::<32>()?;
        let key = derive(password, &salt)?;
        let tag = seal(&key, &self.net.magic(), b"SORA wallet v1")?;
        self.db
            .execute("INSERT INTO vault VALUES(1,?,?)", params![salt, tag])?;
        self.wallet.open = Some((key, Instant::now() + Duration::from_secs(60)));
        Ok(())
    }
    pub fn unlock(&mut self, password: &[u8], seconds: u64) -> Result<()> {
        if !(1..=86400).contains(&seconds) {
            return Err("unlock duration outside 1..86400".into());
        }
        let key = self.authenticate(password)?;
        self.lock();
        self.wallet.open = Some((key, Instant::now() + Duration::from_secs(seconds)));
        Ok(())
    }
    fn authenticate(&self, password: &[u8]) -> Result<Key> {
        let (salt, tag): (Vec<u8>, Vec<u8>) = self
            .db
            .query_row("SELECT salt,checktag FROM vault WHERE id=1", [], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .optional()?
            .ok_or("create a wallet first")?;
        let key = derive(password, &salt)?;
        if decrypt(&key, &self.net.magic(), &tag)?.as_slice() != b"SORA wallet v1" {
            return Err("invalid wallet".into());
        }
        Ok(key)
    }
    pub(super) fn verify_v4_keys(&mut self) -> Result<()> {
        let key = self.wallet.key()?;
        let mut stmt=self.db.prepare("SELECT q.address, o.script FROM qai_keys q LEFT JOIN owned o USING(address) WHERE q.version=4")?;
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            let expected: String = row.get(0)?;
            if sweep::destination(&self.db, self.net, key, row.get_ref(1)?.as_blob()?)? != expected
            {
                return Err("invalid v4 destination".into());
            }
        }
        Ok(())
    }
    pub fn lock(&mut self) {
        self.wallet.open = None;
        self.wallet.minter.stop();
    }
    pub fn new_address(&mut self) -> Result<String> {
        let bytes = Zeroizing::new(random::<32>()?);
        self.store_key(&bytes)
    }
    pub(super) fn store_key(&mut self, secret: &[u8; 32]) -> Result<String> {
        let key = self.wallet.key()?;
        let private = Private(SecretKey::from_byte_array(*secret).map_err(|_| "invalid key")?);
        let public = private.0.public_key(&signer()?).serialize();
        let db = self.db.transaction()?;
        let text = insert_key(&db, self.net, key, &public, secret)?;
        db.commit()?;
        Ok(text)
    }
    pub fn balance(&self) -> Result<(i64, i64)> {
        let height = self.tip().0 + 1;
        Ok(self.db.query_row(
            "SELECT coalesce(sum(CASE WHEN reward=0 OR height+?1<=?2 THEN value END),0),
            coalesce(sum(CASE WHEN reward AND height+?1>?2 THEN value END),0)
            FROM wallet_coins WHERE usable",
            params![MATURITY, height],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?)
    }
    pub(super) fn transaction_info(&self, id: Hash) -> Result<Value> {
        let confirmed: Option<(u32, i64)> = self
            .db
            .query_row(
                "WITH delta AS (
            SELECT height,value FROM mine WHERE txid=?1
            UNION ALL SELECT spent,-value FROM mine WHERE spender=?1)
            SELECT height,sum(value) FROM delta GROUP BY height ORDER BY height DESC LIMIT 1",
                [id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let mut info = json!({"txid":display_hash(&id),"confirmations":0});
        if let Some((h, delta)) = confirmed {
            info["confirmations"] = json!(self.tip().0 + 1 - h);
            info["blockhash"] = json!(display_hash(&self.index[h as usize].hash));
            info["net"] = money(delta);
            info["status"] = json!("confirmed");
        }
        let mut stmt=self.db.prepare("SELECT dest,amount,fee,EXISTS(SELECT 1 FROM pending WHERE txid=?1) FROM outbox WHERE txid=?1")?;
        let mut rows = stmt.query([id])?;
        if let Some(row) = rows.next()? {
            info["address"] = json!(row.get::<_, String>(0)?);
            info["amount"] = money(-row.get::<_, i64>(1)?);
            info["fee"] = money(-row.get::<_, i64>(2)?);
            if confirmed.is_none() {
                info["status"] = json!(if row.get::<_, bool>(3)? {
                    "pending"
                } else {
                    "conflicted"
                });
            }
        } else if confirmed.is_none() {
            return Err("unknown wallet transaction".into());
        }
        Ok(info)
    }
    pub(super) fn history(&self, count: usize) -> Result<Value> {
        let mut stmt=self.db.prepare("WITH changes AS (
            SELECT txid, height, value AS delta, reward FROM mine
            UNION ALL SELECT spender,spent,-value,0 FROM mine WHERE spent IS NOT NULL
            UNION ALL SELECT txid,?1,-amount-fee,0 FROM pending)
            SELECT txid,?1-height,sum(delta),max(reward) FROM changes GROUP BY height,txid ORDER BY height DESC,txid LIMIT ?2")?;
        let mut rows = stmt.query(params![self.tip().0 + 1, count.min(1000) as i64])?;
        let mut result = vec![];
        while let Some(row) = rows.next()? {
            let id: Hash = row.get(0)?;
            let conf: u32 = row.get(1)?;
            let value: i64 = row.get(2)?;
            let category = if value < 0 {
                "send"
            } else if row.get::<_, bool>(3)? {
                if conf < MATURITY {
                    "immature"
                } else {
                    "generate"
                }
            } else {
                "receive"
            };
            result.push(json!({"txid":display_hash(&id),"amount":money(value),"confirmations":conf,"category":category}));
        }
        result.reverse();
        Ok(Value::Array(result))
    }
    pub(super) fn addresses(&self) -> Result<Value> {
        let mut stmt = self.db.prepare("SELECT address FROM keys k WHERE NOT EXISTS(SELECT 1 FROM qai_keys q WHERE q.change_address=k.address OR (q.address=k.address AND q.version=3)) ORDER BY rowid")?;
        let list = stmt
            .query_map([], |r| r.get::<_, String>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(json!(list))
    }
    pub(super) fn unspent(&self) -> Result<Value> {
        let mut stmt=self.db.prepare("SELECT txid,n,height,reward,value,address,usable,version FROM wallet_coins ORDER BY height DESC LIMIT 1000")?;
        let mut rows = stmt.query([])?;
        let mut list = vec![];
        while let Some(r) = rows.next()? {
            let conf = self.tip().0 + 1 - r.get::<_, u32>(2)?;
            list.push(json!({"txid":display_hash(&r.get(0)?),"vout":r.get::<_,u32>(1)?,"address":r.get::<_,String>(5)?,"amount":money(r.get(4)?),"confirmations":conf,"spendable":r.get::<_,bool>(6)? && (!r.get::<_,bool>(3)? || conf>=MATURITY),"qaiversion":r.get::<_,u8>(7)?,"key_available":r.get::<_,bool>(6)?}));
        }
        Ok(Value::Array(list))
    }
    pub(super) fn address_info(&self, text: &str) -> Result<Value> {
        let Ok(address) = self.net.address(text) else {
            return Ok(json!({"isvalid":false,"ismine":false}));
        };
        let row = self.db.query_row("SELECT o.address,coalesce(q.version,0),q.change_address,
          EXISTS(SELECT 1 FROM retired_once WHERE address=o.address),
          EXISTS(SELECT 1 FROM qai_keys k WHERE k.change_address=o.address),q.agg_size,q.ai_size
          FROM owned o LEFT JOIN qai_keys q ON q.address=o.address WHERE o.script=?",
          [address.script_pubkey()],|r|{
            let version=r.get::<_,u8>(1)?;
            Ok(json!({"isvalid":true,"ismine":true,"address":r.get::<_,String>(0)?,
            "qaiversion":version,"onetime":hybrid::one_time(version),
            "aggregation":r.get::<_,Option<u32>>(5)?,"aisize":r.get::<_,Option<u32>>(6)?,"explicitonly":version==hybrid::CIPHER,
            "retired":hybrid::one_time(version) && r.get::<_,bool>(3)?,
            "changeaddress":r.get::<_,Option<String>>(2)?,"ischange":r.get::<_,bool>(4)?}))
        }).optional()?;
        Ok(row.unwrap_or_else(|| json!({"isvalid":true,"ismine":false})))
    }
    pub(super) fn v4_funds(&self) -> Result<i64> {
        Ok(self.db.query_row(
            "SELECT coalesce(sum(value),0) FROM wallet_coins WHERE usable AND version=4 AND time<=?3 AND (reward=0 OR height+?1<=?2)",
            params![MATURITY, self.tip().0 + 1, super::now()?],
            |r| r.get(0),
        )?)
    }
    pub(super) fn choice_funds(&self) -> Result<i64> {
        Ok(self.db.query_row(
            "SELECT coalesce(sum(w.value),0) FROM wallet_coins w
            JOIN legacy_once x USING(address) JOIN shared_choice g USING(family)
            WHERE w.usable AND w.version IN (1,2) AND (NOT w.reward OR w.height+?1<=?2)",
            params![MATURITY, self.tip().0 + 1],
            |r| r.get(0),
        )?)
    }
    pub(super) fn message_funds(&self) -> Result<i64> {
        Ok(self.db.query_row(
            "SELECT coalesce(sum(value),0) FROM wallet_coins WHERE usable AND version=3 AND (reward=0 OR height+?1<=?2)",
            params![MATURITY,self.tip().0+1],
            |r| r.get(0),
        )?)
    }
    pub(super) fn drafts(&self) -> Result<Value> {
        let mut stmt = self.db.prepare(
            "SELECT q.address,q.ai_size,q.signed_txid,a.value,
            EXISTS(SELECT 1 FROM retired_once WHERE address=q.address)
            FROM qai_keys q LEFT JOIN wallet_coins a ON a.address=q.address AND a.usable
            WHERE q.version=3 ORDER BY q.rowid DESC",
        )?;
        let mut list = vec![];
        let mut rows = stmt.query([])?;
        while let Some(r) = rows.next()? {
            let size = r.get::<_, u32>(1)? as usize;
            let id = r.get::<_, Option<Hash>>(2)?;
            let fee = Spend::fee(90 + Spend::schnorr_size(size), false);
            list.push(json!({"address":r.get::<_,String>(0)?,"fee":money(fee as i64),"funded":money(r.get::<_,Option<i64>>(3)?.unwrap_or_default()),"txid":id.as_ref().map(display_hash),"retired":id.is_some()||r.get::<_,bool>(4)?}));
        }
        Ok(json!(list))
    }
    pub(super) fn held(&self) -> Result<i64> {
        Ok(self.db.query_row(
            "SELECT coalesce(sum(value),0) FROM wallet_coins WHERE NOT usable",
            [],
            |row| row.get(0),
        )?)
    }
    pub fn send(&mut self, dest: &str, amount: Amount) -> Result<Hash> {
        self.send_at(dest, amount, now()?)
    }
    pub fn send_from_address(&mut self, source: &str, dest: &str, amount: Amount) -> Result<Hash> {
        self.pay_at(Some(source), dest, amount, now()?)
    }
    pub(super) fn send_at(&mut self, dest: &str, amount: Amount, time: u32) -> Result<Hash> {
        self.pay_at(None, dest, amount, time)
    }
    pub(super) fn pay_at(
        &mut self,
        source: Option<&str>,
        dest: &str,
        amount: Amount,
        time: u32,
    ) -> Result<Hash> {
        self.payment_at(source, dest, amount, time, None, false)?
            .0
            .ok_or_else(|| "missing payment".into())
    }
    // A desktop preview and confirmation go through the exact same
    // selection and fee calculation. The preview has no signing side effects.
    pub(super) fn payment_at(
        &mut self,
        source: Option<&str>,
        dest: &str,
        amount: Amount,
        time: u32,
        review: Option<&str>,
        v4_only: bool,
    ) -> Result<(Option<Hash>, Value)> {
        let payment = amount.units();
        let destination = self.net.address(dest)?;
        let source = source
            .map(|s| -> Result<String> {
                let addr = self.net.address(s)?;
                self.db
                    .query_row(
                        "SELECT address FROM owned WHERE script=?",
                        [addr.script_pubkey()],
                        |r| r.get(0),
                    )
                    .optional()?
                    .ok_or_else(|| "unknown source address".into())
            })
            .transpose()?;
        let height = self.tip().0 + 1;
        // Amount/fee review only reads public wallet data. Check the lock
        // again inside the confirmed operation before signing anything.
        let key = if review == Some("") {
            None
        } else {
            Some(self.wallet.key()?)
        };
        let db = self.db.transaction()?;
        let dest_script = destination.script_pubkey();
        // Prevent repeat deposits to a known local one-time address, including
        // alternate encodings of the same P2SH script.
        if let Address::Qai(id) | Address::Script(id) = destination
            && db
                .prepare(
                    "SELECT 1 FROM qai_keys q WHERE q.address=?1 AND q.version IN (1,2,3) AND
               (EXISTS(SELECT 1 FROM retired_once WHERE address=?1) OR EXISTS(SELECT 1 FROM coins c WHERE c.script=?2)
               OR EXISTS(SELECT 1 FROM pending p WHERE p.dest IN (?1,?3))
               OR EXISTS(SELECT 1 FROM legacy_once x JOIN legacy_once y USING(family) JOIN owned o ON o.address=y.address
                 WHERE x.address=?1 AND (EXISTS(SELECT 1 FROM coins c WHERE c.script=o.script)
                 OR EXISTS(SELECT 1 FROM pending p WHERE p.dest IN (y.address,y.alias)))))",
                )?
                .exists(params![
                    Address::Qai(id).encode(self.net),
                    dest_script,
                    Address::Script(id).encode(self.net)
                ])?
        {
            return Err("one-time address already used".into());
        }
        let mut selected = vec![];
        let mut total = 0;
        let mut fee = 0;
        // Version, time, counts, locktime and at most two standard outputs.
        let mut limit = 90usize;
        {
            let mut stmt=db.prepare("SELECT txid,n,height,time,pos,reward,value,script,address,version,change_address,ai_size,(SELECT length(pub) FROM keys k WHERE k.address=w.address) FROM wallet_coins w
              WHERE usable AND (NOT ?5 OR version=4) AND value>0 AND time<=?1 AND (reward=0 OR height+?2<=?3)
              AND ((?4 IS NULL AND version<>3 AND NOT EXISTS(
                 SELECT 1 FROM legacy_once x JOIN shared_choice g USING(family) WHERE x.address=w.address)) OR address=?4) ORDER BY value DESC,txid,n LIMIT 500")?;
            let mut rows = stmt.query(params![time, MATURITY, height, source, v4_only])?;
            while let Some(row) = rows.next()? {
                let entry = Spend {
                    coin: Coin::read(row)?,
                    address: row.get(8)?,
                    version: row.get(9)?,
                    change: row.get(10)?,
                    ai_size: row.get::<_, u32>(11)? as usize,
                    public_size: row.get::<_, u32>(12)? as usize,
                };
                let bytes = entry.max_input_size()?;
                if limit + bytes >= crate::block::MAX_BLOCK / 2 {
                    return Err("transaction too large, select fewer inputs".into());
                }
                let next_fee = Spend::fee(limit + bytes, payment < CENT);
                if entry.coin.value <= next_fee - fee && !selected.is_empty() {
                    continue;
                }
                total += entry.coin.value;
                limit += bytes;
                selected.push(entry);
                fee = next_fee;
                if total >= payment + fee {
                    break;
                }
            }
        }
        if selected.is_empty() || total < payment + fee {
            return Err(if v4_only {
                "insufficient ML-DSA funds"
            } else {
                "insufficient mature funds"
            }
            .into());
        }
        let mut outputs = vec![Output {
            amount: payment,
            script: dest_script,
        }];
        let change = total - payment - fee;
        if change >= CENT {
            // Preserve ML-DSA protection for hybrid and mixed transactions.
            let owner = selected
                .iter()
                .find(|s| s.version != 0)
                .unwrap_or(&selected[0]);
            let address = owner.change.as_ref().unwrap_or(&owner.address);
            let back = self.net.address(address)?;
            if owner.version != 0
                && (!matches!(back, Address::Qai(_))
                    || !db
                        .prepare(
                            "SELECT 1 FROM qai_keys q JOIN owned o USING(address)
                  WHERE q.version=4 AND q.address=? AND o.script=?",
                        )?
                        .exists(params![address, back.script_pubkey()])?)
            {
                return Err("missing ML-DSA change key".into());
            }
            outputs.push(Output {
                amount: change,
                script: back.script_pubkey(),
            });
        } else {
            fee += change;
        }
        let mut quote = Value::Null;
        if let Some(approved) = review {
            let inputs: Vec<_> = selected
                .iter()
                .map(|e| {
                    json!([
                        display_hash(&e.coin.point.txid),
                        e.coin.point.index,
                        e.version,
                        e.coin.value
                    ])
                })
                .collect();
            let payload = json!([
                self.net.name(),
                v4_only,
                dest,
                payment,
                fee,
                inputs,
                outputs.iter().map(|o| &o.script).collect::<Vec<_>>()
            ]);
            let digest = display_hash(&self.net.hash(&serde_json::to_vec(&payload)?));
            quote = json!({"plan":digest,"v4only":v4_only,"fee":money(fee as i64),"total":money((payment+fee) as i64),
                "inputs":selected.len(),"onetime":selected.iter().any(|e|hybrid::one_time(e.version)),
                "v4":selected.iter().filter(|e|e.version==4).count()});
            if approved.is_empty() {
                return Ok((None, quote));
            }
            if approved != digest {
                return Err("payment changed".into());
            }
        }
        let signed = Payment {
            selected,
            outputs,
            dest,
            payment,
            fee,
            time,
            limit,
        }
        .sign(&db, self.net, key.ok_or("wallet locked")?, &self.verifier)?;
        db.commit()?;
        Ok((Some(signed), quote))
    }
    pub(super) fn outgoing(&self) -> Result<Vec<Vec<u8>>> {
        let mut stmt = self
            .db
            .prepare("SELECT raw FROM pending WHERE ?1 OR substr(raw,1,4)<>?2 ORDER BY time")?;
        Ok(stmt
            .query_map(
                params![self.batch_active(), super::batch::VERSION.to_le_bytes()],
                |r| r.get(0),
            )?
            .collect::<rusqlite::Result<_>>()?)
    }
}
struct Payment<'a> {
    selected: Vec<Spend>,
    outputs: Vec<Output>,
    dest: &'a str,
    payment: u64,
    fee: u64,
    time: u32,
    limit: usize,
}
impl Payment<'_> {
    fn sign(
        self,
        db: &rusqlite::Connection,
        net: Network,
        key: &Key,
        verifier: &Secp256k1<secp256k1::VerifyOnly>,
    ) -> Result<Hash> {
        let Self {
            selected,
            outputs,
            dest,
            payment,
            fee,
            time,
            limit,
        } = self;
        let mut families = std::collections::HashSet::new();
        for entry in &selected {
            if hybrid::one_time(entry.version) {
                let family = sweep::unused_family(db, &entry.address)?;
                if !families.insert(family) {
                    return Err("duplicate Lamport key in payment".into());
                }
            }
        }
        let inputs: Vec<_> = selected.iter().map(|entry| entry.coin.point).collect();
        let mut scripts = vec![vec![]; inputs.len()];
        let unsigned =
            Transaction::decode(net, &script::encode(time, &inputs, &scripts, &outputs))?;
        let ctx = signer()?;
        for (i, entry) in selected.iter().enumerate() {
            scripts[i] = entry.sign(db, net, key, &ctx, &unsigned, i)?;
        }
        let raw = script::encode(time, &inputs, &scripts, &outputs);
        if raw.len() > limit
            || fee < CENT * (1 + raw.len() as u64 / 1000 + u64::from(payment < CENT))
        {
            return Err("invalid transaction size or fee estimate".into());
        }
        let signed = Transaction::decode(net, &raw)?;
        for (i, entry) in selected.iter().enumerate() {
            let coin = &entry.coin;
            script::spend(verifier, net, &signed, i, &coin.script, coin.value)?;
        }
        for entry in &selected {
            if hybrid::one_time(entry.version) && db.execute(
                "UPDATE qai_keys SET signed_txid=?1 WHERE version IN (1,2,3) AND signed_txid IS NULL
                 AND (address=?2 OR address IN (SELECT y.address FROM legacy_once x JOIN legacy_once y USING(family) WHERE x.address=?2))",
                params![signed.id,entry.address])?==0{
                return Err("Lamport key already used".into());
            }
        }
        for family in families {
            db.execute(
                "INSERT INTO seen_lamport VALUES(?,?)",
                params![family, signed.id],
            )?;
        }
        queue(db, &signed, &raw, dest, fee)?;
        Ok(signed.id)
    }
}
fn queue(
    db: &rusqlite::Connection,
    signed: &Transaction,
    raw: &[u8],
    dest: &str,
    fee: u64,
) -> Result<()> {
    db.execute(
        "INSERT INTO outbox VALUES(?,?,?,?,?,?)",
        params![
            signed.id,
            raw,
            dest,
            signed.outputs[0].amount as i64,
            fee as i64,
            signed.time
        ],
    )?;
    for point in &signed.inputs {
        db.execute(
            "INSERT INTO reserved VALUES(?,?,?)",
            params![signed.id, point.txid, point.index],
        )?;
    }
    Ok(())
}

struct Spend {
    coin: Coin,
    address: String,
    version: u8,
    change: Option<String>,
    ai_size: usize,
    public_size: usize,
}

impl Spend {
    fn fee(size: usize, small: bool) -> u64 {
        CENT * (1 + (size / 1000) as u64 + u64::from(small))
    }
    fn schnorr_size(ai_size: usize) -> usize {
        43 + ai_size + 65 + 33 + 131 + 1 + 259 + 1 + 74 + 107
    }
    // Includes outpoint, script length, pushes and sequence. Reserve up to
    // 73 bytes for the ECDSA signature with SIGHASH_ALL.
    fn max_input_size(&self) -> Result<usize> {
        match self.version {
            0 => match self.public_size {
                33 => Ok(149),
                37 => Ok(154),
                65 => Ok(181),
                _ => Err("unsupported ECDSA wallet input".into()),
            },
            version => Self::hybrid_size(version, self.ai_size),
        }
    }
    fn hybrid_size(version: u8, ai_size: usize) -> Result<usize> {
        match version {
            hybrid::LAMPORT => Ok(43 + 131 + 33 + 259 + 1 + 74 + 107),
            hybrid::SCHNORR | hybrid::CIPHER if ai_size <= 6760 => Ok(Self::schnorr_size(ai_size)),
            hybrid::ML_DSA => Ok(43 + 2436 + 33 + 1321 + 1 + 74 + 107),
            _ => Err("unsupported wallet input".into()),
        }
    }
    fn sign(
        &self,
        db: &rusqlite::Connection,
        net: Network,
        master: &Key,
        ctx: &Secp256k1<secp256k1::All>,
        tx: &Transaction,
        i: usize,
    ) -> Result<Vec<u8>> {
        let (public, blob): (Vec<u8>, Vec<u8>) = db.query_row(
            "SELECT pub,sealed FROM keys WHERE address=?",
            [&self.address],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        let addr = net.address(&self.address)?;
        let wrapped = matches!(addr, Address::Script(_));
        let aad = if self.version == 0 {
            let id = script::hash160(&public);
            let valid = match addr {
                Address::Script(hash) => {
                    hash == id
                        && self.coin.script == addr.script_pubkey()
                        && legacy::single_key(&public).is_some()
                }
                Address::Key(hash) => {
                    hash == id
                        && matches!(public.len(), 33 | 65)
                        && (self.coin.script == addr.script_pubkey()
                            || self.coin.script == script::p2pk(&public))
                }
                _ => false,
            };
            if !valid {
                return Err("invalid ECDSA wallet input".into());
            }
            binding(net, &public)
        } else {
            if !super::qai::matches(&public)
                || public[71] != self.version
                || Address::Qai(script::hash160(&public)) != addr
                || self.coin.script != addr.script_pubkey()
                || hybrid::one_time(self.version) != self.change.is_some()
            {
                return Err("invalid QAI wallet input".into());
            }
            hybrid::binding(net, &public, self.change.as_deref())
        };
        let bytes = decrypt(master, &aad, &blob)?;
        let (secret, more) = bytes
            .split_at_checked(32)
            .ok_or("truncated wallet secret")?;
        let private =
            Private(SecretKey::from_byte_array(secret.try_into()?).map_err(|_| "bad private key")?);
        if self.version != 0 {
            if self.version == hybrid::CIPHER && more.len() != 288 + self.ai_size {
                return Err("AI payload size mismatch".into());
            }
            return hybrid::sign(ctx, net, tx, i, &public, &private, more);
        }
        let pk = legacy::single_key(&public).unwrap_or(&public);
        let derived = private.0.public_key(ctx);
        let matches = if pk.len() == 33 {
            derived.serialize() == pk
        } else {
            derived.serialize_uncompressed() == pk
        };
        if !more.is_empty() || !matches {
            return Err("wallet key mismatch".into());
        }
        let code = if wrapped { &public } else { &self.coin.script };
        let digest = script::sighash(net, tx, i, code, 1)?;
        let mut sig = ctx.sign_ecdsa(digest, &private.0).serialize_der().to_vec();
        sig.push(1);
        let mut out = if wrapped { vec![0] } else { vec![] };
        super::qai::push(&mut out, &sig);
        if self.coin.script != script::p2pk(&public) {
            super::qai::push(&mut out, &public);
        }
        Ok(out)
    }
}
