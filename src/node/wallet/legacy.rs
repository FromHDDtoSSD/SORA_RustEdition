//! Offline migration of an intact SORA CWalletDB backup. The source is
//! never opened for writing. Only the local chain index supplies balances.
mod crypto;
mod source;

use super::{
    Address, Hash, Key, MATURITY, Network, Node, Result, Transaction, aggregate, cipher, decrypt,
    derive, hybrid, insert_key, money, random, script, seal, signer, sweep,
};
use crate::{
    block::{compact_size, fixed, take, vector},
    node::qai,
};
use crypto::Root;
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};
use zeroize::Zeroizing;

type Bytes = Zeroizing<Vec<u8>>;
type Id = [u8; 20];
type Ranges = BTreeMap<Id, (u32, u32)>;
fn word(b: &mut &[u8]) -> Result<u32> {
    Ok(u32::from_le_bytes(fixed(b)?))
}
fn end(b: &[u8]) -> Result<()> {
    if !b.is_empty() {
        return Err("trailing CWalletDB data".into());
    }
    Ok(())
}
fn once<T>(slot: &mut Option<T>, value: T) -> Result<()> {
    if slot.replace(value).is_some() {
        return Err("duplicate or multiple C++ wallet roots".into());
    }
    Ok(())
}

#[derive(Default)]
struct Records {
    direct: BTreeMap<Vec<u8>, Key>,
    encrypted: BTreeMap<Vec<u8>, Bytes>,
    master: Option<Bytes>,
    hd: Option<(Vec<u8>, Bytes)>,
    pool: Option<Vec<[u8; 33]>>,
    used: Option<u32>,
    schnorr: Option<(Vec<u8>, Ranges)>,
    scripts: BTreeMap<Id, Vec<u8>>,
    single_key: BTreeMap<Id, Vec<u8>>,
    messages: BTreeMap<Vec<u8>, Vec<u8>>,
    lamport: Option<Vec<u8>>,
    fips: Option<Vec<u8>>,
    signed: BTreeSet<(Id, Hash)>,
    candidates: Vec<Bytes>,
    candidate_bytes: usize,
    watch: u32,
    other: u32,
    txs: u32,
    bytes: usize,
}
impl Records {
    fn record(&mut self, id: Hash, tx: &Transaction, raw: &[u8]) -> Result<()> {
        if tx.id != id {
            return Err("wallet transaction hash or network mismatch".into());
        }
        let mut relevant = false;
        for script in &tx.scripts {
            if let Some(code) = sweep::one_time_code(script) {
                self.signed.insert((code[37..57].try_into()?, id));
                relevant = true;
            }
        }
        if relevant
            && tx.outputs.len() == 1
            && matches!(tx.outputs[0].script.as_slice(), [0xa9, 20, .., 0x87])
            && tx.size < 500_000
        {
            self.candidate_bytes += tx.size as usize;
            if self.candidate_bytes > 128 * 1024 * 1024 {
                return Err("signed transfer history too large".into());
            }
            self.candidates
                .push(Zeroizing::new(raw[..tx.size as usize].to_vec()));
        }
        self.txs += 1;
        Ok(())
    }
    fn add(&mut self, net: Network, key: &[u8], mut v: &[u8]) -> Result<()> {
        let mut k = key;
        let kind = vector(&mut k)?;
        match kind {
            b"tx" => {
                // CMerkleTx begins with CTransaction. Old transactions may
                // protect a one-use key but cannot create or spend coins here.
                let id = fixed::<32>(&mut k)?;
                let raw = v;
                let tx = Transaction::read(net, &mut v)
                    .map_err(|_| "invalid legacy wallet transaction")?;
                self.record(id, &tx, raw)?;
                return end(k);
            }
            b"watchs" => {
                self.watch += 1;
                return Ok(());
            }
            b"malpair" | b"malcpair" | b"hdkey" => {
                return Err("unsupported legacy private key record".into());
            }
            b"key" | b"wkey" | b"ckey" | b"mkey" | b"hdkeyseed" | b"hdpubkeys" | b"hdusedkey"
            | b"schnorrwalletinfo" | b"cscript" | b"cscriptethsora" | b"qaipubkey"
            | b"fips204pubkey" | b"aitx03" => {}
            _ => return Ok(()),
        }
        self.bytes += key.len() + v.len();
        if self.bytes > 128 * 1024 * 1024 || k.len() > 128 {
            return Err("C++ key data too large".into());
        }
        match kind {
            b"key" | b"wkey" | b"ckey" => {
                let pk = vector(&mut k)?;
                if !matches!(pk.len(), 33 | 65) {
                    return Err("bad C++ public key length".into());
                }
                if kind == b"ckey" {
                    let data = vector(&mut v)?;
                    if data.len() != 48
                        || self
                            .encrypted
                            .insert(pk.to_vec(), Zeroizing::new(data.to_vec()))
                            .is_some()
                    {
                        return Err("bad or duplicate ckey".into());
                    }
                } else {
                    if kind == b"wkey" {
                        word(&mut v)?;
                    }
                    let secret = crypto::der(vector(&mut v)?, pk)?;
                    if kind == b"wkey" {
                        take(&mut v, 16)?;
                        vector(&mut v)?;
                    }
                    if self.direct.insert(pk.to_vec(), secret).is_some() {
                        return Err("duplicate key".into());
                    }
                }
            }
            b"mkey" => {
                word(&mut k)?;
                once(&mut self.master, Zeroizing::new(v.to_vec()))?;
                v = &[];
            }
            b"hdkeyseed" => {
                once(
                    &mut self.hd,
                    (vector(&mut k)?.to_vec(), Zeroizing::new(v.to_vec())),
                )?;
                v = &[];
            }
            b"hdusedkey" => once(&mut self.used, word(&mut v)?)?,
            b"hdpubkeys" => {
                let n = compact_size(&mut v)?;
                if n > v.len() / 34 {
                    return Err("truncated HD pool".into());
                }
                let mut pool = Vec::with_capacity(n);
                for _ in 0..n {
                    pool.push(vector(&mut v)?.try_into()?);
                }
                once(&mut self.pool, pool)?;
            }
            b"schnorrwalletinfo" => {
                let ranges = ranges(v, 8).or_else(|_| ranges(v, 4))?;
                once(&mut self.schnorr, (vector(&mut k)?.to_vec(), ranges))?;
                v = &[];
            }
            b"qaipubkey" => once(&mut self.lamport, vector(&mut v)?.to_vec())?,
            b"fips204pubkey" => once(&mut self.fips, vector(&mut v)?.to_vec())?,
            b"cscript" | b"cscriptethsora" => {
                let hash = fixed::<20>(&mut k)?;
                let code = vector(&mut v)?;
                if script::hash160(code) != hash {
                    return Err("redeem script hash mismatch".into());
                }
                let single = single_key(code).is_some();
                if kind == b"cscriptethsora" {
                    let id = fixed::<20>(&mut v)?;
                    take(&mut v, 20)?;
                    if (single || qai::matches(code)) && script::hash160(&code[2..35]) != id {
                        return Err("QAI key ID mismatch".into());
                    }
                }
                if single {
                    self.single_key.insert(hash, code.to_vec());
                } else if qai::matches(code) {
                    self.scripts.insert(hash, code.to_vec());
                } else if code.len() == 105
                    && code[..2] == [81, 33]
                    && code[103..] == [83, 174]
                    && (qai::marker(&code[36..69]) || code[92..103] == [255; 11])
                {
                    return Err("unrecognized QAI or multisig script".into());
                } else {
                    self.other += 1;
                }
            }
            b"aitx03" => {
                let tag = vector(&mut k)?;
                if tag.len() != 33
                    || v.len() > 6760
                    || self.messages.insert(tag.to_vec(), v.to_vec()).is_some()
                {
                    return Err("invalid aitx03 record".into());
                }
                v = &[];
            }
            _ => unreachable!(),
        }
        end(k)?;
        end(v)
    }
}

// C++ getnewethaddress uses a 1-of-1 P2SH program for the SORA output.
pub(super) fn single_key(code: &[u8]) -> Option<&[u8]> {
    match code {
        [81, 33, pk @ .., 81, 174] if pk.len() == 33 => Some(pk),
        _ => None,
    }
}

// XOnlyAggWalletInfo stores two native size_t fields.
fn ranges(mut b: &[u8], width: usize) -> Result<Ranges> {
    let size = |b: &mut &[u8]| -> Result<u32> {
        if width == 4 {
            word(b)
        } else {
            Ok(u64::from_le_bytes(fixed(b)?).try_into()?)
        }
    };
    if word(&mut b)? != 1 {
        return Err("unknown Schnorr wallet version".into());
    }
    size(&mut b)?;
    let n = word(&mut b)?;
    let mut out = Ranges::new();
    for _ in 0..n {
        let id = fixed(&mut b)?;
        let start = word(&mut b)?;
        let count = size(&mut b)?;
        if !(50..=80000).contains(&count)
            || start >= (1 << 31) - count
            || !vector(&mut b)?.is_empty()
            || out.insert(id, (start, count)).is_some()
        {
            return Err("bad Schnorr derivation range".into());
        }
    }
    end(b)?;
    Ok(out)
}
fn message(data: &[u8], root: &[u8]) -> Result<(Id, Vec<u8>)> {
    let mut b = data;
    let n = compact_size(&mut b)?;
    if n > data.len() / 20 {
        return Err("invalid AI token count".into());
    }
    for _ in 0..n {
        vector(&mut b)?;
    }
    take(&mut b, 9)?;
    let id = fixed(&mut b)?;
    let mut chunks: Vec<_> = data.chunks(520).collect();
    chunks.resize(13, &[]);
    let ai = qai::ai_commitment(&chunks, id)?;
    if ai.root != root {
        return Err("AI commitment mismatch".into());
    }
    Ok((id, ai.script))
}
pub(super) fn hd_binding(net: Network, pk: &[u8], count: u32, used: u32, next: u32) -> Vec<u8> {
    [
        b"SORA imported HD v1".as_slice(),
        &net.magic(),
        pk,
        &count.to_le_bytes(),
        &used.to_le_bytes(),
        &next.to_le_bytes(),
    ]
    .concat()
}
fn save_hd(db: &Connection, key: &Key, root: &Root, used: u32, next: u32) -> Result<()> {
    let blob = seal(
        key,
        &hd_binding(root.net, &root.pk, root.count, used, next),
        &root.data,
    )?;
    db.execute(
        "INSERT OR REPLACE INTO legacy_hd VALUES(1,?,?,?,?,?)",
        params![root.pk.as_slice(), blob, root.count, used, next],
    )?;
    Ok(())
}
impl Records {
    fn stage_history(&self, db: &Connection, net: Network, key: &Key) -> Result<usize> {
        for (family, txid) in &self.signed {
            db.execute(
                "INSERT OR IGNORE INTO seen_lamport SELECT ?1,?2 WHERE EXISTS(
             SELECT 1 FROM legacy_once WHERE family=?1)",
                params![family, txid],
            )?;
            db.execute(
                "UPDATE qai_keys SET signed_txid=?1 WHERE signed_txid IS NULL AND
              address IN (SELECT address FROM legacy_once WHERE family=?2)",
                params![txid, family],
            )?;
        }
        let mut staged = 0;
        for raw in &self.candidates {
            staged += sweep::stage(db, net, key, raw)?;
        }
        Ok(staged)
    }
    fn restore(&mut self, db: &Connection, net: Network, key: &Key, pass: &[u8]) -> Result<Value> {
        let ctx = signer()?;
        let old = self
            .master
            .as_ref()
            .map(|v| crypto::master(v, pass))
            .transpose()?;
        for (pk, data) in &self.encrypted {
            let secret =
                crypto::ckey(net, old.as_ref().ok_or("missing C++ master key")?, pk, data)?;
            if self.direct.insert(pk.clone(), secret).is_some() {
                return Err("conflicting key records".into());
            }
        }
        for (pk, secret) in &self.direct {
            if crypto::public(&ctx, secret, pk.len() == 33)? != *pk {
                return Err("C++ private/public key mismatch".into());
            }
        }
        let root = self
            .hd
            .as_ref()
            .map(|(pk, v)| Root::read(&ctx, net, pk, v, pass))
            .transpose()?;
        let used = self.used.unwrap_or(0);
        let mut versions = [0u32; 4];
        let mut foreign = 0;
        let mut hd_count = 0;
        let mut next = 0;
        if let Some(root) = &root {
            hd_count = root.count;
            if used > hd_count
                || self
                    .pool
                    .as_ref()
                    .is_some_and(|pool| pool.len() != hd_count as usize)
            {
                return Err("inconsistent HD pool or offset".into());
            }
            for i in 0..hd_count {
                let child = root.child(i)?;
                let pk = crypto::public(&ctx, &child, true)?;
                if self
                    .pool
                    .as_ref()
                    .is_some_and(|pool| pool[i as usize].as_slice() != pk)
                {
                    return Err("HD child public key mismatch".into());
                }
                self.direct.insert(pk, child);
            }
            next = hd_count.max(501 + aggregate::DEFAULT);
            if let Some((pk, ranges)) = &self.schnorr {
                if pk != &root.pk {
                    return Err("Schnorr HD root mismatch".into());
                }
                for (first, count) in ranges.values() {
                    next = next.max(first + count);
                }
            }
            save_hd(db, key, root, used, next)?;
        }
        // The receive list is newest first. Store the HD pool before the
        // actual payment scripts so it cannot bury them behind 500 entries.
        for (pk, secret) in &self.direct {
            insert_key(db, net, key, pk, secret)?;
        }
        if let Some(root) = &root {
            let identity = root.aggregate(501, aggregate::DEFAULT)?;
            cipher::store_identity(db, net, key, identity)?;
            let pq = root.quantum();
            let lamport = hybrid::SigningMaterial::new(1, &pq[..])?.public();
            let fips = hybrid::SigningMaterial::new(4, &pq[..32])?.public();
            if self.lamport.as_ref().is_some_and(|v| *v != lamport)
                || self.fips.as_ref().is_some_and(|v| *v != fips)
            {
                return Err("HD quantum public key mismatch".into());
            }
            let own_commitments = [script::hash160(&lamport), script::hash160(&fips)];
            let mut budget = 20_000_000u32;
            for (hash, code) in &self.scripts {
                // block_process.cpp also caches other people's redeem scripts
                // in cscriptethsora. A partial match can mean a damaged backup:
                // fail closed if either half belongs to our wallet.
                let pk: &[u8; 33] = code[2..35].try_into()?;
                if !self.direct.contains_key(pk.as_slice())
                    && !own_commitments.iter().any(|id| id[..] == code[37..57])
                {
                    foreign += 1;
                    continue;
                }
                let version = code[71];
                if !(1..=4).contains(&version) {
                    return Err("unsupported QAI version".into());
                }
                let ec = self
                    .direct
                    .get(pk.as_slice())
                    .ok_or("QAI ECDSA key missing")?;
                let public = if version == 4 { &fips } else { &lamport };
                let tag: Id = code[72..92].try_into()?;
                if hybrid::redeem(pk, public, version, Some(tag)) != *code {
                    return Err("QAI commitment does not match HD wallet".into());
                }
                let mut payload = Zeroizing::new(Vec::with_capacity(320 + 6760));
                payload.extend_from_slice(&ec[..]);
                payload.extend_from_slice(if version == 4 { &pq[..32] } else { &pq[..] });
                let (mut count, mut ai_size) = (0, 0);
                if matches!(version, 2 | 3) {
                    let (id, ai) = if version == 3 {
                        message(
                            self.messages
                                .get(&code[70..103])
                                .ok_or("QAI v3 AI transaction missing")?,
                            &tag,
                        )?
                    } else {
                        (tag, vec![])
                    };
                    let &(start, n) = self
                        .schnorr
                        .as_ref()
                        .and_then(|(_, r)| r.get(&id))
                        .ok_or("missing Schnorr derivation")?;
                    budget = budget.checked_sub(n).ok_or("Schnorr derivation limit")?;
                    let secret = root.aggregate(start, n)?;
                    let agg = aggregate::public(&ctx, &secret);
                    if script::hash160(&agg) != id {
                        return Err("Schnorr aggregate mismatch".into());
                    }
                    count = n;
                    ai_size = ai.len();
                    payload.extend_from_slice(&secret.0[..]);
                    payload.extend_from_slice(&ai);
                }
                let text = hybrid::insert(db, net, key, code, &payload, count, ai_size)?;
                if hybrid::one_time(version) {
                    let family = &code[37..57];
                    db.execute(
                        "INSERT INTO legacy_once VALUES(?,?,?)",
                        params![text, family, Address::Script(*hash).encode(net)],
                    )?;
                }
                versions[version as usize - 1] += 1;
            }
        } else if self
            .scripts
            .values()
            .any(|code| self.direct.contains_key(&code[2..35]))
            || self.pool.is_some()
            || self.used.is_some()
            || self.lamport.is_some()
            || self.fips.is_some()
            || self.schnorr.is_some()
            || !self.messages.is_empty()
        {
            return Err("missing HD root for legacy wallet".into());
        } else {
            foreign = self.scripts.len();
        }
        if self.direct.is_empty() && root.is_none() {
            return Err("no supported private keys in backup".into());
        }
        let mut singles = 0;
        for (hash, code) in &self.single_key {
            let pk = single_key(code).ok_or("bad one-key script")?;
            let Some(secret) = self.direct.get(pk) else {
                self.other += 1;
                continue;
            };
            let address = Address::Script(*hash);
            let text = address.encode(net);
            let blob = seal(key, &super::binding(net, code), &secret[..])?;
            db.execute("INSERT INTO keys VALUES(?,?,?)", params![text, code, blob])?;
            db.execute(
                "INSERT INTO owned VALUES(?,?)",
                params![address.script_pubkey(), text],
            )?;
            singles += 1;
        }
        let staged = self.stage_history(db, net, key)?;
        let encrypted = old.is_some() || root.as_ref().is_some_and(|r| r.encrypted);
        Ok(
            json!({"signed_v4_staged":staged,"encrypted_source":encrypted,"ecdsa":self.direct.len(),"single_key_p2sh":singles,"hd":root.is_some(),
            "children":hd_count,"used":used,"next_child":next,"qai":{"v1":versions[0],"v2":versions[1],"v3":versions[2],"v4":versions[3]},
            "shared_lamport_addresses":versions[..3].iter().sum::<u32>(),"change_keys_created":versions[..3].iter().sum::<u32>(),
            "wallet_transactions_checked":self.txs,"skipped_watch_only":self.watch,"skipped_other_scripts":self.other,"skipped_foreign_qai":foreign}),
        )
    }
}

impl Node {
    /// Read C++ or same-vault Rust history into an existing imported HD
    /// wallet. Never replace keys or clear prior use markers.
    pub fn load_qai_history(&mut self, path: &Path) -> Result<Value> {
        let key = self.wallet.key()?;
        let db = self.db.transaction()?;
        let mut records = Records::default();
        let backend = source::history(path, self.net, &db, key, &mut records)?;
        let staged = records.stage_history(&db, self.net, key)?;
        db.commit()?;
        Ok(
            json!({"backend":backend,"wallet_transactions_checked":records.txs,"signed_v4_staged":staged}),
        )
    }
    pub fn import_legacy(
        &mut self,
        path: &Path,
        old: &[u8],
        new: &[u8],
        preview: bool,
    ) -> Result<Value> {
        let height = self.tip().0;
        let db = self.db.transaction()?;
        if db.prepare("SELECT 1 FROM vault UNION ALL SELECT 1 FROM keys UNION ALL SELECT 1 FROM legacy_hd UNION ALL SELECT 1 FROM cipher_identity UNION ALL SELECT 1 FROM outbox")?.exists([])?{
            return Err("destination wallet already exists, select a separate Rust data directory".into())
        }
        let mut records = Records::default();
        let backend = source::read(path, self.net, &mut records)?;
        let salt = random::<32>()?;
        let key = derive(new, &salt)?;
        let tag = seal(&key, &self.net.magic(), b"SORA wallet v1")?;
        db.execute("INSERT INTO vault VALUES(1,?,?)", params![salt, tag])?;
        let mut result = records.restore(&db, self.net, &key, old)?;
        let (balance, immature, held): (i64, i64, i64) = db.query_row(
            "SELECT
          coalesce(sum(value) FILTER (WHERE usable AND (NOT reward OR height+?1<=?2)),0),
          coalesce(sum(value) FILTER (WHERE usable AND reward AND height+?1>?2),0),
          coalesce(sum(value) FILTER (WHERE NOT usable),0) FROM wallet_coins",
            params![MATURITY, height + 1],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )?;
        result["backend"] = json!(backend);
        result["imported"] = json!(!preview);
        result["height"] = json!(height);
        result["balance"] = money(balance);
        result["immature"] = money(immature);
        result["held"] = money(held);
        if preview {
            db.rollback()?;
        } else {
            db.commit()?;
        }
        Ok(result)
    }
    pub fn hd_info(&self) -> Result<Value> {
        Ok(self.db.query_row("SELECT children,used,next_child FROM legacy_hd WHERE id=1",[],|r|
            Ok(json!({"hd":true,"children":r.get::<_,u32>(0)?,"used":r.get::<_,u32>(1)?,"next_child":r.get::<_,u32>(2)?})))
            .optional()?.unwrap_or(json!({"hd":false})))
    }
    pub fn new_hd_address(&mut self) -> Result<String> {
        let master = self.wallet.key()?;
        let db = self.db.transaction()?;
        let (pk, blob, count, used, next): (Vec<u8>, Vec<u8>, u32, u32, u32) = db
            .query_row(
                "SELECT public,sealed,children,used,next_child FROM legacy_hd WHERE id=1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .optional()?
            .ok_or("no imported HD root")?;
        let data = decrypt(master, &hd_binding(self.net, &pk, count, used, next), &blob)?;
        if data.len() != 74 {
            return Err("damaged HD root".into());
        }
        let root = Root {
            net: self.net,
            data,
            pk: pk.as_slice().try_into()?,
            count,
            encrypted: true,
        };
        let secret = root.child(next)?;
        let public = crypto::public(&signer()?, &secret, true)?;
        let text = insert_key(&db, self.net, master, &public, &secret)?;
        save_hd(&db, master, &root, used, next + 1)?;
        db.commit()?;
        Ok(text)
    }
}
