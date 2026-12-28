//! C++ QAI v1–3 to local v4. Legacy transfers authorize one input.
//! SQM1 authorizes the entire family once on an activated branch.
//! An existing signature may only be relayed as the original, exact
//! transaction, with every input and the destination independently checked.
mod all;
use super::{
    Address, CENT, Coin, Hash, Key, MATURITY, Network, Node, Output, Payment, Private, Result,
    Spend, Transaction, decrypt, display_hash, hybrid, money, now, queue, script, seal, signer,
};
use crate::{
    block::{Block, MAX_BLOCK, OutPoint},
    node::{batch, qai},
    payment::MAX_MONEY,
};
use rusqlite::{Connection, OptionalExtension, params};
use secp256k1::{Secp256k1, SecretKey, VerifyOnly};
use serde_json::{Value, json};
use zeroize::Zeroizing;

type Family = [u8; 20];

pub(super) fn one_time_code(input: &[u8]) -> Option<&[u8]> {
    let code = input.get(input.len().checked_sub(105)?..)?;
    (qai::matches(code) && hybrid::one_time(code[71])).then_some(code)
}

// The caller has already validated the block. Observe even addresses not
// present in this wallet (e.g. an older backup with a shorter key pool).
pub(in crate::node) fn observe_signature(
    db: &Connection,
    id: Hash,
    input: &[u8],
    prev: &[u8],
) -> Result<()> {
    if let Some(code) = one_time_code(input)
        && Address::Qai(script::hash160(code)).script_pubkey() == prev
    {
        db.execute(
            "INSERT OR IGNORE INTO seen_lamport VALUES(?,?)",
            params![&code[37..57], id],
        )?;
    }
    Ok(())
}
pub(in crate::node) fn backfill_signatures(db: &Connection, net: Network) -> Result<()> {
    // Only needed on the first open of a pre-0.7 database. Substring
    // filtering is an optimization. Decode and bind to the actual prevout.
    let mut scan = db.prepare(
        "SELECT raw FROM blocks WHERE instr(raw,x'ffffffffffffffffffffff53ae')>0 ORDER BY height",
    )?;
    let mut rows = scan.query([])?;
    let mut prev = db.prepare("SELECT script FROM coins WHERE txid=? AND n=? AND spender=?")?;
    while let Some(row) = rows.next()? {
        let block = Block::decode(net, row.get_ref(0)?.as_blob()?)?;
        for tx in &block.transactions {
            if tx.coinbase {
                continue;
            }
            for (point, input) in tx.inputs.iter().zip(&tx.scripts) {
                if one_time_code(input).is_some() {
                    let script: Vec<u8> =
                        prev.query_row(params![point.txid, point.index, tx.id], |r| r.get(0))?;
                    observe_signature(db, tx.id, input, &script)?;
                }
            }
        }
    }
    Ok(())
}

// Also used by normal payments. Check before any secret is used, including
// the exact family in the authenticated script rather than just an address.
pub(super) fn unused_family(db: &Connection, address: &str) -> Result<Family> {
    let (code, retired, registered): (Vec<u8>, bool, Option<Family>) = db.query_row(
        "SELECT k.pub,EXISTS(SELECT 1 FROM retired_once r WHERE r.address=k.address),x.family
         FROM keys k JOIN qai_keys q USING(address) LEFT JOIN legacy_once x USING(address)
         WHERE k.address=? AND q.version IN (1,2,3)",
        [address],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    )?;
    if retired || !qai::matches(&code) {
        return Err("Lamport key already used or invalid".into());
    }
    let family: Family = code[37..57].try_into()?;
    if registered.is_some_and(|id|id!=family) || db.prepare(
        "SELECT 1 FROM keys k JOIN qai_keys q USING(address) JOIN owned o USING(address)
          WHERE length(k.pub)=105 AND q.version IN (1,2,3) AND substr(k.pub,38,20)=? AND
           (q.signed_txid IS NOT NULL OR EXISTS(SELECT 1 FROM coins c WHERE c.script=o.script AND spent IS NOT NULL)
            OR EXISTS(SELECT 1 FROM coins c JOIN reserved r ON r.prev=c.txid AND r.n=c.n WHERE c.script=o.script))")?.exists([family])? {
        return Err("Lamport family has a signature, reservation or inconsistent ID".into())
    }
    Ok(family)
}
pub(super) fn signed_binding(net: Network, id: &Hash) -> Vec<u8> {
    [b"SORA CWalletTx migration v1".as_slice(), &net.magic(), id].concat()
}

// Staging never authorizes broadcast. Only sealed copies of plausible
// self-transfers are retained. UTXOs might still be syncing at this point.
pub(super) fn stage(db: &Connection, net: Network, master: &Key, raw: &[u8]) -> Result<usize> {
    let tx = Transaction::decode(net, raw)?;
    if !valid_shape(&tx)
        || !db
            .prepare(
                "SELECT 1 FROM owned o JOIN qai_keys q USING(address)
        WHERE o.script=? AND q.version=4",
            )?
            .exists([&tx.outputs[0].script])?
    {
        return Ok(0);
    }
    for input in &tx.scripts {
        let Some(code) = one_time_code(input) else {
            return Ok(0);
        };
        if !db
            .prepare(
                "SELECT 1 FROM keys k JOIN legacy_once x USING(address)
            WHERE k.pub=? AND x.family=?",
            )?
            .exists(params![code, &code[37..57]])?
        {
            return Ok(0);
        }
    }
    let encrypted = seal(master, &signed_binding(net, &tx.id), raw)?;
    Ok(db.execute(
        "INSERT OR IGNORE INTO legacy_v4_signed VALUES(?,?)",
        params![tx.id, encrypted],
    )?)
}
fn valid_shape(tx: &Transaction) -> bool {
    !tx.coinbase
        && !tx.coinstake
        && (tx.version == 1 || (tx.version == batch::VERSION && batch::Batch::read(tx).is_ok()))
        && tx.flags == 0
        && tx.outputs.len() == 1
        && tx.value >= CENT
        && tx.lock_time == 0
        && tx.sequences.iter().all(|v| *v == u32::MAX)
        && tx.inputs.len() <= 500
        && (tx.size as usize) < MAX_BLOCK / 2
}
pub(super) fn destination(
    db: &Connection,
    net: Network,
    key: &Key,
    script_pubkey: &[u8],
) -> Result<String> {
    let (address, code, blob): (String, Vec<u8>, Vec<u8>) = db
        .query_row(
            "SELECT k.address,k.pub,k.sealed FROM keys k JOIN qai_keys q USING(address)
         JOIN owned o USING(address) WHERE o.script=? AND q.version=4 AND q.change_address IS NULL",
            [script_pubkey],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?
        .ok_or("destination is not a local v4 key")?;
    let expected = Address::Qai(script::hash160(&code));
    if !qai::matches(&code)
        || code[71] != 4
        || expected.encode(net) != address
        || expected.script_pubkey() != script_pubkey
    {
        return Err("v4 destination script mismatch".into());
    }
    // A DB row alone does not prove that we can spend the destination.
    let bytes = decrypt(key, &hybrid::binding(net, &code, None), &blob)?;
    if bytes.len() != 64 {
        return Err("invalid v4 key length".into());
    }
    let ec =
        Private(SecretKey::from_byte_array(bytes[..32].try_into()?).map_err(|_| "invalid v4 key")?);
    let pk = ec.0.public_key(&signer()?).serialize();
    let pq = hybrid::SigningMaterial::new(4, &bytes[32..])?.public();
    if hybrid::redeem(&pk, &pq, 4, Some(code[72..92].try_into()?)) != code {
        return Err("destination v4 key mismatch".into());
    }
    Ok(address)
}

struct Input {
    spend: Spend,
    family: Family,
    held: bool,
    code: Vec<u8>,
}
impl Input {
    fn read(
        db: &Connection,
        net: Network,
        point: &OutPoint,
        height: u32,
        time: u32,
    ) -> Result<Self> {
        let input=db.query_row(
            "SELECT w.txid,w.n,w.height,w.time,w.pos,w.reward,w.value,w.script,w.address,w.version,
            w.change_address,w.ai_size,x.family,NOT w.usable,k.pub FROM wallet_coins w
            JOIN legacy_once x USING(address) JOIN keys k USING(address)
            WHERE w.txid=? AND w.n=? AND w.version IN (1,2,3)",
            params![point.txid,point.index],|r|Ok(Self{
                spend:Spend{coin:Coin::read(r)?,address:r.get(8)?,version:r.get(9)?,change:r.get(10)?,
                ai_size:r.get::<_,u32>(11)? as usize,public_size:105},
                family:r.get(12)?,held:r.get(13)?,code:r.get(14)?}))
            .optional()?.ok_or("expected an unspent, unreserved imported QAI v1–3 output")?;
        let e = &input.spend;
        let addr = Address::Qai(script::hash160(&input.code));
        if !qai::matches(&input.code)
            || input.code[71] != e.version
            || input.code[37..57] != input.family
            || addr.encode(net) != e.address
            || addr.script_pubkey() != e.coin.script
        {
            return Err("inconsistent imported address or Lamport family".into());
        }
        if e.coin.time > time
            || e.coin.height > height
            || e.coin.reward && height + 1 - e.coin.height < MATURITY
        {
            return Err("immature or future input".into());
        }
        if db
            .prepare("SELECT 1 FROM reserved WHERE prev=? AND n=?")?
            .exists(params![point.txid, point.index])?
        {
            return Err("input already reserved by a wallet transaction".into());
        }
        Ok(input)
    }
}

struct Review<'a> {
    net: Network,
    db: &'a Connection,
    key: &'a Key,
    verifier: &'a Secp256k1<VerifyOnly>,
    active: bool,
    tip: (u32, Hash),
    time: u32,
}
struct Plan {
    batch: Option<batch::Batch>,
    inputs: Vec<Input>,
    raw: Option<Zeroizing<Vec<u8>>>,
    dest: String,
    amount: u64,
    fee: u64,
    limit: usize,
}

impl Review<'_> {
    fn fresh(&self, point: OutPoint) -> Result<Plan> {
        let input = Input::read(self.db, self.net, &point, self.tip.0, self.time)?;
        let entry = &input.spend;
        unused_family(self.db, &entry.address)?;
        let addr = entry
            .change
            .as_deref()
            .ok_or("missing independent v4 destination")?;
        let dest = destination(
            self.db,
            self.net,
            self.key,
            &self.net.address(addr)?.script_pubkey(),
        )?;
        if addr != dest {
            return Err("invalid migration destination".into());
        }
        // One P2SH output, version, time, input/output counts and locktime.
        let limit = 46 + entry.max_input_size()?;
        let fee = Spend::fee(limit, false);
        let amount = entry
            .coin
            .value
            .checked_sub(fee)
            .filter(|n| *n >= CENT)
            .ok_or("insufficient value after the migration fee")?;
        Ok(Plan {
            batch: None,
            inputs: vec![input],
            raw: None,
            dest,
            amount,
            fee,
            limit,
        })
    }

    fn signed(&self, id: Hash) -> Result<Plan> {
        let blob: Vec<u8> = self
            .db
            .query_row(
                "SELECT sealed FROM legacy_v4_signed WHERE txid=?1
            AND NOT EXISTS(SELECT 1 FROM outbox WHERE txid=?1)",
                [id],
                |r| r.get(0),
            )
            .optional()?
            .ok_or("no unqueued migration in signed history")?;
        let raw = decrypt(self.key, &signed_binding(self.net, &id), &blob)?;
        let tx = Transaction::decode(self.net, &raw)?;
        if id != tx.id || !valid_shape(&tx) || tx.time > self.time {
            return Err("invalid or future signed v4 transfer".into());
        }
        let dest = destination(self.db, self.net, self.key, &tx.outputs[0].script)?;
        let mut total = 0u64;
        let mut inputs = vec![];
        let grouped = tx.version == batch::VERSION;
        if grouped && !self.active {
            return Err("SQM1 inactive on this branch".into());
        }
        let mut prev = Vec::new();
        let mut families = std::collections::HashSet::new();
        let mut unique_history = self.db.prepare(
            "SELECT 1 FROM seen_lamport WHERE family=?1 AND txid=?2
             AND NOT EXISTS(SELECT 1 FROM seen_lamport WHERE family=?1 AND txid<>?2)
             AND NOT EXISTS(SELECT 1 FROM legacy_once JOIN qai_keys USING(address)
                 WHERE family=?1 AND signed_txid<>?2)",
        )?;
        for (i, point) in tx.inputs.iter().enumerate() {
            let input = Input::read(self.db, self.net, point, self.tip.0, tx.time)?;
            let coin = &input.spend.coin;
            if !input.held || one_time_code(&tx.scripts[i]) != Some(&input.code) {
                return Err("not a recorded held QAI input".into());
            }
            // A signature stored offline may never have been public. Do not
            // release a second distinct proof for an already seen family.
            if families.insert(input.family) {
                if !unique_history.exists(params![input.family, id])? {
                    return Err("conflicting Lamport signature history".into());
                }
            } else if !grouped {
                return Err("multiple independent signatures for one Lamport family".into());
            }
            if grouped {
                prev.extend(coin.value.to_le_bytes());
                prev.extend(&coin.script);
            } else {
                // Validate the entire original transaction, including signatures.
                // Only SIGHASH_ALL is eligible for this narrow relay path.
                script::spend(self.verifier, self.net, &tx, i, &coin.script, coin.value)?;
                let mut b = tx.scripts[i].as_slice();
                let mut fields = vec![];
                while !b.is_empty() {
                    fields.push(script::next(&mut b)?.1)
                }
                let n = fields.len();
                if n < 6 || fields[n - 2].last() != Some(&1) || fields[n - 6].last() != Some(&1) {
                    return Err("expected SIGHASH_ALL for an exact v4 transfer".into());
                }
            }
            total = total
                .checked_add(coin.value)
                .filter(|v| *v <= MAX_MONEY)
                .ok_or("input total out of range")?;
            inputs.push(input);
        }
        if grouped {
            // Verify the original proof, including every per-input signature,
            // against local coins. Never rebuild or extend the transaction.
            batch::verify(self.verifier, self.net, &tx, &prev)?;
            if self.unspent_family(inputs[0].family)? != tx.inputs {
                return Err("signed SQM1 does not cover the entire known family".into());
            }
        }
        let min = Spend::fee(raw.len(), false);
        let fee = total
            .checked_sub(tx.value)
            .filter(|fee| (min..=min + CENT).contains(fee))
            .ok_or("recorded transfer fee outside migration policy")?;
        Ok(Plan {
            batch: None,
            inputs,
            raw: Some(raw),
            dest,
            amount: tx.value,
            fee,
            limit: 0,
        })
    }
}
impl Plan {
    fn review(&self, ctx: &Review<'_>) -> Result<(Value, Hash, &'static str)> {
        let mut families = std::collections::BTreeSet::new();
        let mut total = 0u64;
        let mut selected = vec![];
        let mut message = false;
        for input in &self.inputs {
            let entry = &input.spend;
            let coin = &entry.coin;
            message |= entry.version == hybrid::CIPHER;
            families.insert(input.family);
            total += coin.value;
            selected.push(json!({"txid":display_hash(&coin.point.txid),"vout":coin.point.index,
                "address":entry.address,"version":entry.version,"held":input.held,"amount":money(coin.value as i64)}));
        }
        let mut remaining = 0i64;
        let mut held = 0i64;
        let mut count = 0u64;
        let mut known = 0u64;
        for family in families {
            let (n, value, before): (u32, i64,i64) = ctx.db.query_row(
                "SELECT count(*),coalesce(sum(value),0),coalesce(sum(value) FILTER(WHERE NOT usable),0)
                FROM wallet_coins JOIN legacy_once USING(address) WHERE family=?",
                [family],
                |r| Ok((r.get(0)?, r.get(1)?,r.get(2)?)),
            )?;
            held = held.checked_add(before).ok_or("invalid held amount")?;
            remaining = remaining.checked_add(value).ok_or("invalid group total")?;
            count += u64::from(n);
            // Reservations hide coins from wallet_coins but must not turn a
            // partial legacy transfer into a claim of complete coverage.
            known += ctx.unspent_family(family)?.len() as u64;
        }
        let remaining = remaining
            .checked_sub(total as i64)
            .filter(|x| *x >= 0)
            .ok_or("invalid remaining balance")?;
        let full = remaining == 0 && count == self.inputs.len() as u64 && known == count;
        let bulk = self.batch.is_some();
        let signed_batch = self
            .raw
            .as_ref()
            .is_some_and(|raw| raw.starts_with(&batch::VERSION.to_le_bytes()));
        if (bulk || signed_batch) && !full {
            return Err("incomplete SQM1 family".into());
        }
        let consent = if bulk {
            if message {
                "MIGRATE-ALL-PUBLISH-V3"
            } else {
                "MIGRATE-ALL"
            }
        } else {
            match (self.raw.is_some(), message) {
                (false, false) => "SIGN-ONCE",
                (false, true) => "SIGN-ONCE-PUBLISH-V3",
                (true, false) => "RELAY-EXACT",
                (true, true) => "RELAY-EXACT-PUBLISH-V3",
            }
        };
        let signed_id = self
            .raw
            .as_ref()
            .map(|raw| display_hash(&ctx.net.hash(raw)));
        let mut result = json!({
            "batch_active":ctx.active,"can_submit":!(bulk || signed_batch) || ctx.active,
            "signed_batch":signed_batch,"full_coverage":full,
            "lamport_signatures":u8::from(self.raw.is_none()),
            "mode":if bulk {"sqm1"} else if self.raw.is_some(){"relay_exact"}else{"sign_once"},
            "testnet":ctx.net==Network::Test,"height":ctx.tip.0,"bestblockhash":display_hash(&ctx.tip.1),
            "inputs":selected,"signed_txid":signed_id,"destination":self.dest,"version":4,
            "total":money(total as i64),"fee":money(self.fee as i64),"receive":money(self.amount as i64),
            "held_before":money(held),"remaining_held":money(remaining),"increases_held":remaining>held,"remaining_outputs":count.checked_sub(self.inputs.len() as u64).ok_or("inconsistent group count")?,
            "publishes_v3":message,"required_consent":consent
        });
        let mut data = b"SORA legacy migration review v1".to_vec();
        data.extend(ctx.net.magic());
        serde_json::to_writer(&mut data, &result)?;
        let digest = ctx.net.hash(&data);
        result["planid"] = json!(display_hash(&digest));
        Ok((result, digest, consent))
    }
    fn submit(mut self, ctx: &Review<'_>) -> Result<Hash> {
        if let Some(batch) = self.batch.take() {
            return self.submit_all(ctx, batch);
        }
        if let Some(raw) = self.raw {
            // Never re-sign or edit anything from signed history.
            let signed = Transaction::decode(ctx.net, &raw)?;
            queue(ctx.db, &signed, &raw, &self.dest, self.fee)?;
            return Ok(signed.id);
        }
        let payment = Payment {
            selected: self.inputs.into_iter().map(|i| i.spend).collect(),
            outputs: vec![Output {
                amount: self.amount,
                script: ctx.net.address(&self.dest)?.script_pubkey(),
            }],
            dest: &self.dest,
            payment: self.amount,
            fee: self.fee,
            time: ctx.time,
            limit: self.limit,
        };
        payment.sign(ctx.db, ctx.net, ctx.key, ctx.verifier)
    }
}

impl Node {
    pub(in crate::node) fn batch_active(&self) -> bool {
        batch::active(
            self.net,
            self.tip().0.saturating_add(1),
            self.index
                .get(batch::ANCHOR_HEIGHT as usize)
                .map(|e| e.hash),
        )
    }
    pub fn qai_migration_list(&self, offset: u32) -> Result<Value> {
        let time = now()?;
        let height = self.tip().0;
        let mut stmt=self.db.prepare("SELECT w.txid,w.n,w.address,w.value,w.version,w.usable,
         w.change_address,EXISTS(SELECT 1 FROM retired_once r WHERE r.address=w.address),
         w.time,w.reward,w.height,w.ai_size,EXISTS(SELECT 1 FROM reserved r WHERE r.prev=w.txid AND r.n=w.n)
         FROM wallet_coins w JOIN legacy_once x USING(address) ORDER BY value DESC,txid,n LIMIT 101 OFFSET ?")?;
        let mut rows = stmt.query([offset])?;
        let mut entries = vec![];
        while let Some(r) = rows.next()? {
            let version: u8 = r.get(4)?;
            let value: i64 = r.get(3)?;
            let bytes = Spend::hybrid_size(version, r.get::<_, u32>(11)? as usize)?;
            let fee = Spend::fee(46 + bytes, false);
            let status = if r.get::<_, bool>(7)? {
                "key_used"
            } else if r.get::<_, bool>(12)? {
                "reserved"
            } else if r.get::<_, u32>(8)? > time {
                "future"
            } else if r.get::<_, bool>(9)?
                && r.get::<_, u32>(10)?.saturating_add(MATURITY) > height + 1
            {
                "immature"
            } else if value < (CENT + fee) as i64 {
                "too_small"
            } else {
                "review"
            };
            entries.push(json!({"txid":display_hash(&r.get(0)?),"vout":r.get::<_,u32>(1)?,
                "address":r.get::<_,String>(2)?,"amount":money(value),"version":version,
                "held":!r.get::<_,bool>(5)?,"destination":r.get::<_,String>(6)?,
                "new_signature":status,"publishes_v3":version==3,
                "estimated_fee":money(fee as i64),"estimated_receive":if status=="review"{money(value-fee as i64)}else{Value::Null}}));
        }
        let mut signed = vec![];
        let mut stmt = self.db.prepare(
            "SELECT s.txid FROM legacy_v4_signed s
          WHERE NOT EXISTS(SELECT 1 FROM outbox o WHERE o.txid=s.txid)
          AND NOT EXISTS(SELECT 1 FROM coins c WHERE c.txid=s.txid)
          ORDER BY s.txid LIMIT 101 OFFSET ?",
        )?;
        for row in stmt.query_map([offset], |r| r.get::<_, Hash>(0))? {
            signed.push(display_hash(&row?));
        }
        let next = (entries.len() > 100 || signed.len() > 100).then(|| offset.saturating_add(100));
        entries.truncate(100);
        signed.truncate(100);
        Ok(
            json!({"height":height,"outputs":entries,"signed_candidates":signed,"next_offset":next,
            "batch_active":self.batch_active(),"max_new_inputs_per_key":if self.batch_active(){batch::MAX_INPUTS}else{1},"testnet":self.net==Network::Test}),
        )
    }

    pub fn qai_migration(
        &mut self,
        id: Hash,
        vout: Option<u32>,
        confirm: Option<(Hash, &str)>,
    ) -> Result<Value> {
        self.qai_migration_at(id, vout, confirm, now()?)
    }
    pub(in crate::node) fn qai_migration_at(
        &mut self,
        id: Hash,
        vout: Option<u32>,
        confirm: Option<(Hash, &str)>,
        time: u32,
    ) -> Result<Value> {
        self.migration_at(id, vout, false, confirm, time)
    }
    pub(in crate::node) fn migration_at(
        &mut self,
        id: Hash,
        vout: Option<u32>,
        all: bool,
        confirm: Option<(Hash, &str)>,
        time: u32,
    ) -> Result<Value> {
        let tip = self.tip();
        let active = self.batch_active();
        let key = self.wallet.key()?;
        let db = self
            .db
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let ctx = Review {
            active,
            net: self.net,
            db: &db,
            key,
            verifier: &self.verifier,
            tip,
            time,
        };
        let plan = match vout {
            Some(index) if all => ctx.all(OutPoint { txid: id, index })?,
            None if all => return Err("SQM1 requires a reference outpoint".into()),
            Some(index) => ctx.fresh(OutPoint { txid: id, index })?,
            None => ctx.signed(id)?,
        };
        let (mut result, digest, consent) = plan.review(&ctx)?;
        if let Some((expected, ack)) = confirm {
            if expected != digest || consent != ack {
                return Err("review changed or consent missing, preview again".into());
            }
            let txid = plan.submit(&ctx)?;
            db.commit()?;
            result["txid"] = json!(display_hash(&txid));
            result["status"] = json!("pending");
        } else {
            db.rollback()?;
            result["status"] = json!("preview");
        }
        Ok(result)
    }
}
