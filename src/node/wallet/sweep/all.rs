//! Build one SQM1 transfer for all known outputs of an unused imported key.
//! The selected outpoint identifies the family. It never limits the input set.
use super::super::{aggregate, cipher};
use super::*;
use batch::{Batch, Proof};

impl Input {
    fn secrets(&self, ctx: &Review<'_>) -> Result<Zeroizing<Vec<u8>>> {
        let e = &self.spend;
        let change = e.change.as_deref().ok_or("missing change binding")?;
        let blob: Vec<u8> = ctx.db.query_row(
            "SELECT sealed FROM keys WHERE address=?",
            [&e.address],
            |r| r.get(0),
        )?;
        let bytes = decrypt(
            ctx.key,
            &hybrid::binding(ctx.net, &self.code, Some(change)),
            &blob,
        )?;
        let expected = match e.version {
            1 if e.ai_size == 0 => 288,
            2 if e.ai_size == 0 => 320,
            3 if (1..=6760).contains(&e.ai_size) => 320 + e.ai_size,
            _ => return Err("bad SQM1 key metadata".into()),
        };
        if bytes.len() != expected {
            return Err("bad SQM1 key size".into());
        }
        Ok(bytes)
    }
}
fn private(bytes: &[u8]) -> Result<Private> {
    Ok(Private(
        SecretKey::from_byte_array(bytes[..32].try_into()?).map_err(|_| "invalid EC key")?,
    ))
}

impl Review<'_> {
    pub(super) fn unspent_family(&self, family: Family) -> Result<Vec<OutPoint>> {
        // Deliberately query raw unspent coins, not the spendable view:
        // a reservation, missing import record or immature sibling aborts all.
        let mut query = self.db.prepare(
            "SELECT c.txid,c.n FROM keys k JOIN owned o USING(address)
            JOIN coins c ON c.script=o.script AND c.spent IS NULL
            WHERE length(k.pub)=105 AND substr(k.pub,38,20)=?
            ORDER BY c.txid,c.n LIMIT ?",
        )?;
        Ok(query
            .query_map(params![family, (batch::MAX_INPUTS + 1) as u32], |r| {
                Ok(OutPoint {
                    txid: r.get(0)?,
                    index: r.get(1)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?)
    }
    pub(super) fn all(&self, point: OutPoint) -> Result<Plan> {
        let seed = Input::read(self.db, self.net, &point, self.tip.0, self.time)?;
        let family = unused_family(self.db, &seed.spend.address)?;
        let points = self.unspent_family(family)?;
        if !(2..=batch::MAX_INPUTS).contains(&points.len()) || !points.contains(&point) {
            return Err("SQM1 requires 2..500 inputs, never splits a family".into());
        }
        let mut inputs = vec![];
        let mut proofs = vec![];
        let mut public = vec![];
        let mut total = 0u64;
        let signer = signer()?;
        for pt in &points {
            let input = Input::read(self.db, self.net, pt, self.tip.0, self.time)?;
            if input.family != family {
                return Err("mixed Lamport families".into());
            }
            let bytes = input.secrets(self)?;
            let key = private(&bytes)?;
            let pq = hybrid::SigningMaterial::new(input.spend.version, &bytes[32..288])?.public();
            if !public.is_empty() && public != pq {
                return Err("different Lamport keys".into());
            }
            public = pq;
            let code = &input.code;
            let (agg, ai, id) = match input.spend.version {
                2 | 3 => {
                    let secret = hybrid::aggregate_key(&bytes[32..])?;
                    let pk = aggregate::public(&signer, &secret);
                    let ai = bytes[320..].to_vec();
                    let root = if code[71] == 3 {
                        cipher::parse(&ai, &pk)?.root
                    } else {
                        script::hash160(&pk)
                    };
                    (Some(pk), ai, root)
                }
                _ => (None, vec![], code[72..92].try_into()?),
            };
            if hybrid::redeem(
                &key.0.public_key(&signer).serialize(),
                &public,
                code[71],
                Some(id),
            ) != *code
            {
                return Err("SQM1 source key mismatch".into());
            }
            total = total
                .checked_add(input.spend.coin.value)
                .filter(|x| *x <= MAX_MONEY)
                .ok_or("SQM1 amount overflow")?;
            proofs.push(Proof {
                code: code.clone(),
                ai,
                aggregate: agg,
                schnorr: [0; 64],
                ec: [0; 64],
            });
            inputs.push(input);
        }
        // First in canonical outpoint order, independent of which seed was
        // selected. This binding is authenticated by the imported key AEAD.
        let addr = inputs[0]
            .spend
            .change
            .as_deref()
            .ok_or("missing v4 destination")?;
        let dest = destination(
            self.db,
            self.net,
            self.key,
            &self.net.address(addr)?.script_pubkey(),
        )?;
        if dest != addr {
            return Err("wrong v4 destination".into());
        }
        let code = self
            .db
            .query_row("SELECT pub FROM keys WHERE address=?", [&dest], |r| {
                r.get(0)
            })?;
        let template = Batch {
            public,
            signature: [0; 128],
            dest: code,
            proofs,
        };
        let limit = template.encode(self.time, &points, total, true).len();
        if limit >= batch::MAX_BYTES {
            return Err("SQM1 too large, refusing partial transfer".into());
        }
        let fee = batch::fee(limit);
        let amount = total
            .checked_sub(fee)
            .filter(|v| *v >= CENT)
            .ok_or("insufficient funds after fee")?;
        Ok(Plan {
            inputs,
            raw: None,
            batch: Some(template),
            dest,
            amount,
            fee,
            limit,
        })
    }
}

impl Plan {
    pub(super) fn submit_all(&self, ctx: &Review<'_>, mut template: Batch) -> Result<Hash> {
        if !ctx.active {
            return Err("SQM1 has not activated on this branch".into());
        }
        let family = unused_family(ctx.db, &self.inputs[0].spend.address)?;
        let mut amounts = vec![];
        let mut points = vec![];
        let mut prev = vec![];
        for input in &self.inputs {
            let coin = &input.spend.coin;
            points.push(coin.point);
            amounts.push(coin.value);
            prev.extend(coin.value.to_le_bytes());
            prev.extend_from_slice(&coin.script);
        }
        let signer = signer()?;
        let digest = template.commitment(ctx.net, ctx.time, &points, self.amount, &amounts);
        for (i, (proof, input)) in template.proofs.iter_mut().zip(&self.inputs).enumerate() {
            let bytes = input.secrets(ctx)?;
            let secret = private(&bytes)?;
            proof.ec = signer
                .sign_ecdsa(batch::ec_message(ctx.net, digest, i), &secret.0)
                .serialize_compact();
            if proof.aggregate.is_some() {
                let key = hybrid::aggregate_key(&bytes[32..])?;
                proof.schnorr = aggregate::sign(
                    &signer,
                    ctx.net,
                    &key,
                    &batch::schnorr_message(ctx.net, digest, i, &proof.ec),
                )?;
            }
        }
        // One signing call, outside the loop. Never publish or return a
        // signature before the key retirement and all reservations commit.
        let bytes = self.inputs[0].secrets(ctx)?;
        let pq = hybrid::SigningMaterial::new(hybrid::LAMPORT, &bytes[32..288])?;
        let message = template.authorization(ctx.net, digest);
        template.signature.copy_from_slice(&pq.sign(&message)?);
        let raw = template.encode(ctx.time, &points, self.amount, false);
        let tx = Transaction::decode(ctx.net, &raw)?;
        if raw.len() != self.limit {
            return Err("SQM1 size changed".into());
        }
        batch::verify(ctx.verifier, ctx.net, &tx, &prev)?;
        if ctx.db.execute(
            "UPDATE qai_keys SET signed_txid=? WHERE signed_txid IS NULL
            AND address IN (SELECT address FROM legacy_once WHERE family=?)",
            params![tx.id, family],
        )? == 0
        {
            return Err("SQM1 key unavailable".into());
        }
        ctx.db.execute(
            "INSERT INTO seen_lamport VALUES(?,?)",
            params![family, tx.id],
        )?;
        queue(ctx.db, &tx, &raw, &self.dest, self.fee)?;
        Ok(tx.id)
    }
}
