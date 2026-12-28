//! Staking-only capability. No caller supplies a destination, amount, or
//! signing digest. Only the locally validated active branch is eligible.
use super::{Key, Private, binding, decrypt, money, seal, signer};
use crate::{
    Hash, Network,
    bignum::from_compact,
    block::{Header, OutPoint, Output, Transaction, merkle_root},
    chain::{Proof, work_reward},
    display_hash,
    node::{
        CENT, MATURITY, Node, Result, height_prefix, now, script, stake, stake_credit,
        sync::{Shared, lock},
    },
    payment::{Address, MAX_MONEY},
};
use rusqlite::{OptionalExtension, params};
use secp256k1::{Message, SecretKey};
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    net::IpAddr,
    time::{Duration, Instant},
};

pub(in crate::node) const DEPTH: u32 = MATURITY * 10;
const FULL_WEIGHT: u32 = stake::MIN_AGE + 90 * 86400;
const WINDOW: u32 = 60;
const PEER_TTL: Duration = Duration::from_secs(90);

#[derive(Default)]
pub(in crate::node) struct Minter {
    access: Option<(Key, Instant)>,
    epoch: u64,
    peers: HashMap<IpAddr, (Hash, Instant)>,
    cursor: Option<(Hash, u32)>,
    pub(in crate::node) attempts: u64,
    status: &'static str,
}
impl Minter {
    pub(in crate::node) fn active(&self) -> bool {
        self.access
            .as_ref()
            .is_some_and(|(_, end)| Instant::now() < *end)
    }
    pub(super) fn expire(&mut self) {
        if self.access.is_some() && !self.active() {
            self.stop();
            self.status = "expired";
        }
    }
    pub(super) fn stop(&mut self) {
        self.access = None;
        self.epoch = self.epoch.wrapping_add(1);
        self.status = "off";
        self.cursor = None;
        self.attempts = 0;
        self.peers.clear();
    }
    fn key(&self) -> Result<&Key> {
        self.access
            .as_ref()
            .filter(|(_, end)| Instant::now() < *end)
            .map(|(key, _)| key)
            .ok_or_else(|| "stake session ended".into())
    }
    pub(in crate::node) fn retain_peers(&mut self, live: &std::collections::HashSet<IpAddr>) {
        self.peers.retain(|ip, _| live.contains(ip));
    }
    fn matches(&self, parent: Hash) -> usize {
        self.peers
            .values()
            .filter(|(id, t)| *id == parent && t.elapsed() <= PEER_TTL)
            .count()
    }
}
pub(in crate::node) fn quorum(net: Network) -> usize {
    if net == Network::Main { 3 } else { 1 }
}
fn tag(net: Network, parent: Hash) -> Vec<u8> {
    [b"SORA signed stake v1".as_slice(), &net.magic(), &parent].concat()
}
impl Node {
    pub(in crate::node) fn start_minting(&mut self, password: &[u8], seconds: u64) -> Result<()> {
        if !(1..=86400).contains(&seconds) {
            return Err("invalid staking duration".into());
        }
        let key = self.authenticate(password)?;
        self.lock();
        let m = &mut self.wallet.minter;
        m.access = Some((key, Instant::now() + Duration::from_secs(seconds)));
        m.status = "sync";
        Ok(())
    }
    pub(in crate::node) fn mint_info(&self) -> Result<Value> {
        let m = &self.wallet.minter;
        let (_, tip) = self.tip();
        let peers = m.matches(tip);
        let required = quorum(self.net);
        let status = if !m.active() {
            if matches!(m.status, "expired" | "error") {
                m.status
            } else {
                "off"
            }
        } else if !self.ready() {
            "sync"
        } else if peers < required {
            "peers"
        } else {
            m.status
        };
        let last = self
            .db
            .query_row(
                "SELECT m.hash,m.height,m.reward,m.parent,b.hash, 1+(SELECT count(*) FROM mint_extra x WHERE x.parent=m.parent),substr(b.raw,81,9) FROM minted m
            LEFT JOIN blocks b USING(height) ORDER BY m.rowid DESC LIMIT 1",
                [],
                |r| {
                    let hash: Hash = r.get(0)?;
                    let parent: Hash = r.get(3)?;
                    let state = if r.get::<_, Option<Hash>>(4)? == Some(hash) {
                        "accepted"
                    } else if parent == tip {
                        "pending"
                    } else {
                        "orphan"
                    };
                    let included=if state=="accepted" {
                        r.get::<_,Option<Vec<u8>>>(6)?.and_then(|b|crate::block::compact_size(&mut b.as_slice()).ok()).and_then(|len|len.checked_sub(2))
                    }else{None};
                    Ok(
                        json!({"hash":display_hash(&hash),"transactions":included,"height":r.get::<_,u32>(1)?,
                "inputs":r.get::<_,u32>(5)?,"reward":money(r.get(2)?),"state":state}),
                    )
                },
            )
            .optional()?;
        Ok(
            json!({"mempool":self.pool.ids().len(),"poolbytes":self.pool.bytes(),"active":m.active(),"state":status,"attempts":m.attempts,
            "peers":peers,"required":required,"depth":DEPTH,"last":last,
            "seconds":m.access.as_ref().map_or(0,|(_,end)|end.saturating_duration_since(Instant::now()).as_secs())}),
        )
    }
    // Follow CreateCoinStake's distinct-parent intent. Its C++ comparison is
    // inverted and can include the kernel twice. Explicitly exclude its txid.
    fn combine_inputs(
        &self,
        coins: &mut Vec<super::Coin>,
        time: u32,
        threshold: u64,
        address: &str,
        p2pk: &[u8],
        p2pkh: &[u8],
    ) -> Result<()> {
        let mut total = coins[0].value;
        let mut q = self.db.prepare(
            "SELECT txid,n,height,time,pos,reward,value,script FROM stake_inputs c
            WHERE address=?1 AND txid<>?2 AND height+?3<=?4 AND value BETWEEN ?5 AND ?6
            AND time+?7<=?8 AND blocktime+?9<=?8 AND script IN(?10,?11)
            AND NOT EXISTS(SELECT 1 FROM minted m WHERE m.prev=c.txid AND m.n=c.n AND m.time=?8)
            AND NOT EXISTS(SELECT 1 FROM mint_extra e WHERE e.prev=c.txid AND e.n=c.n AND e.time=?8)
            ORDER BY time,txid,n LIMIT 99",
        )?;
        let rows = q.query_map(
            params![
                address,
                coins[0].point.txid,
                DEPTH,
                self.tip().0 + 1,
                CENT as i64,
                threshold as i64,
                FULL_WEIGHT,
                time,
                stake::MIN_AGE,
                p2pk,
                p2pkh
            ],
            super::Coin::read,
        )?;
        for row in rows {
            if total > threshold || coins.len() >= 100 {
                break;
            }
            let c = row?;
            if self.pool.spends(&c.point) {
                continue;
            }
            total += c.value;
            coins.push(c);
        }
        Ok(())
    }
    // Re-read the winning output under the exclusive node lock. The only
    // possible payment is a P2PK return to the verified kernel key itself.
    pub(in crate::node) fn build_stake(&mut self, point: OutPoint, time: u32) -> Result<Vec<u8>> {
        let (h, parent) = self.tip();
        let height = h + 1;
        let coin = super::Coin::lookup(&self.db, &point)?;
        let bits = self
            .branch
            .next_bits(Proof::Stake)
            .ok_or("stake difficulty")?;
        stake::check(self.net, &self.index, bits, &coin, time)?;
        let (address, public, blob): (String, Vec<u8>, Vec<u8>) = self.db.query_row(
            "SELECT c.address,k.pub,k.sealed FROM stake_inputs c JOIN keys k USING(address)
            WHERE c.txid=?1 AND c.n=?2 AND c.height+?3<=?4 AND c.value>=?5 AND c.value<?6",
            params![
                point.txid,
                point.index,
                DEPTH,
                height,
                CENT as i64,
                MAX_MONEY as i64
            ],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )?;
        let key = self.wallet.minter.key()?;
        let bytes = decrypt(key, &binding(self.net, &public), &blob)?;
        let private = Private(
            SecretKey::from_byte_array(bytes.as_slice().try_into()?)
                .map_err(|_| "invalid stake key")?,
        );
        let ctx = signer()?;
        let derived = private.0.public_key(&ctx);
        let address_key = Address::Key(script::hash160(&public));
        let p2pk = script::p2pk(&public);
        if (public != derived.serialize() && public != derived.serialize_uncompressed())
            || address_key.encode(self.net) != address
            || (coin.script != p2pk && coin.script != address_key.script_pubkey())
        {
            return Err("stake key mismatch".into());
        }
        let threshold = work_reward(self.net, h, 0).ok_or("combine threshold")? / 3;
        let old = time - coin.time >= FULL_WEIGHT;
        let split = !old && coin.value > threshold;
        let mut coins = vec![coin];
        if old && coins[0].value <= threshold {
            self.combine_inputs(
                &mut coins,
                time,
                threshold,
                &address,
                &p2pk,
                &address_key.script_pubkey(),
            )?;
        }
        let marker = || Output {
            amount: 0,
            script: vec![],
        };
        let mut fee = 0;
        let mut principal = 0;
        let mut age = 0;
        let mut single = 0;
        for (i, c) in coins.iter().enumerate() {
            principal += c.value;
            age += u128::from(c.value) * u128::from(time - c.time) / u128::from(CENT);
            if i == 0 {
                single = stake_credit(principal, age)? - principal;
            }
        }
        // Signatures cover every input and output. If the measured size
        // changes the fee, rebuild the complete transaction before signing.
        let (tx, reward) = loop {
            let gross = stake_credit(principal, age)?;
            if gross > MAX_MONEY {
                return Err("invalid stake credit".into());
            }
            if gross - principal < fee + single && coins.len() > 1 {
                let last = coins.pop().ok_or("empty stake")?;
                principal -= last.value;
                age -= u128::from(last.value) * u128::from(time - last.time) / u128::from(CENT);
                fee = 0;
                continue;
            }
            let credit = gross
                .checked_sub(fee)
                .filter(|v| *v > principal)
                .ok_or("invalid stake credit")?;
            let mut outputs = vec![marker()];
            let first = credit / 2 / CENT * CENT;
            let mut remainder = credit;
            if split && first >= CENT && credit - first >= CENT {
                outputs.push(Output {
                    amount: first,
                    script: p2pk.clone(),
                });
                remainder -= first;
            }
            outputs.push(Output {
                amount: remainder,
                script: p2pk.clone(),
            });
            let points: Vec<_> = coins.iter().map(|c| c.point).collect();
            let mut scripts = vec![vec![]; points.len()];
            let unsigned =
                Transaction::decode(self.net, &script::encode(time, &points, &scripts, &outputs))?;
            for (i, c) in coins.iter().enumerate() {
                let msg = script::sighash(self.net, &unsigned, i, &c.script, 1)?;
                let mut sig = ctx.sign_ecdsa(msg, &private.0).serialize_der().to_vec();
                sig.push(1);
                crate::node::qai::push(&mut scripts[i], &sig);
                if c.script != p2pk {
                    crate::node::qai::push(&mut scripts[i], &public);
                }
            }
            let tx = script::encode(time, &points, &scripts, &outputs);
            if tx.len() >= crate::block::MAX_BLOCK / 10 {
                return Err("oversize coinstake".into());
            }
            let required = (tx.len() as u64 / 1000) * CENT;
            if required <= fee {
                break (tx, credit - principal);
            }
            fee = required;
        };
        let mut prefix = height_prefix(height);
        prefix.push(0x51);
        let cb = script::encode(
            time,
            &[OutPoint {
                txid: [0; 32],
                index: u32::MAX,
            }],
            &[prefix],
            &[marker()],
        );
        // C++ CreateNewBlock reserves space for the mandatory records.
        // SORA pays transaction fees to PoW only, never inflate the coinstake.
        let reserved = coins.iter().map(|c| c.point).collect();
        let extra = self.stake_transactions(time, &reserved, 80 + 9 + cb.len() + tx.len() + 74, 2);
        let mut ids = vec![self.net.hash(&cb), self.net.hash(&tx)];
        ids.extend(extra.iter().map(|(id, _)| *id));
        let header = Header {
            version: 6,
            previous: parent,
            time,
            bits,
            nonce: 0,
            merkle: merkle_root(self.net, ids).ok_or("merkle root")?,
        };
        let digest = header.hash(self.net);
        let signature = ctx
            .sign_ecdsa(Message::from_digest(digest), &private.0)
            .serialize_der();
        let mut raw = header.encode().to_vec();
        script::compact(&mut raw, 2 + extra.len());
        raw.extend(cb);
        raw.extend(tx);
        for (_, bytes) in extra {
            raw.extend_from_slice(bytes);
        }
        script::compact(&mut raw, signature.len());
        raw.extend(signature.as_ref());
        let sealed = seal(key, &tag(self.net, parent), &raw)?;
        if self.check_proposal(&raw)? != digest {
            return Err("stake validation mismatch".into());
        }
        self.wallet.minter.key()?;
        let journal = self.db.transaction()?;
        journal.execute(
            "INSERT INTO minted(parent,hash,height,prev,n,time,reward,sealed)
            VALUES(?,?,?,?,?,?,?,?)",
            params![
                parent,
                digest,
                height,
                point.txid,
                point.index,
                time,
                reward as i64,
                sealed
            ],
        )?;
        for c in coins.iter().skip(1) {
            journal.execute(
                "INSERT INTO mint_extra VALUES(?,?,?,?)",
                params![parent, c.point.txid, c.point.index, time],
            )?;
        }
        journal.commit()?;
        self.wallet.minter.status = "pending";
        Ok(raw)
    }
}

// Only called immediately after matching the peer's exact active tip.
// On mainnet require three distinct recently matched IPs, since outbound
// for the current parent. A stale or unverified peer gets no block.
pub(in crate::node) fn proposal(node: &Shared, ip: IpAddr, time: u32) -> Result<Option<Vec<u8>>> {
    let mut n = lock(node)?;
    n.wallet.expire();
    n.expire_pool();
    if !n.wallet.minter.active() || !n.ready() || n.network.stopped {
        return Ok(None);
    }
    let (height, parent) = n.tip();
    let net = n.net;
    let m = &mut n.wallet.minter;
    m.peers
        .retain(|_, (id, at)| *id == parent && at.elapsed() <= PEER_TTL);
    m.peers.insert(ip, (parent, Instant::now()));
    if m.matches(parent) < quorum(net) {
        m.status = "peers";
        return Ok(None);
    }
    let epoch = m.epoch;
    let cursor = m.cursor;
    let pending: Option<Vec<u8>> =
        n.db.query_row("SELECT sealed FROM minted WHERE parent=?", [parent], |r| {
            r.get(0)
        })
        .optional()?;
    if let Some(blob) = pending {
        // Only retransmit our original, authenticated bytes. No new signature.
        let raw = decrypt(n.wallet.minter.key()?, &tag(net, parent), &blob)?.to_vec();
        n.check_proposal(&raw)?;
        n.wallet.minter.status = "pending";
        return Ok(Some(raw));
    }
    let start = cursor
        .filter(|(p, _)| *p == parent)
        .map_or(0, |(_, t)| t.saturating_add(1))
        .max(time.saturating_sub(WINDOW - 1));
    if start > time {
        return Ok(None);
    }
    let times: Vec<_> = (start..=time)
        .rev()
        .filter(|t| n.branch.check_time(*t))
        .collect();
    if times.is_empty() {
        n.wallet.minter.status = "clock";
        return Ok(None);
    }
    let bits = n.branch.next_bits(Proof::Stake).ok_or("stake difficulty")?;
    let target = from_compact(bits).into_parts().1;
    // Reorgs can leave a locally signed but orphaned kernel in the
    // current search window. Never sign the same outpoint/time twice.
    let used = {
        let mut q =
            n.db.prepare("SELECT prev,n,time FROM minted WHERE time>=?1 UNION ALL SELECT prev,n,time FROM mint_extra WHERE time>=?1")?;
        q.query_map([start], |r| {
            Ok((
                r.get::<_, Hash>(0)?,
                r.get::<_, u32>(1)?,
                r.get::<_, u32>(2)?,
            ))
        })?
        .collect::<rusqlite::Result<std::collections::HashSet<_>>>()?
    };
    let inputs = {
        let mut q = n.db.prepare(
            "SELECT txid,n,height,time,pos,reward,value,script FROM stake_inputs
            WHERE height+?1<=?2 AND value>=?3 AND value<?4 AND max(blocktime,time)+?5<=?6
            ORDER BY height,txid,n",
        )?;
        let rows = q.query_map(
            params![
                DEPTH,
                height + 1,
                CENT as i64,
                MAX_MONEY as i64,
                stake::MIN_AGE,
                time
            ],
            super::Coin::read,
        )?;
        let mut inputs = vec![];
        for row in rows {
            let coin = row?;
            if !n.pool.spends(&coin.point)
                && let Ok(k) = stake::Kernel::new(&n.index, &coin)
            {
                inputs.push((coin.point, k));
            }
        }
        inputs
    };
    n.wallet.minter.cursor = Some((parent, time));
    if inputs.is_empty() {
        n.wallet.minter.status = "inputs";
        return Ok(None);
    }
    n.wallet.minter.status = "search";
    drop(n);
    // No private material or node mutex during the search. Interrupt long
    // scans on lock, profile switch, expiration or chain changes.
    for group in inputs.chunks(64) {
        let mut tried = 0;
        let mut found = None;
        'scan: for (point, kernel) in group {
            for &when in &times {
                if used.contains(&(point.txid, point.index, when)) {
                    continue;
                }
                tried += 1;
                if kernel.proof(net, &target, when).is_some() {
                    found = Some((*point, when));
                    break 'scan;
                }
            }
        }
        let mut n = lock(node)?;
        if n.network.stopped
            || !n.ready()
            || n.tip().1 != parent
            || epoch != n.wallet.minter.epoch
            || !n.wallet.minter.active()
            || n.wallet.minter.matches(parent) < quorum(net)
        {
            return Ok(None);
        }
        n.wallet.minter.attempts = n.wallet.minter.attempts.saturating_add(tried);
        if let Some((point, when)) = found
            && !n.pool.spends(&point)
        {
            return n.build_stake(point, when).map(Some);
        }
    }
    Ok(None)
}
pub(in crate::node) fn current(node: &Shared, ip: IpAddr) -> Result<Option<Vec<u8>>> {
    proposal(node, ip, now()?).or_else(|e| {
        let mut n = lock(node)?;
        if n.wallet.minter.active() {
            n.lock();
            n.wallet.minter.status = "error";
            eprintln!("Stake proposal rejected locally: {e}");
        }
        Ok(None)
    })
}
