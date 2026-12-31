//! Encrypted, network-specific HD branch. Only a full unlock grants access.
//! The L2 journal and its authenticated cursor move in the same transaction.
use super::{Key, Network, Node, Result, decrypt, legacy, random, seal};
use crate::{
    Hash,
    paiq::transaction::{self as tx, Address, Identity},
};
use rusqlite::{Connection, OptionalExtension, params};
use std::collections::HashMap;
use zeroize::Zeroizing;

type Root = Zeroizing<[u8; 64]>;
fn ballot_aad(net: Network, account: u32, scope: &Hash) -> Hash {
    tx::hash(&[
        b"SORA/PAIQ/ballot/v1\0",
        &net.magic(),
        &account.to_le_bytes(),
        scope,
    ])
}
const BAD: &str = "invalid PAIQ wallet";
const ORDER: &str = "PAIQ replay or sequence gap";

fn imported(db: &Connection, net: Network, key: &Key) -> Result<Option<Root>> {
    let record = db
        .query_row(
            "SELECT public,sealed,children,used,next_child FROM legacy_hd WHERE id=1",
            [],
            |r| {
                Ok((
                    r.get::<_, Vec<u8>>(0)?,
                    r.get::<_, Vec<u8>>(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                ))
            },
        )
        .optional()?;
    let Some((pk, blob, count, used, next)) = record else {
        return Ok(None);
    };
    let data = decrypt(key, &legacy::hd_binding(net, &pk, count, used, next), &blob)?;
    if data.len() != 74 || data[..9] != [0; 9] || data[41] != 0 {
        return Err(BAD.into());
    }
    let secret = super::Private(
        secp256k1::SecretKey::from_byte_array(data[42..].try_into()?).map_err(|_| BAD)?,
    );
    if secret
        .0
        .public_key(&super::signer()?)
        .serialize()
        .as_slice()
        != pk
    {
        return Err(BAD.into());
    }
    Ok(Some(tx::extract(
        &data[42..],
        &[b"SORA/PAIQ/imported-root/v1\0", &net.magic(), &data[9..41]],
    )))
}
fn root(db: &Connection, net: Network, key: &Key, init: bool) -> Result<Root> {
    let bind = |src: u8| tx::hash(&[b"SORA/PAIQ/root/v1\0", &net.magic(), &[src]]);
    let found = db
        .query_row("SELECT source,sealed FROM paiq_root WHERE id=1", [], |r| {
            Ok((r.get::<_, u8>(0)?, r.get::<_, Vec<u8>>(1)?))
        })
        .optional()?;
    if let Some((src, blob)) = found {
        let data = decrypt(key, &bind(src), &blob)?;
        let result: Root = Zeroizing::new(data.as_slice().try_into()?);
        if src == 1 && imported(db, net, key)?.as_ref() != Some(&result) {
            return Err(BAD.into());
        }
        return Ok(result);
    }
    if !init
        || db
            .prepare("SELECT 1 FROM paiq_accounts UNION ALL SELECT 1 FROM paiq_log")?
            .exists([])?
    {
        return Err(BAD.into());
    }
    let (src, root) = match imported(db, net, key)? {
        Some(v) => (1u8, v),
        None => (0u8, Zeroizing::new(random()?)),
    };
    db.execute(
        "INSERT INTO paiq_root VALUES(1,?,?)",
        params![src, seal(key, &bind(src), &root[..])?],
    )?;
    Ok(root)
}
fn cursor_aad(net: Network, index: u32, address: Address) -> Hash {
    tx::hash(&[
        b"SORA/PAIQ/cursor/v1\0",
        &net.magic(),
        &index.to_le_bytes(),
        &address.0,
    ])
}
fn row_aad(net: Network, index: u32, pos: i64, incoming: bool, id: Hash) -> Hash {
    tx::hash(&[
        b"SORA/PAIQ/journal/v1\0",
        &net.magic(),
        &index.to_le_bytes(),
        &pos.to_le_bytes(),
        &[incoming as u8],
        &id,
    ])
}
fn advance(state: &Hash, aad: &Hash, peer: Address, sequence: u64) -> Hash {
    tx::hash(&[state, aad, &peer.0, &sequence.to_le_bytes()])
}
fn cursor(db: &Connection, net: Network, key: &Key, account: u32) -> Result<(Address, Hash)> {
    let (address, blob) = db.query_row(
        "SELECT address,cursor FROM paiq_accounts WHERE account=?",
        [account],
        |r| Ok((Address(r.get(0)?), r.get::<_, Vec<u8>>(1)?)),
    )?;
    let h = decrypt(key, &cursor_aad(net, account, address), &blob)?;
    // Verify the complete routing index before using a stored tip. A missing
    // last row or an edited peer/sequence must never cause us to sign a fork.
    let mut stmt=db.prepare("SELECT position,incoming,peer,sequence,txid FROM paiq_log WHERE account=? ORDER BY position")?;
    let mut rows = stmt.query([account])?;
    let mut state = [0; 32];
    let mut pos = 0;
    while let Some(row) = rows.next()? {
        pos += 1;
        if row.get::<_, i64>(0)? != pos {
            return Err(BAD.into());
        }
        let aad = row_aad(net, account, pos, row.get(1)?, row.get(4)?);
        state = advance(
            &state,
            &aad,
            Address(row.get(2)?),
            row.get::<_, i64>(3)?.try_into()?,
        );
    }
    if h.as_slice() != state {
        return Err(BAD.into());
    }
    Ok((address, state))
}
fn tip(db: &Connection, account: u32, incoming: bool, peer: Address) -> Result<(u64, Hash)> {
    Ok(db.query_row("SELECT sequence,txid FROM paiq_log WHERE account=? AND incoming=? AND peer=? ORDER BY sequence DESC LIMIT 1",
        params![account,incoming,peer.0],|r|Ok((r.get::<_,i64>(0)? as u64,r.get(1)?))).optional()?.unwrap_or_default())
}
fn append(
    db: &Connection,
    net: Network,
    key: &Key,
    account: u32,
    incoming: bool,
    raw: &[u8],
) -> Result<Hash> {
    let v = tx::verify(net, raw)?;
    let (own, state) = cursor(db, net, key, account)?;
    let (local, peer) = if incoming {
        (v.recipient, v.sender)
    } else {
        (v.sender, v.recipient)
    };
    if local != own {
        return Err("wrong PAIQ recipient".into());
    }
    let (seq, prev) = tip(db, account, incoming, peer)?;
    if seq + 1 != v.sequence || prev != v.previous {
        return Err(ORDER.into());
    }
    let pos = db.query_row(
        "SELECT coalesce(max(position),0)+1 FROM paiq_log WHERE account=?",
        [account],
        |r| r.get::<_, i64>(0),
    )?;
    let aad = row_aad(net, account, pos, incoming, v.id);
    let sealed = seal(key, &aad, raw)?;
    db.execute(
        "INSERT INTO paiq_log VALUES(?,?,?,?,?,?,?)",
        params![
            account,
            pos,
            incoming,
            peer.0,
            v.sequence as i64,
            v.id,
            sealed
        ],
    )?;
    let updated = advance(&state, &aad, peer, v.sequence);
    db.execute(
        "UPDATE paiq_accounts SET cursor=? WHERE account=?",
        params![
            seal(key, &cursor_aad(net, account, own), &updated)?,
            account
        ],
    )?;
    Ok(v.id)
}
impl Node {
    /// Idempotent. A new native root requires a fresh wallet backup.
    pub fn paiq_account(&mut self, account: u32) -> Result<Address> {
        let key = self.wallet.key()?;
        let db = self.db.transaction()?;
        let id = Identity::derive(self.net, &*root(&db, self.net, key, true)?, account)?.address;
        if db
            .prepare("SELECT 1 FROM paiq_accounts WHERE account=?")?
            .exists([account])?
        {
            if cursor(&db, self.net, key, account)?.0 != id {
                return Err(BAD.into());
            }
        } else {
            let blob = seal(key, &cursor_aad(self.net, account, id), &[0; 32])?;
            db.execute(
                "INSERT INTO paiq_accounts VALUES(?,?,?)",
                params![account, id.0, blob],
            )?;
        }
        db.commit()?;
        Ok(id)
    }
    pub(in crate::node) fn paiq_identity(&mut self, account: u32) -> Result<Identity> {
        let key = self.wallet.key()?;
        let id = Identity::derive(self.net, &*root(&self.db, self.net, key, false)?, account)?;
        if cursor(&self.db, self.net, key, account)?.0 != id.address {
            return Err(BAD.into());
        }
        Ok(id)
    }
    pub(in crate::node) fn mesh_code(
        &mut self,
        account: u32,
        bytes: &[u8],
        open: bool,
    ) -> Result<Zeroizing<Vec<u8>>> {
        let aad = tx::hash(&[
            b"SORA/PAIQ/invitation/v1\0",
            &self.net.magic(),
            &account.to_le_bytes(),
        ]);
        let key = self.wallet.key()?;
        if open {
            decrypt(key, &aad, bytes)
        } else {
            Ok(Zeroizing::new(seal(key, &aad, bytes)?))
        }
    }
    // An additional compare-and-set marker detects a journal rolled back
    // behind the last precommit, including across process restarts.
    pub(in crate::node) fn mesh_lock(
        &mut self,
        account: u32,
        scope: Hash,
        expected: Option<Hash>,
        next: Option<Hash>,
    ) -> Result<()> {
        let key = self.wallet.key()?;
        let db = self.db.transaction()?;
        let aad = ballot_aad(self.net, account, &scope);
        let value: Option<Vec<u8>> = db
            .query_row(
                "SELECT sealed FROM paiq_ballots WHERE account=? AND scope=?",
                params![account, scope],
                |r| r.get(0),
            )
            .optional()?;
        let current = value
            .as_deref()
            .map(|x| decrypt(key, &aad, x))
            .transpose()?;
        let old = current.as_ref().map(|v| v.as_slice());
        if old != expected.as_ref().map(|v| v.as_slice()) {
            if next.is_some() && old == next.as_ref().map(|v| v.as_slice()) {
                return Ok(());
            }
            return Err("PAIQ journal behind signing lock".into());
        }
        if let Some(id) = next {
            db.execute(
                "INSERT OR REPLACE INTO paiq_ballots(account,scope,sealed) VALUES(?,?,?)",
                params![account, scope, seal(key, &aad, &id)?],
            )?;
        }
        db.commit()?;
        Ok(())
    }
    pub(in crate::node) fn reserve_ballot(
        &mut self,
        account: u32,
        scope: Hash,
        id: Hash,
    ) -> Result<()> {
        let key = self.wallet.key()?;
        let db = self.db.transaction()?;
        let aad = ballot_aad(self.net, account, &scope);
        let prior: Option<Vec<u8>> = db
            .query_row(
                "SELECT sealed FROM paiq_ballots WHERE account=? AND scope=?",
                params![account, scope],
                |r| r.get(0),
            )
            .optional()?;
        match prior {
            Some(bytes) if decrypt(key, &aad, &bytes)?.as_slice() != id => {
                return Err("PAIQ vote conflict".into());
            }
            Some(_) => {}
            None => {
                db.execute(
                    "INSERT INTO paiq_ballots VALUES(?,?,?)",
                    params![account, scope, seal(key, &aad, &id)?],
                )?;
            }
        }
        db.commit()?;
        Ok(())
    }
    pub fn paiq_sign(&mut self, account: u32, recipient: &str, text: &str) -> Result<Vec<u8>> {
        let to = Address::parse(self.net, recipient)?;
        let id = self.paiq_identity(account)?;
        let key = self.wallet.key()?;
        let db = self.db.transaction()?;
        let (seq, prev) = tip(&db, account, false, to)?;
        let raw = id.sign(to, seq + 1, prev, text)?;
        append(&db, self.net, key, account, false, &raw)?;
        self.wallet.key()?;
        db.commit()?;
        Ok(raw)
    }
    pub fn paiq_accept(&mut self, account: u32, raw: &[u8]) -> Result<Hash> {
        let key = self.wallet.key()?;
        let db = self.db.transaction()?;
        let id = append(&db, self.net, key, account, true, raw)?;
        self.wallet.key()?;
        db.commit()?;
        Ok(id)
    }
    /// Offset zero is newest. Re-export never issues a new sequence number.
    pub fn paiq_history(&mut self, account: u32, offset: u32) -> Result<(bool, Vec<u8>)> {
        let key = self.wallet.key()?;
        let (pos,incoming,id,blob)=self.db.query_row("SELECT position,incoming,txid,sealed FROM paiq_log WHERE account=? ORDER BY position DESC LIMIT 1 OFFSET ?",
            params![account,offset],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get::<_,Vec<u8>>(3)?))).optional()?.ok_or("no PAIQ record")?;
        let raw = decrypt(key, &row_aad(self.net, account, pos, incoming, id), &blob)?;
        if tx::verify(self.net, &raw)?.id != id {
            return Err(BAD.into());
        }
        Ok((incoming, raw.to_vec()))
    }
    pub(in crate::node) fn verify_paiq_wallet(&mut self) -> Result<()> {
        let key = self.wallet.key()?;
        if !self.db.prepare("SELECT 1 FROM paiq_root")?.exists([])? {
            if self
                .db
                .prepare("SELECT 1 FROM paiq_accounts UNION ALL SELECT 1 FROM paiq_log")?
                .exists([])?
            {
                return Err(BAD.into());
            }
            return Ok(());
        }
        let seed = root(&self.db, self.net, key, false)?;
        let mut list = self.db.prepare("SELECT account FROM paiq_accounts")?;
        for i in list.query_map([], |r| r.get::<_, u32>(0))? {
            let account = i?;
            let (addr, expected) = cursor(&self.db, self.net, key, account)?;
            if Identity::derive(self.net, &seed, account)?.address != addr {
                return Err(BAD.into());
            }
            let mut ballots = self
                .db
                .prepare("SELECT scope,sealed FROM paiq_ballots WHERE account=?")?;
            let mut rows = ballots.query([account])?;
            while let Some(row) = rows.next()? {
                let aad = ballot_aad(self.net, account, &row.get(0)?);
                if decrypt(key, &aad, row.get_ref(1)?.as_blob()?)?.len() != 32 {
                    return Err(BAD.into());
                }
            }
            let mut streams: HashMap<(bool, Hash), (u64, Hash)> = HashMap::new();
            let mut stmt=self.db.prepare("SELECT position,incoming,peer,sequence,txid,sealed FROM paiq_log WHERE account=? ORDER BY position")?;
            let mut rows = stmt.query([account])?;
            let mut state = [0; 32];
            let mut pos = 0i64;
            while let Some(row) = rows.next()? {
                pos += 1;
                let incoming = row.get(1)?;
                let id = row.get(4)?;
                let aad = row_aad(self.net, account, pos, incoming, id);
                let data = decrypt(key, &aad, row.get_ref(5)?.as_blob()?)?;
                let v = tx::verify(self.net, &data)?;
                let (local, peer) = if incoming {
                    (v.recipient, v.sender)
                } else {
                    (v.sender, v.recipient)
                };
                let prior = streams.entry((incoming, peer.0)).or_default();
                if row.get::<_, i64>(0)? != pos
                    || v.id != id
                    || addr != local
                    || peer.0 != row.get::<_, Hash>(2)?
                    || v.sequence as i64 != row.get::<_, i64>(3)?
                    || v.sequence != prior.0 + 1
                    || v.previous != prior.1
                {
                    return Err(BAD.into());
                }
                *prior = (v.sequence, id);
                state = advance(&state, &aad, peer, v.sequence);
            }
            if state != expected {
                return Err(BAD.into());
            }
        }
        Ok(())
    }
}
