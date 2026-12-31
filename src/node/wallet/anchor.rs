//! User-approved, fee-only publication. Never select a Lamport input or
//! direct change to a third party. Keep the existing reservation/relay path.
use super::*;
use crate::node::anchor::{Point, Quote};

impl Node {
    pub(in crate::node) fn anchor_at(
        &mut self,
        point: Point,
        approved: Option<Hash>,
        time: u32,
    ) -> Result<(Quote, Option<Hash>)> {
        if point.height == 0 || point.root == [0; 32] {
            return Err("invalid commitment".into());
        }
        let height = self.tip().0 + 1;
        let key = self.wallet.key()?;
        let db = self.db.transaction()?;
        let script = point.script(self.net);
        if db
            .prepare("SELECT 1 FROM pending WHERE dest GLOB 'PAIQ-L2:*'")?
            .exists([])?
            || db
                .prepare("SELECT 1 FROM coins WHERE script=? AND n=0 AND value=0 AND reward=0")?
                .exists([&script])?
        {
            return Err("anchor pending".into());
        }
        let selected = {
            // Prefer a single conventional input for the smaller fee. Do not
            // link several wallet accounts or consume a stake reservation.
            let mut stmt = db.prepare(
                "SELECT txid,n,height,time,pos,reward,value,script,address,version,
                (SELECT length(pub) FROM keys k WHERE k.address=w.address)
                FROM wallet_coins w WHERE usable AND version IN(0,4) AND value>=?1
                AND time<=?2 AND (reward=0 OR height+?3<=?4)
                ORDER BY version,value DESC,txid,n LIMIT 1",
            )?;
            stmt.query_row(params![3 * CENT as i64, time, MATURITY, height], |row| {
                Ok(Spend {
                    coin: Coin::read(row)?,
                    address: row.get(8)?,
                    version: row.get(9)?,
                    change: None,
                    ai_size: 0,
                    public_size: row.get::<_, u32>(10)? as usize,
                })
            })
            .optional()?
            .ok_or("anchor funds")?
        };
        let limit = 112 + selected.max_input_size()?;
        let fee = Spend::fee(limit, true);
        let remainder = selected
            .coin
            .value
            .checked_sub(fee)
            .filter(|v| *v >= CENT)
            .ok_or("anchor funds")?;
        let change = self.net.address(&selected.address)?;
        if (selected.version == 4) != matches!(change, Address::Qai(_))
            || (selected.version == 4 && selected.coin.script != change.script_pubkey())
        {
            return Err("invalid change key".into());
        }
        let outputs = vec![
            Output { amount: 0, script },
            Output {
                amount: remainder,
                script: change.script_pubkey(),
            },
        ];
        let plan = self.net.hash(&serde_json::to_vec(&json!([
            "PAIQ-L2-v1",
            self.net.name(),
            selected.coin.point.txid,
            selected.coin.point.index,
            selected.version,
            selected.coin.value,
            fee,
            &outputs[0].script,
            &outputs[1].script
        ]))?);
        let q = Quote {
            point,
            fee: format_units(fee as i64),
            ml_dsa: selected.version == 4,
            plan,
        };
        let Some(approved) = approved else {
            return Ok((q, None));
        };
        if approved != plan {
            return Err("anchor changed".into());
        }
        let dest = format!("PAIQ-L2:{}:{}", point.height, display_hash(&point.root));
        let id = Payment {
            selected: vec![selected],
            outputs,
            dest: &dest,
            payment: 0,
            fee,
            time,
            limit,
        }
        .sign(&db, self.net, key, &self.verifier)?;
        self.wallet.key()?;
        db.commit()?;
        Ok((q, Some(id)))
    }
}
