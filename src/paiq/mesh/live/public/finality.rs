//! Public L2 finality is a projection of two independently verified chains.
//! No wire message, cached "confirmed" flag or mempool entry can establish it.
use super::*;
#[cfg(any(feature = "gui", test))]
use crate::node::anchor::{Payer, Point, Quote};
use crate::node::anchor::{Receipt, Update};

impl Book {
    fn extends(&self, mut id: Hash, ancestor: Hash) -> bool {
        let height = self.headers[&ancestor].height;
        while self.headers[&id].height > height {
            id = self.headers[&id].parent;
        }
        id == ancestor
    }
    // The checkpoint names the entire proposed tip. The last k-1 L2
    // blocks attest to the work above the prefix, but are not yet final.
    fn covered(&self, r: Receipt) -> usize {
        (r.point.height as usize).saturating_sub(depth(self.net) as usize - 1)
    }
    pub(super) fn mature(&self) -> usize {
        self.count_to(self.best.len().saturating_sub(depth(self.net) as usize))
    }
    fn count_to(&self, cut: usize) -> usize {
        self.transactions
            .partition_point(|id| self.positions[id].height <= cut)
    }
    pub(super) fn settled(&self) -> usize {
        self.anchor.map_or(0, |r| self.count_to(self.covered(r)))
    }
    pub(super) fn state(&self) -> Finality {
        Finality {
            chain: self.view.as_ref().map(|v| v.tip),
            through: self.anchor.map_or(0, |r| self.covered(r) as u64),
            anchor: self.anchor,
            waiting: self.waiting,
            eligible: self.mature() - self.settled(),
        }
    }
    pub(super) fn confirmations(&self, id: Hash) -> u32 {
        let (Some(e), Some(view)) = (self.positions.get(&id), &self.view) else {
            return 0;
        };
        [self.anchor, self.waiting]
            .into_iter()
            .flatten()
            .filter(|r| {
                self.covered(*r) >= e.height
                    && self.best.get(r.point.height as usize) == Some(&r.point.root)
            })
            .map(|r| r.depth(view.tip.0))
            .max()
            .unwrap_or(0)
    }
    pub(super) fn refresh(&mut self, g: &Room) -> Result<()> {
        let last = self.view.as_ref().map(|v| v.tip);
        // Failure is not proof of an anchor. Keep the relay functional even
        // without a database and retry on the next poll.
        match g.wallet.chain(g.net, last) {
            Ok(Update::Current) => return Ok(()),
            Ok(Update::Replace(v)) => self.view = Some(v),
            Err(_) => {
                if self.view.take().is_none() {
                    return Ok(());
                }
            }
        }
        self.reconcile()
    }
    pub(super) fn reconcile(&mut self) -> Result<()> {
        // Earliest valid checkpoint in active L1 (height, transaction offset)
        // order wins. Each subsequent one must extend that checkpoint. Ignore
        // unknown data, bad heights and competing branches. Re-evaluate when
        // a referenced L2 block arrives or L1 changes, including same-height forks.
        let mut anchor = None;
        let mut waiting = None;
        let mut pinned = self.best[0];
        if let Some(view) = &self.view {
            for &r in &view.records {
                let p = r.point;
                if p.height < depth(self.net) as u64
                    || self
                        .headers
                        .get(&p.root)
                        .is_none_or(|h| h.height as u64 != p.height)
                    || p.height <= self.headers[&pinned].height as u64
                    || !self.extends(p.root, pinned)
                {
                    continue;
                }
                if r.depth(view.tip.0) < l1_depth(self.net) {
                    waiting = Some(r);
                    break;
                }
                anchor = Some(r);
                pinned = p.root;
            }
        }
        let changed = self.anchor.map(|r| r.point.root) != anchor.map(|r| r.point.root);
        if changed {
            // Parents always precede children in the replay journal. Compute
            // eligibility once per pin change, never once per candidate nonce.
            let mut winner = pinned;
            self.headers.get_mut(&self.best[0]).unwrap().eligible = pinned == self.best[0];
            for &id in &self.order {
                let eligible = id == pinned || self.headers[&self.headers[&id].parent].eligible;
                self.headers.get_mut(&id).unwrap().eligible = eligible;
                if eligible && self.headers[&id].beats(id, &self.headers[&winner], winner) {
                    winner = id;
                }
            }
            if winner != self.tip() {
                self.adopt(winner)?;
                self.clean_outbox()?;
            }
        }
        self.anchor = anchor;
        self.waiting = waiting;
        Ok(())
    }
    #[cfg(any(feature = "gui", test))]
    fn pay(&self, payer: &Payer, approved: Option<&Quote>) -> Result<(Quote, Option<Hash>)> {
        let tip = self.view.as_ref().ok_or(Error::Offline)?.tip;
        let point = approved.map_or(
            Point {
                height: self.height() as u64,
                root: self.tip(),
            },
            |q| q.point,
        );
        // Advancing the tip during review is OK, switching branches is not.
        if self.best.get(point.height as usize) != Some(&point.root)
            || self.headers[&point.root].ai_count == 0
            || point.height < depth(self.net) as u64
        {
            return Err(Error::Order);
        }
        let count = self.count_to(point.height as usize + 1 - depth(self.net) as usize);
        if count <= self.settled()
            || self.waiting.is_some_and(|r| {
                self.best.get(r.point.height as usize) == Some(&r.point.root)
                    && self.count_to(self.covered(r)) >= count
            })
        {
            return Err(Error::Conflict);
        }
        payer.pay(self.net, tip, point, approved.map(|q| q.plan))
    }
}

impl Mesh {
    // Revalidate at the action boundary. The L1 node checks the same tip
    // again under its exclusive wallet lock, before writing a receipt log.
    pub fn accept_confirmed(&self, account: u32, raw: &[u8]) -> Result<Hash> {
        let service = lock(&self.0.service)?;
        let id = tx::verify(self.0.net, raw).map_err(|_| Error::Invalid)?.id;
        let n = match service.as_ref().ok_or(Error::Offline)? {
            Service::Fixed(f) => {
                let g = &f.state.group;
                if g.account != account {
                    return Err(Error::Config);
                }
                return lock(&f.state.ledger)?
                    .coverage(g)
                    .accept(&g.wallet, account, id, raw);
            }
            Service::Live(run) => &run.node,
        };
        if n.room.account != account || n.stopped() {
            return Err(Error::Offline);
        }
        let Some(s) = n.public.as_ref() else {
            return n
                .private()?
                .coverage(&n.room)
                .accept(&n.room.wallet, account, id, raw);
        };
        let mut b = lock(&s.book)?;
        b.refresh(&n.room)?;
        let r = b.record(Some(id), 0)?;
        if !r.finalized() || r.raw != raw {
            return Err(Error::Order);
        }
        let tip = b.view.as_ref().ok_or(Error::Offline)?.tip;
        n.room
            .wallet
            .accept_anchored(account, raw, tip)
            .map_err(|_| Error::Order)
    }
    #[cfg(any(feature = "gui", test))]
    fn payment(&self, payer: &Payer, approved: Option<&Quote>) -> Result<(Quote, Option<Hash>)> {
        let service = lock(&self.0.service)?;
        let n = match service.as_ref().ok_or(Error::Offline)? {
            Service::Fixed(f) => {
                let g = &f.state.group;
                return lock(&f.state.ledger)?
                    .coverage(g)
                    .pay(g.net, payer, approved);
            }
            Service::Live(run) => &run.node,
        };
        let Some(s) = n.public.as_ref() else {
            return n
                .private()?
                .coverage(&n.room)
                .pay(n.room.net, payer, approved);
        };
        let mut b = lock(&s.book)?;
        b.refresh(&n.room)?;
        if let Some(p) = lock(&b.models)?.needed() {
            return Err(Error::Weights(p));
        }
        b.pay(payer, approved)
    }
    #[cfg(any(feature = "gui", test))]
    pub fn anchor_quote(&self, payer: &Payer) -> Result<Quote> {
        Ok(self.payment(payer, None)?.0)
    }
    #[cfg(any(feature = "gui", test))]
    pub fn anchor_send(&self, payer: &Payer, approved: &Quote) -> Result<Hash> {
        self.payment(payer, Some(approved))?.1.ok_or(Error::Storage)
    }
}
