//! Private certificates authorize a proposed ledger. Only L1 inclusion makes
//! messages final. Neither votes nor joins automatically spend or publish.
use super::*;
use crate::node::anchor::{Point, Receipt, Update, View};
use std::collections::HashMap;

#[derive(Default)]
pub(super) struct Cache {
    revision: Option<Hash>,
    view: Option<View>,
    result: Coverage,
}
impl Cache {
    pub fn refresh(
        &mut self,
        net: Network,
        wallet: &Layer2,
        revision: Hash,
        count: usize,
        build: impl FnOnce(&View) -> Coverage,
    ) -> &Coverage {
        match wallet.chain(net, self.view.as_ref().map(|v| v.tip)) {
            Ok(Update::Current) if self.revision == Some(revision) => return &self.result,
            Ok(Update::Current) => {}
            Ok(Update::Replace(v)) => self.view = Some(v),
            Err(_) => self.view = None,
        }
        self.revision = Some(revision);
        self.result = self.view.as_ref().map(build).unwrap_or_default();
        self.result.state.chain = self.view.as_ref().map(|v| v.tip);
        self.result.state.eligible = count - self.result.ids.len();
        &self.result
    }
}
#[derive(Default)]
pub(super) struct Coverage {
    pub state: Finality,
    pub target: Option<Point>,
    ids: Vec<Hash>,
    depths: HashMap<Hash, u32>,
}
impl Coverage {
    pub fn include(&mut self, receipt: Receipt, depth: u32, finalized: bool, ids: &[Hash]) {
        if finalized {
            self.state.anchor = Some(receipt);
            self.state.through = receipt.point.height;
            self.ids.extend_from_slice(ids);
        } else {
            self.state.waiting = Some(receipt);
        }
        for id in ids {
            self.depths.insert(*id, depth);
        }
    }
    pub fn lookup(&self, id: Option<Hash>, offset: usize) -> Result<(Hash, u32)> {
        let id = match id {
            Some(id) => id,
            None => *self.ids.iter().rev().nth(offset).ok_or(Error::Missing)?,
        };
        Ok((id, self.depths.get(&id).copied().unwrap_or_default()))
    }
    pub fn accept(&self, wallet: &Layer2, account: u32, id: Hash, raw: &[u8]) -> Result<Hash> {
        if !self.ids.contains(&id) {
            return Err(Error::Order);
        }
        wallet
            .accept_anchored(account, raw, self.state.chain.ok_or(Error::Offline)?)
            .map_err(|_| Error::Order)
    }
    #[cfg(any(feature = "gui", test))]
    pub fn pay(
        &self,
        net: Network,
        payer: &crate::node::anchor::Payer,
        approved: Option<&crate::node::anchor::Quote>,
    ) -> Result<(crate::node::anchor::Quote, Option<Hash>)> {
        let tip = self.state.chain.ok_or(Error::Offline)?;
        let point = self.target.ok_or(Error::Conflict)?;
        if approved.is_some_and(|q| q.point != point) {
            return Err(Error::Conflict);
        }
        payer.pay(net, tip, point, approved.map(|q| q.plan))
    }
}

// Dynamic groups already have a linear certified chain. Only SEND steps
// are checkpoint targets. Their hash also binds intervening membership votes.
pub(super) fn linear(net: Network, chain: &View, steps: &[Point], order: &[Hash]) -> Coverage {
    let mut c = Coverage::default();
    let mut start = 0;
    for &r in &chain.records {
        let Ok(i) = steps.binary_search_by_key(&r.point.height, |p| p.height) else {
            continue;
        };
        if i < start || r.point != steps[i] {
            continue;
        }
        let depth = r.depth(chain.tip.0);
        let finalized = depth >= l1_depth(net);
        c.include(r, depth, finalized, &order[start..=i]);
        start = i + 1;
        if !finalized {
            break;
        }
    }
    if start < order.len() {
        c.target = steps.last().copied();
    }
    c
}
