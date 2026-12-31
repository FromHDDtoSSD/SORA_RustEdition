//! Restricted Core capability. No general-purpose signing, network RPC,
//! spending methods or raw secrets are available to the compute threads.
use super::{Node, Result};
use crate::{Hash, Network, paiq::transaction::Address};
use std::sync::{Mutex, Weak};

#[derive(Clone)]
pub struct Layer2(Source);

#[derive(Clone)]
enum Source {
    #[cfg_attr(not(any(feature = "gui", test)), allow(dead_code))]
    Wallet(Weak<Mutex<Node>>),
    #[cfg(target_os = "linux")]
    Seed(
        Network,
        std::sync::Arc<crate::paiq::transaction::Identity>,
        Option<std::path::PathBuf>,
    ),
}
impl Layer2 {
    #[cfg(any(feature = "gui", test))]
    pub(crate) fn wallet(node: Weak<Mutex<Node>>) -> Self {
        Self(Source::Wallet(node))
    }
    #[cfg(target_os = "linux")]
    pub(super) fn seed(
        net: Network,
        root: &[u8; 64],
        chain: Option<std::path::PathBuf>,
    ) -> Result<Self> {
        let identity = crate::paiq::transaction::Identity::derive(net, root, 0)?;
        Ok(Self(Source::Seed(
            net,
            std::sync::Arc::new(identity),
            chain,
        )))
    }
    pub(crate) fn is_seed(&self) -> bool {
        !matches!(self.0, Source::Wallet(_))
    }
    fn access<T>(&self, f: impl FnOnce(&mut Node) -> Result<T>) -> Result<T> {
        let node = match &self.0 {
            Source::Wallet(profile) => profile.upgrade().ok_or("profile closed")?,
            #[cfg(target_os = "linux")]
            Source::Seed(..) => return Err("no wallet in seed mode".into()),
        };
        let mut n = node.lock().map_err(|_| "profile unavailable")?;
        if n.network.stopped {
            return Err("profile closed".into());
        }
        f(&mut n)
    }
    /// Same lifetime and staking exclusion as desktop walletpassphrase.
    pub fn unlock(&self, pass: &[u8]) -> Result<()> {
        self.access(|n| {
            if n.wallet.minter.active() {
                return Err("staking only".into());
            }
            n.unlock(pass, 120)
        })
    }
    pub fn account(&self, index: u32) -> Result<Address> {
        #[cfg(target_os = "linux")]
        if let Source::Seed(_, id, _) = &self.0 {
            if index != 0 {
                return Err("invalid seed account".into());
            }
            return Ok(id.address);
        }
        self.access(|n| n.paiq_account(index))
    }
    pub fn sign(&self, index: u32, to: &str, text: &str) -> Result<Vec<u8>> {
        self.access(|n| n.paiq_sign(index, to, text))
    }
    pub fn accept(&self, index: u32, raw: &[u8]) -> Result<Hash> {
        self.access(|n| n.paiq_accept(index, raw))
    }
    pub fn history(&self, index: u32, offset: u32) -> Result<(bool, Vec<u8>)> {
        self.access(|n| n.paiq_history(index, offset))
    }
    pub(crate) fn mesh_code(
        &self,
        account: u32,
        bytes: &[u8],
        open: bool,
    ) -> Result<zeroize::Zeroizing<Vec<u8>>> {
        self.access(|n| n.mesh_code(account, bytes, open))
    }
    pub(crate) fn mesh_lock(
        &self,
        account: u32,
        scope: Hash,
        expected: Option<Hash>,
        next: Option<Hash>,
    ) -> Result<()> {
        self.access(|n| n.mesh_lock(account, scope, expected, next))
    }
    pub(crate) fn reserve(&self, account: u32, scope: Hash, id: Hash) -> Result<()> {
        self.access(|node| node.reserve_ballot(account, scope, id))
    }
    pub(crate) fn consent(
        &self,
        net: Network,
        index: u32,
        expected: Address,
        digest: &Hash,
    ) -> Result<Vec<u8>> {
        #[cfg(target_os = "linux")]
        if let Source::Seed(network, id, _) = &self.0 {
            if index != 0 || net != *network || id.address != expected {
                return Err("wrong seed identity".into());
            }
            return Ok(id.prove(digest)?);
        }
        self.access(|n| {
            if n.net != net {
                return Err("wrong network".into());
            }
            let id = n.paiq_identity(index)?;
            if id.address != expected {
                return Err("wrong participant".into());
            }
            let proof = id.prove(digest)?;
            if n.wallet.locked() {
                return Err("wallet locked".into());
            }
            Ok(proof)
        })
    }
    pub(crate) fn chain(
        &self,
        net: Network,
        cached: Option<(u32, Hash)>,
    ) -> Result<super::anchor::Update> {
        use super::anchor;
        #[cfg(target_os = "linux")]
        if let Source::Seed(network, _, path) = &self.0 {
            if *network != net {
                return Err("wrong network".into());
            }
            return match path {
                Some(path) => anchor::read_chain(path, net, cached),
                None => Err("L1 source unavailable".into()),
            };
        }
        self.access(|n| {
            if n.net != net {
                return Err("wrong network".into());
            }
            if Some(n.tip()) == cached {
                return Ok(anchor::Update::Current);
            }
            anchor::read(&n.db, net, None)
        })
    }
    pub(crate) fn accept_anchored(
        &self,
        account: u32,
        raw: &[u8],
        expected: (u32, Hash),
    ) -> Result<Hash> {
        self.access(|n| {
            if n.tip() != expected {
                return Err("L1 changed".into());
            }
            n.paiq_accept(account, raw)
        })
    }
    pub fn authorized(&self) -> bool {
        self.is_seed() || self.access(|n| Ok(!n.wallet.locked())).unwrap_or(false)
    }
}
