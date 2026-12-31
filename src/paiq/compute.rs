//! A single opt-in L2 inference session. Pinned roles must unanimously sign
//! the same projection, limits and fresh ML-KEM transcript. No
//! model transfer, RPC, L1 traffic or general-purpose remote execution.
pub(crate) mod channel;
pub mod gguf;
mod projection;
#[cfg(test)]
mod tests;
pub mod transformer;
pub mod work;

use super::{
    Hash, Network,
    transaction::{self as tx, Address, PROOF},
};
use crate::{local_ai::chat, node::Layer2};
use Error::*;
use channel::{CT, Channel, OFFER};
pub use projection::Projection;
use std::{
    net::{SocketAddr, TcpListener, TcpStream},
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Offline,
    NoProviders,
    Configuration,
    Locked,
    Consent,
    Model,
    Io,
    Crypto,
    Integrity,
    Limit,
    Cancelled,
}
pub type Result<T> = std::result::Result<T, Error>;
const VOTE: u8 = 1;
const OTHER: u8 = 2;
const ACK: u8 = 3;
const WORK: u8 = 4;
const OUTPUT: u8 = 5;
pub const JOBS: u32 = 256;
pub const SECONDS: u64 = 900;
const HANDSHAKE: Duration = Duration::from_secs(45);
fn check(stop: &AtomicBool) -> Result<()> {
    if stop.load(Ordering::Relaxed) {
        Err(Cancelled)
    } else {
        Ok(())
    }
}
fn now() -> Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|x| x.as_secs())
        .map_err(|_| Limit)
}
fn remaining(expiry: u64) -> Result<Instant> {
    let left = expiry.saturating_sub(now()?);
    // Allow limited clock skew, but never extend the local budget.
    if !(1..=SECONDS + 30).contains(&left) {
        return Err(Limit);
    }
    Ok(Instant::now() + Duration::from_secs(left.min(SECONDS)))
}
pub(crate) struct Guard<'a> {
    pub(crate) deadline: Instant,
    pub(crate) stop: &'a AtomicBool,
    pub(crate) wallet: &'a Layer2,
    pub(crate) shutdown: Option<&'a AtomicBool>,
}
impl Guard<'_> {
    pub(crate) fn check(&self) -> Result<()> {
        check(self.stop)?;
        if let Some(stop) = self.shutdown {
            check(stop)?;
        }
        if Instant::now() >= self.deadline {
            return Err(Limit);
        }
        if !self.wallet.authorized() {
            return Err(Locked);
        }
        Ok(())
    }
}

#[derive(Clone)]
pub struct Participant {
    pub(crate) shutdown: Option<std::sync::Arc<AtomicBool>>,
    wallet: Layer2,
    account: u32,
    net: Network,
    roster: [Address; 3],
    role: usize,
}
impl Participant {
    /// Other two addresses in canonical role order (requester, A, B).
    pub fn new(
        wallet: Layer2,
        account: u32,
        net: Network,
        role: usize,
        first: &str,
        second: &str,
    ) -> Result<Self> {
        let parse = |s| Address::parse(net, s).map_err(|_| Configuration);
        let (a, b) = (parse(first)?, parse(second)?);
        if a == b || role > 2 {
            return Err(Configuration);
        }
        let own = wallet.account(account).map_err(|_| Locked)?;
        if own == a || own == b {
            return Err(Configuration);
        }
        let roster = match role {
            0 => [own, a, b],
            1 => [a, own, b],
            _ => [a, b, own],
        };
        Ok(Self {
            wallet,
            account,
            net,
            roster,
            role,
            shutdown: None,
        })
    }
    fn prefix(&self, head: &Projection) -> Vec<u8> {
        let mut p = b"PAIQAI01".to_vec();
        p.extend(self.net.magic());
        p.extend(head.fingerprint);
        for who in self.roster {
            p.extend(who.0);
        }
        p.extend(JOBS.to_le_bytes());
        p.extend(SECONDS.to_le_bytes());
        p
    }
    fn sign(&self, id: &Hash) -> Result<Vec<u8>> {
        self.wallet
            .consent(self.net, self.account, self.roster[self.role], id)
            .map_err(|_| Locked)
    }
    fn vote(&self, role: usize, id: &Hash, vote: &[u8]) -> Result<()> {
        if !self.roster[role].verify(self.net, id, vote) {
            return Err(Consent);
        }
        Ok(())
    }
    /// One explicit approval permits one bounded job with exactly these peers.
    pub fn serve(
        &self,
        head: Projection,
        listener: TcpListener,
        stop: &AtomicBool,
        active: impl FnMut(Hash, u32),
    ) -> Result<u32> {
        if self.role == 0 {
            return Err(Configuration);
        }
        let guard = Guard {
            deadline: Instant::now() + Duration::from_secs(SECONDS),
            stop,
            wallet: &self.wallet,
            shutdown: self.shutdown.as_deref(),
        };
        listener.set_nonblocking(true).map_err(|_| Io)?;
        let socket = loop {
            guard.check()?;
            match listener.accept() {
                Ok((s, _)) => break s,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(100))
                }
                Err(_) => return Err(Io),
            }
        };
        drop(listener);
        self.on_socket(head, socket, stop, &[], active)
    }
    pub(crate) fn on_socket(
        &self,
        head: Projection,
        socket: TcpStream,
        stop: &AtomicBool,
        binding: &[u8],
        active: impl FnMut(Hash, u32),
    ) -> Result<u32> {
        socket.set_nonblocking(false).map_err(|_| Io)?;
        channel::configure(&socket)?;
        self.on_stream(head, Box::new(socket), stop, binding, active)
    }
    pub(crate) fn on_stream(
        &self,
        head: Projection,
        mut socket: channel::Stream,
        stop: &AtomicBool,
        binding: &[u8],
        mut active: impl FnMut(Hash, u32),
    ) -> Result<u32> {
        let mut guard = Guard {
            deadline: Instant::now() + HANDSHAKE,
            stop,
            wallet: &self.wallet,
            shutdown: self.shutdown.as_deref(),
        };
        let mut accelerator = gguf::device(head.gpu)?;
        let (dk, offer) = channel::offer()?;
        channel::send(&mut socket, &offer)?;
        let mut prefix = self.prefix(&head);
        prefix.extend_from_slice(binding);
        // Roster and projection are pinned locally. Bind them to AEAD and
        // every signature without sending either identifier in the clear.
        let tail = channel::read(&mut socket, 8 + 32 + 2 * (OFFER + CT), &guard)?;
        let expiry = u64::from_le_bytes(tail[..8].try_into().unwrap());
        let deadline = remaining(expiry)?;
        let i = self.role - 1;
        let offers = &tail[40..40 + 2 * OFFER];
        if offers[i * OFFER..(i + 1) * OFFER] != offer || offers[..OFFER] == offers[OFFER..] {
            return Err(Consent);
        }
        let start = 40 + 2 * OFFER + i * CT;
        let secret = channel::open_offer(dk, &tail[start..start + CT])?;
        let id = contract(&prefix, &tail);
        let mut link = Channel::stream(socket, secret, &id, self.role, false);
        self.vote(0, &id, &link.recv(VOTE, PROOF, &guard)?)?;
        guard.check()?;
        link.write(VOTE, &self.sign(&id)?)?;
        self.vote(3 - self.role, &id, &link.recv(OTHER, PROOF, &guard)?)?;
        guard.deadline = deadline;
        guard.check()?;
        link.write(ACK, &id)?;
        active(id, 0);
        for n in 0..JOBS {
            let data = link.recv(WORK, 1 + head.cols * 4, &guard)?;
            guard.check()?;
            if head.is_transformer() {
                match data[0] {
                    0 => return Ok(n),
                    3 => self.transform(&head, &data[1..], &mut link, &mut accelerator, &guard)?,
                    _ => return Err(Integrity),
                }
                active(id, n + 1);
                continue;
            }
            match (head.public.is_some(), data[0]) {
                (_, 0) => return Ok(n),
                (false, 1) => {
                    let y = head.evaluate_with(&data[1..], stop, &mut accelerator)?;
                    guard.check()?;
                    link.write(OUTPUT, &y)?;
                }
                (true, 2) => {
                    let y = self.shard(&head, &data[1..], &mut accelerator, stop)?;
                    guard.check()?;
                    link.write(OUTPUT, &y)?;
                }
                _ => return Err(Integrity),
            }
            active(id, n + 1);
        }
        Ok(JOBS)
    }
}
fn contract(prefix: &[u8], body: &[u8]) -> Hash {
    tx::hash(&[b"SORA/PAIQ/L2/fp32/consent/v1\0", prefix, body])
}

pub struct Session {
    links: Option<[Channel; 2]>,
    head: Projection,
    checks: Option<projection::Checks>,
    net: Network,
    roles: [Address; 3],
    shutdown: Option<std::sync::Arc<AtomicBool>>,
    wallet: Layer2,
    deadline: Instant,
    id: Hash,
    completed: u32,
}
impl Session {
    pub fn connect(
        local: Participant,
        head: Projection,
        peers: [SocketAddr; 2],
        stop: &AtomicBool,
    ) -> Result<Self> {
        Self::with_binding(local, head, peers, stop, &[])
    }
    pub(crate) fn with_binding(
        local: Participant,
        head: Projection,
        peers: [SocketAddr; 2],
        stop: &AtomicBool,
        binding: &[u8],
    ) -> Result<Self> {
        if local.role != 0
            || peers[0] == peers[1]
            || peers
                .iter()
                .any(|s| s.port() == 0 || s.ip().is_unspecified() || s.ip().is_multicast())
        {
            return Err(Configuration);
        }
        Self::over(local, head, stop, binding, |i| {
            let mut socket =
                TcpStream::connect_timeout(&peers[i], Duration::from_secs(5)).map_err(|_| Io)?;
            channel::configure(&socket)?;
            channel::send(&mut socket, binding)?;
            Ok(Box::new(socket))
        })
    }
    pub(crate) fn over(
        local: Participant,
        head: Projection,
        stop: &AtomicBool,
        binding: &[u8],
        mut connect: impl FnMut(usize) -> Result<channel::Stream>,
    ) -> Result<Self> {
        let checks = if head.profile().is_some() {
            None
        } else {
            Some(head.checks(stop)?)
        };
        let mut guard = Guard {
            deadline: Instant::now() + HANDSHAKE,
            stop,
            wallet: &local.wallet,
            shutdown: local.shutdown.as_deref(),
        };
        let mut dial = |index: usize| -> Result<_> {
            guard.check()?;
            let mut socket = connect(index)?;
            let offer = channel::read(&mut socket, OFFER, &guard)?;
            let (ct, secret) = channel::accept_offer(&offer)?;
            Ok((socket, offer, ct, secret))
        };
        let (a, oa, ca, sa) = dial(0)?;
        let (b, ob, cb, sb) = dial(1)?;
        if oa == ob {
            return Err(Consent);
        }
        let mut body = Vec::new();
        let expiry = now()?.checked_add(SECONDS).ok_or(Limit)?;
        body.extend(expiry.to_le_bytes());
        body.extend_from_slice(&*channel::random::<32>()?);
        for part in [oa, ob, ca, cb] {
            body.extend(part);
        }
        let mut prefix = local.prefix(&head);
        prefix.extend_from_slice(binding);
        let id = contract(&prefix, &body);
        guard.check()?;
        let vote = local.sign(&id)?;
        let start = |mut socket: channel::Stream, secret, role| -> Result<_> {
            channel::send(&mut socket, &body)?;
            let mut link = Channel::stream(socket, secret, &id, role, true);
            link.write(VOTE, &vote)?;
            Ok(link)
        };
        let mut a = start(a, sa, 1)?;
        let mut b = start(b, sb, 2)?;
        let va = a.recv(VOTE, PROOF, &guard)?;
        local.vote(1, &id, &va)?;
        let vb = b.recv(VOTE, PROOF, &guard)?;
        local.vote(2, &id, &vb)?;
        a.write(OTHER, &vb)?;
        b.write(OTHER, &va)?;
        for link in [&mut a, &mut b] {
            if *link.recv(ACK, 32, &guard)? != id {
                return Err(Consent);
            }
        }
        guard.deadline = remaining(expiry)?;
        guard.check()?;
        Ok(Self {
            links: Some([a, b]),
            head,
            checks,
            net: local.net,
            roles: local.roster,
            deadline: guard.deadline,
            wallet: local.wallet,
            shutdown: local.shutdown,
            id,
            completed: 0,
        })
    }
    pub fn id(&self) -> Hash {
        self.id
    }
    pub fn completed(&self) -> u32 {
        self.completed
    }
    pub fn ready(&self, stop: &AtomicBool) -> Result<()> {
        if self.links.is_none() || self.completed >= JOBS {
            return Err(Limit);
        }
        Guard {
            deadline: self.deadline,
            stop,
            wallet: &self.wallet,
            shutdown: self.shutdown.as_deref(),
        }
        .check()
    }
    fn project(&mut self, input: &[f32], out: &mut [f32], stop: &AtomicBool) -> Result<()> {
        self.ready(stop)?;
        if self.checks.is_none() {
            return Err(Consent);
        }
        // Fail closed on any rejection. Never allow repeated probes against
        // the same private check vectors after an invalid response.
        let mut links = self.links.take().ok_or(Limit)?;
        let guard = Guard {
            deadline: self.deadline.min(Instant::now() + Duration::from_secs(60)),
            stop,
            wallet: &self.wallet,
            shutdown: self.shutdown.as_deref(),
        };
        let shares = self.head.split(input)?;
        for (link, share) in links.iter_mut().zip([&shares.a, &shares.b]) {
            let mut frame = zeroize::Zeroizing::new(vec![1]);
            frame.extend_from_slice(share);
            guard.check()?;
            link.write(WORK, &frame)?;
        }
        let a = links[0].recv(OUTPUT, self.head.rows * 4, &guard)?;
        let b = links[1].recv(OUTPUT, self.head.rows * 4, &guard)?;
        guard.check()?;
        self.head
            .join(shares, &a, &b, self.checks.as_ref().ok_or(Consent)?, out)?;
        self.completed += 1;
        self.links = Some(links);
        Ok(())
    }
    pub fn backend<'a>(
        &'a mut self,
        local: &'a mut dyn chat::Backend,
        stop: &'a AtomicBool,
    ) -> SplitBackend<'a> {
        SplitBackend {
            session: self,
            local,
            stop,
            error: None,
        }
    }
}
impl Drop for Session {
    fn drop(&mut self) {
        if let Some(links) = &mut self.links
            && self.completed < JOBS
        {
            let finish = vec![0; 1 + self.head.cols * 4];
            for link in links {
                let _ = link.write(WORK, &finish);
            }
        }
    }
}
pub struct SplitBackend<'a> {
    session: &'a mut Session,
    local: &'a mut dyn chat::Backend,
    stop: &'a AtomicBool,
    pub error: Option<Error>,
}
impl chat::Backend for SplitBackend<'_> {
    fn project(
        &mut self,
        id: usize,
        matrix: &[f32],
        input: &[f32],
        out: &mut [f32],
    ) -> std::result::Result<(), chat::Error> {
        self.local.project(id, matrix, input, out)
    }
    fn output(
        &mut self,
        _: usize,
        _: &[f32],
        input: &[f32],
        out: &mut [f32],
    ) -> std::result::Result<(), chat::Error> {
        self.session.project(input, out, self.stop).map_err(|e| {
            self.error = Some(e);
            chat::Error::Compute
        })
    }
}
