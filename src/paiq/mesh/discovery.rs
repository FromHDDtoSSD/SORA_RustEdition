//! Offers are short-lived heartbeats inside authenticated links. A peer can
//! advertise its own observed IP only. The two random offer tokens, committee
//! and role order are bound again into all three ML-KEM session signatures.
use super::*;
use compute::{Error as E, Participant, Projection, Session};
use std::{net::TcpStream, sync::mpsc};
pub(super) const JOB: &[u8; 8] = b"PAIQJOB1";
const SIZE: usize = 8 + 3 + 64 + 32;
struct Request {
    socket: TcpStream,
    header: Vec<u8>,
    roles: [u8; 3],
}
pub(super) struct Provider {
    pub offer: [u8; 64],
    requests: mpsc::SyncSender<Request>,
}
fn binding(g: &Group, ids: [u8; 3], tokens: &[u8]) -> Vec<u8> {
    let mut bytes = JOB.to_vec();
    bytes.extend(ids);
    bytes.extend_from_slice(tokens);
    bytes.extend(tx::hash(&[b"SORA/PAIQ/job/v1\0", &g.id, &bytes]));
    bytes
}
pub(super) fn incoming(s: &State, mut socket: TcpStream, guard: &compute::Guard<'_>) -> Result<()> {
    let data = channel::read(&mut socket, SIZE - 8, guard)?;
    let roles: [u8; 3] = data[..3].try_into().unwrap();
    let [req, a, b] = roles;
    let g = &s.group;
    if req == a
        || req == b
        || a == b
        || ![a, b].contains(&g.me)
        || roles.iter().any(|&r| r as usize >= g.members.len())
    {
        return Err(Error::Invalid);
    }
    let ip = socket.peer_addr()?.ip();
    if !lock(&s.peers)?
        .get(&req)
        .is_some_and(|peer| peer.addr.ip() == ip && peer.last.elapsed() < Duration::from_secs(12))
    {
        return Err(Error::Invalid);
    }
    let header = binding(g, roles, &data[3..67]);
    if header[8..] != data {
        return Err(Error::Invalid);
    }
    let mut provider = lock(&s.provider)?;
    let active = provider.as_ref().ok_or(Error::Offline)?;
    let i = if g.me == a { 3 } else { 35 };
    if active.offer[32..] != data[i..i + 32] {
        return Err(Error::Invalid);
    }
    active
        .requests
        .try_send(Request {
            socket,
            header,
            roles,
        })
        .map_err(|_| Error::Offline)?;
    *provider = None;
    Ok(())
}
fn member(s: &State, roles: [u8; 3], role: usize) -> compute::Result<Participant> {
    let g = &s.group;
    let mut others = roles
        .into_iter()
        .filter(|&id| id != g.me)
        .map(|id| g.members[id as usize].encode(g.net));
    let mut p = Participant::new(
        g.wallet.clone(),
        g.account,
        g.net,
        role,
        &others.next().ok_or(E::Configuration)?,
        &others.next().ok_or(E::Configuration)?,
    )?;
    p.shutdown = Some(s.stop.clone());
    Ok(p)
}
struct Registration(Arc<State>, [u8; 64]);
impl Drop for Registration {
    fn drop(&mut self) {
        if let Ok(mut active) = self.0.provider.lock()
            && active.as_ref().is_some_and(|v| v.offer == self.1)
        {
            *active = None
        }
    }
}
impl Mesh {
    /// Opt in for one session from two other enrolled participants.
    pub fn provide(
        &self,
        head: Projection,
        stop: &AtomicBool,
        active: impl FnMut(Hash, u32),
    ) -> compute::Result<u32> {
        if let Some(n) = self.live().map_err(|_| E::Offline)? {
            return n.provide(head, stop, active);
        }
        let state = self.state().map_err(|_| E::Offline)?;
        let mut offer = [0; 64];
        offer[..32].copy_from_slice(&head.fingerprint);
        offer[32..].copy_from_slice(&*channel::random::<32>()?);
        let (requests, rx) = mpsc::sync_channel(1);
        if !state.group.wallet.authorized() {
            return Err(E::Locked);
        }
        {
            let mut reg = state.provider.lock().map_err(|_| E::Io)?;
            if reg.is_some() {
                return Err(E::Configuration);
            }
            *reg = Some(Provider { offer, requests });
        }
        let _registration = Registration(state.clone(), offer);
        let deadline = Instant::now() + Duration::from_secs(compute::SECONDS);
        loop {
            if stop.load(Ordering::Acquire) || state.stopped() {
                return Err(E::Cancelled);
            }
            if Instant::now() >= deadline {
                return Err(E::Limit);
            }
            if !state.group.wallet.authorized() {
                return Err(E::Locked);
            }
            match rx.recv_timeout(Duration::from_millis(100)) {
                Ok(r) => {
                    let role = if r.roles[1] == state.group.me { 1 } else { 2 };
                    return member(&state, r.roles, role)?
                        .on_socket(head, r.socket, stop, &r.header, active);
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => return Err(E::Io),
                Err(mpsc::RecvTimeoutError::Timeout) => {}
            }
        }
    }
    /// Resolve only live, authenticated providers of the selected projection.
    pub fn discover(&self, head: Projection, stop: &AtomicBool) -> compute::Result<Session> {
        self.discover_approved(head, stop, |_| false)
    }
    /// On public networks, pin the two discovered providers before sending
    /// a request. Never silently fall back to a different pair.
    pub fn discover_approved(
        &self,
        head: Projection,
        stop: &AtomicBool,
        consent: impl FnOnce([String; 2]) -> bool,
    ) -> compute::Result<Session> {
        if let Some(n) = self.live().map_err(|_| E::Offline)? {
            return n.discover(head, stop, consent);
        }
        let state = self.state().map_err(|_| E::Offline)?;
        let g = &state.group;
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if state.stopped() || stop.load(Ordering::Acquire) {
                return Err(E::Cancelled);
            }
            if !g.wallet.authorized() {
                return Err(E::Locked);
            }
            let choices = state
                .peers
                .lock()
                .map_err(|_| E::Io)?
                .iter()
                .filter(|(_, p)| p.available() && p.offer[..32] == head.fingerprint)
                .map(|(&who, p)| (who, p.addr, p.offer))
                .collect::<Vec<_>>();
            for (i, (a, addr_a, offer_a)) in choices.iter().enumerate() {
                for (b, addr_b, offer_b) in &choices[i + 1..] {
                    if addr_a == addr_b
                        || offer_a == offer_b
                        || (g.net == Network::Main && addr_a.ip() == addr_b.ip())
                    {
                        continue;
                    }
                    let roles = [g.me, *a, *b];
                    let header = binding(g, roles, &[&offer_a[32..], &offer_b[32..]].concat());
                    return Session::with_binding(
                        member(&state, roles, 0)?,
                        head,
                        [*addr_a, *addr_b],
                        stop,
                        &header,
                    );
                }
            }
            if Instant::now() >= deadline {
                return Err(E::NoProviders);
            }
            thread::sleep(Duration::from_millis(100))
        }
    }
}
