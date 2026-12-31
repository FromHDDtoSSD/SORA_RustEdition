//! A short source route carried inside existing authenticated links.
//! No relay opens a new connection or terminates the FP32 session.
//! Only the two endpoints hold the inner ML-KEM / XChaCha keys.
use super::*;
use compute::{Error as E, Participant, Projection, Session};
use std::{
    io::{self, Read},
    sync::Weak,
};
const OPEN: u8 = 1;
const BYTES: u8 = 2;
const FIN: u8 = 3;
const CHUNK: usize = 64 * 1024;
pub(super) const MAX_FRAME: usize = CHUNK + 34 + 32 * (PATH_LIMIT + 1);
const BIND: usize = 32 * 6;

#[derive(Default)]
pub(super) struct Jobs {
    ready: Option<([u8; 64], mpsc::SyncSender<Request>)>,
    sessions: BTreeMap<Hash, Inbox>,
}
impl Jobs {
    pub fn offer(&self) -> [u8; 64] {
        self.ready.as_ref().map_or([0; 64], |v| v.0)
    }
}
struct Request {
    roles: [Hash; 3],
    binding: Vec<u8>,
    stream: Pipe,
}
struct Inbox {
    expected: Vec<Hash>,
    sender: mpsc::SyncSender<Vec<u8>>,
}
struct Pipe {
    owner: Weak<Node>,
    path: Vec<Hash>,
    id: Hash,
    pending: io::Cursor<Vec<u8>>,
    receiver: mpsc::Receiver<Vec<u8>>,
}
fn broken() -> io::Error {
    io::ErrorKind::ConnectionAborted.into()
}
fn transmit(n: &Node, to: &Hash, frame: Vec<u8>) -> Result<()> {
    if n.stopped() {
        return Err(Error::Offline);
    }
    lock(&n.links)?
        .get(to)
        .ok_or(Error::Offline)?
        .sender
        .try_send(frame)
        .map_err(|_| Error::Offline)
}
impl Pipe {
    fn new(n: &Arc<Node>, id: Hash, path: Vec<Hash>) -> Result<Self> {
        let mut jobs = lock(&n.jobs)?;
        if jobs.sessions.len() >= 4 || jobs.sessions.contains_key(&id) {
            return Err(Error::Limit);
        }
        let (sender, receiver) = mpsc::sync_channel(40);
        jobs.sessions.insert(
            id,
            Inbox {
                expected: path.iter().copied().rev().collect(),
                sender,
            },
        );
        Ok(Self {
            owner: Arc::downgrade(n),
            path,
            id,
            pending: io::Cursor::new(vec![]),
            receiver,
        })
    }
    fn frame(&self, kind: u8, data: &[u8]) -> Result<()> {
        let n = self.owner.upgrade().ok_or(Error::Offline)?;
        if kind != FIN && n.leaving.load(Ordering::Acquire) {
            return Err(Error::Offline);
        }
        let mut packet = vec![kind, self.path.len() as u8];
        packet.extend(self.id);
        for h in &self.path {
            packet.extend(h)
        }
        packet.extend_from_slice(data);
        transmit(&n, &self.path[1], packet)
    }
}
impl Read for Pipe {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        if self
            .owner
            .upgrade()
            .is_none_or(|n| n.stopped() || n.leaving.load(Ordering::Acquire))
        {
            return Err(broken());
        }
        if self.pending.position() as usize == self.pending.get_ref().len() {
            let data = self
                .receiver
                .recv_timeout(Duration::from_millis(200))
                .map_err(|e| match e {
                    mpsc::RecvTimeoutError::Disconnected => broken(),
                    mpsc::RecvTimeoutError::Timeout => io::Error::from(io::ErrorKind::TimedOut),
                })?;
            if data.is_empty() {
                return Ok(0);
            }
            self.pending = io::Cursor::new(data);
        }
        self.pending.read(out)
    }
}
impl Write for Pipe {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let count = data.len().min(CHUNK);
        if count > 0 {
            self.frame(BYTES, &data[..count]).map_err(|_| broken())?
        }
        Ok(count)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
impl Drop for Pipe {
    fn drop(&mut self) {
        let _ = self.frame(FIN, &[]);
        if let Some(n) = self.owner.upgrade()
            && let Ok(mut jobs) = n.jobs.lock()
        {
            jobs.sessions.remove(&self.id);
        }
    }
}
fn session_id(binding: &[u8], path: &[Hash]) -> Hash {
    hash(&[b"SORA/PAIQ/live/tunnel/v1\0", binding, path.as_flattened()])
}
pub(super) fn deliver(n: &Arc<Node>, from: Hash, packet: &[u8]) -> Result<()> {
    if packet.len() < 34 {
        return Err(Error::Invalid);
    }
    let count = packet[1] as usize;
    if !(2..=PATH_LIMIT + 1).contains(&count) || packet.len() < 34 + count * 32 {
        return Err(Error::Invalid);
    }
    let id = array(&packet[2..34])?;
    let path = packet[34..34 + count * 32].as_chunks::<32>().0.to_vec();
    let data = &packet[34 + count * 32..];
    let me = n.room.own;
    let at = path.iter().position(|v| *v == me).ok_or(Error::Invalid)?;
    if at == 0 || path[at - 1] != from || path.iter().collect::<BTreeSet<_>>().len() != count {
        return Err(Error::Invalid);
    }
    let kind = packet[0];
    if !matches!((kind, data.len()), (BYTES, 1..=CHUNK) | (FIN, 0))
        && !(kind == OPEN && data.len() == BIND + tx::PROOF)
    {
        return Err(Error::Invalid);
    }
    if !n.enrolled(&path)? {
        return Err(Error::Offline);
    }
    if at + 1 < count {
        return transmit(n, &path[at + 1], packet.to_vec());
    }
    if kind != OPEN {
        let jobs = lock(&n.jobs)?;
        let inbox = jobs
            .sessions
            .get(&id)
            .filter(|v| v.expected == path)
            .ok_or(Error::Missing)?;
        return inbox
            .sender
            .try_send(data.to_vec())
            .map_err(|_| Error::Offline);
    }
    let binding = &data[..BIND];
    let roles = [
        array(&binding[32..64])?,
        array(&binding[64..96])?,
        array(&binding[96..128])?,
    ];
    if binding[..32] != n.room.id
        || roles[0] != path[0]
        || roles.iter().collect::<BTreeSet<_>>().len() != 3
        || !roles[1..].contains(&me)
        || id != session_id(binding, &path)
    {
        return Err(Error::Invalid);
    }
    if !n.enrolled(&roles)? {
        return Err(Error::Offline);
    }
    let offset = if roles[1] == me { 128 } else { 160 };
    let offer = lock(&n.jobs)?.offer();
    if offer == [0; 64]
        || binding[offset..offset + 32] != offer[32..]
        || n.leaving.load(Ordering::Acquire)
    {
        return Err(Error::Offline);
    }
    n.room.verify(roles[0], &id, &data[BIND..])?;
    let mut back = path;
    back.reverse();
    let stream = Pipe::new(n, id, back)?;
    let tx = {
        let mut jobs = lock(&n.jobs)?;
        if jobs.offer() != offer {
            return Err(Error::Offline);
        }
        jobs.ready.take().ok_or(Error::Offline)?.1
    };
    tx.try_send(Request {
        roles,
        binding: binding.to_vec(),
        stream,
    })
    .map_err(|_| Error::Offline)
}
fn participant(n: &Node, roles: [Hash; 3]) -> compute::Result<Participant> {
    let g = &n.room;
    let role = roles
        .iter()
        .position(|v| *v == g.own)
        .ok_or(E::Configuration)?;
    let mut others = roles
        .iter()
        .filter(|v| **v != g.own)
        .map(|&h| Address(h).encode(g.net));
    let mut p = Participant::new(
        g.wallet.clone(),
        g.account,
        g.net,
        role,
        &others.next().ok_or(E::Configuration)?,
        &others.next().ok_or(E::Configuration)?,
    )?;
    p.shutdown = Some(n.stop.clone());
    Ok(p)
}
struct Registration(Arc<Node>, [u8; 64]);
impl Drop for Registration {
    fn drop(&mut self) {
        if let Ok(mut jobs) = self.0.jobs.lock()
            && jobs.offer() == self.1
        {
            jobs.ready = None;
        }
    }
}
impl Node {
    fn check_job(&self, stop: &AtomicBool) -> compute::Result<()> {
        if self.stopped() || stop.load(Ordering::Acquire) || self.leaving.load(Ordering::Acquire) {
            return Err(E::Cancelled);
        }
        if !self.room.wallet.authorized() {
            return Err(E::Locked);
        }
        if !self.enrolled(&[self.room.own]).map_err(|_| E::Io)? {
            return Err(E::Offline);
        }
        Ok(())
    }
    pub(in crate::paiq::mesh) fn provide(
        self: Arc<Self>,
        head: Projection,
        stop: &AtomicBool,
        active: impl FnMut(Hash, u32),
    ) -> compute::Result<u32> {
        self.check_job(stop)?;
        let mut offer = [0; 64];
        offer[..32].copy_from_slice(&head.fingerprint);
        offer[32..].copy_from_slice(&*channel::random::<32>()?);
        let (sender, receiver) = mpsc::sync_channel(1);
        {
            let mut jobs = self.jobs.lock().map_err(|_| E::Io)?;
            if jobs.ready.is_some() {
                return Err(E::Configuration);
            }
            jobs.ready = Some((offer, sender));
        }
        let _registration = Registration(self.clone(), offer);
        let start = Instant::now();
        loop {
            self.check_job(stop)?;
            if start.elapsed() >= Duration::from_secs(compute::SECONDS) {
                return Err(E::Limit);
            }
            match receiver.recv_timeout(Duration::from_millis(100)) {
                Ok(req) => {
                    return participant(&self, req.roles)?.on_stream(
                        head,
                        Box::new(req.stream),
                        stop,
                        &req.binding,
                        active,
                    );
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(_) => return Err(E::Io),
            }
        }
    }
    pub(in crate::paiq::mesh) fn discover(
        self: Arc<Self>,
        head: Projection,
        stop: &AtomicBool,
        consent: impl FnOnce([String; 2]) -> bool,
    ) -> compute::Result<Session> {
        let start = Instant::now();
        loop {
            self.check_job(stop)?;
            let (members, links) = {
                let members = self
                    .log
                    .as_ref()
                    .map(|m| m.lock().map(|b| b.members.clone()).map_err(|_| E::Io))
                    .transpose()?;
                let links = self.links.lock().map_err(|_| E::Io)?;
                (members, links.keys().copied().collect::<BTreeSet<_>>())
            };
            let mut choices = self
                .beacons
                .lock()
                .map_err(|_| E::Io)?
                .iter()
                .filter(|(_, b)| {
                    b.fresh()
                        && b.offer[..32] == head.fingerprint
                        && b.path.first().is_some_and(|v| links.contains(v))
                        && members
                            .as_ref()
                            .is_none_or(|set| b.path.iter().all(|v| set.contains(v)))
                })
                .map(|(&id, b)| (id, b.addr, b.path.clone(), b.offer))
                .collect::<Vec<_>>();
            choices.sort_by_key(|v| v.2.len());
            for (i, a) in choices.iter().enumerate() {
                for b in &choices[i + 1..] {
                    if a.1 == b.1
                        || a.3[32..] == b.3[32..]
                        || (self.room.net == Network::Main && a.1.ip() == b.1.ip())
                    {
                        continue;
                    }
                    if self.public.is_some() {
                        let keys = [a.0, b.0].map(|key| Address(key).encode(self.room.net));
                        if !consent(keys) {
                            return Err(E::Consent);
                        }
                        self.check_job(stop)?;
                    }
                    let roles = [self.room.own, a.0, b.0];
                    let mut binding = self.room.id.to_vec();
                    binding.extend(roles.as_flattened());
                    binding.extend(&a.3[32..]);
                    binding.extend(&b.3[32..]);
                    return Session::over(participant(&self, roles)?, head, stop, &binding, |i| {
                        let mut path = vec![self.room.own];
                        path.extend_from_slice(&[a, b][i].2);
                        let id = session_id(&binding, &path);
                        let stream = Pipe::new(&self, id, path).map_err(|_| E::Io)?;
                        let mut data = binding.clone();
                        data.extend(self.room.sign(&id).map_err(|_| E::Locked)?);
                        stream.frame(OPEN, &data).map_err(|_| E::Io)?;
                        Ok(Box::new(stream))
                    });
                }
            }
            if start.elapsed() >= Duration::from_secs(12) {
                return Err(E::NoProviders);
            }
            thread::sleep(Duration::from_millis(100))
        }
    }
}
