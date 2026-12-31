//! Each authenticated TCP link independently streams both append logs.
//! Votes precede dependent proposals in every valid local log. Reconnects
//! replay the log with digest deduplication, including missed certificates.
use super::*;
use channel::Channel;
use std::{io::ErrorKind, net::TcpStream};
const HELLO: &[u8; 8] = b"PAIQL201";
const AUTH: u8 = 10;
const HEADER: u8 = 11;
const DATA: u8 = 12;
const HELLO_WINDOW: Duration = Duration::from_secs(25);

fn handshake(
    s: &State,
    mut socket: TcpStream,
    client: bool,
) -> Result<(Channel, u8, SocketAddr, Hash)> {
    let g = &s.group;
    let guard = compute::Guard {
        deadline: Instant::now() + HELLO_WINDOW,
        stop: &s.stop,
        shutdown: None,
        wallet: &g.wallet,
    };
    guard.check()?;
    let addr = socket.peer_addr()?;
    let mut me = vec![g.me];
    me.extend(s.bind.port().to_le_bytes());
    let (peer, shared, id) = if client {
        channel::send(&mut socket, HELLO)?;
        let server = channel::read(&mut socket, 3 + channel::OFFER, &guard)?;
        let (ct, shared) = channel::accept_offer(&server[3..])?;
        me.extend(ct);
        channel::send(&mut socket, &me)?;
        let id = tx::hash(&[b"SORA/PAIQ/link/v1\0", &g.id, &server, &me]);
        (server, shared, id)
    } else {
        let (dk, offer) = channel::offer()?;
        me.extend(offer);
        channel::send(&mut socket, &me)?;
        let remote = channel::read(&mut socket, 3 + channel::CT, &guard)?;
        let shared = channel::open_offer(dk, &remote[3..])?;
        let id = tx::hash(&[b"SORA/PAIQ/link/v1\0", &g.id, &me, &remote]);
        (remote, shared, id)
    };
    let who = peer[0];
    let port = u16::from_le_bytes([peer[1], peer[2]]);
    let expected = g.members.get(who as usize).ok_or(Error::Invalid)?;
    // Outbound peers can only advertise the listening endpoint we dialled.
    if who == g.me || port == 0 || (client && port != addr.port()) {
        return Err(Error::Invalid);
    }
    let mut link = Channel::new(socket, shared, &id, 0, client);
    if client {
        link.write(AUTH, &g.sign(&id)?)?;
    }
    if !expected.verify(g.net, &id, &link.recv(AUTH, tx::PROOF, &guard)?) {
        return Err(Error::Invalid);
    }
    guard.check()?;
    if !client {
        link.write(AUTH, &g.sign(&id)?)?
    }
    Ok((link, who, SocketAddr::new(addr.ip(), port), id))
}

fn send(s: &State, link: &mut Channel, pos: &mut usize) -> Result<bool> {
    let item = lock(&s.ledger)?.packet(*pos)?;
    let size = item.as_ref().map_or(0, Vec::len);
    let mut meta = [0; 68];
    meta[..4].copy_from_slice(&(size as u32).to_le_bytes());
    if let Some(ad) = lock(&s.provider)?.as_ref() {
        meta[4..].copy_from_slice(&ad.offer);
    }
    link.write(HEADER, &meta)?;
    if let Some(bytes) = item {
        link.write(DATA, &bytes)?;
        *pos += 1;
    }
    Ok(size != 0)
}
fn receive(s: &State, link: &mut Channel, who: u8, id: Hash) -> Result<bool> {
    let deadline = Instant::now() + Duration::from_secs(30);
    let check = || {
        if s.stopped() || Instant::now() >= deadline {
            Err(compute::Error::Cancelled)
        } else {
            Ok(())
        }
    };
    let meta = link.recv_checked(HEADER, 68, check)?;
    let size = u32::from_le_bytes(meta[..4].try_into().unwrap()) as usize;
    if size > ledger::MAX_PACKET {
        return Err(Error::Limit);
    }
    {
        let mut peers = lock(&s.peers)?;
        let peer = peers
            .get_mut(&who)
            .filter(|p| p.link == id)
            .ok_or(Error::Offline)?;
        peer.last = Instant::now();
        peer.offer.copy_from_slice(&meta[4..]);
    }
    if size > 0 {
        let packet = link.recv_checked(DATA, size, check)?;
        lock(&s.ledger)?.ingest(&s.group, &packet)?;
    }
    Ok(size != 0)
}
fn relay(s: &State, socket: TcpStream, client: bool) -> Result<()> {
    let (mut link, who, addr, id) = handshake(s, socket, client)?;
    // Both sides deterministically prefer the same connection on simultaneous dial.
    let preferred = client == (s.group.me < who);
    {
        let mut peers = lock(&s.peers)?;
        if let Some(peer) = peers.get(&who)
            && (peer.preferred || !preferred)
        {
            return Ok(());
        }
        peers.insert(
            who,
            Peer {
                link: id,
                addr,
                preferred,
                last: Instant::now(),
                offer: [0; 64],
            },
        );
    }
    {
        let mut fault = lock(&s.fault)?;
        if matches!(*fault, Some(Error::Io | Error::Offline | Error::Locked)) {
            *fault = None;
        }
    }
    let mut cursor = 0;
    let result = (|| {
        while !s.stopped() {
            let (sent, received) = if client {
                (
                    send(s, &mut link, &mut cursor)?,
                    receive(s, &mut link, who, id)?,
                )
            } else {
                let got = receive(s, &mut link, who, id)?;
                (send(s, &mut link, &mut cursor)?, got)
            };
            if client && !sent && !received {
                thread::sleep(Duration::from_millis(250))
            }
        }
        Ok(())
    })();
    let mut peers = lock(&s.peers)?;
    if peers.get(&who).is_some_and(|p| p.link == id) {
        peers.remove(&who);
    }
    result
}
fn incoming(s: &State, mut socket: TcpStream) -> Result<()> {
    socket.set_nonblocking(false)?;
    channel::configure(&socket)?;
    let guard = compute::Guard {
        deadline: Instant::now() + Duration::from_secs(5),
        stop: &s.stop,
        shutdown: None,
        wallet: &s.group.wallet,
    };
    let prefix = channel::read(&mut socket, 8, &guard)?;
    if prefix == HELLO {
        relay(s, socket, false)
    } else if prefix == discovery::JOB {
        discovery::incoming(s, socket, &guard)
    } else {
        Err(Error::Invalid)
    }
}
fn spawn(f: impl FnOnce() + Send + 'static) -> Result<thread::JoinHandle<()>> {
    Ok(thread::Builder::new()
        .stack_size(8 << 20)
        .name("paiq-peer".into())
        .spawn(f)?)
}
fn dial(s: &State, addr: SocketAddr) {
    while !s.stopped() {
        let connected = lock(&s.peers).is_ok_and(|p| p.values().any(|v| v.addr == addr));
        if !connected && s.group.wallet.authorized() {
            let outcome = (|| {
                let stream = TcpStream::connect_timeout(&addr, Duration::from_secs(3))?;
                channel::configure(&stream)?;
                relay(s, stream, true)
            })();
            if let Err(e) = outcome
                && e != Error::Offline
                && !s.stopped()
            {
                s.fail(e)
            }
        }
        for _ in 0..20 {
            if s.stopped() {
                return;
            }
            thread::sleep(Duration::from_millis(100));
        }
    }
}
pub(super) fn run(s: Arc<State>, listener: TcpListener, seeds: Vec<SocketAddr>) {
    let mut workers = vec![];
    for addr in seeds {
        let state = s.clone();
        if let Ok(t) = spawn(move || dial(&state, addr)) {
            workers.push(t)
        } else {
            s.fail(Error::Io)
        }
    }
    let mut inbound = Vec::<thread::JoinHandle<()>>::new();
    let mut tick = Instant::now();
    while !s.stopped() {
        inbound.retain(|h| !h.is_finished());
        match listener.accept() {
            Ok((socket, _)) if inbound.len() < MAX_MEMBERS * 2 => {
                let state = s.clone();
                if let Ok(h) = spawn(move || {
                    if let Err(e) = incoming(&state, socket)
                        && e != Error::Offline
                        && !state.stopped()
                    {
                        state.fail(e)
                    }
                }) {
                    inbound.push(h)
                }
            }
            Err(e) if e.kind() != ErrorKind::WouldBlock => s.fail(Error::Io),
            _ => {}
        }
        if Instant::now() >= tick {
            let vote = (|| -> Result<()> {
                if s.group.wallet.authorized() {
                    let mut book = lock(&s.ledger)?;
                    if let Some(id) = book.next_vote(s.group.me) {
                        book.endorse(&s.group, id)?;
                    }
                }
                Ok(())
            })();
            if let Err(e) = vote {
                s.fail(e)
            }
            tick = Instant::now() + Duration::from_millis(180)
        }
        thread::sleep(Duration::from_millis(25))
    }
    drop(listener);
    for worker in workers.into_iter().chain(inbound) {
        let _ = worker.join();
    }
}
