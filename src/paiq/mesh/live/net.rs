//! Bounded authenticated links. Advertisements are signed by their origin.
//! The path, added hop-by-hop, is only a hint; it never conveys authority.
use super::*;
use channel::Channel;
use std::{
    io::ErrorKind,
    net::{IpAddr, Ipv6Addr, TcpStream},
};
use subtle::ConstantTimeEq;
const OPEN_MAGIC: &[u8; 8] = b"PAIQP415";
const MAGIC: &[u8; 8] = b"PAIQL303";
const AD: usize = 32 + 8 + 16 + 2 + 64;
const MAX_AD: usize = AD + public::AUTH_SIZE + 32 * PATH_LIMIT;
fn available(n: &Node) -> bool {
    n.public.as_ref().is_some_and(public::Open::available) || n.room.wallet.authorized()
}
const PERIOD: Duration = Duration::from_secs(7);
const AUTH: u8 = 30;
const META: u8 = 31;
const ITEM: u8 = 32;
const NEWS: u8 = 33;
const DATA: u8 = 34;
const TIMEOUT: Duration = Duration::from_secs(25);

fn authenticate(
    n: &Node,
    mut s: TcpStream,
    dial: bool,
) -> Result<(Channel, Hash, Hash, SocketAddr)> {
    channel::configure(&s)?;
    let g = &n.room;
    let guard = compute::Guard {
        stop: &n.stop,
        shutdown: None,
        wallet: &g.wallet,
        deadline: Instant::now() + TIMEOUT,
    };
    let check = || {
        if n.public.is_none() {
            return guard.check();
        }
        if n.stopped() || Instant::now() >= guard.deadline {
            return Err(compute::Error::Cancelled);
        }
        Ok(())
    };
    check()?;
    let addr = s.peer_addr()?;
    let public = n.public.is_some();
    let magic = if public { OPEN_MAGIC } else { MAGIC };
    let mut local = magic.to_vec();
    local.extend(g.own);
    local.extend(n.bind.port().to_le_bytes());
    let (other, secret, id) = if dial {
        // Server speaks first. An unrelated service receives no L2 bytes.
        let short = public && addr == search::ALTERNATE;
        let until = Instant::now() + Duration::from_secs(4);
        let mut server = channel::guarded_read(&mut s, 8, || {
            if short && Instant::now() >= until {
                return Err(compute::Error::Io);
            }
            check()
        })?;
        if server.as_slice() != magic {
            return Err(Error::Invalid);
        }
        server.extend(channel::guarded_read(&mut s, 34 + channel::OFFER, check)?);
        let (ct, secret) = channel::accept_offer(&server[42..])?;
        local.extend(ct);
        let id = hash(&[b"SORA/PAIQ/live/link/v1\0", &g.id, &server, &local]);
        channel::send(&mut s, &local)?;
        (server, secret, id)
    } else {
        let (dk, offer) = channel::offer()?;
        local.extend(offer);
        channel::send(&mut s, &local)?;
        let client = channel::guarded_read(&mut s, 42 + channel::CT, check)?;
        if &client[..8] != magic {
            return Err(Error::Invalid);
        }
        let secret = channel::open_offer(dk, &client[42..])?;
        let id = hash(&[b"SORA/PAIQ/live/link/v1\0", &g.id, &local, &client]);
        (client, secret, id)
    };
    let who = array(&other[8..40])?;
    let port = u16::from_le_bytes(array(&other[40..42])?);
    if who == ZERO || who == g.own || port == 0 || (dial && port != addr.port()) {
        return Err(Error::Invalid);
    }
    let mut link = Channel::new(s, secret, &id, 3, dial);
    if let Some(s) = &n.public {
        // A fresh, session-bound client stamp and valid signature precede
        // the server's costly three-part signature. No bearer secret.
        let valid = |nonce: &[u8]| {
            let h = hash(&[b"SORA/PAIQ/public/admit/v1\0", &id, nonce]);
            h[0] == 0 && h[1] < 16
        };
        if dial {
            let stamp = (0u64..)
                .find(|i| valid(&i.to_le_bytes()))
                .ok_or(Error::Limit)?;
            link.write(AUTH, &stamp.to_le_bytes())?;
            check()?;
            link.write(AUTH, &s.transport(g, &id)?)?;
            public::check_transport(
                g,
                who,
                &id,
                &link.recv_checked(AUTH, public::AUTH_SIZE, check)?,
            )?;
        } else {
            if !valid(&link.recv_checked(AUTH, 8, check)?) {
                return Err(Error::Invalid);
            }
            public::check_transport(
                g,
                who,
                &id,
                &link.recv_checked(AUTH, public::AUTH_SIZE, check)?,
            )?;
            check()?;
            link.write(AUTH, &s.transport(g, &id)?)?;
        }
        return Ok((link, who, id, SocketAddr::new(addr.ip(), port)));
    }
    let mac = |who: &Hash| tx::extract(&*g.token, &[b"SORA/PAIQ/live/access/v1\0", &id, who]);
    link.write(AUTH, &mac(&g.own)[..])?;
    if !bool::from(mac(&who)[..].ct_eq(&link.recv(AUTH, 64, &guard)?[..])) {
        return Err(Error::Invalid);
    }
    guard.check()?;
    link.write(AUTH, &g.sign(&id)?)?;
    g.verify(who, &id, &link.recv(AUTH, tx::PROOF, &guard)?)?;
    Ok((link, who, id, SocketAddr::new(addr.ip(), port)))
}

fn advertise(n: &Node, offer: [u8; 64], stamp: u64) -> Result<()> {
    let g = &n.room;
    let mut p = g.own.to_vec();
    p.extend(stamp.to_le_bytes());
    p.extend(
        match n.advertised.ip() {
            IpAddr::V4(ip) => ip.to_ipv6_mapped(),
            IpAddr::V6(ip) => ip,
        }
        .octets(),
    );
    p.extend(n.bind.port().to_le_bytes());
    p.extend(offer);
    let digest = hash(&[b"SORA/PAIQ/live/presence/v1\0", &g.id, &p]);
    let sig = if let Some(s) = &n.public {
        s.transport(g, &digest)?
    } else {
        g.sign(&digest)?
    };
    p.extend(sig);
    lock(&n.beacons)?.insert(
        g.own,
        Beacon {
            stamp,
            addr: n.advertised,
            offer,
            bytes: Arc::new(p),
            path: vec![],
        },
    );
    Ok(())
}
fn address(p: &[u8]) -> Result<SocketAddr> {
    let ip = Ipv6Addr::from(array::<16>(&p[40..56])?);
    let ip = ip.to_ipv4_mapped().map_or(IpAddr::V6(ip), IpAddr::V4);
    let port = u16::from_le_bytes(array(&p[56..58])?);
    if port == 0 || ip.is_multicast() || ip.is_unspecified() {
        return Err(Error::Invalid);
    }
    Ok(SocketAddr::new(ip, port))
}
fn verify(g: &Room, p: &[u8]) -> Result<()> {
    if g.founder == ZERO {
        if p.len() != AD + public::AUTH_SIZE {
            return Err(Error::Invalid);
        }
        let d = hash(&[b"SORA/PAIQ/live/presence/v1\0", &g.id, &p[..AD]]);
        return public::check_transport(g, array(&p[..32])?, &d, &p[AD..]);
    }
    if p.len() != AD + tx::PROOF {
        return Err(Error::Invalid);
    }
    g.verify(
        array(&p[..32])?,
        &hash(&[b"SORA/PAIQ/live/presence/v1\0", &g.id, &p[..AD]]),
        &p[AD..],
    )
}
fn receive_ad(n: &Node, from: Hash, data: &[u8]) -> Result<()> {
    let size = AD
        + if n.public.is_some() {
            public::AUTH_SIZE
        } else {
            tx::PROOF
        };
    if !(size + 32..=size + 32 * PATH_LIMIT).contains(&data.len()) {
        return Err(Error::Invalid);
    }
    let (p, hops) = data.split_at(size);
    let id = array(&p[..32])?;
    let stamp = u64::from_le_bytes(array(&p[32..40])?);
    if id == n.room.own || stamp > clock() + 3000 || stamp.abs_diff(clock()) >= FRESH {
        return Ok(());
    }
    let path = hops.chunks(32).map(array).collect::<Result<Vec<Hash>>>()?;
    if id == ZERO
        || path.first() != Some(&from)
        || path.last() != Some(&id)
        || path.contains(&n.room.own)
        || path.iter().collect::<BTreeSet<_>>().len() != path.len()
    {
        return Err(Error::Invalid);
    }
    let addr = address(p)?;
    {
        let mut rows = lock(&n.beacons)?;
        if let Some(old) = rows.get_mut(&id) {
            if old.stamp > stamp {
                return Ok(());
            }
            if old.stamp == stamp {
                if path.len() < old.path.len() && p == old.bytes.as_slice() {
                    old.path = path
                }
                return Ok(());
            }
        }
    }
    verify(&n.room, p)?;
    let mut rows = lock(&n.beacons)?;
    // Public discovery is a bounded, rotating cache, never membership.
    if n.public.is_some() && rows.len() >= 1024 && !rows.contains_key(&id) {
        if let Some(key) = rows
            .iter()
            .filter(|(_, v)| v.path.len() > 1)
            .min_by_key(|(_, v)| v.stamp)
            .map(|(&k, _)| k)
        {
            rows.remove(&key);
        }
    } else if n.public.is_none() && rows.len() >= MAX_LINKS * 2 && !rows.contains_key(&id) {
        return Err(Error::Limit);
    }
    if rows.get(&id).is_none_or(|old| old.stamp < stamp) {
        rows.insert(
            id,
            Beacon {
                stamp,
                addr,
                bytes: Arc::new(p.to_vec()),
                path,
                offer: array(&p[58..AD])?,
            },
        );
    }
    Ok(())
}
struct Cursor {
    sync: public::Exchange,
    index: usize,
    seen: BTreeMap<Hash, (u64, usize)>,
    data: mpsc::Receiver<Vec<u8>>,
}
impl Cursor {
    fn send(&mut self, n: &Node, who: Hash, link: &mut Channel) -> Result<bool> {
        let mut extra = vec![];
        let (h, item) = if let Some(s) = &n.public {
            (0, self.sync.send(s, &mut extra)?)
        } else {
            let b = n.private()?;
            (b.height, b.packet(self.index)?)
        };
        let mut ad = vec![];
        {
            let rows = lock(&n.beacons)?;
            self.seen.retain(|id, _| rows.contains_key(id));
            for (&id, b) in rows.iter() {
                if !b.fresh() || b.path.contains(&who) || b.path.len() >= PATH_LIMIT {
                    continue;
                }
                let tag = (b.stamp, b.path.len());
                if self.seen.get(&id) == Some(&tag) {
                    continue;
                }
                self.seen.insert(id, tag);
                ad.extend_from_slice(&b.bytes);
                ad.extend(n.room.own);
                for hop in &b.path {
                    ad.extend(hop)
                }
                break;
            }
        }
        let data = self.data.try_recv().unwrap_or_default();
        let mut meta = h.to_le_bytes().to_vec();
        let payloads = [
            (ITEM, item.as_deref().unwrap_or(&[])),
            (NEWS, &ad),
            (DATA, &data),
        ];
        for (_, p) in payloads {
            meta.extend((p.len() as u32).to_le_bytes())
        }
        meta.extend(extra);
        link.write(META, &meta)?;
        for (tag, p) in payloads {
            if !p.is_empty() {
                link.write(tag, p)?
            }
        }
        if item.is_some() && n.public.is_none() {
            self.index += 1
        }
        Ok(item.is_some() || !ad.is_empty() || !data.is_empty())
    }
}
fn receive(
    n: &Arc<Node>,
    who: Hash,
    link: &mut Channel,
    id: Hash,
    cursor: &mut Cursor,
) -> Result<bool> {
    let deadline = Instant::now() + TIMEOUT;
    let check = || {
        if n.stopped() || Instant::now() >= deadline {
            Err(compute::Error::Cancelled)
        } else {
            Ok(())
        }
    };
    let open = n.public.is_some();
    let meta = link.recv_checked(META, if open { 20 + public::EXTRA } else { 20 }, check)?;
    if open {
        cursor.sync.update(&meta[20..]);
    }
    let h = u64::from_le_bytes(array(&meta[..8])?);
    {
        let mut links = lock(&n.links)?;
        let l = links
            .get_mut(&who)
            .filter(|v| v.id == id)
            .ok_or(Error::Offline)?;
        l.height = h;
    }
    let mut busy = false;
    for (i, (tag, max)) in [
        (
            ITEM,
            if open {
                public::MAX_ITEM
            } else {
                chain::MAX_PACKET
            },
        ),
        (NEWS, MAX_AD),
        (DATA, route::MAX_FRAME),
    ]
    .into_iter()
    .enumerate()
    {
        let at = 8 + i * 4;
        let len = u32::from_le_bytes(array(&meta[at..at + 4])?) as usize;
        if len == 0 {
            continue;
        }
        if len > max {
            return Err(Error::Limit);
        }
        let bytes = link.recv_checked(tag, len, check)?;
        match tag {
            ITEM => {
                if let Some(s) = &n.public {
                    cursor.sync.receive(s, &n.room, &bytes)?
                } else {
                    n.private()?.ingest(&n.room, &bytes)?
                }
            }
            NEWS => receive_ad(n, who, &bytes)?,
            DATA => {
                if let Err(e) = route::deliver(n, who, &bytes)
                    && !open
                    && !matches!(e, Error::Offline | Error::Missing)
                {
                    return Err(e);
                }
            }
            _ => unreachable!(),
        }
        busy = true;
    }
    Ok(busy)
}
const REDIRECT: u8 = 35;
type Cache = BTreeMap<Hash, (SocketAddr, Arc<Vec<u8>>)>;
#[derive(Default)]
pub(super) struct Referrals {
    rows: Cache,
    cooldown: BTreeMap<SocketAddr, Instant>,
}
// A full seed can still introduce a newcomer to other nodes. Only signers
// directly seen at their advertised endpoint are eligible. Clients verify
// the certificate and pin that address again on their next handshake.
fn redirect(n: &Node, channel: &mut Channel, addr: SocketAddr, dial: bool) -> Result<bool> {
    if n.public.is_none() {
        return Ok(false);
    }
    if !dial {
        let links = lock(&n.links)?;
        if links.len() < MAX_LINKS - 4 {
            drop(links);
            channel.write(REDIRECT, &[0])?;
            return Ok(false);
        }
        let mut peers = lock(&n.beacons)?
            .iter()
            .filter(|&(key, b)| {
                links.get(key).is_some_and(|v| v.addr == b.addr)
                    && b.fresh()
                    && b.addr != addr
                    && candidate(n, b.addr)
            })
            .map(|(_, b)| b.bytes.clone())
            .collect::<Vec<_>>();
        drop(links);
        if peers.is_empty() {
            return Err(Error::Offline);
        }
        let offset = u32::from_le_bytes(*channel::random::<4>()?) as usize % peers.len();
        peers.rotate_left(offset);
        peers.truncate(3);
        channel.write(REDIRECT, &[peers.len() as u8])?;
        for p in peers {
            channel.write(REDIRECT, &p)?
        }
        return Ok(true);
    }
    let deadline = Instant::now() + Duration::from_secs(6);
    let check = || {
        if n.stopped() || Instant::now() >= deadline {
            Err(compute::Error::Cancelled)
        } else {
            Ok(())
        }
    };
    let count = channel.recv_checked(REDIRECT, 1, check)?[0];
    if count == 0 {
        return Ok(false);
    }
    if count > 3 {
        return Err(Error::Limit);
    }
    let mut rows = vec![];
    for _ in 0..count {
        let p = channel.recv_checked(REDIRECT, AD + public::AUTH_SIZE, check)?;
        verify(&n.room, &p)?;
        let who = array(&p[..32])?;
        let target = address(&p)?;
        let stamp = u64::from_le_bytes(array(&p[32..40])?);
        if who != n.room.own
            && target != addr
            && candidate(n, target)
            && stamp.abs_diff(clock()) < FRESH
        {
            rows.push((who, (target, Arc::new(p.to_vec()))))
        }
    }
    let mut hints = lock(&n.referrals)?;
    for (who, row) in rows {
        if hints.rows.len() < MAX_LINKS {
            hints.rows.insert(who, row);
        }
    }
    if hints.cooldown.len() < 256 {
        hints.cooldown.insert(addr, Instant::now());
    }
    Ok(true)
}
fn connected(n: &Arc<Node>, s: TcpStream, dial: bool, expected: Option<Hash>) -> Result<()> {
    s.set_nonblocking(false)?;
    let (mut link, who, id, addr) = authenticate(n, s, dial)?;
    if expected.is_some_and(|v| v != who) {
        return Err(Error::Invalid);
    }
    if redirect(n, &mut link, addr, dial)? {
        return Ok(());
    }
    let preferred = dial == (n.room.own < who);
    let (sender, data) = mpsc::sync_channel(40);
    {
        let mut links = lock(&n.links)?;
        if n.public.is_some()
            && !addr.ip().is_loopback()
            && links.values().filter(|v| v.addr.ip() == addr.ip()).count() >= 2
        {
            return Err(Error::Limit);
        }
        if links.len() >= MAX_LINKS {
            return Err(Error::Limit);
        }
        if links.get(&who).is_some_and(|l| l.preferred || !preferred) {
            return Ok(());
        }
        links.insert(
            who,
            Link {
                id,
                preferred,
                addr,
                height: u64::MAX,
                sender,
            },
        );
    }
    if let Ok(mut f) = n.fault.lock()
        && (matches!(*f, Some(Error::Io))
            || (n.public.is_some() && !matches!(*f, Some(Error::Storage | Error::Conflict))))
    {
        *f = None
    }
    let mut cursor = Cursor {
        sync: public::Exchange::default(),
        index: 0,
        seen: BTreeMap::new(),
        data,
    };
    let result = (|| {
        while !n.stopped() {
            // Bound CPU/bandwidth per public connection even for a busy peer.
            if n.public.is_some() {
                thread::sleep(Duration::from_millis(4));
            }
            if dial {
                let sent = cursor.send(n, who, &mut link)?;
                let got = receive(n, who, &mut link, id, &mut cursor)?;
                if !got && !sent {
                    thread::sleep(Duration::from_millis(65))
                }
            } else {
                receive(n, who, &mut link, id, &mut cursor)?;
                cursor.send(n, who, &mut link)?;
            }
        }
        Ok(())
    })();
    let mut links = lock(&n.links)?;
    if links.get(&who).is_some_and(|v| v.id == id) {
        links.remove(&who);
        lock(&n.beacons)?.retain(|_, b| b.path.first() != Some(&who));
    }
    result
}
fn spawn(f: impl FnOnce() + Send + 'static) -> Result<thread::JoinHandle<()>> {
    Ok(thread::Builder::new()
        .name("paiq-live-link".into())
        .stack_size(8 << 20)
        .spawn(f)?)
}
pub(super) fn allowed(local: SocketAddr, addr: SocketAddr) -> bool {
    if addr == local || addr.port() == 0 || addr.ip().is_multicast() || addr.ip().is_unspecified() {
        return false;
    }
    match (local.ip(), addr.ip()) {
        (IpAddr::V4(a), IpAddr::V4(b)) => {
            a.octets()[..3] == b.octets()[..3] && !b.is_broadcast() && b.octets()[3] != 255
        }
        (IpAddr::V6(a), IpAddr::V6(b)) => {
            a.octets()[..8] == b.octets()[..8] && a.is_loopback() == b.is_loopback()
        }
        _ => false,
    }
}
// Outside the LAN, public discovery only follows global addresses on the L2 port.
fn update(
    n: &Node,
    cache: &mut BTreeMap<Hash, (SocketAddr, Arc<Vec<u8>>)>,
    save: bool,
) -> Result<()> {
    if let Some(s) = &n.public {
        let links = lock(&n.links)?;
        let ads = lock(&n.beacons)?;
        for (&id, b) in ads.iter() {
            if id == n.room.own
                || !b.fresh()
                || !b.path.first().is_some_and(|v| links.contains_key(v))
                || !candidate(n, b.addr)
            {
                continue;
            }
            if cache.len() < 96 || cache.contains_key(&id) {
                cache.insert(id, (b.addr, b.bytes.clone()));
            }
        }
        drop(ads);
        drop(links);
        if save {
            let rows = cache
                .iter()
                .map(|(id, (_, b))| (*id, b.clone()))
                .collect::<Vec<_>>();
            s.routes(Some(&rows))?;
        }
        return Ok(());
    }
    let mut book = n.private()?;
    let links = lock(&n.links)?;
    let ads = lock(&n.beacons)?;
    let mut online = BTreeSet::new();
    for (&id, b) in ads.iter() {
        if !b.fresh() || id == n.room.own || !b.path.first().is_some_and(|h| links.contains_key(h))
        {
            continue;
        }
        online.insert(id);
        if book.member(&id) && allowed(n.bind, b.addr) {
            cache.insert(id, (b.addr, b.bytes.clone()));
        }
    }
    drop(ads);
    let ahead = links
        .values()
        .any(|p| p.height > book.height && p.height != u64::MAX);
    drop(links);
    cache.retain(|id, _| book.member(id));
    if save {
        let rows = cache
            .iter()
            .map(|(id, (_, b))| (*id, b.clone()))
            .collect::<Vec<_>>();
        book.cache(&rows)?;
    }
    // The remote height is a hint for a newly joining node. It cannot
    // suspend existing validators by claiming an arbitrarily high tip.
    if n.room.wallet.authorized() && (!ahead || book.member(&n.room.own)) && !n.stopped() {
        book.step(&n.room, &online, n.leaving.load(Ordering::Acquire))?;
    }
    Ok(())
}
fn tick(n: &Node) -> Result<()> {
    let now = clock();
    let offer = if n.enrolled(&[n.room.own])? && !n.leaving.load(Ordering::Acquire) {
        lock(&n.jobs)?.offer()
    } else {
        [0; 64]
    };
    let announce = {
        let mut beacons = lock(&n.beacons)?;
        beacons.retain(|_, b| b.fresh());
        beacons.get(&n.room.own).is_none_or(|b| {
            b.offer != offer || now.saturating_sub(b.stamp) >= PERIOD.as_millis() as u64
        })
    };
    if announce && available(n) {
        advertise(n, offer, now)?
    }
    Ok(())
}
fn candidate(n: &Node, addr: SocketAddr) -> bool {
    if n.public.is_none() {
        return allowed(n.bind, addr);
    }
    // Do not dial arbitrary TCP services in response to a peer hint.
    search::internet(n, addr)
        || (allowed(n.bind, addr)
            && (addr.port() == public_port(n.room.net)
                || (n.room.net == Network::Test && n.bind.ip().is_loopback())))
}
pub(super) fn run(n: Arc<Node>, listener: TcpListener, seeds: Vec<SocketAddr>) {
    let mut inbound = Vec::<thread::JoinHandle<()>>::new();
    let mut outgoing = BTreeMap::<SocketAddr, thread::JoinHandle<()>>::new();
    let mut cache = BTreeMap::new();
    let mut discovery = n
        .public
        .as_ref()
        .map(|_| search::Search::new(&n, !seeds.is_empty()));
    let worker = if n.public.is_some() {
        let state = n.clone();
        match spawn(move || public::miner(state)) {
            Ok(t) => Some(t),
            Err(e) => {
                n.fail(e);
                return;
            }
        }
    } else {
        None
    };
    let saved = if let Some(s) = &n.public {
        s.routes(None)
    } else {
        n.private().and_then(|b| b.cached())
    };
    if let Ok(rows) = saved {
        for row in rows {
            if verify(&n.room, &row).is_ok()
                && let Ok(addr) = address(&row)
                && candidate(&n, addr)
                && let Ok(id) = array(&row[..32])
                && n.enrolled(&[id]).unwrap_or(false)
                && id != n.room.own
            {
                cache.insert(id, (addr, Arc::new(row)));
            }
        }
    }
    let mut dial = Instant::now();
    let mut next = dial;
    let mut save = dial + Duration::from_secs(5);
    while !n.stopped() {
        inbound.retain(|t| !t.is_finished());
        outgoing.retain(|_, t| !t.is_finished());
        if let Some(search) = &mut discovery {
            search.tick(&n);
        }
        match listener.accept() {
            Ok((s, _))
                if inbound.len()
                    < if n.public.is_some() {
                        MAX_LINKS + 4
                    } else {
                        MAX_LINKS * 2
                    } =>
            {
                let state = n.clone();
                if let Ok(t) = spawn(move || {
                    if let Err(e) = connected(&state, s, false, None)
                        && !state.stopped()
                        && (state.public.is_none()
                            || state.links.lock().is_ok_and(|v| v.is_empty())
                            || matches!(e, Error::Storage))
                    {
                        state.fail(e)
                    }
                }) {
                    inbound.push(t)
                }
            }
            Err(e) if e.kind() != ErrorKind::WouldBlock => n.fail(Error::Io),
            _ => {}
        }
        let now = Instant::now();
        if now >= dial && available(&n) {
            let links = n.links.lock().unwrap();
            let ads = n.beacons.lock().unwrap();
            let mut hints = match n.referrals.lock() {
                Ok(v) => v,
                Err(_) => break,
            };
            hints
                .cooldown
                .retain(|_, t| t.elapsed() < Duration::from_secs(60));
            for (who, row) in std::mem::take(&mut hints.rows) {
                if cache.len() >= 96
                    && let Some(key) = cache.keys().copied().find(|k| !links.contains_key(k))
                {
                    cache.remove(&key);
                }
                cache.insert(who, row);
            }
            let automatic = discovery
                .as_mut()
                .map(|s| s.peers(&n, !links.is_empty()))
                .unwrap_or_default();
            let candidates = seeds
                .iter()
                .copied()
                .chain(automatic)
                .map(|a| (a, None))
                .chain(
                    cache
                        .iter()
                        .filter(|(id, _)| {
                            !links.contains_key(*id) && !ads.get(*id).is_some_and(|b| b.fresh())
                        })
                        .map(|(id, (a, _))| (*a, Some(*id))),
                );
            for (addr, pin) in candidates {
                if addr == n.advertised
                    || hints.cooldown.contains_key(&addr)
                    || outgoing.len() >= MAX_LINKS
                    || (n.public.is_some() && links.len() >= MAX_LINKS)
                    || outgoing.contains_key(&addr)
                    || links.values().any(|v| v.addr == addr)
                {
                    continue;
                }
                let state = n.clone();
                if let Ok(t) = spawn(move || {
                    let result = TcpStream::connect_timeout(&addr, Duration::from_secs(2))
                        .map_err(Error::from)
                        .and_then(|s| connected(&state, s, true, pin));
                    if let Err(e) = result
                        && !state.stopped()
                        && state.links.lock().is_ok_and(|p| p.is_empty())
                    {
                        state.fail(e)
                    }
                }) {
                    outgoing.insert(addr, t);
                }
            }
            dial = now + Duration::from_secs(3)
        }
        if now >= next {
            if let Err(e) = tick(&n).and_then(|_| update(&n, &mut cache, now >= save)) {
                n.fail(e)
            }
            if now >= save {
                save = now + Duration::from_secs(15)
            }
            next = Instant::now() + Duration::from_millis(115)
        }
        thread::sleep(Duration::from_millis(20))
    }
    drop(listener);
    if let Some(t) = worker {
        let _ = t.join();
    }
    let _ = update(&n, &mut cache, true);
    for t in inbound.into_iter().chain(outgoing.into_values()) {
        let _ = t.join();
    }
}
