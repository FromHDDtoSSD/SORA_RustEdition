//! Public bootstrap. LAN packets and DNS are untrusted hints only.
//! A hint cannot award work, sign an offer, or access the L1 protocol.
use super::*;
use std::net::{IpAddr, Ipv4Addr, ToSocketAddrs, UdpSocket};

pub(in crate::paiq::mesh) fn automatic_bind(net: Network) -> SocketAddr {
    // Ask the OS for its outbound interface. UDP connect sends no data.
    let ip = UdpSocket::bind("0.0.0.0:0")
        .and_then(|s| {
            s.connect("192.0.2.1:9")?;
            s.local_addr()
        })
        .map(|a| a.ip())
        .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));
    SocketAddr::new(ip, public_port(net))
}
pub(super) fn global(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => {
            let [a, b, c, _] = v.octets();
            !(a == 0
                || a >= 224
                || v.is_private()
                || v.is_loopback()
                || v.is_link_local()
                || v.is_documentation()
                || (a == 100 && (64..=127).contains(&b))
                || (a == 192 && ((b == 0 && c == 0) || (b == 88 && c == 99)))
                || (a == 198 && matches!(b, 18 | 19)))
        }
        IpAddr::V6(v) => {
            let [a, b, ..] = v.segments();
            (0x2000..=0x3fff).contains(&a)
                && a != 0x2002
                && !(a == 0x2001 && (b < 0x200 || b == 0xdb8))
                && !(a == 0x3fff && b < 0x1000)
        }
    }
}
pub(super) fn internet(n: &Node, addr: SocketAddr) -> bool {
    !n.bind.ip().is_loopback()
        && addr != n.bind
        && addr != n.advertised
        && addr.port() == public_port(n.room.net)
        && global(addr.ip())
}
fn seed_hosts(net: Network) -> &'static [&'static str] {
    match net {
        Network::Main => &[
            "l2seed.junkhdd.com",
            "dns1.junkhdd.com",
            "dns3.junkhdd.com",
            "dns5.junkhdd.com",
            "dns7.junkhdd.com",
        ],
        Network::Test => &["l2seed-test.junkhdd.com"],
    }
}
// Operator-specified alternate endpoint. Never use this port for DNS
// answers, referrals, or the default listener (L1 Testnet also uses it).
pub(super) const ALTERNATE: SocketAddr =
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(49, 212, 13, 134)), 31587);
fn alternate(
    net: Network,
    local: IpAddr,
    explicit: bool,
    connected: bool,
    next: &mut Instant,
    now: Instant,
) -> Option<SocketAddr> {
    if net != Network::Main
        || explicit
        || connected
        || local.is_loopback()
        || local == ALTERNATE.ip()
        || now < *next
    {
        return None;
    }
    *next = now + Duration::from_secs(300);
    Some(ALTERNATE)
}
pub(super) struct Search {
    udp: Option<UdpSocket>,
    token: [u8; 16],
    poll: Instant,
    dns: Instant,
    next_alternate: Instant,
    answers: Option<mpsc::Receiver<SocketAddr>>,
    hints: BTreeMap<SocketAddr, Instant>,
    seeds: bool,
    answered: BTreeSet<SocketAddr>,
    fallback: bool,
}
impl Search {
    pub fn new(n: &Node, seeds: bool) -> Self {
        let ip = n.bind.ip();
        // Public-facing servers have no need for LAN broadcasts or UDP listeners.
        let udp = if ip.is_ipv4() && !global(ip) {
            let on = if ip.is_loopback() {
                ip
            } else {
                IpAddr::V4(Ipv4Addr::UNSPECIFIED)
            };
            let port = public_port(n.room.net) + 2;
            UdpSocket::bind((on, port))
                .or_else(|_| UdpSocket::bind((on, 0)))
                .ok()
                .filter(|s| s.set_nonblocking(true).is_ok() && s.set_broadcast(true).is_ok())
        } else {
            None
        };
        Self {
            udp,
            token: [0; 16],
            poll: Instant::now(),
            dns: Instant::now(),
            next_alternate: Instant::now() + Duration::from_secs(15),
            answers: None,
            hints: BTreeMap::new(),
            seeds,
            answered: BTreeSet::new(),
            fallback: false,
        }
    }
    pub fn peers(&mut self, n: &Node, connected: bool) -> Vec<SocketAddr> {
        self.hints
            .retain(|_, t| t.elapsed() < Duration::from_secs(600));
        let extra = alternate(
            n.room.net,
            n.advertised.ip(),
            self.seeds,
            connected,
            &mut self.next_alternate,
            Instant::now(),
        );
        self.hints.keys().copied().chain(extra).collect()
    }
    fn remember(&mut self, addr: SocketAddr) {
        if self.hints.len() < 64 || self.hints.contains_key(&addr) {
            self.hints.insert(addr, Instant::now());
        }
    }
    pub fn tick(&mut self, n: &Node) {
        let now = Instant::now();
        if !self.seeds && !n.bind.ip().is_loopback() && self.answers.is_none() && now >= self.dns {
            let net = n.room.net;
            self.dns = now + Duration::from_secs(300);
            let (tx, rx) = mpsc::sync_channel(24);
            self.answers = Some(rx);
            self.answered.clear();
            // One outstanding set per node. An unavailable primary must not
            // delay answers from the other independent resolvers.
            for &host in seed_hosts(net) {
                let tx = tx.clone();
                let _ = thread::Builder::new()
                    .name("paiq-dns".into())
                    .spawn(move || {
                        if let Ok(addrs) = (host, public_port(net)).to_socket_addrs() {
                            for a in addrs.filter(|a| global(a.ip())).take(4) {
                                if tx.try_send(a).is_err() {
                                    break;
                                }
                            }
                        }
                    });
            }
        }
        while let Some(rx) = self.answers.as_ref() {
            match rx.try_recv() {
                Ok(a) => {
                    if internet(n, a) {
                        self.answered.insert(a);
                        self.remember(a)
                    }
                }
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.answers = None;
                    // Try the two project
                    // hosts already used for SORA, on the public L2 port only.
                    self.fallback = self.answered.is_empty() && n.room.net == Network::Main;
                    if self.fallback {
                        for ip in [[49, 212, 13, 134], [133, 167, 96, 111]] {
                            let addr = SocketAddr::new(ip.into(), public_port(Network::Main));
                            if internet(n, addr) {
                                self.remember(addr);
                            }
                        }
                    }
                }
                Err(mpsc::TryRecvError::Empty) => break,
            }
        }
        if let Ok(mut v) = n.discovery.lock() {
            v.dns = self.answered.len();
            v.fallback = self.fallback;
            v.resolving = self.answers.is_some();
        }
        let Some(s) = &self.udp else { return };
        let ip = n.bind.ip();
        let port = public_port(n.room.net);
        let magic = n.room.net.magic();
        // Loopback integration tests must never join a user's running wallet.
        #[cfg(test)]
        let magic = magic.map(|b| b ^ 0xff);
        if now >= self.poll && !self.seeds {
            self.poll = now + Duration::from_secs(10);
            let Ok(tok) = channel::random::<16>() else {
                return;
            };
            self.token = *tok;
            let mut bytes = b"SL2?".to_vec();
            bytes.extend(magic);
            bytes.extend(self.token);
            bytes.extend(n.bind.port().to_le_bytes());
            let dst = if ip.is_loopback() {
                ip
            } else {
                IpAddr::V4(Ipv4Addr::BROADCAST)
            };
            let _ = s.send_to(&bytes, (dst, port + 2));
        }
        let mut found = vec![];
        for _ in 0..8 {
            let mut p = [0; 27];
            let Ok((len, from)) = s.recv_from(&mut p) else {
                break;
            };
            if len != 26 || p[4..8] != magic || from.ip().is_loopback() != ip.is_loopback() {
                continue;
            }
            let addr = SocketAddr::new(from.ip(), u16::from_le_bytes([p[24], p[25]]));
            if !net::allowed(n.bind, addr) || (!ip.is_loopback() && addr.port() != port) {
                continue;
            }
            if &p[..4] == b"SL2?" {
                p[3] = b'!';
                p[24..26].copy_from_slice(&n.bind.port().to_le_bytes());
                let _ = s.send_to(&p[..26], from);
            } else if !self.seeds
                && &p[..4] == b"SL2!"
                && p[8..24] == self.token
                && self.token != [0; 16]
            {
                found.push(addr)
            }
        }
        for a in found {
            self.remember(a)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn public_alternate_is_bounded_and_only_when_isolated() {
        let ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let now = Instant::now();
        let mut due = now;
        for (net, local, manual, online) in [
            (Network::Test, ip, false, false),
            (Network::Main, ip, true, false),
            (Network::Main, ip, false, true),
            (Network::Main, ALTERNATE.ip(), false, false),
            (Network::Main, IpAddr::V4(Ipv4Addr::LOCALHOST), false, false),
        ] {
            assert_eq!(alternate(net, local, manual, online, &mut due, now), None);
        }
        assert_eq!(
            alternate(Network::Main, ip, false, false, &mut due, now),
            Some(ALTERNATE)
        );
        assert_eq!(
            alternate(
                Network::Main,
                ip,
                false,
                false,
                &mut due,
                now + Duration::from_secs(299)
            ),
            None
        );
        assert_eq!(public_port(Network::Main), 41590);
    }
}
