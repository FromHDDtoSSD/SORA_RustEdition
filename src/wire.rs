//! SORA's 24-byte CMessageHeader and a bounded outbound version handshake.
use crate::{
    Network,
    block::{fixed, take, vector},
};
use std::{
    io::{self, Error, ErrorKind::InvalidData, Read, Write},
    net::{SocketAddr, TcpStream},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

/// Bound the entire exchange, even when a peer keeps a read alive by
/// returning a byte at a time. Avoid allocating a buffer per socket read.
pub(crate) struct Socket {
    inner: TcpStream,
    deadline: Instant,
}
impl Socket {
    #[cfg(feature = "daemon")]
    pub(crate) fn from_stream(inner: TcpStream, timeout: Duration) -> Self {
        Self {
            inner,
            deadline: Instant::now() + timeout,
        }
    }
    pub(crate) fn connect(addr: SocketAddr, timeout: Duration) -> io::Result<Self> {
        let inner = TcpStream::connect_timeout(&addr, Duration::from_secs(5))?;
        inner.set_nodelay(true)?;
        Ok(Self {
            inner,
            deadline: Instant::now() + timeout,
        })
    }
    #[cfg(feature = "daemon")]
    pub(crate) fn wait_frame(&mut self, wait: Duration) -> io::Result<bool> {
        self.inner.set_read_timeout(Some(wait))?;
        match self.inner.peek(&mut [0; 1]) {
            Ok(0) => Err(io::ErrorKind::UnexpectedEof.into()),
            Ok(_) => Ok(true),
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                Ok(false)
            }
            Err(e) => Err(e),
        }
    }
    #[cfg(feature = "daemon")]
    pub(crate) fn cancel_handle(&self) -> io::Result<TcpStream> {
        self.inner.try_clone()
    }
    #[cfg(feature = "daemon")]
    pub(crate) fn renew(&mut self) {
        self.deadline = Instant::now() + Duration::from_secs(30);
    }
    #[cfg(feature = "daemon")]
    pub(crate) fn short_wait(&mut self) {
        self.deadline = Instant::now() + Duration::from_secs(2);
    }
    fn remaining(&self) -> io::Result<Duration> {
        self.deadline
            .checked_duration_since(Instant::now())
            .filter(|t| !t.is_zero())
            .ok_or_else(|| io::Error::from(io::ErrorKind::TimedOut))
    }
}
impl Read for Socket {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.inner.set_read_timeout(Some(self.remaining()?))?;
        self.inner.read(buf)
    }
}
impl Write for Socket {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.inner.set_write_timeout(Some(self.remaining()?))?;
        self.inner.write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

pub const PROTOCOL: i32 = 60011;
pub const MAX_MESSAGE: usize = 0x0200_0000;
fn invalid(s: &'static str) -> Error {
    Error::new(InvalidData, s)
}
fn valid(cmd: &[u8]) -> bool {
    (1..=12).contains(&cmd.len()) && cmd.iter().all(|v| (32..=126).contains(v))
}

pub fn write_frame(net: Network, w: &mut impl Write, command: &str, data: &[u8]) -> io::Result<()> {
    if !valid(command.as_bytes()) || data.len() > MAX_MESSAGE {
        return Err(invalid("invalid frame"));
    }
    let mut header = [0; 24];
    header[..4].copy_from_slice(&net.magic());
    header[4..4 + command.len()].copy_from_slice(command.as_bytes());
    header[16..20].copy_from_slice(&(data.len() as u32).to_le_bytes());
    header[20..].copy_from_slice(&net.hash(data)[..4]);
    w.write_all(&header)?;
    w.write_all(data)
}

pub fn read_frame(net: Network, r: &mut impl Read, limit: usize) -> io::Result<(String, Vec<u8>)> {
    let mut header = [0; 24];
    r.read_exact(&mut header)?;
    if header[..4] != net.magic() {
        return Err(invalid("wrong network"));
    }
    let command = &header[4..16];
    let n = command.iter().position(|v| *v == 0).unwrap_or(12);
    if !valid(&command[..n]) || command[n..].iter().any(|v| *v != 0) {
        return Err(invalid("invalid command"));
    }
    let size = u32::from_le_bytes(header[16..20].try_into().unwrap()) as usize;
    if size > limit.min(MAX_MESSAGE) {
        return Err(invalid("frame too large"));
    }
    let mut payload = vec![0; size];
    r.read_exact(&mut payload)?;
    if header[20..] != net.hash(&payload)[..4] {
        return Err(invalid("checksum mismatch"));
    }
    Ok((String::from_utf8(command[..n].to_vec()).unwrap(), payload))
}

#[derive(Debug)]
pub struct Peer {
    pub protocol: i32,
    pub services: u64,
    pub height: i32,
    pub agent: String,
}

pub(crate) fn version(addr: SocketAddr) -> Vec<u8> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let mut data = PROTOCOL.to_le_bytes().to_vec();
    data.extend(0u64.to_le_bytes()); // no NODE_NETWORK service
    data.extend(now.as_secs().to_le_bytes());
    data.extend(1u64.to_le_bytes());
    data.extend(match addr.ip() {
        std::net::IpAddr::V4(a) => a.to_ipv6_mapped().octets(),
        std::net::IpAddr::V6(a) => a.octets(),
    });
    data.extend(addr.port().to_be_bytes());
    data.extend([0; 26]); // no local address advertisement
    data.extend((now.as_nanos() as u64).to_le_bytes()); // loop detection only
    let user_agent = b"/SorachanCoin-Rust:4.15.17/";
    data.push(user_agent.len() as u8);
    data.extend(user_agent);
    data.extend(0i32.to_le_bytes());
    data
}
pub(crate) fn peer(mut data: &[u8]) -> Result<Peer, &'static str> {
    let protocol = i32::from_le_bytes(fixed(&mut data)?);
    if protocol < 60010 {
        return Err("obsolete peer");
    }
    let services = u64::from_le_bytes(fixed(&mut data)?);
    take(&mut data, 8 + 26 + 26 + 8)?;
    let agent = vector(&mut data)?;
    if agent.len() > 256 || agent.iter().any(|b| !(32..=126).contains(b)) {
        return Err("bad user agent");
    }
    let height = i32::from_le_bytes(fixed(&mut data)?);
    Ok(Peer {
        protocol,
        services,
        height,
        agent: String::from_utf8_lossy(agent).into_owned(),
    })
}
pub(crate) fn connect(net: Network, addr: SocketAddr) -> io::Result<(Socket, Peer)> {
    connect_from(net, addr, 0)
}
pub(crate) fn connect_from(
    net: Network,
    addr: SocketAddr,
    height: u32,
) -> io::Result<(Socket, Peer)> {
    let stream = Socket::connect(addr, Duration::from_secs(12))?;
    handshake_from(net, addr, height, stream)
}
pub(crate) fn handshake_from(
    net: Network,
    addr: SocketAddr,
    height: u32,
    mut stream: Socket,
) -> io::Result<(Socket, Peer)> {
    let mut message = version(addr);
    let end = message.len();
    message[end - 4..].copy_from_slice(&height.to_le_bytes());
    write_frame(net, &mut stream, "version", &message)?;
    let (cmd, payload) = read_frame(net, &mut stream, 1024)?;
    if cmd != "version" {
        return Err(invalid("version expected"));
    }
    let remote = peer(&payload).map_err(invalid)?;
    write_frame(net, &mut stream, "verack", &[])?;
    let (cmd, data) = read_frame(net, &mut stream, 1024)?;
    if cmd != "verack" || !data.is_empty() {
        return Err(invalid("verack expected"));
    }
    Ok((stream, remote))
}

pub fn handshake(net: Network, addr: SocketAddr) -> io::Result<Peer> {
    connect(net, addr).map(|(_, p)| p)
}

/// Explicit single-block request. The peer cannot choose the returned block.
pub fn fetch(net: Network, addr: SocketAddr, expected: crate::Hash) -> io::Result<Vec<u8>> {
    let (mut stream, _) = connect(net, addr)?;
    let mut request = vec![1, 2, 0, 0, 0]; // CompactSize(1), MSG_BLOCK
    request.extend(expected);
    write_frame(net, &mut stream, "getdata", &request)?;
    for _ in 0..16 {
        let (cmd, data) = read_frame(net, &mut stream, crate::block::MAX_BLOCK)?;
        match cmd.as_str() {
            "ping" if data.len() == 8 => write_frame(net, &mut stream, "pong", &data)?,
            "block" => {
                let b = crate::block::Block::decode(net, &data).map_err(invalid)?;
                if b.header.hash(net) != expected {
                    return Err(invalid("unexpected block hash"));
                }
                if !b.is_stake() && !b.header.check_pow(net) {
                    return Err(invalid("insufficient proof of work"));
                }
                return Ok(data);
            }
            "notfound" | "reject" => return Err(invalid("block unavailable")),
            _ => {}
        }
    }
    Err(invalid("peer did not return the requested block"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    #[test]
    fn handshake_over_loopback() {
        let net = Network::Test;
        let socket = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = socket.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut s, _) = socket.accept().unwrap();
            let (cmd, data) = read_frame(net, &mut s, 1024).unwrap();
            assert_eq!(cmd, "version");
            assert_eq!(peer(&data).unwrap().protocol, 60011);
            write_frame(net, &mut s, "version", &version(addr)).unwrap();
            assert_eq!(
                read_frame(net, &mut s, 0).unwrap(),
                ("verack".into(), vec![])
            );
            write_frame(net, &mut s, "verack", &[]).unwrap();
        });
        assert_eq!(handshake(net, addr).unwrap().height, 0);
        server.join().unwrap();
    }
    #[test]
    fn request_one_block() {
        let net = Network::Main;
        let raw = crate::block::genesis(net);
        let hash = crate::block::Header::decode(&raw[..80]).unwrap().hash(net);
        let socket = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = socket.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut s, _) = socket.accept().unwrap();
            read_frame(net, &mut s, 1024).unwrap();
            write_frame(net, &mut s, "version", &version(addr)).unwrap();
            read_frame(net, &mut s, 0).unwrap();
            write_frame(net, &mut s, "verack", &[]).unwrap();
            let (cmd, req) = read_frame(net, &mut s, 37).unwrap();
            assert_eq!(cmd, "getdata");
            assert_eq!(&req[5..], &hash);
            write_frame(net, &mut s, "ping", &[8; 8]).unwrap();
            assert_eq!(
                read_frame(net, &mut s, 8).unwrap(),
                ("pong".into(), vec![8; 8])
            );
            write_frame(net, &mut s, "block", &crate::block::genesis(net)).unwrap();
        });
        assert_eq!(fetch(net, addr, hash).unwrap(), raw);
        server.join().unwrap();
    }
    #[test]
    fn frame_limits_and_corruption() {
        let mut b = vec![];
        write_frame(Network::Main, &mut b, "ping", b"abc").unwrap();
        assert!(read_frame(Network::Test, &mut b.as_slice(), 8).is_err());
        assert!(read_frame(Network::Main, &mut b.as_slice(), 2).is_err());
        for i in [0, 9, 20, 24] {
            let mut bad = b.clone();
            bad[i] ^= 1;
            assert!(read_frame(Network::Main, &mut bad.as_slice(), 8).is_err());
        }
    }
}
