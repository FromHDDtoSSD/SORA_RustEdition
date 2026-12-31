//! Fixed-size, strictly sequential frames. No peer-controlled allocation sizes.
//! Each role and direction has a separate key for this consent transcript.
use super::*;
use chacha20poly1305::{
    KeyInit, XChaCha20Poly1305, XNonce,
    aead::{Aead, Payload},
};
use ml_kem::{
    Decapsulate, KeyExport,
    ml_kem_768::{DecapsulationKey, EncapsulationKey},
};
use std::io::{ErrorKind, Read, Write};
use zeroize::Zeroizing;

pub(crate) const OFFER: usize = 32 + 1184;
pub(crate) const CT: usize = 1088;
pub(crate) type Secret = Zeroizing<[u8; 32]>;
pub(crate) fn random<const N: usize>() -> Result<Zeroizing<[u8; N]>> {
    let mut bytes = Zeroizing::new([0; N]);
    getrandom::fill(bytes.as_mut()).map_err(|_| Crypto)?;
    Ok(bytes)
}
pub(crate) fn offer() -> Result<(DecapsulationKey, Vec<u8>)> {
    let seed = random::<64>()?;
    let key = DecapsulationKey::from_seed((*seed).into());
    let mut out = random::<32>()?.to_vec();
    out.extend_from_slice(&key.encapsulation_key().to_bytes());
    Ok((key, out))
}
pub(crate) fn accept_offer(offer: &[u8]) -> Result<(Vec<u8>, Secret)> {
    if offer.len() != OFFER {
        return Err(Integrity);
    }
    let ek =
        EncapsulationKey::new(offer[32..].try_into().map_err(|_| Crypto)?).map_err(|_| Crypto)?;
    // Encapsulation coins must always be freshly sampled, independently per peer.
    let coins = random::<32>()?;
    let (cipher, shared) = ek.encapsulate_deterministic((&*coins).into());
    let shared = Zeroizing::new(shared);
    Ok((cipher.to_vec(), Zeroizing::new((*shared).into())))
}
pub(crate) fn open_offer(key: DecapsulationKey, ct: &[u8]) -> Result<Secret> {
    let shared = Zeroizing::new(key.decapsulate(ct.try_into().map_err(|_| Crypto)?));
    Ok(Zeroizing::new((*shared).into()))
}

pub(crate) fn configure(s: &TcpStream) -> Result<()> {
    s.set_nodelay(true).map_err(|_| Io)?;
    s.set_read_timeout(Some(Duration::from_millis(250)))
        .map_err(|_| Io)?;
    s.set_write_timeout(Some(Duration::from_secs(4)))
        .map_err(|_| Io)
}
pub(crate) fn send(s: &mut impl Write, v: &[u8]) -> Result<()> {
    s.write_all(v).map_err(|_| Io)
}
pub(crate) fn read(s: &mut impl Read, size: usize, guard: &Guard<'_>) -> Result<Vec<u8>> {
    guarded_read(s, size, || guard.check())
}
pub(crate) fn guarded_read(
    s: &mut impl Read,
    size: usize,
    check: impl Fn() -> Result<()>,
) -> Result<Vec<u8>> {
    let mut bytes = vec![0; size];
    let mut at = 0;
    while at < size {
        check()?;
        match s.read(&mut bytes[at..]) {
            Ok(0) => return Err(Io),
            Ok(n) => at += n,
            Err(e)
                if matches!(
                    e.kind(),
                    ErrorKind::TimedOut | ErrorKind::WouldBlock | ErrorKind::Interrupted
                ) => {}
            Err(_) => return Err(Io),
        }
    }
    Ok(bytes)
}

struct Direction {
    cipher: XChaCha20Poly1305,
    counter: u64,
    aad: [u8; 33],
}
impl Direction {
    fn new(key: &[u8], id: &Hash) -> Self {
        let mut aad = [0; 33];
        aad[..32].copy_from_slice(id);
        Self {
            cipher: XChaCha20Poly1305::new(key.into()),
            counter: 0,
            aad,
        }
    }
    fn next(&mut self, kind: u8) -> Result<XNonce> {
        self.counter = self.counter.checked_add(1).ok_or(Limit)?;
        self.aad[32] = kind;
        let mut nonce = XNonce::default();
        nonce[..8].copy_from_slice(&self.counter.to_le_bytes());
        Ok(nonce)
    }
    fn seal(&mut self, k: u8, msg: &[u8]) -> Result<Vec<u8>> {
        let nonce = self.next(k)?;
        self.cipher
            .encrypt(
                &nonce,
                Payload {
                    msg,
                    aad: &self.aad,
                },
            )
            .map_err(|_| Crypto)
    }
    fn open(&mut self, k: u8, msg: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        let nonce = self.next(k)?;
        self.cipher
            .decrypt(
                &nonce,
                Payload {
                    msg,
                    aad: &self.aad,
                },
            )
            .map(Zeroizing::new)
            .map_err(|_| Integrity)
    }
}
pub(crate) trait Duplex: Read + Write + Send {}
impl<T: Read + Write + Send> Duplex for T {}
pub(crate) type Stream = Box<dyn Duplex>;
pub(crate) struct Channel {
    socket: Stream,
    sender: Direction,
    receiver: Direction,
}
impl Channel {
    pub fn new(socket: TcpStream, secret: Secret, id: &Hash, role: usize, client: bool) -> Self {
        Self::stream(Box::new(socket), secret, id, role, client)
    }
    pub fn stream(socket: Stream, secret: Secret, id: &Hash, role: usize, client: bool) -> Self {
        let keys = tx::extract(
            &secret[..],
            &[b"SORA/PAIQ/fp32/channel/v1\0", id, &[role as u8]],
        );
        let (a, b) = keys.split_at(32);
        let (tx, rx) = if client { (a, b) } else { (b, a) };
        Self {
            socket,
            sender: Direction::new(tx, id),
            receiver: Direction::new(rx, id),
        }
    }
    pub fn write(&mut self, k: u8, v: &[u8]) -> Result<()> {
        send(&mut self.socket, &self.sender.seal(k, v)?)
    }
    pub fn recv(&mut self, k: u8, size: usize, guard: &Guard<'_>) -> Result<Zeroizing<Vec<u8>>> {
        self.recv_checked(k, size, || guard.check())
    }
    pub fn recv_checked(
        &mut self,
        k: u8,
        size: usize,
        check: impl Fn() -> Result<()>,
    ) -> Result<Zeroizing<Vec<u8>>> {
        let bytes = guarded_read(&mut self.socket, size + 16, check)?;
        self.receiver.open(k, &bytes)
    }
}
#[test]
fn frame_authentication() {
    let dir = || Direction::new(&[7; 32], &[42; 32]);
    let frame = dir().seal(1, b"consent").unwrap();
    let mut rx = dir();
    assert_eq!(&*rx.open(1, &frame).unwrap(), b"consent");
    assert!(rx.open(1, &frame).is_err());
    assert!(dir().open(2, &frame).is_err());
    assert!(dir().open(1, &frame[1..]).is_err());
    let mut bad = frame;
    bad[3] ^= 1;
    assert!(dir().open(1, &bad).is_err());
    assert!(Direction::new(&[7; 32], &[41; 32]).open(1, &bad).is_err());
}
