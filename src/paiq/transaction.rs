//! Canonical L2 signed messages. The account commits to the *entire* fixed
//! authentication policy, not the subset chosen by a transaction author.
use super::*;
use bech32::{Bech32m, Hrp, primitives::decode::CheckedHrpstring};
use hmac::{Hmac, Mac};
use sha2::Sha512;

const POLICY: [Scheme; 3] = [Scheme::Knowledge, Scheme::Sha3Tree, Scheme::MlDsa65];
const PUBLIC: usize = 66 + 32 + 1952;
pub(crate) const PROOF: usize = PUBLIC + 128 + 17184 + 3309;
const MAGIC: &[u8; 8] = b"PAIQTX01";
const HEADER: usize = 8 + 4 + 32 + 32 + 8 + 32 + 2;
pub const MAX_TEXT: usize = 1024;
pub const MAX_BYTES: usize = HEADER + MAX_TEXT + PROOF;
const BAD: &str = "invalid PAIQ transaction";

pub(crate) fn hash(parts: &[&[u8]]) -> Hash {
    let mut h = Sha3_256::new();
    for p in parts {
        Digest::update(&mut h, p);
    }
    h.finalize().into()
}
pub(crate) fn extract(root: &[u8], parts: &[&[u8]]) -> Zeroizing<[u8; 64]> {
    let mut mac = <Hmac<Sha512> as hmac::KeyInit>::new_from_slice(root).expect("HMAC key");
    for p in parts {
        mac.update(p)
    }
    Zeroizing::new(mac.finalize().into_bytes().into())
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Address(pub(crate) Hash);
fn hrp(net: Network) -> &'static str {
    if net == Network::Main {
        "paiq"
    } else {
        "tpaiq"
    }
}
impl Address {
    pub fn encode(self, net: Network) -> String {
        bech32::encode::<Bech32m>(Hrp::parse(hrp(net)).unwrap(), &self.0).unwrap()
    }
    pub fn parse(net: Network, text: &str) -> Result<Self> {
        let bad = "invalid PAIQ address or network";
        if text.len() != hrp(net).len() + 59 {
            return Err(bad);
        }
        let address = Self(
            CheckedHrpstring::new::<Bech32m>(text)
                .map_err(|_| bad)?
                .byte_iter()
                .collect::<Vec<_>>()
                .try_into()
                .map_err(|_| bad)?,
        );
        if address.encode(net) == text && address.0 != [0; 32] {
            Ok(address)
        } else {
            Err(bad)
        }
    }
    fn commit(net: Network, keys: &[u8]) -> Self {
        Self(hash(&[b"SORA/PAIQ/L2/account/v1\0", &net.magic(), keys]))
    }
    pub(crate) fn verify(self, net: Network, digest: &Hash, proof: &[u8]) -> bool {
        if proof.len() != PROOF {
            return false;
        }
        let (mut keys, mut signatures) = proof.split_at(PUBLIC);
        if Self::commit(net, keys) != self {
            return false;
        }
        for s in POLICY {
            let (p, n) = s.lengths();
            if !s.verify(net, &keys[..p], digest, &signatures[..n]) {
                return false;
            }
            keys = &keys[p..];
            signatures = &signatures[n..];
        }
        true
    }
}

/// Exists only inside an unlocked wallet operation. Each child gets its own
/// HMAC-SHA512 path. No L1 key material is used as a signing seed.
pub(crate) struct Identity {
    net: Network,
    keys: [SigningKey; 3],
    public: Vec<u8>,
    pub(crate) address: Address,
}
impl Identity {
    pub(crate) fn derive(net: Network, root: &[u8; 64], account: u32) -> Result<Self> {
        if account >= 1 << 31 {
            return Err("invalid PAIQ account");
        }
        let parent = extract(
            root,
            &[
                b"SORA/PAIQ/L2/hd/v1\0",
                &net.magic(),
                &(account | 0x80000000).to_be_bytes(),
            ],
        );
        let child = |scheme: Scheme, index: u32| {
            extract(
                &parent[..],
                &[&[scheme as u8], &(index | 0x80000000).to_be_bytes()],
            )
        };
        let zk = child(Scheme::Knowledge, 0);
        let knowledge =
            knowledge::Prover::derived(zk[..32].try_into().unwrap(), zk[32..].try_into().unwrap())?;
        let tree = std::array::from_fn(|i| {
            let b = child(Scheme::Sha3Tree, i as u32);
            TreeKey::slh_keygen_internal(&b[..16], &b[16..32], &b[32..48])
        });
        let seed = child(Scheme::MlDsa65, 0);
        let ml = ml_dsa::SigningKey::from_seed((&seed[..32]).try_into().unwrap());
        let keys = [
            SigningKey(Material::Knowledge(knowledge)),
            SigningKey(Material::Tree(Box::new(tree))),
            SigningKey(Material::Lattice(Box::new(ml))),
        ];
        let public = keys.iter().flat_map(SigningKey::public).collect::<Vec<_>>();
        let address = Address::commit(net, &public);
        Ok(Self {
            net,
            keys,
            public,
            address,
        })
    }
    pub(crate) fn prove(&self, digest: &Hash) -> Result<Vec<u8>> {
        let mut proof = self.public.clone();
        for key in &self.keys {
            proof.extend(key.sign(self.net, digest)?);
        }
        if !self.address.verify(self.net, digest, &proof) {
            return Err("PAIQ self check failed");
        }
        Ok(proof)
    }
    pub(crate) fn sign(&self, to: Address, seq: u64, prev: Hash, text: &str) -> Result<Vec<u8>> {
        check_fields(seq, prev, text)?;
        let mut raw = Vec::with_capacity(HEADER + text.len() + PROOF);
        raw.extend(MAGIC);
        raw.extend(self.net.magic());
        raw.extend(self.address.0);
        raw.extend(to.0);
        raw.extend(seq.to_le_bytes());
        raw.extend(prev);
        raw.extend((text.len() as u16).to_le_bytes());
        raw.extend(text.as_bytes());
        raw.extend(self.prove(&id(&raw))?);
        Ok(raw)
    }
}
fn id(raw: &[u8]) -> Hash {
    hash(&[b"SORA/PAIQ/L2/txid/v1\0", raw])
}
fn check_fields(seq: u64, prev: Hash, text: &str) -> Result<()> {
    if !(1..=i64::MAX as u64).contains(&seq)
        || (seq == 1) != (prev == [0; 32])
        || text.trim().is_empty()
        || text.len() > MAX_TEXT
        || text
            .chars()
            .any(|c| c.is_control() && !matches!(c, '\n' | '\t'))
    {
        return Err(BAD);
    }
    Ok(())
}
#[derive(Debug, PartialEq, Eq)]
pub struct Verified<'a> {
    pub id: Hash,
    pub sender: Address,
    pub recipient: Address,
    pub sequence: u64,
    pub previous: Hash,
    pub text: &'a str,
}
/// Stateless verification. For delivery also check the recipient and the
/// durable cursor with Node::paiq_accept; inspection alone never consumes it.
pub fn verify(net: Network, raw: &[u8]) -> Result<Verified<'_>> {
    if !(HEADER + 1 + PROOF..=MAX_BYTES).contains(&raw.len()) {
        return Err(BAD);
    }
    let (body, proof) = raw.split_at(raw.len() - PROOF);
    if &body[..8] != MAGIC
        || body[8..12] != net.magic()
        || u16::from_le_bytes(body[116..118].try_into().unwrap()) as usize != body.len() - HEADER
    {
        return Err(BAD);
    }
    let sender = Address(body[12..44].try_into().unwrap());
    let recipient = Address(body[44..76].try_into().unwrap());
    let sequence = u64::from_le_bytes(body[76..84].try_into().unwrap());
    let previous = body[84..116].try_into().unwrap();
    let text = std::str::from_utf8(&body[HEADER..]).map_err(|_| BAD)?;
    check_fields(sequence, previous, text)?;
    let id = id(body);
    if recipient.0 == [0; 32] || !sender.verify(net, &id, proof) {
        return Err(BAD);
    }
    Ok(Verified {
        id,
        sender,
        recipient,
        sequence,
        previous,
        text,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn canonical_all_three() {
        let net = Network::Test;
        let k = Identity::derive(net, &[9; 64], 3).unwrap();
        assert_ne!(
            k.address,
            Identity::derive(net, &[9; 64], 4).unwrap().address
        );
        assert_ne!(
            k.address,
            Identity::derive(Network::Main, &[9; 64], 3)
                .unwrap()
                .address
        );
        let to = Address([1; 32]);
        assert_eq!(Address::parse(net, &to.encode(net)), Ok(to));
        assert!(Address::parse(Network::Main, &to.encode(net)).is_err());
        let mut bytes = k.sign(to, 1, [0; 32], "日本語").unwrap();
        let v = verify(net, &bytes).unwrap();
        assert_eq!(v.text, "日本語");
        assert_eq!(
            v.id,
            verify(net, &k.sign(to, 1, [0; 32], "日本語").unwrap())
                .unwrap()
                .id
        );
        assert!(verify(Network::Main, &bytes).is_err());
        let body = bytes.len() - PROOF;
        for i in [
            0,
            8,
            12,
            44,
            76,
            84,
            116,
            118,
            body,
            body + 66,
            body + 98,
            body + PUBLIC,
            body + PUBLIC + 128,
            bytes.len() - 1,
        ] {
            bytes[i] ^= 1;
            assert!(verify(net, &bytes).is_err(), "mutation at {i}");
            bytes[i] ^= 1;
        }
        for n in [0, 117, body, bytes.len() - 1] {
            assert!(verify(net, &bytes[..n]).is_err())
        }
        bytes.push(0);
        assert!(verify(net, &bytes).is_err());
    }
}
