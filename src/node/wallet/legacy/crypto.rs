//! CWalletDB encryption and CExtKey derivation. Only used on a local backup.
use super::super::Private;
use super::{Bytes, Key, Network, Result, aggregate, end, word};
use crate::block::{fixed, take, vector};
use aes::{
    Aes256,
    cipher::{BlockCipherDecrypt, KeyInit},
};
use secp256k1::{All, Scalar, Secp256k1, SecretKey};
use sha2::{Digest, Sha256, Sha512};
use sha3::{Sha3_256, Sha3_512};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;
const BAD: &str = "incorrect original passphrase, network or damaged C++ key";

// SORA's CHMAC_SHA3_{256,512} uses SHA-2's 64/128-byte pads even
// for SHA-3. The keys here are always shorter than those pads.
fn mac<D: Digest, const B: usize, const N: usize>(key: &[u8], data: &[u8]) -> Zeroizing<[u8; N]> {
    assert!(key.len() <= B);
    let mut pad = Zeroizing::new([0x36; B]);
    for (v, k) in pad.iter_mut().zip(key) {
        *v ^= k;
    }
    let mut inner = Zeroizing::new([0; N]);
    inner.copy_from_slice(
        &D::new()
            .chain_update(&pad[..])
            .chain_update(data)
            .finalize(),
    );
    for v in pad.iter_mut() {
        *v ^= 0x36 ^ 0x5c;
    }
    let mut out = Zeroizing::new([0; N]);
    out.copy_from_slice(
        &D::new()
            .chain_update(&pad[..])
            .chain_update(&inner[..])
            .finalize(),
    );
    out
}
fn mac512(net: Network, key: &[u8], data: &[u8]) -> Zeroizing<[u8; 64]> {
    match net {
        Network::Main => mac::<Sha512, 128, 64>(key, data),
        Network::Test => mac::<Sha3_512, 128, 64>(key, data),
    }
}
fn open(key: &[u8], iv: &[u8], data: &[u8], size: usize) -> Result<Bytes> {
    if data.len() != (size / 16 + 1) * 16 {
        return Err(BAD.into());
    }
    let mut out = Zeroizing::new(data.to_vec());
    let aes = Aes256::new_from_slice(key).map_err(|_| BAD)?;
    let mut prev = iv;
    for (block, current) in out
        .as_chunks_mut::<16>()
        .0
        .iter_mut()
        .zip(data.as_chunks::<16>().0)
    {
        aes.decrypt_block(block.into());
        for (x, y) in block.iter_mut().zip(prev) {
            *x ^= y;
        }
        prev = current;
    }
    let n = data.len() - size;
    if !bool::from(out[size..].ct_eq(&[n as u8; 16][..n])) {
        return Err(BAD.into());
    }
    out.truncate(size);
    Ok(out)
}
pub(super) fn master(mut b: &[u8], pass: &[u8]) -> Result<Bytes> {
    let data = vector(&mut b)?;
    let salt = vector(&mut b)?;
    let method = word(&mut b)?;
    let rounds = word(&mut b)?;
    if salt.len() != 8
        || !(1..=100_000_000).contains(&rounds)
        || !vector(&mut b)?.is_empty()
        || pass.is_empty()
    {
        return Err("invalid C++ master key parameters or missing passphrase".into());
    }
    end(b)?;
    fn kdf<D: Digest>(pass: &[u8], salt: &[u8], extra: u32) -> Zeroizing<[u8; 64]> {
        let mut hash = Zeroizing::new([0; 64]);
        hash.copy_from_slice(&D::new().chain_update(pass).chain_update(salt).finalize());
        for _ in 0..extra {
            let next = D::digest(&hash[..]);
            hash.copy_from_slice(&next);
        }
        hash
    }
    let hash = match method {
        0 => kdf::<Sha512>(pass, salt, rounds - 1),
        2 => kdf::<Sha3_512>(pass, salt, rounds),
        _ => return Err("unsupported C++ master key derivation".into()),
    };
    open(&hash[..32], &hash[32..48], data, 32)
}
pub(super) fn ckey(net: Network, key: &[u8], pk: &[u8], data: &[u8]) -> Result<Key> {
    let bytes = open(key, &net.hash(pk)[..16], data, 32)?;
    Ok(Zeroizing::new(bytes.as_slice().try_into()?))
}
fn field<'a>(input: &mut &'a [u8], tag: u8) -> Result<&'a [u8]> {
    if fixed::<1>(input)? != [tag] {
        return Err("invalid SEC1 field".into());
    }
    let n = match fixed::<1>(input)?[0] {
        n @ 0..=127 => n as usize,
        129 => fixed::<1>(input)?[0] as usize,
        130 => u16::from_be_bytes(fixed(input)?) as usize,
        _ => return Err("bad SEC1 length".into()),
    };
    Ok(take(input, n)?)
}
pub(super) fn der(mut data: &[u8], pk: &[u8]) -> Result<Key> {
    let mut b = field(&mut data, 48)?;
    end(data)?;
    if field(&mut b, 2)? != [1] {
        return Err("unsupported ECPrivateKey version".into());
    }
    let secret = field(&mut b, 4)?;
    if secret.is_empty() || secret.len() > 32 {
        return Err("invalid ECPrivateKey length".into());
    }
    if b.first() == Some(&160) {
        field(&mut b, 160)?;
    }
    if b.first() == Some(&161) {
        let mut body = field(&mut b, 161)?;
        if field(&mut body, 3)?.strip_prefix(&[0]) != Some(pk) {
            return Err("SEC1 public key mismatch".into());
        }
        end(body)?;
    }
    end(b)?;
    let mut out = Zeroizing::new([0; 32]);
    out[32 - secret.len()..].copy_from_slice(secret);
    Ok(out)
}
pub(super) fn public(ctx: &Secp256k1<All>, secret: &Key, compressed: bool) -> Result<Vec<u8>> {
    let key = Private(SecretKey::from_byte_array(**secret).map_err(|_| BAD)?);
    let pk = key.0.public_key(ctx);
    Ok(if compressed {
        pk.serialize().to_vec()
    } else {
        pk.serialize_uncompressed().to_vec()
    })
}
pub(super) struct Root {
    pub net: Network,
    pub data: Bytes,
    pub pk: [u8; 33],
    pub count: u32,
    pub encrypted: bool,
}
impl Root {
    pub fn read(
        ctx: &Secp256k1<All>,
        net: Network,
        pk: &[u8],
        mut b: &[u8],
        pass: &[u8],
    ) -> Result<Self> {
        let cipher = vector(&mut b)?;
        let count = word(&mut b)?;
        let salt = vector(&mut b)?;
        let flag = word(&mut b)?;
        end(b)?;
        if count > 1_000_000 {
            return Err("HD key pool too large".into());
        }
        const IV: &[u8; 16] = b"SorachanCoinSeed";
        let data = match flag {
            0 if salt.is_empty() || salt.len() == 32 => Zeroizing::new(cipher.to_vec()),
            1 if salt.len() == 32 && !pass.is_empty() => {
                let key = match net {
                    Network::Main => mac::<Sha256, 64, 32>(salt, pass),
                    Network::Test => mac::<Sha3_256, 64, 32>(salt, pass),
                };
                let mut ext = open(&key[..], IV, cipher, 90)?;
                if !bool::from(ext[74..].ct_eq(IV)) {
                    return Err(BAD.into());
                }
                ext.truncate(74);
                ext
            }
            _ => return Err("unsupported HD record or missing passphrase".into()),
        };
        if data.len() != 74
            || data[..9] != [0; 9]
            || data[41] != 0
            || public(ctx, &Zeroizing::new(data[42..].try_into()?), true)? != pk
        {
            return Err(BAD.into());
        }
        Ok(Self {
            net,
            data,
            pk: pk.try_into()?,
            count,
            encrypted: flag == 1,
        })
    }
    pub fn child(&self, i: u32) -> Result<Key> {
        if i >= 1 << 31 {
            return Err("HD child out of range".into());
        }
        let mut msg = [0; 37];
        msg[..33].copy_from_slice(&self.pk);
        msg[33..].copy_from_slice(&i.to_be_bytes());
        let h = mac512(self.net, &self.data[9..41], &msg);
        let mut tweak =
            Scalar::from_be_bytes(h[..32].try_into()?).map_err(|_| "bad child tweak")?;
        let parent =
            Private(SecretKey::from_byte_array(self.data[42..].try_into()?).map_err(|_| BAD)?);
        let result = parent.0.add_tweak(&tweak);
        tweak.non_secure_erase();
        let key = Private(result.map_err(|_| "invalid HD child")?);
        Ok(Zeroizing::new(key.0.secret_bytes()))
    }
    pub fn aggregate(&self, start: u32, n: u32) -> Result<Private> {
        let mut keys = Zeroizing::new(Vec::with_capacity(n as usize));
        for i in start..start.checked_add(n).ok_or("bad Schnorr range")? {
            keys.push(*self.child(i)?);
        }
        aggregate::sum(&keys)
    }
    pub fn quantum(&self) -> Zeroizing<[u8; 256]> {
        // GetSecretKey appends the decimal offset to the *previous* salt.
        // Compact Lamport needs 256 bytes, ML-DSA only the initial 32.
        let mut salt = String::from("SorachanCoin quantum resistance salt\n");
        let mut pq = Zeroizing::new([0; 256]);
        for i in (0..256).step_by(64) {
            salt.push_str(&i.to_string());
            pq[i..i + 64].copy_from_slice(&mac512(self.net, salt.as_bytes(), &self.data[42..])[..]);
        }
        pq
    }
}
