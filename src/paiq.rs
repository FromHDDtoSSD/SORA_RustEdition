//! Independent PAIQ L2 authentication. No L1 spending keys or script changes.
pub mod compute;
pub mod mesh;
pub mod transaction;
use crate::{Hash, Network};
use ml_dsa::{Keypair, MlDsa65};
use sha3::{Digest, Sha3_256};
use slh_dsa::{
    Shake128f,
    signature::{Signer, Verifier},
};
use zeroize::Zeroizing;
mod knowledge;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Scheme {
    Knowledge = 1,
    Sha3Tree = 2,
    MlDsa65 = 3,
}
impl Scheme {
    pub fn lengths(self) -> (usize, usize) {
        match self {
            Self::Knowledge => (66, 128),
            Self::Sha3Tree => (32, 32 + 64 + 17088),
            Self::MlDsa65 => (1952, 3309),
        }
    }
    fn digest(self, net: Network, public: &[u8], message: &[u8]) -> Hash {
        Sha3_256::new()
            .chain_update(b"SORA/PAIQ/L2/message/v1\0")
            .chain_update(net.magic())
            .chain_update([self as u8])
            .chain_update(public)
            .chain_update((message.len() as u64).to_le_bytes())
            .chain_update(message)
            .finalize()
            .into()
    }
    pub fn verify(self, net: Network, public: &[u8], message: &[u8], signature: &[u8]) -> bool {
        if (public.len(), signature.len()) != self.lengths() {
            return false;
        }
        let digest = self.digest(net, public, message);
        match self {
            Self::Knowledge => knowledge::verify(public, &digest, signature),
            Self::Sha3Tree => {
                let Some(root) = tree_root(&digest, signature) else {
                    return false;
                };
                if root != public {
                    return false;
                }
                let Ok(key) = slh_dsa::VerifyingKey::<Shake128f>::try_from(&signature[..32]) else {
                    return false;
                };
                let Ok(sig) = slh_dsa::Signature::try_from(&signature[96..]) else {
                    return false;
                };
                key.verify(&digest, &sig).is_ok()
            }
            Self::MlDsa65 => {
                let Ok(bytes) = public.try_into() else {
                    return false;
                };
                let Ok(sig) = ml_dsa::Signature::<MlDsa65>::try_from(signature) else {
                    return false;
                };
                ml_dsa::VerifyingKey::decode(bytes).verify_with_context(&digest, &[], &sig)
            }
        }
    }
}

type TreeKey = slh_dsa::SigningKey<Shake128f>;
enum Material {
    Knowledge(knowledge::Prover),
    Tree(Box<[TreeKey; 4]>),
    Lattice(Box<ml_dsa::SigningKey<MlDsa65>>),
}
pub struct SigningKey(Material);
type Result<T> = std::result::Result<T, &'static str>;
fn fresh<const N: usize>() -> Result<Zeroizing<[u8; N]>> {
    let mut seed = Zeroizing::new([0; N]);
    getrandom::fill(seed.as_mut()).map_err(|_| "OS RNG")?;
    Ok(seed)
}
impl SigningKey {
    /// For a ring with an externally supplied second public key.
    pub fn with_peer(peer: &[u8; 33]) -> Result<Self> {
        Ok(Self(Material::Knowledge(knowledge::Prover::new(Some(
            peer,
        ))?)))
    }
    pub fn generate(scheme: Scheme) -> Result<Self> {
        Ok(Self(match scheme {
            Scheme::Knowledge => Material::Knowledge(knowledge::Prover::new(None)?),
            Scheme::Sha3Tree => {
                let seeds = fresh::<192>()?;
                Material::Tree(Box::new(std::array::from_fn(|i| {
                    let b = &seeds[48 * i..48 * i + 48];
                    TreeKey::slh_keygen_internal(&b[..16], &b[16..32], &b[32..])
                })))
            }
            Scheme::MlDsa65 => Material::Lattice(Box::new(ml_dsa::SigningKey::from_seed(
                (&*fresh::<32>()?).into(),
            ))),
        }))
    }
    pub fn scheme(&self) -> Scheme {
        match self.0 {
            Material::Knowledge(_) => Scheme::Knowledge,
            Material::Tree(_) => Scheme::Sha3Tree,
            Material::Lattice(_) => Scheme::MlDsa65,
        }
    }
    pub fn public(&self) -> Vec<u8> {
        match &self.0 {
            Material::Knowledge(k) => k.public.to_vec(),
            Material::Tree(keys) => tree(keys)[6].to_vec(),
            Material::Lattice(k) => k.verifying_key().encode().to_vec(),
        }
    }
    pub fn sign(&self, net: Network, message: &[u8]) -> Result<Vec<u8>> {
        let digest = self.scheme().digest(net, &self.public(), message);
        match &self.0 {
            Material::Knowledge(k) => k.prove(&digest),
            Material::Tree(keys) => {
                // Reusing a leaf is safe here: each is itself a stateless SLH key.
                let i = (digest[0] & 3) as usize;
                let nodes = tree(keys);
                let mut out = keys[i].verifying_key().to_bytes().to_vec();
                out.extend(nodes[i ^ 1]);
                out.extend(nodes[4 + ((i / 2) ^ 1)]);
                out.extend(keys[i].try_sign(&digest).map_err(|_| "SLH-DSA")?.to_bytes());
                Ok(out)
            }
            Material::Lattice(k) => Ok(k
                .expanded_key()
                .sign_deterministic(&digest, &[])
                .map_err(|_| "ML-DSA")?
                .encode()
                .to_vec()),
        }
    }
}

fn node(tag: u8, left: &[u8], right: &[u8]) -> Hash {
    Sha3_256::new()
        .chain_update(b"SORA/PAIQ/L2/tree/v1\0")
        .chain_update([tag])
        .chain_update(left)
        .chain_update(right)
        .finalize()
        .into()
}
fn tree(keys: &[TreeKey; 4]) -> [Hash; 7] {
    let [a, b, c, d] = keys
        .each_ref()
        .map(|k| node(0, &k.verifying_key().to_bytes(), &[]));
    let x = node(1, &a, &b);
    let y = node(1, &c, &d);
    [a, b, c, d, x, y, node(2, &x, &y)]
}
fn tree_root(digest: &Hash, signature: &[u8]) -> Option<Hash> {
    let path = signature.get(..96)?;
    let mut h = node(0, &path[..32], &[]);
    for (n, sibling) in path[32..].as_chunks::<32>().0.iter().enumerate() {
        let tag = (n + 1) as u8;
        h = if digest[0] & (1 << n) == 0 {
            node(tag, &h, sibling)
        } else {
            node(tag, sibling, &h)
        };
    }
    Some(h)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn roundtrip_and_reject_substitution() {
        for scheme in [Scheme::Knowledge, Scheme::Sha3Tree, Scheme::MlDsa65] {
            let k = SigningKey::generate(scheme).unwrap();
            let public = k.public();
            let msg = "PAIQ 検証".as_bytes();
            let mut sig = k.sign(Network::Test, msg).unwrap();
            assert_eq!((public.len(), sig.len()), scheme.lengths());
            assert!(scheme.verify(Network::Test, &public, msg, &sig));
            assert!(!scheme.verify(Network::Main, &public, msg, &sig));
            assert!(!scheme.verify(Network::Test, &public, b"", &sig));
            assert!(!scheme.verify(
                Network::Test,
                &SigningKey::generate(scheme).unwrap().public(),
                msg,
                &sig
            ));
            assert!(!scheme.verify(Network::Test, &public, msg, &sig[1..]));
            assert!(!scheme.verify(Network::Test, &public[1..], msg, &sig));
            for pos in [0, 32, 64, 96, sig.len() - 1] {
                sig[pos] ^= 1;
                assert!(!scheme.verify(Network::Test, &public, msg, &sig));
                sig[pos] ^= 1;
            }
            sig.push(0);
            assert!(!scheme.verify(Network::Test, &public, msg, &sig));
        }
    }
    #[test]
    fn tree_paths() {
        let SigningKey(Material::Tree(keys)) = SigningKey::generate(Scheme::Sha3Tree).unwrap()
        else {
            unreachable!()
        };
        let nodes = tree(&keys);
        for i in 0..4 {
            let mut path = keys[i].verifying_key().to_bytes().to_vec();
            path.extend(nodes[i ^ 1]);
            path.extend(nodes[4 + ((i / 2) ^ 1)]);
            assert_eq!(tree_root(&[i as u8; 32], &path), Some(nodes[6]));
            assert_ne!(tree_root(&[(i ^ 1) as u8; 32], &path), Some(nodes[6]));
        }
    }
}

#[test]
#[ignore = "independent FIPS 204/205 verifier, requires OpenSSL 3.5 or newer"]
fn openssl_interop() {
    use std::{fs, process::Command};
    let dir = std::env::temp_dir().join(format!("sora-paiq-public-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let message = b"PAIQ cross-implementation test";
    for scheme in [Scheme::MlDsa65, Scheme::Sha3Tree] {
        let k = SigningKey::generate(scheme).unwrap();
        let signed = k.sign(Network::Test, message).unwrap();
        let pk = k.public();
        assert!(scheme.verify(Network::Test, &pk, message, &signed));
        let digest = scheme.digest(Network::Test, &pk, message);
        // Fixed DER SubjectPublicKeyInfo for id-ml-dsa-65 or
        // id-slh-dsa-shake-128f. The latter verifies the disclosed leaf.
        let (mut spki, public, sig) = if scheme == Scheme::MlDsa65 {
            let mut prefix = vec![
                0x30, 0x82, 0x07, 0xb2, 0x30, 0x0b, 6, 9, 0x60, 0x86, 0x48, 1, 0x65, 3, 4, 3, 18,
            ];
            prefix.extend([3, 0x82, 7, 0xa1, 0]);
            (prefix, pk.as_slice(), signed.as_slice())
        } else {
            let prefix = vec![
                0x30, 0x30, 0x30, 0x0b, 6, 9, 0x60, 0x86, 0x48, 1, 0x65, 3, 4, 3, 27, 3, 33, 0,
            ];
            (prefix, &signed[..32], &signed[96..])
        };
        spki.extend_from_slice(public);
        for (name, data) in [("pk", spki.as_slice()), ("sig", sig), ("msg", &digest[..])] {
            fs::write(dir.join(name), data).unwrap();
        }
        let output = Command::new("openssl")
            .current_dir(&dir)
            .args([
                "pkeyutl", "-verify", "-rawin", "-pubin", "-keyform", "DER", "-inkey", "pk",
                "-sigfile", "sig", "-in", "msg",
            ])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{scheme:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        eprintln!("{scheme:?} / {}", String::from_utf8_lossy(&output.stdout));
    }
    fs::remove_dir_all(dir).unwrap();
}
