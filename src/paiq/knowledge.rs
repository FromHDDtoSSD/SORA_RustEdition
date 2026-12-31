//! Fiat-Shamir transform of a two-branch Schnorr OR proof (CDS).
//! XOR splits a 256-bit challenge. Noncanonical scalars are rejected.
//! The sorted pair and the message are already bound into digest.
use super::*;
use secp256k1::{All, PublicKey, Scalar, Secp256k1, SecretKey};

struct Secret(SecretKey);
impl Drop for Secret {
    fn drop(&mut self) {
        self.0.non_secure_erase();
    }
}
fn random() -> Result<Secret> {
    SecretKey::from_byte_array(*fresh()?)
        .map(Secret)
        .map_err(|_| "scalar")
}
fn context() -> Result<Secp256k1<All>> {
    let mut secp = Secp256k1::new();
    secp.seeded_randomize(&*fresh()?);
    Ok(secp)
}
fn xor(a: Hash, b: Hash) -> Hash {
    std::array::from_fn(|i| a[i] ^ b[i])
}
fn challenge(digest: &Hash, r: [PublicKey; 2]) -> Hash {
    Sha3_256::new()
        .chain_update(b"SORA/PAIQ/L2/schnorr-or/v1\0")
        .chain_update(digest)
        .chain_update(r[0].serialize())
        .chain_update(r[1].serialize())
        .finalize()
        .into()
}
fn commitment(ctx: &Secp256k1<All>, p: PublicKey, c: Hash, s: Hash) -> Option<PublicKey> {
    let sg = SecretKey::from_byte_array(s).ok()?.public_key(ctx);
    let cp = p.mul_tweak(ctx, &Scalar::from_be_bytes(c).ok()?).ok()?;
    sg.combine(&cp.negate(ctx)).ok()
}
pub(super) struct Prover {
    pub public: [u8; 66],
    which: usize,
    secret: Secret,
    peer: PublicKey,
}
impl Prover {
    pub(super) fn new(peer: Option<&[u8; 33]>) -> Result<Self> {
        let ctx = context()?;
        let peer = match peer {
            Some(bytes) => PublicKey::from_slice(bytes).map_err(|_| "peer")?,
            None => random()?.0.public_key(&ctx),
        };
        Self::pair(&ctx, random()?, peer)
    }
    pub(super) fn derived(secret: &Hash, decoy: &Hash) -> Result<Self> {
        let ctx = context()?;
        let own = Secret(SecretKey::from_byte_array(*secret).map_err(|_| "HD scalar")?);
        // Deterministic independent point. No signing secret is needed for the second branch.
        for counter in 0..256u32 {
            let mut point = [2; 33];
            point[0] |= decoy[0] & 1;
            point[1..].copy_from_slice(
                &Sha3_256::new()
                    .chain_update(b"SORA/PAIQ/decoy/v1")
                    .chain_update(decoy)
                    .chain_update(counter.to_le_bytes())
                    .finalize(),
            );
            if let Ok(pk) = PublicKey::from_slice(&point) {
                return Self::pair(&ctx, own, pk);
            }
        }
        Err("no decoy")
    }
    fn pair(ctx: &Secp256k1<All>, secret: Secret, peer: PublicKey) -> Result<Self> {
        let own = secret.0.public_key(ctx).serialize();
        let other = peer.serialize();
        if own[1..] == other[1..] {
            return Err("duplicate keys");
        }
        let which = usize::from(own > other);
        let mut public = [0; 66];
        public[which * 33..which * 33 + 33].copy_from_slice(&own);
        public[(which ^ 1) * 33..(which ^ 1) * 33 + 33].copy_from_slice(&other);
        Ok(Self {
            public,
            which,
            secret,
            peer,
        })
    }
    pub(super) fn prove(&self, digest: &Hash) -> Result<Vec<u8>> {
        let ctx = context()?;
        let (i, j) = (self.which, self.which ^ 1);
        let nonce = random()?;
        let mut c = [[0; 32]; 2];
        let mut s = c;
        c[j] = random()?.0.secret_bytes();
        s[j] = random()?.0.secret_bytes();
        let mut r = [nonce.0.public_key(&ctx); 2];
        r[j] = commitment(&ctx, self.peer, c[j], s[j]).ok_or("point")?;
        c[i] = xor(challenge(digest, r), c[j]);
        let scalar = Scalar::from_be_bytes(c[i]).map_err(|_| "challenge")?;
        let cx = Secret(self.secret.0.mul_tweak(&scalar).map_err(|_| "product")?);
        s[i] = nonce
            .0
            .add_tweak(&Scalar::from(cx.0))
            .map_err(|_| "response")?
            .secret_bytes();
        Ok([c[0], c[1], s[0], s[1]].concat())
    }
}
pub(super) fn verify(public: &[u8], digest: &Hash, sig: &[u8]) -> bool {
    let [a, b] = public.as_chunks::<33>().0 else {
        return false;
    };
    let [c, d, s, t] = sig.as_chunks::<32>().0 else {
        return false;
    };
    if a >= b || a[1..] == b[1..] {
        return false;
    }
    let ctx = Secp256k1::new();
    let branch = |p: &[u8; 33], x, y| commitment(&ctx, PublicKey::from_slice(p).ok()?, x, y);
    let (Some(r), Some(q)) = (branch(a, *c, *s), branch(b, *d, *t)) else {
        return false;
    };
    xor(*c, *d) == challenge(digest, [r, q])
}

#[test]
fn either_witness_same_statement() {
    let secp = context().unwrap();
    let (a, b) = (random().unwrap(), random().unwrap());
    let (p, q) = (a.0.public_key(&secp), b.0.public_key(&secp));
    let left = Prover::pair(&secp, a, q).unwrap();
    let right = Prover::pair(&secp, b, p).unwrap();
    assert_eq!(left.public, right.public);
    assert_ne!(left.which, right.which);
    for k in [&left, &right] {
        let sig = k.prove(&[6; 32]).unwrap();
        assert!(verify(&left.public, &[6; 32], &sig));
        assert_ne!(k.prove(&[6; 32]).unwrap(), sig);
        assert!(!verify(&left.public, &[6; 32], &[0; 128]));
    }
}
