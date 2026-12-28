//! Local, single-wallet SORA aggregation (XOnlyKeys in key/privkey.cpp).
//! No public key or secret share from an external participant is accepted.
use super::{Private, Result, random};
use crate::{Hash, Network, node::qai};
use secp256k1::{All, Parity, Scalar, Secp256k1, SecretKey};
use sha3::{Digest, Sha3_256};
use zeroize::Zeroizing;

pub(super) const DEFAULT: u32 = 5000;

pub(super) fn generate(count: u32) -> Result<Private> {
    if !(50..=80000).contains(&count) {
        return Err("aggregation size must be 50..80000".into());
    }
    let mut parts = Zeroizing::new(vec![[0u8; 32]; count as usize]);
    getrandom::fill(parts.as_flattened_mut()).map_err(|_| "OS randomness unavailable")?;
    sum(&parts)
}

pub(super) fn sum(parts: &[Hash]) -> Result<Private> {
    let (first, rest) = parts.split_first().ok_or("empty aggregate")?;
    let mut accum =
        Private(SecretKey::from_byte_array(*first).map_err(|_| "bad aggregate component")?);
    for part in rest {
        let next =
            Private(SecretKey::from_byte_array(*part).map_err(|_| "bad aggregate component")?);
        let mut term = Scalar::from(next.0);
        let result = accum.0.add_tweak(&term);
        term.non_secure_erase();
        accum = Private(result.map_err(|_| "invalid aggregate key")?);
    }
    Ok(accum)
}
pub(super) fn public(ctx: &Secp256k1<All>, key: &Private) -> Hash {
    key.0.x_only_public_key(ctx).0.serialize()
}

pub(super) fn sign(
    ctx: &Secp256k1<All>,
    net: Network,
    key: &Private,
    message: &Hash,
) -> Result<[u8; 64]> {
    let aux = Zeroizing::new(random::<32>()?);
    if net == Network::Main {
        let mut pair = key.0.keypair(ctx);
        let signature = ctx.sign_schnorr_with_aux_rand(message, &pair, &aux);
        pair.non_secure_erase();
        return Ok(signature.to_byte_array());
    }
    // Testnet uses the original SORA SHA3 challenge. Keep its nonces
    // separate from mainnet BIP340 and bind them to both key and message.
    let (pk, parity) = key.0.x_only_public_key(ctx);
    let d = Private(if parity == Parity::Odd {
        key.0.negate()
    } else {
        key.0
    });
    let bytes = Zeroizing::new(d.0.secret_bytes());
    let nonce = Zeroizing::new(<Hash>::from(
        Sha3_256::new()
            .chain_update(b"SORA testnet Schnorr nonce v1")
            .chain_update(&aux[..])
            .chain_update(&bytes[..])
            .chain_update(message)
            .finalize(),
    ));
    let mut k = Private(SecretKey::from_byte_array(*nonce).map_err(|_| "invalid nonce")?);
    let (r, parity) = k.0.x_only_public_key(ctx);
    if parity == Parity::Odd {
        k = Private(k.0.negate());
    }
    let e = qai::challenge(net, &r.serialize(), &pk.serialize(), message);
    let s = if e == Scalar::ZERO {
        k
    } else {
        let ed = Private(d.0.mul_tweak(&e).map_err(|_| "bad Schnorr challenge")?);
        let mut tweak = Scalar::from(ed.0);
        let result = k.0.add_tweak(&tweak);
        tweak.non_secure_erase();
        Private(result.map_err(|_| "invalid Schnorr response")?)
    };
    let mut sig = [0; 64];
    sig[..32].copy_from_slice(&r.serialize());
    sig[32..].copy_from_slice(&s.0.secret_bytes());
    Ok(sig)
}

#[cfg(test)]
mod tests {
    use super::*;
    use secp256k1::PublicKey;
    #[test]
    fn sum_matches_full_public_key_aggregation() -> Result<()> {
        let ctx = Secp256k1::new();
        let components: Vec<_> = (1..=50).map(|i| [i; 32]).collect();
        let public_keys: Vec<_> = components
            .iter()
            .map(|p| SecretKey::from_byte_array(*p).unwrap().public_key(&ctx))
            .collect();
        let combined = PublicKey::combine_keys(&public_keys.iter().collect::<Vec<_>>()).unwrap();
        let key = sum(&components)?;
        assert_eq!(key.0.public_key(&ctx), combined);
        let message = [73; 32];
        let signature = sign(&ctx, Network::Main, &key, &message)?;
        ctx.verify_schnorr(
            &secp256k1::schnorr::Signature::from_byte_array(signature),
            &message,
            &combined.x_only_public_key().0,
        )
        .unwrap();
        assert!(generate(49).is_err() && generate(80001).is_err());
        assert!(sum(&[[1; 32], [0; 32]]).is_err());
        Ok(())
    }
}
