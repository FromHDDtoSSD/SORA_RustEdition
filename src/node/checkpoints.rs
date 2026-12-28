// Mainnet hardened checkpoints from src/checkpoints.cpp (caf4703).
pub const MAIN: &[(u32, &str)] = &[
    (
        1275,
        "000000dd7de58fad01cfa1799b5809df4c1d9c164fc49da39eb2954531e1a36c",
    ),
    (
        4930,
        "000000153d5cf5fed61add322826c8ec6f32ffe5f99a714fcbf5ac53aee09b14",
    ),
    (
        6624,
        "5130b59e93325dd0a2332f99edb763cdb4189a4e6b0cc481023d1a21fe2327c5",
    ),
    (
        18370,
        "00000000f02a6a28449fbec9b50f7eb9e1ccd283ee7130e3ef159111aee803e9",
    ),
    (
        26720,
        "00000001edb4be82456835ed10942e0c49e2820021b01753872787738f556562",
    ),
    (
        46092,
        "000000003f7e00cee468b4f8ba08cdf804480b8f31315295fa1db223d4183718",
    ),
    (
        60880,
        "0000000032ecb49115ca08061cdc29ca7bc9036549d81ecb8f47fd6630cd584e",
    ),
    (
        71270,
        "000000001ff29e42c75e57fde60b0fd624c2522bd782a792016fa89f4f0a40c7",
    ),
    (
        155369,
        "000000065f542624a28575f960ba5d049f8a9be17996767c0911b20cf508177e",
    ),
    (
        239007,
        "0000000000ea3dad03ca3273aa758085933d6e01ea7fc0a560b81c8c137e21c3",
    ),
    (
        351634,
        "00000000000084b537f65746dbd28a0abc87adadad97231c7b8bb054027a31f6",
    ),
    (
        434550,
        "0000000000060688d53e999a30ad6165fe2d18262820b597aab2f68eaea91359",
    ),
    (
        565694,
        "06604fd50f43cd8b77ada61c5a761a7e0d1ac0c0b2989a751e3089bb6fcc3748",
    ),
    (
        627453,
        "27e250658705ddb55129e94f615b36f344f0de1648f1ec286b5562d85befe96a",
    ),
    (
        681173,
        "9a5616190f4ef00470ca4ca2cf40e893a16fbc16e92993ed23db7003f84e8c8d",
    ),
    (
        946279,
        "000000000023a0d2a571f156b4ca4c0817f692785b8246b33524d7565448e9d6",
    ),
    (
        1028909,
        "00000000013a5ce77d53f98a20bcfd32881395d014a63de9adb4ca0dbb6204bf",
    ),
    (
        1308357,
        "00000000002603b2d186c8b6bd9f2c8cb64eb04b21288ae7d9f7b4ea6a029f6c",
    ),
    (
        1378569,
        "0000000009c991a4373bfc543b0291daa57ac2c53cd234ef4fcfa62b49a4443b",
    ),
];

use super::{Node, Result};
use crate::{Hash, Network, block::vector};
use secp256k1::{Message, PublicKey, ecdsa::Signature};

// CSyncCheckpoint::strMasterPubKey. Only the public verification key.
const MASTER: &str = "04fe7e627322f81286be111dd5280f32827911128d20d1f54c5078a9bcbb31e41d94e625b9623dca5e3879edb9268a2037954a61d78d539b3d2355f1160f1c87eb";

fn verify(node: &Node, mut raw: &[u8], master: PublicKey) -> Result<Hash> {
    let message = vector(&mut raw)?;
    let der = vector(&mut raw)?;
    if !raw.is_empty() || message.len() != 36 || message[..4] != 1i32.to_le_bytes() {
        return Err("invalid signed checkpoint".into());
    }
    let mut sig = Signature::from_der(der).map_err(|_| "invalid checkpoint DER")?;
    sig.normalize_s();
    let digest = Message::from_digest(Network::Main.hash(message));
    node.verifier
        .verify_ecdsa(digest, &sig, &master)
        .map_err(|_| "invalid checkpoint signature")?;
    Ok(message[4..].try_into()?)
}
pub(super) fn record(node: &Node, raw: &[u8]) -> Result<()> {
    let key = MASTER.parse().map_err(|_| "invalid checkpoint key")?;
    let hash = verify(node, raw, key)?;
    // Only constrains reorgs once that block has been independently verified.
    node.db
        .execute("INSERT OR IGNORE INTO anchors(hash) VALUES(?)", [hash])?;
    Ok(())
}

#[test]
fn only_signed_sync_checkpoints_are_recorded() -> Result<()> {
    let node = Node::open(Network::Main, std::path::Path::new(":memory:"))?;
    let ctx = secp256k1::Secp256k1::new();
    let private = secp256k1::SecretKey::from_byte_array([9; 32]).unwrap();
    let mut msg = 1i32.to_le_bytes().to_vec();
    msg.extend(node.tip().1);
    let sig = ctx
        .sign_ecdsa(Message::from_digest(Network::Main.hash(&msg)), &private)
        .serialize_der();
    let mut raw = vec![36];
    raw.extend(msg);
    raw.push(sig.len() as u8);
    raw.extend(sig.as_ref());
    assert_eq!(verify(&node, &raw, private.public_key(&ctx))?, node.tip().1);
    assert_eq!(
        record(&node, &raw).unwrap_err().to_string(),
        "invalid checkpoint signature"
    );
    assert!(!node.db.prepare("SELECT 1 FROM anchors")?.exists([])?);
    Ok(())
}
