//! Legacy CTransactionSignatureSerializer, and a deliberately bounded set of
//! spend templates. Unknown programs must never yield successful validation.
use super::Result;
use crate::{
    Hash, Network,
    block::{OutPoint, Output, Transaction, fixed, take},
};
use ripemd::Ripemd160;
use secp256k1::{Message, PublicKey, Secp256k1, VerifyOnly, ecdsa::Signature};
use sha2::{Digest, Sha256};

pub fn hash160(data: &[u8]) -> [u8; 20] {
    Ripemd160::digest(Sha256::digest(data)).into()
}

pub fn compact(buf: &mut Vec<u8>, n: usize) {
    match n {
        0..=252 => buf.push(n as u8),
        253..=65535 => {
            buf.push(253);
            buf.extend((n as u16).to_le_bytes());
        }
        _ => {
            buf.push(254);
            buf.extend((n as u32).to_le_bytes());
        }
    }
}
fn bytes(buf: &mut Vec<u8>, data: &[u8]) {
    compact(buf, data.len());
    buf.extend(data);
}
fn input(buf: &mut Vec<u8>, prev: &OutPoint, script: &[u8], seq: u32) {
    buf.extend(prev.txid);
    buf.extend(prev.index.to_le_bytes());
    bytes(buf, script);
    buf.extend(seq.to_le_bytes());
}
pub(super) fn output(buf: &mut Vec<u8>, out: &Output) {
    buf.extend(out.amount.to_le_bytes());
    bytes(buf, &out.script);
}
pub fn encode(time: u32, inputs: &[OutPoint], scripts: &[Vec<u8>], outputs: &[Output]) -> Vec<u8> {
    let mut buf = 1i32.to_le_bytes().to_vec();
    buf.extend(time.to_le_bytes());
    compact(&mut buf, inputs.len());
    for (i, prev) in inputs.iter().enumerate() {
        input(&mut buf, prev, &scripts[i], u32::MAX);
    }
    compact(&mut buf, outputs.len());
    for out in outputs {
        output(&mut buf, out);
    }
    buf.extend(0u32.to_le_bytes());
    buf
}
pub fn sighash(
    net: Network,
    tx: &Transaction,
    index: usize,
    code: &[u8],
    kind: u8,
) -> Result<Message> {
    let mode = kind & 31;
    if !matches!(mode, 1..=3) || kind & 0x60 != 0 || (mode == 3 && index >= tx.outputs.len()) {
        return Err("unsupported signature hash type".into());
    }
    let anyone = kind & 128 != 0;
    let mut buf = tx.version.to_le_bytes().to_vec();
    buf.extend(tx.time.to_le_bytes());
    compact(&mut buf, if anyone { 1 } else { tx.inputs.len() });
    for (i, prev) in tx.inputs.iter().enumerate() {
        if anyone && i != index {
            continue;
        }
        let seq = if i != index && mode != 1 {
            0
        } else {
            tx.sequences[i]
        };
        input(&mut buf, prev, if i == index { code } else { &[] }, seq);
    }
    let n = match mode {
        2 => 0,
        3 => index + 1,
        _ => tx.outputs.len(),
    };
    compact(&mut buf, n);
    for (i, out) in tx.outputs.iter().take(n).enumerate() {
        if mode == 3 && i != index {
            buf.extend([255; 8]);
            buf.push(0);
        } else {
            output(&mut buf, out);
        }
    }
    buf.extend(tx.lock_time.to_le_bytes());
    buf.extend(u32::from(kind).to_le_bytes());
    Ok(Message::from_digest(net.hash(&buf)))
}
pub fn p2pk(key: &[u8]) -> Vec<u8> {
    [&[key.len() as u8][..], key, &[0xac]].concat()
}
fn extract_key(code: &[u8]) -> Option<&[u8]> {
    match code {
        [len @ (33 | 65), key @ .., 0xac] if *len as usize == key.len() => Some(key),
        _ => None,
    }
}
pub(super) fn next<'a>(buf: &mut &'a [u8]) -> Result<(u8, &'a [u8])> {
    let op = fixed::<1>(buf)?[0];
    let n = match op {
        0..=75 => op as usize,
        76 => fixed::<1>(buf)?[0] as usize,
        77 => u16::from_le_bytes(fixed(buf)?) as usize,
        78 => u32::from_le_bytes(fixed(buf)?) as usize,
        _ => 0,
    };
    Ok((op, take(buf, n)?))
}
pub fn sigops(mut code: &[u8], accurate: bool) -> usize {
    let mut count = 0;
    let mut last = 0;
    while let Ok((op, _)) = next(&mut code) {
        count += match op {
            0xac | 0xad => 1,
            0xae | 0xaf if accurate && (81..=96).contains(&last) => (last - 80) as usize,
            0xae | 0xaf => 20,
            _ => 0,
        };
        last = op;
    }
    count
}
pub(super) fn verify(
    ctx: &Secp256k1<VerifyOnly>,
    msg: Message,
    der: &[u8],
    key: &[u8],
) -> Result<()> {
    let mut sig = Signature::from_der(der).map_err(|_| "invalid DER signature")?;
    sig.normalize_s();
    let pk = PublicKey::from_slice(key).map_err(|_| "invalid public key")?;
    ctx.verify_ecdsa(msg, &sig, &pk)
        .map_err(|_| "bad ECDSA signature".into())
}
pub fn block_signature(
    ctx: &Secp256k1<VerifyOnly>,
    hash: Hash,
    signature: &[u8],
    stake: &Transaction,
) -> Result<()> {
    let key = extract_key(&stake.outputs[1].script).ok_or("stake must pay to public key")?;
    verify(ctx, Message::from_digest(hash), signature, key)
}
pub fn spend(
    ctx: &Secp256k1<VerifyOnly>,
    net: Network,
    tx: &Transaction,
    i: usize,
    prev: &[u8],
    amount: u64,
) -> Result<usize> {
    if tx.version == super::batch::VERSION {
        return Err("SQM1 requires full transaction verification".into());
    }
    let mut stack = Vec::new();
    let mut buf = &tx.scripts[i][..];
    if buf.len() > 10000 || prev.len() > 10000 {
        return Err("oversize script".into());
    }
    while !buf.is_empty() {
        let (op, data) = next(&mut buf)?;
        if op == 0xb3 && buf.is_empty() && matches!(prev, [0x76, 0xa9, 20, .., 0x88, 0xac]) {
            super::qai::legacy(net, &stack)?;
            break;
        }
        if op > 78 || data.len() > 520 || stack.len() >= 1000 {
            return Err("unsupported scriptSig".into());
        }
        stack.push(data);
    }
    let mut extra = 0;
    let mut code = prev;
    let mut wrapped = false;
    if let [0xa9, 20, id @ .., 0x87] = prev
        && id.len() == 20
    {
        wrapped = true;
        code = stack.pop().ok_or("missing redeem script")?;
        if hash160(code) != id {
            return Err("redeem script hash mismatch".into());
        }
        extra = sigops(code, true);
    }
    let witness = tx.witness.get(i).map(Vec::as_slice).unwrap_or_default();
    let v0 = super::witness::program(code);
    let witness_code;
    if v0 {
        if (wrapped
            && (tx.scripts[i].len() != code.len() + 1 || tx.scripts[i][0] as usize != code.len()))
            || (!wrapped && !tx.scripts[i].is_empty())
        {
            return Err("unexpected witness scriptSig".into());
        }
        (witness_code, stack) = super::witness::unpack(code, witness)?;
        code = &witness_code;
        extra = sigops(code, true);
    } else if !witness.is_empty() {
        return Err("witness for non-witness output".into());
    }
    // Serialized CScriptQai data has no independent spending authority.
    // Verify the actual QAI proof in scriptSig even if an extension exists.
    if !v0 && super::qai::matches(code) {
        super::qai::verify(ctx, net, tx, i, code, &stack)?;
        return Ok(extra);
    }
    let check = |sig: &[u8], key: &[u8]| -> Result<()> {
        let (&kind, der) = sig.split_last().ok_or("empty signature")?;
        let msg = if v0 {
            if key.len() != 33 {
                return Err("uncompressed witness key".into());
            }
            super::witness::sighash(net, tx, i, code, amount, kind)?
        } else {
            sighash(net, tx, i, code, kind)?
        };
        verify(ctx, msg, der, key)
    };
    let mut program = code;
    // Optional absolute timelock followed by DROP and a standard template.
    if let Ok((1..=5, number)) = next(&mut program)
        && program.starts_with(&[0xb1, 0x75])
    {
        let mut lo = [0; 8];
        lo[..number.len()].copy_from_slice(number);
        let lock = u64::from_le_bytes(lo);
        if number[number.len() - 1] & 128 != 0
            || lock > u64::from(tx.lock_time)
            || (lock < 500_000_000) != (tx.lock_time < 500_000_000)
            || tx.sequences[i] == u32::MAX
        {
            return Err("absolute timelock unsatisfied".into());
        }
        program = &program[2..];
    } else {
        program = code;
    }
    if let Some(key) = extract_key(program) {
        check(stack.pop().ok_or("missing signature")?, key)?;
        if v0 && !stack.is_empty() {
            return Err("unclean witness stack".into());
        }
    } else if let [0x76, 0xa9, 20, id @ .., 0x88, 0xac] = program
        && id.len() == 20
    {
        let key = stack.pop().ok_or("missing public key")?;
        if hash160(key) != id {
            return Err("public key hash mismatch".into());
        }
        check(stack.pop().ok_or("missing signature")?, key)?;
        if v0 && !stack.is_empty() {
            return Err("unclean witness stack".into());
        }
    } else if let [m @ 81..=96, keys @ .., n @ 81..=96, 0xae] = program {
        let (m, n) = ((m - 80) as usize, (n - 80) as usize);
        if m > n || stack.len() != m + 1 || !stack[0].is_empty() {
            return Err("unsupported multisig or QAI script".into());
        }
        let mut keys = keys;
        let mut matched = 0;
        for _ in 0..n {
            let (_, key) = next(&mut keys)?;
            if super::qai::marker(key) {
                return Err("unrecognized QAI program".into());
            }
            PublicKey::from_slice(key).map_err(|_| "unsupported multisig key")?;
            if matched < m && check(stack[matched + 1], key).is_ok() {
                matched += 1;
            }
        }
        if matched != m || !keys.is_empty() {
            return Err("invalid multisig".into());
        }
    } else {
        return Err("unsupported spend script".into());
    }
    Ok(extra)
}
