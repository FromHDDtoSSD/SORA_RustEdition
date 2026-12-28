//! Static C ABI for src/consensus/qai_batch.h. No wallet keys cross this boundary.
use sorachan::{Network, node::batch};
use std::{panic::catch_unwind, slice};

/// # Safety
/// The caller supplies three non-overlapping readable buffers for the duration
/// of this call. The anchor is 32 bytes, raw and previous have their indicated
/// lengths. No references escape. Return 1 only after full verification.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sora_sqm1_verify(
    testnet: u32,
    height: u32,
    anchor: *const u8,
    raw: *const u8,
    len: usize,
    previous: *const u8,
    size: usize,
) -> i32 {
    if testnet > 1
        || anchor.is_null()
        || raw.is_null()
        || previous.is_null()
        || !(1..batch::MAX_BYTES).contains(&len)
        || !(62..=31 * batch::MAX_INPUTS).contains(&size)
    {
        return 0;
    }
    catch_unwind(|| {
        let net = if testnet == 1 {
            Network::Test
        } else {
            Network::Main
        };
        // SAFETY: readable C++ buffers as documented above. Sizes checked before use.
        let (anchor, raw, prev) = unsafe {
            (
                anchor.cast::<[u8; 32]>().read(),
                slice::from_raw_parts(raw, len),
                slice::from_raw_parts(previous, size),
            )
        };
        i32::from(batch::validate(net, height, Some(anchor), raw, prev).is_ok())
    })
    .unwrap_or(0)
}
