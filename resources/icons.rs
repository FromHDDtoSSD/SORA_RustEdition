//! Optional resource compiler. From resources/ run rustc icons.rs, then
//! convert SorachanCoin.png -depth 8 rgba:- | ./icons
//! Normal application builds use the checked-in ICO. No image library is
//! linked into the wallet. Preserve the original PNG including the wordmark.
use std::{
    fs,
    io::{self, Read},
};

fn dib(rgba: &[u8], side: usize) -> Vec<u8> {
    let stride = side.div_ceil(32) * 4;
    let mut mask = vec![0u8; stride * side];
    let mut data = Vec::new();
    for field in [
        40u32,
        side as u32,
        2 * side as u32,
        1 | (32 << 16),
        0,
        (side * side * 4) as u32,
        0,
        0,
        0,
        0,
    ] {
        data.extend(field.to_le_bytes());
    }
    // Win32 icons need a transparent AND mask for legacy surfaces and
    // straight BGRA for alpha-aware shells. Clip exactly to the coin rim.
    for y in (0..side).rev() {
        for x in 0..side {
            let mut rgb = [0u32; 3];
            let mut alpha = 0;
            let mut count = 0;
            for sy in y * 256 / side..(y + 1) * 256 / side {
                for sx in x * 256 / side..(x + 1) * 256 / side {
                    count += 1;
                    let dx = 2 * sx as i32 - 255;
                    let dy = 2 * sy as i32 - 255;
                    if dx * dx + dy * dy > 240 * 240 {
                        continue;
                    }
                    let p = &rgba[(sy * 256 + sx) * 4..][..4];
                    let a = u32::from(p[3]);
                    alpha += a;
                    for i in 0..3 {
                        rgb[i] += a * u32::from(p[i]);
                    }
                }
            }
            let coverage = (alpha + count / 2) / count;
            if coverage == 0 {
                mask[(side - 1 - y) * stride + x / 8] |= 128 >> (x % 8);
                data.extend([0; 4]);
            } else {
                let [r, g, b] = rgb.map(|v| ((v + alpha / 2) / alpha) as u8);
                data.extend([b, g, r, coverage as u8]);
            }
        }
    }
    data.extend(mask);
    data
}
fn main() -> io::Result<()> {
    let png = include_bytes!("SorachanCoin.png");
    assert_eq!(&png[16..24], &[0, 0, 1, 0, 0, 0, 1, 0]);
    let mut pixels = Vec::new();
    io::stdin().read_to_end(&mut pixels)?;
    assert_eq!(pixels.len(), 256 * 256 * 4);
    let sizes = [16, 20, 24, 32, 40, 46, 48, 64, 96, 128, 256];
    let mut ico = vec![0, 0, 1, 0, sizes.len() as u8, 0];
    let mut data = Vec::new();
    for size in sizes {
        let b = dib(&pixels, size);
        let offset = 6 + sizes.len() * 16 + data.len();
        ico.extend([size as u8, size as u8, 0, 0, 1, 0, 32, 0]);
        ico.extend((b.len() as u32).to_le_bytes());
        ico.extend((offset as u32).to_le_bytes());
        data.extend(b);
    }
    ico.extend(data);
    fs::write("SorachanCoin.ico", ico)?;
    let n = png.len() as u32;
    let mut icns = b"icns".to_vec();
    icns.extend((n + 16).to_be_bytes());
    icns.extend(b"ic08");
    icns.extend((n + 8).to_be_bytes());
    icns.extend(png);
    fs::write("SorachanCoin.icns", icns)
}
