//! GGML row storage. Decode once; both backends use the same FP32 values.
pub(super) fn block(kind: u32) -> Option<(usize, usize)> {
    Some(match kind {
        0 => (1, 4),
        1 | 30 => (1, 2),
        2 => (32, 18),
        3 => (32, 20),
        6 => (32, 22),
        7 => (32, 24),
        8 => (32, 34),
        12 => (256, 144),
        13 => (256, 176),
        14 => (256, 210),
        _ => return None,
    })
}
fn half(b: &[u8]) -> f32 {
    let h = u16::from_le_bytes([b[0], b[1]]) as u32;
    let sign = (h & 0x8000) << 16;
    match (h >> 10) & 31 {
        0 => f32::from_bits(sign | 0x3380_0000) * ((h & 1023) as f32),
        31 => f32::NAN,
        _ => f32::from_bits(sign | (((h & 32767) + (112 << 10)) << 13)),
    }
}
pub(super) fn decode(kind: u32, bytes: &[u8], values: &mut [f32]) {
    let (width, size) = block(kind).expect("validated GGML type");
    for (b, y) in bytes.chunks_exact(size).zip(values.chunks_exact_mut(width)) {
        match kind {
            0 => y[0] = f32::from_le_bytes(b.try_into().unwrap()),
            1 => y[0] = half(b),
            30 => y[0] = f32::from_le_bytes([0, 0, b[0], b[1]]),
            2 | 3 | 6 | 7 => {
                let d = half(b);
                let m = if kind % 2 == 1 {
                    half(&b[2..])
                } else if kind == 2 {
                    -8. * d
                } else {
                    -16. * d
                };
                let q = &b[size - 16..];
                for (i, v) in y.iter_mut().enumerate() {
                    let mut n = (q[i % 16] >> (4 * (i / 16))) & 15;
                    if kind >= 6 {
                        n |= ((b[size - 20 + i / 8] >> (i % 8)) & 1) << 4
                    }
                    *v = d * f32::from(n) + m;
                }
            }
            8 => {
                let d = half(b);
                for (v, &n) in y.iter_mut().zip(&b[2..]) {
                    *v = d * f32::from(n as i8);
                }
            }
            12 | 13 => {
                let (d, m, s, q) = (half(b), half(&b[2..]), &b[4..16], &b[size - 128..]);
                for (g, group) in y.as_chunks_mut::<32>().0.iter_mut().enumerate() {
                    let (scale, min) = if g < 4 {
                        (s[g] & 63, s[g + 4] & 63)
                    } else {
                        (
                            (s[g + 4] & 15) | ((s[g - 4] >> 6) << 4),
                            (s[g + 4] >> 4) | ((s[g] >> 6) << 4),
                        )
                    };
                    let (dx, offset) = (d * f32::from(scale), m * f32::from(min));
                    for (i, v) in group.iter_mut().enumerate() {
                        let mut n = (q[g / 2 * 32 + i] >> (4 * (g % 2))) & 15;
                        if kind == 13 {
                            n |= ((b[16 + i] >> g) & 1) << 4;
                        }
                        *v = dx * f32::from(n) - offset;
                    }
                }
            }
            14 => {
                let d = half(&b[208..]);
                for (g, group) in y.as_chunks_mut::<32>().0.iter_mut().enumerate() {
                    for (i, v) in group.iter_mut().enumerate() {
                        let lo = (b[g / 4 * 64 + (g % 2) * 32 + i] >> ((g % 4) / 2 * 4)) & 15;
                        let hi = (b[128 + g / 4 * 32 + i] >> (g % 4 * 2)) & 3;
                        let n = (lo | (hi << 4)) as i8 - 32;
                        *v = d * f32::from(b[192 + g * 2 + i / 16] as i8) * f32::from(n);
                    }
                }
            }
            _ => unreachable!(),
        }
    }
}

#[test]
fn packed_values() {
    assert_eq!(half(&[1, 0]), 2f32.powi(-24));
    assert_eq!(half(&[0, 188]), -1.);
    assert!(!half(&[0, 124]).is_finite());
    let mut y = [0.; 256];
    for kind in [2, 3, 6, 7, 8, 12, 13, 14] {
        let (n, len) = block(kind).unwrap();
        let mut x = vec![0; len];
        x[1] = 60;
        if kind == 14 {
            x[209] = 60;
            x[192] = 255;
        }
        if kind == 12 || kind == 13 {
            x[4] = 2;
            x[len - 128] = 5
        }
        decode(kind, &x, &mut y[..n]);
        assert_eq!(
            y[0],
            match kind {
                2 => -8.,
                6 => -16.,
                12 | 13 => 10.,
                14 => 32.,
                _ => 0.,
            }
        );
    }
}
