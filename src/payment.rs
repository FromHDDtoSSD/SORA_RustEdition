//! Address formats in src/address/key_io.* and the original Qt payment URI.
use crate::Network;
use bech32::{Bech32, Hrp, primitives::decode::CheckedHrpstring};
use num_bigint::BigUint;
use qrcodegen::{QrCode, QrCodeEcc};
use std::fmt::Write;

pub const COIN: u64 = 1_000_000;
pub const MAX_MONEY: u64 = 8_000_000 * COIN;
const ALPHABET: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
type Result<T> = std::result::Result<T, &'static str>;

/// Positive payment amount in micro-SORA. No floating-point conversion.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Amount(u64);

impl Amount {
    pub fn units(self) -> u64 {
        self.0
    }
}
impl std::str::FromStr for Amount {
    type Err = &'static str;
    fn from_str(s: &str) -> Result<Self> {
        let (integer, fraction) = s.split_once('.').unwrap_or((s, ""));
        if integer.is_empty()
            || s.len() > 32
            || s.ends_with('.')
            || fraction.len() > 6
            || !integer
                .bytes()
                .chain(fraction.bytes())
                .all(|v| v.is_ascii_digit())
        {
            return Err("Use a positive amount with up to 6 decimals");
        }
        let whole = integer
            .parse::<u64>()
            .ok()
            .filter(|n| *n <= MAX_MONEY / COIN)
            .ok_or("Amount out of range")?;
        let part = fraction
            .bytes()
            .fold(0u64, |n, v| n * 10 + (v - b'0') as u64);
        let amount = whole * COIN + part * 10u64.pow(6 - fraction.len() as u32);
        if !(1..=MAX_MONEY).contains(&amount) {
            return Err("Amount out of range");
        }
        Ok(Self(amount))
    }
}
pub fn format_units(units: i64) -> String {
    let n = units.unsigned_abs();
    let mut s = format!(
        "{}{}.{:06}",
        if units < 0 { "-" } else { "" },
        n / COIN,
        n % COIN
    );
    for _ in 0..4 {
        if s.ends_with('0') {
            s.pop();
        } else {
            break;
        }
    }
    s
}
impl std::fmt::Display for Amount {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&format_units(self.0 as i64))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Address {
    Key([u8; 20]),
    Script([u8; 20]),
    Qai([u8; 20]),
}
impl Network {
    fn prefixes(self) -> (u8, u8, &'static str) {
        match self {
            Self::Main => (63, 20, "sora"),
            Self::Test => (23, 196, "sora2hash"),
        }
    }
    pub fn address(self, s: &str) -> Result<Address> {
        let (key, script, hrp) = self.prefixes();
        if s.starts_with("0x") {
            return Err("EthID requires a wallet script mapping");
        }
        if s.starts_with(hrp) && s.as_bytes().get(hrp.len()) == Some(&b'1') {
            if s.len() != hrp.len() + 39 || s.bytes().any(|c| c.is_ascii_uppercase()) {
                return Err("Invalid QAI address length or case");
            }
            let data = CheckedHrpstring::new::<Bech32>(s).map_err(|_| "Invalid QAI checksum")?;
            let bytes = data
                .byte_iter()
                .collect::<Vec<_>>()
                .try_into()
                .map_err(|_| "Invalid QAI payload")?;
            return Ok(Address::Qai(bytes));
        }
        if !(33..=35).contains(&s.len()) || s.starts_with('1') {
            return Err("Invalid address length or network");
        }
        let digits = s
            .bytes()
            .map(|b| ALPHABET.iter().position(|x| *x == b).map(|x| x as u8))
            .collect::<Option<Vec<_>>>()
            .ok_or("Invalid Base58 address")?;
        let bytes = BigUint::from_radix_be(&digits, 58)
            .ok_or("Invalid address")?
            .to_bytes_be();
        if bytes.len() != 25 || self.hash(&bytes[..21])[..4] != bytes[21..] {
            return Err("Invalid address checksum or network");
        }
        let id = bytes[1..21].try_into().unwrap();
        match bytes[0] {
            v if v == key => Ok(Address::Key(id)),
            v if v == script => Ok(Address::Script(id)),
            _ => Err("Unsupported address prefix"),
        }
    }
}

impl Address {
    pub fn encode(self, net: Network) -> String {
        let (key, script, hrp) = net.prefixes();
        let (version, id) = match self {
            Self::Key(id) => (key, id),
            Self::Script(id) => (script, id),
            Self::Qai(id) => {
                return bech32::encode::<Bech32>(Hrp::parse(hrp).unwrap(), &id).unwrap();
            }
        };
        let mut bytes = vec![version];
        bytes.extend(id);
        bytes.extend(&net.hash(&bytes)[..4]);
        BigUint::from_bytes_be(&bytes)
            .to_radix_be(58)
            .iter()
            .map(|v| ALPHABET[*v as usize] as char)
            .collect()
    }
    pub fn script_pubkey(self) -> Vec<u8> {
        match self {
            Self::Key(id) => [&[0x76, 0xa9, 20][..], &id, &[0x88, 0xac]].concat(),
            Self::Script(id) | Self::Qai(id) => [&[0xa9, 20][..], &id, &[0x87]].concat(),
        }
    }
}

pub fn uri(
    net: Network,
    address: &str,
    amount: &str,
    label: &str,
    message: &str,
) -> Result<String> {
    net.address(address)?;
    let mut s = format!("SorachanCoin:{address}");
    if !amount.is_empty() {
        write!(s, "?amount={}", amount.parse::<Amount>()?).unwrap();
    }
    for (key, value) in [("label", label), ("message", message)] {
        if value.is_empty() {
            continue;
        }
        if value.len() > 255 {
            return Err("Payment URI exceeds 255 characters");
        }
        s.push(if s.contains('?') { '&' } else { '?' });
        s.push_str(key);
        s.push('=');
        for v in value.bytes() {
            if v.is_ascii_alphanumeric() || b"-._~".contains(&v) {
                s.push(v as char);
            } else {
                write!(s, "%{v:02X}").unwrap();
            }
        }
    }
    if s.len() > 255 {
        return Err("Payment URI exceeds 255 characters");
    }
    Ok(s)
}

pub struct Qr(QrCode);
impl Qr {
    pub fn new(uri: &str) -> Result<Self> {
        if uri.len() > 255 {
            return Err("Payment URI exceeds 255 characters");
        }
        QrCode::encode_text(uri, QrCodeEcc::Low)
            .map(Self)
            .map_err(|_| "QR encoding failed")
    }
    pub fn side(&self) -> i32 {
        self.0.size() + 8
    }
    pub fn dark(&self, x: i32, y: i32) -> bool {
        self.0.get_module(x - 4, y - 4)
    }
    pub fn svg(&self) -> String {
        let n = self.side();
        let mut s = format!(
            r#"<svg xmlns="http://www.w3.org/2000/svg" width="512" height="512" viewBox="0 0 {n} {n}" shape-rendering="crispEdges"><rect width="100%" height="100%" fill="white"/><path d=""#
        );
        for y in 0..n {
            for x in 0..n {
                if self.dark(x, y) {
                    write!(s, "M{x} {y}h1v1h-1z").unwrap();
                }
            }
        }
        s.push_str("\"/></svg>");
        s
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const ADDRESS: &str = "SMJ2EsMn4iEfrGr1c7hW9KnykTxwffDZkM";
    #[test]
    fn base58_vectors() {
        let id = std::array::from_fn(|i| i as u8);
        for (net, a, s) in [
            (Network::Main, Address::Key(id), ADDRESS),
            (
                Network::Main,
                Address::Script(id),
                "93m5uCYPXxJzgdrHZ5NoHw69gmtP8J8HoU",
            ),
            (
                Network::Test,
                Address::Key(id),
                "AFmtrXSFfVhd8wGYdLNkkJuWaHfDHob6HQ",
            ),
            (
                Network::Test,
                Address::Script(id),
                "2MsFFCK16VhsCcvPXruztdzzcTZEQHQRaPq",
            ),
        ] {
            assert_eq!(a.encode(net), s);
            assert_eq!(net.address(s), Ok(a));
        }
        assert!(
            Network::Main
                .address(&format!("{}1", &ADDRESS[..33]))
                .is_err()
        );
        assert!(Network::Test.address(ADDRESS).is_err());
    }
    #[test]
    fn qai() {
        for net in [Network::Main, Network::Test] {
            let a = Address::Qai([0x81; 20]);
            let s = a.encode(net);
            assert_eq!(net.address(&s), Ok(a));
            assert!(net.address(&s.to_ascii_uppercase()).is_err());
            let bad = bech32::encode::<bech32::Bech32m>(
                Hrp::parse(net.prefixes().2).unwrap(),
                &[0x81; 20],
            )
            .unwrap();
            assert!(net.address(&bad).is_err());
        }
    }
    #[test]
    fn units() {
        for (s, formatted) in [
            ("0.000001", "0.000001"),
            ("1.230000", "1.23"),
            ("8000000", "8000000.00"),
            ("1.1", "1.10"),
        ] {
            assert_eq!(s.parse::<Amount>().unwrap().to_string(), formatted);
        }
        for s in [
            "",
            "-1",
            "0",
            "1e-6",
            "1.0.1",
            "8000000.000001",
            "0.0000001",
            "18446744073709551615",
            "NaN",
        ] {
            assert!(s.parse::<Amount>().is_err());
        }
    }
    #[test]
    fn payment_request() {
        let s = uri(Network::Main, ADDRESS, "2", "空 &", "?").unwrap();
        assert_eq!(
            s,
            format!("SorachanCoin:{ADDRESS}?amount=2.00&label=%E7%A9%BA%20%26&message=%3F")
        );
        assert!(uri(Network::Main, ADDRESS, "", &"a".repeat(210), "").is_err());
        let qr = Qr::new(&s).unwrap();
        assert!(qr.dark(4, 4));
        assert!(!qr.dark(3, 4));
        assert!(qr.svg().ends_with("/></svg>"));
    }
}
