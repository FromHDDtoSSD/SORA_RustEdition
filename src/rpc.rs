//! Local JSON-RPC client for src/rpc/bitcoinrpc.cpp. There is no automatic
//! retry: a lost reply to sendtoaddress does not imply a failed transfer.
use crate::{
    Network,
    block::{Header, genesis},
    display_hash,
    payment::{Amount, COIN, MAX_MONEY, format_units},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::Value;
use std::{
    fs::File,
    io::{BufRead, BufReader, Read, Write},
    net::{Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
    time::Duration,
};

type Result<T> = std::result::Result<T, &'static str>;
#[cfg(feature = "gui")]
mod pipe;
pub struct Client {
    #[cfg(all(feature = "gui", feature = "daemon"))]
    core: Option<crate::node::Core>,
    #[cfg(feature = "gui")]
    pipe: Option<std::sync::Mutex<pipe::Pipe>>,
    net: Network,
    pub(crate) port: u16,
    pub(crate) auth: String,
}
pub struct Summary {
    pub balance: String,
    pub stake: String,
    pub height: u64,
    pub peers: u64,
}
pub fn default_conf() -> Option<PathBuf> {
    let (home, folder) = if cfg!(windows) {
        ("APPDATA", "SorachanCoin")
    } else {
        ("HOME", ".SorachanCoin")
    };
    Some(
        PathBuf::from(std::env::var_os(home)?)
            .join(folder)
            .join("SorachanCoin.conf"),
    )
}

const BAD: &str = "Invalid soracoind response";
const IO: &str = "Local RPC connection failed";
const CONF: &str = "Check SorachanCoin.conf and local RPC settings";
const UNKNOWN: &str = "Send status unknown. Check transaction history before retrying.";
const MAX_BODY: usize = 2 * 1024 * 1024;

fn rpc_amount(v: &Value) -> Result<String> {
    // C++ ValueFromAmount returns a double. Only use this for display.
    let n = v.as_f64().ok_or(BAD)? * COIN as f64;
    if !n.is_finite() || n.abs() > MAX_MONEY as f64 || (n.round() - n).abs() > 0.01 {
        return Err(BAD);
    }
    Ok(format_units(n.round() as i64))
}

impl Client {
    pub fn load(net: Network, path: &Path) -> Result<Self> {
        let mut text = String::new();
        File::open(path)
            .map_err(|_| CONF)?
            .take(65537)
            .read_to_string(&mut text)
            .map_err(|_| CONF)?;
        if text.len() > 65536 {
            return Err(CONF);
        }
        Self::parse(net, &text)
    }
    fn parse(net: Network, text: &str) -> Result<Self> {
        let (mut user, mut pass, mut port) = ("", "", net.rpc_port());
        if text.contains('\0') {
            return Err(CONF);
        }
        for line in text.lines() {
            let line = line.split('#').next().unwrap_or("").trim();
            if line.is_empty() || line.starts_with(';') {
                continue;
            }
            let (k, v) = line.split_once('=').ok_or(CONF)?;
            let v = v.trim();
            match k.trim() {
                "rpcuser" => user = v,
                "rpcpassword" => pass = v,
                "rpcport" => port = v.parse().map_err(|_| CONF)?,
                "rpcconnect" if !matches!(v, "localhost" | "127.0.0.1") => {
                    return Err("Only loopback RPC is supported");
                }
                "rpcssl" if !matches!(v, "0" | "false") => {
                    return Err("TLS requested. Refusing plaintext fallback");
                }
                "testnet" if v != if net == Network::Test { "1" } else { "0" } => {
                    return Err("Network configuration mismatch");
                }
                _ => {}
            }
        }
        if user.is_empty() || user.contains(':') || pass.is_empty() || port == 0 {
            return Err(CONF);
        }
        Ok(Self {
            #[cfg(feature = "gui")]
            pipe: None,
            #[cfg(all(feature = "gui", feature = "daemon"))]
            core: None,
            net,
            port,
            auth: STANDARD.encode(format!("{user}:{pass}")),
        })
    }

    /// Explicit CLI only. Validate a JSON array and preserve the original
    /// numeric spelling. The GUI never forwards arbitrary RPC input.
    pub fn command(&self, method: &str, params: &[u8]) -> Result<Value> {
        if method.is_empty()
            || method.len() > 80
            || !method
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_')
        {
            return Err("Invalid method");
        }
        if params.len() > MAX_BODY {
            return Err("RPC input too large");
        }
        let text = std::str::from_utf8(params)
            .map_err(|_| "Expected JSON array")?
            .trim();
        let text = if text.is_empty() { "[]" } else { text };
        if !matches!(serde_json::from_str::<Value>(text), Ok(Value::Array(_))) {
            return Err("Expected JSON array");
        }
        self.verify_chain()?;
        self.call(method, text)
    }

    fn call(&self, method: &str, params: &str) -> Result<Value> {
        #[cfg(feature = "gui")]
        #[cfg(feature = "daemon")]
        if let Some(core) = &self.core {
            return core.request(method, params).map_err(pipe::desktop_error);
        }
        #[cfg(feature = "gui")]
        if let Some(pipe) = &self.pipe {
            return pipe.lock().map_err(|_| IO)?.request(method, params);
        }
        let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, self.port));
        let timeout = match method {
            "createwallet" | "encryptwallet" | "walletpassphrase" | "getciphermessages"
            | "getmysentmessages" => 60,
            "backupwallet" => 300,
            _ => 10,
        };
        let mut stream =
            crate::wire::Socket::connect(addr, Duration::from_secs(timeout)).map_err(|_| IO)?;
        let body = format!("{{\"method\":\"{method}\",\"params\":{params},\"id\":1}}\n");
        let request = format!(
            "POST / HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\nContent-Type: application/json\r\nAuthorization: Basic {}\r\nContent-Length: {}\r\n\r\n{}",
            self.port,
            self.auth,
            body.len(),
            body
        );
        stream.write_all(request.as_bytes()).map_err(|_| IO)?;
        response(BufReader::new(stream))
    }
    pub fn info(&self) -> Result<Summary> {
        let v = self.call("getinfo", "[]")?;
        if v["testnet"].as_bool() != Some(self.net == Network::Test) {
            return Err("RPC network mismatch");
        }
        Ok(Summary {
            balance: rpc_amount(v.get("automaticbalance").unwrap_or(&v["balance"]))?,
            stake: rpc_amount(&v["stake"])?,
            height: v["blocks"].as_u64().ok_or(BAD)?,
            peers: v["connections"].as_u64().ok_or(BAD)?,
        })
    }
    fn verify_chain(&self) -> Result<()> {
        let header = Header::decode(&genesis(self.net)[..80])?;
        let expected = display_hash(&header.hash(self.net));
        if self.call("getblockhash", "[0]")?.as_str() != Some(&expected) {
            return Err("RPC genesis mismatch");
        }
        Ok(())
    }
    pub fn new_address(&self) -> Result<String> {
        self.receive("getnewaddress")
    }
    pub fn new_qai_address(&self) -> Result<String> {
        self.receive("getnewqaiaddress")
    }
    pub fn new_schnorr_address(&self) -> Result<String> {
        self.receive("getnewschnorraddress")
    }
    pub fn cipher_address(&self) -> Result<String> {
        self.verify_chain()?;
        let value = self.call("getnewcipheraddress", "[]")?;
        let text = value.as_str().ok_or(BAD)?;
        let hrp = if self.net == Network::Main {
            "cipher"
        } else {
            "ciphertest"
        };
        let (prefix, bytes) = bech32::decode(text).map_err(|_| BAD)?;
        if prefix.as_str() != hrp
            || bytes.len() != 32
            || bech32::encode::<bech32::Bech32>(prefix, &bytes).map_err(|_| BAD)? != text
        {
            return Err(BAD);
        }
        Ok(text.to_owned())
    }
    fn message_command(&self, name: &str, args: Value) -> Result<Value> {
        self.verify_chain()?;
        self.call(name, &args.to_string())
    }
    pub fn prepare_cipher(&self, recipient: &str, text: &str, stealth: bool) -> Result<String> {
        let res = self.message_command(
            "prepareciphermessage",
            serde_json::json!([recipient, text, stealth]),
        )?;
        let addr = res.as_str().ok_or(BAD)?;
        if !matches!(self.net.address(addr)?, crate::payment::Address::Qai(_)) {
            return Err(BAD);
        }
        Ok(addr.into())
    }
    pub fn latest_draft(&self) -> Result<String> {
        let list = self.message_command("listcipheraddresses", serde_json::json!([]))?;
        let addr = list
            .as_array()
            .ok_or(BAD)?
            .iter()
            .find(|row| row["retired"] == false)
            .and_then(|row| row["address"].as_str())
            .ok_or("未送信のアドレスはありません。")?;
        self.net.address(addr)?;
        Ok(addr.into())
    }
    pub fn cipher_payment(&self, addr: &str, publish: bool) -> Result<String> {
        self.net.address(addr)?;
        let method = if publish {
            "sendciphermessage"
        } else {
            "fundciphermessage"
        };
        let value = self
            .message_command(method, serde_json::json!([addr]))
            .map_err(|e| match e {
                LOCKED | REJECTED | AUTH => e,
                _ => UNKNOWN,
            })?;
        value
            .as_str()
            .filter(|id| crate::parse_hash(id).is_ok())
            .map(str::to_owned)
            .ok_or(UNKNOWN)
    }
    pub fn messages(&self, recipient: Option<&str>) -> Result<Vec<String>> {
        let rows = if let Some(to) = recipient {
            if to.is_empty() {
                return Err("送信履歴を見るには相手の宛先を入力してください。");
            }
            self.message_command("getmysentmessages", serde_json::json!([to]))?
        } else {
            self.message_command("getciphermessages", serde_json::json!([]))?
        };
        rows.as_array()
            .ok_or(BAD)?
            .iter()
            .take(40)
            .map(|row| {
                let height = row["height"].as_u64().ok_or(BAD)?;
                let text = row["message"].as_str().ok_or(BAD)?;
                let desc = row["reply"].as_str().unwrap_or("なし");
                if desc.len() > 80
                    || !desc.chars().all(|c| c.is_ascii_alphanumeric()) && desc != "なし"
                {
                    return Err(BAD);
                }
                let mut preview: String = text
                    .chars()
                    .take(350)
                    .map(|c| if c.is_control() { ' ' } else { c })
                    .collect();
                if preview.len() < text.len() {
                    preview.push_str("…（全文は RPC で確認）");
                }
                Ok(format!("ブロック高 {height}\n返信先 {desc}\n\n{preview}"))
            })
            .collect()
    }
    pub fn new_fips204_address(&self) -> Result<String> {
        self.receive("getnewfips204address")
    }
    fn receive(&self, method: &str) -> Result<String> {
        self.verify_chain()?;
        let value = self.call(method, "[]")?;
        let address = value.as_str().ok_or(BAD)?;
        let decoded = self.net.address(address)?;
        if method != "getnewaddress" && !matches!(decoded, crate::payment::Address::Qai(_)) {
            return Err("Expected a SORA QAI address");
        }
        Ok(address.to_owned())
    }
    pub fn history(&self) -> Result<Vec<String>> {
        self.verify_chain()?;
        let v = self.call("listtransactions", r#"["*",10]"#)?;
        v.as_array()
            .ok_or(BAD)?
            .iter()
            .rev()
            .take(10)
            .map(|row| {
                let category = row["category"].as_str().ok_or(BAD)?;
                let amount = rpc_amount(&row["amount"])?;
                let confirmations = row["confirmations"].as_i64().unwrap_or_default();
                let tx = row["txid"].as_str().unwrap_or("");
                if category.len() > 32
                    || !category
                        .bytes()
                        .all(|v| v.is_ascii_alphabetic() || v == b'-')
                    || !tx.bytes().all(|v| v.is_ascii_hexdigit())
                    || tx.len() > 64
                {
                    return Err(BAD);
                }
                Ok(format!(
                    "{category:<12} {amount:>15} SORA    {confirmations:>6} conf.   {tx}"
                ))
            })
            .collect()
    }
    /// Only call with the exact destination and amount the user confirmed.
    pub fn send(&self, address: &str, amount: Amount) -> Result<String> {
        self.net.address(address)?;
        self.verify_chain()?;
        let valid = self.call("validateaddress", &format!(r#"["{address}"]"#))?;
        if valid["isvalid"] != true {
            return Err("Destination rejected by soracoind");
        }
        let params = format!(r#"["{address}",{amount}]"#);
        let result = self
            .call("sendtoaddress", &params)
            .map_err(|err| match err {
                LOCKED | REJECTED | AUTH => err,
                _ => UNKNOWN,
            })?;
        let txid = result
            .as_str()
            .filter(|s| s.len() == 64 && s.bytes().all(|v| v.is_ascii_hexdigit()))
            .ok_or(UNKNOWN)?;
        Ok(txid.into())
    }
}

const AUTH: &str = "RPC authentication failed";
const LOCKED: &str = "Wallet locked. Unlock it in soracoind.";
const REJECTED: &str = "RPC request rejected. Check wallet, balance and minimum amount.";

fn response(mut r: impl BufRead) -> Result<Value> {
    // The upstream server always writes Content-Length, including on errors.
    let mut headers = (&mut r).take(16384);
    let mut line = String::new();
    headers.read_line(&mut line).map_err(|_| IO)?;
    let mut words = line.split_ascii_whitespace();
    if !matches!(words.next(), Some("HTTP/1.1" | "HTTP/1.0")) {
        return Err(BAD);
    }
    let status = words.next().ok_or(BAD)?.parse::<u16>().map_err(|_| BAD)?;
    if status == 401 {
        return Err(AUTH);
    }
    let mut length = None;
    loop {
        line.clear();
        headers.read_line(&mut line).map_err(|_| IO)?;
        if !line.ends_with("\r\n") {
            return Err(BAD);
        }
        if line == "\r\n" {
            break;
        }
        let (name, v) = line.split_once(':').ok_or(BAD)?;
        if name.eq_ignore_ascii_case("transfer-encoding") {
            return Err(BAD);
        }
        if name.eq_ignore_ascii_case("content-length") {
            if length.is_some() {
                return Err(BAD);
            }
            length = Some(v.trim().parse::<usize>().map_err(|_| BAD)?);
        }
    }
    let mut body = vec![0; length.filter(|n| *n <= MAX_BODY).ok_or(BAD)?];
    r.read_exact(&mut body).map_err(|_| IO)?;
    let mut v: Value = serde_json::from_slice(&body).map_err(|_| BAD)?;
    if v["id"] != 1 || v.get("error").is_none() || v.get("result").is_none() {
        return Err(BAD);
    }
    if !v["error"].is_null() {
        return Err(match v["error"]["code"].as_i64() {
            Some(-13) => LOCKED,
            Some(-3 | -5 | -6 | -101) => REJECTED,
            _ => "RPC error",
        });
    }
    if status != 200 {
        return Err(BAD);
    }
    Ok(v["result"].take())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    fn reply(v: Value) -> String {
        let body = serde_json::json!({"id":1,"error":null,"result":v}).to_string();
        format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
    }
    #[test]
    fn limits() {
        let auth = "rpcuser=u\nrpcpassword=p\n";
        for invalid in [
            "rpcconnect=example.org",
            "rpcssl=1",
            "rpcssl",
            "testnet=1",
            "rpcport=0",
        ] {
            assert!(Client::parse(Network::Main, &format!("{auth}{invalid}")).is_err());
        }
        for bad in [
            "",
            "Content-Length: 4000000",
            "Content-Length: 1\r\nContent-Length: 1",
            "Transfer-Encoding: chunked",
        ] {
            assert!(response(format!("HTTP/1.1 200 OK\r\n{bad}\r\n\r\n0").as_bytes()).is_err());
        }
        assert_eq!(response(&b"HTTP/1.1 401 Unauthorized\r\n"[..]), Err(AUTH));
    }
    #[test]
    fn wrong_chain_blocks_mutation() {
        let socket = TcpListener::bind("127.0.0.1:0").unwrap();
        let config = format!(
            "rpcuser=u\nrpcpassword=p\nrpcport={}",
            socket.local_addr().unwrap().port()
        );
        let client = Client::parse(Network::Main, &config).unwrap();
        let server = std::thread::spawn(move || {
            let (mut s, _) = socket.accept().unwrap();
            let mut reader = BufReader::new(&s);
            let mut text = String::new();
            while !text.ends_with("\r\n\r\n") {
                assert!(reader.read_line(&mut text).unwrap() > 0);
            }
            let mut body = String::new();
            reader.read_line(&mut body).unwrap();
            assert!(body.contains("getblockhash"));
            s.write_all(reply(Value::String("0".repeat(64))).as_bytes())
                .unwrap();
        });
        assert_eq!(client.new_address(), Err("RPC genesis mismatch"));
        server.join().unwrap();
    }
    #[test]
    fn mock_daemon() {
        let socket = TcpListener::bind("127.0.0.1:0").unwrap();
        let config = format!(
            "rpcuser=u\nrpcpassword=p\nrpcport={}",
            socket.local_addr().unwrap().port()
        );
        let c = Client::parse(Network::Main, &config).unwrap();
        let dest = "SMJ2EsMn4iEfrGr1c7hW9KnykTxwffDZkM";
        let server = std::thread::spawn(move || {
            use serde_json::json;
            let hash = "0000030d0ed5a5492e703714059aead5e3800d02de651c1f4079b8d55e6963c7";
            for (method, v) in [
                (
                    "getinfo",
                    json!({"testnet":false,"balance":2.125,"stake":0,"connections":4,"blocks":42}),
                ),
                ("getblockhash", json!(hash)),
                ("getnewaddress", json!(dest)),
                ("getblockhash", json!(hash)),
                ("validateaddress", json!({"isvalid":true})),
                ("sendtoaddress", json!("b".repeat(64))),
                ("getinfo", json!({"testnet":true})),
            ] {
                let (mut s, _) = socket.accept().unwrap();
                let mut reader = BufReader::new(&s);
                let mut req = String::new();
                while !req.ends_with("\r\n\r\n") {
                    assert!(reader.read_line(&mut req).unwrap() > 0);
                }
                assert!(req.contains("Authorization: Basic dTpw\r\n"));
                let mut body = String::new();
                reader.read_line(&mut body).unwrap();
                let r: Value = serde_json::from_str(&body).unwrap();
                assert_eq!(r["method"], method);
                if method == "sendtoaddress" {
                    assert!(body.contains("0.000001]"));
                }
                s.write_all(reply(v).as_bytes()).unwrap();
            }
        });
        assert_eq!(c.info().unwrap().balance, "2.125");
        assert_eq!(c.new_address().unwrap(), dest);
        assert_eq!(
            c.send(dest, "0.000001".parse().unwrap()).unwrap(),
            "b".repeat(64)
        );
        assert!(c.info().is_err());
        server.join().unwrap();
    }
}
