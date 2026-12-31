//! No HTTP listener or shared config for a desktop-owned node. The only
//! handles to this transport are inherited by the selected child process.
use super::*;
use std::{
    process::{Child, ChildStdin, ChildStdout, Command, Stdio},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
};
use zeroize::Zeroizing;

pub(super) struct Pipe {
    child: Child,
    output: Option<BufReader<ChildStdout>>,
    input: Option<ChildStdin>,
    progress: Arc<AtomicU64>,
}
impl Drop for Pipe {
    fn drop(&mut self) {
        // EOF instructs our own child to lock and exit. Never send stop
        // to somebody else's node or kill processes by executable name.
        drop(self.input.take());
        drop(self.output.take());
        let _ = self.child.wait();
    }
}
impl Pipe {
    pub(super) fn request(&mut self, method: &str, params: &str) -> Result<Value> {
        let input = self.input.as_mut().ok_or(IO)?;
        let packet = Zeroizing::new(format!("[\"{method}\",{params}]\n"));
        if packet.len() > 65536 || packet[..packet.len() - 1].contains('\n') {
            return Err(BAD);
        }
        input.write_all(packet.as_bytes()).map_err(|_| IO)?;
        loop {
            let mut line = Vec::new();
            self.output
                .as_mut()
                .ok_or(IO)?
                .take(MAX_BODY as u64 + 1)
                .read_until(b'\n', &mut line)
                .map_err(|_| IO)?;
            if line.last() != Some(&b'\n') {
                drop(self.output.take());
                drop(self.input.take());
                return Err("Desktop node disconnected");
            }
            let mut v: Value = serde_json::from_slice(&line).map_err(|_| BAD)?;
            if let Some(h) = v["height_progress"].as_u64() {
                if self.progress.swap(h, Ordering::Relaxed) == u64::MAX {
                    // Closing a window during a replay drops the progress
                    // pipe at a batch boundary. Reindex rolls back atomically.
                    drop(self.output.take());
                    drop(self.input.take());
                    return Err("Desktop node disconnected");
                }
                continue;
            }
            if let Some(code) = v["error"].as_str() {
                return Err(desktop_error(code));
            }
            return v.get_mut("result").map(Value::take).ok_or(BAD);
        }
    }
}
impl Client {
    /// Start the specific sibling executable with no shell or PATH lookup.
    /// None is offline, Some("") selects default peers.
    pub fn desktop(
        exe: &Path,
        net: Network,
        root: &Path,
        peer: Option<&str>,
        progress: Arc<AtomicU64>,
    ) -> Result<Self> {
        let mut command = Command::new(exe);
        command.arg("--gui").arg("--datadir").arg(root);
        if net == Network::Test {
            command.arg("--testnet");
        }
        match peer {
            None => {
                command.arg("--offline");
            }
            Some("") => {}
            Some(p) => {
                for addr in p.split(',') {
                    command.arg("--connect").arg(addr.trim());
                }
            }
        }
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            command.creation_flags(0x08000000);
        }
        let mut child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| "Missing sibling soracoind")?;
        let output = BufReader::new(child.stdout.take().ok_or(IO)?);
        let input = child.stdin.take();
        let pipe = Pipe {
            child,
            output: Some(output),
            input,
            progress,
        };
        let client = Self {
            net,
            port: 0,
            auth: String::new(),
            pipe: Some(Mutex::new(pipe)),
            #[cfg(feature = "daemon")]
            core: None,
        };
        client.verify_chain()?;
        let v = client.local("desktopinfo", "[]")?;
        if v["version"] != env!("CARGO_PKG_VERSION") || v["testnet"] != (net == Network::Test) {
            return Err("Mismatched soracoind");
        }
        Ok(client)
    }
    /// Start the node directly on the UI worker. Root is the network directory.
    #[cfg(feature = "daemon")]
    pub fn core(
        net: Network,
        root: &Path,
        peer: Option<&str>,
        progress: Arc<AtomicU64>,
        restoring: bool,
        automatic: bool,
    ) -> Result<Self> {
        let core = crate::node::Core::open(net, root, peer, progress, restoring, automatic)
            .map_err(|e| match e.to_string().as_str() {
                "profile in use" => "Core in use",
                "missing paired wallet"
                | "missing paired chain"
                | "mismatched wallet and chain" => "Core pair missing",
                _ => "Core database error",
            })?;
        let client = Self {
            net,
            port: 0,
            auth: String::new(),
            pipe: None,
            core: Some(core),
        };
        client.verify_chain()?;
        Ok(client)
    }
    #[cfg(feature = "daemon")]
    pub fn anchor_payer(&self) -> Option<crate::node::anchor::Payer> {
        self.core.as_ref().map(|core| core.anchor_payer())
    }
    #[cfg(feature = "daemon")]
    pub fn layer2(&self) -> Option<crate::node::Layer2> {
        self.core.as_ref().map(|core| core.layer2())
    }
    #[cfg(feature = "daemon")]
    pub fn mesh(&self) -> Option<crate::paiq::mesh::Mesh> {
        self.core.as_ref().map(|core| core.mesh())
    }
    /// Only for fixed, typed desktop operations. A secret must never fall
    /// through to a config-selected TCP service.
    pub fn local(&self, method: &str, params: &str) -> Result<Value> {
        #[cfg(feature = "daemon")]
        let managed = self.core.is_some() || self.pipe.is_some();
        #[cfg(not(feature = "daemon"))]
        let managed = self.pipe.is_some();
        if !managed || !method.bytes().all(|b| b.is_ascii_lowercase()) {
            return Err("Managed node required");
        }
        self.call(method, params)
    }
}

pub(super) fn desktop_error(code: &str) -> &'static str {
    match code {
        "staking" => "Staking only",
        "locked" => LOCKED,
        "funds" => "Insufficient mature funds",
        "v4funds" => "Insufficient ML-DSA funds",
        "notready" => "Mainnet not ready",
        "password" => "Invalid wallet passphrase",
        "quote" => "Payment changed",
        "backup" => "Backup failed",
        "peers" => "Peer import failed",
        "nopeers" => "No usable peers",
        "cpp" => "C++ import failed",
        "archive" => "Block import failed",
        "restore" => "Restore failed",
        "create" => "Wallet exists",
        _ => REJECTED,
    }
}
