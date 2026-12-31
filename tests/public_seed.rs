#![cfg(all(feature = "daemon", target_os = "linux"))]
// Exercise the actual foreground daemon and its per-user Unix socket.
use serde_json::Value;
use std::{
    fs,
    net::TcpListener,
    os::unix::fs::{PermissionsExt, symlink},
    path::PathBuf,
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};
struct Seed {
    home: PathBuf,
    child: Option<Child>,
}
impl Seed {
    fn new() -> Self {
        let mut suffix = [0; 8];
        getrandom::fill(&mut suffix).unwrap();
        let home = std::env::temp_dir().join(format!("l2-{:x}", u64::from_le_bytes(suffix)));
        fs::create_dir(&home).unwrap();
        Self { home, child: None }
    }
    fn cmd(&self, action: &str) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_soracoind"));
        c.arg(action)
            .arg("--testnet")
            .arg("--datadir")
            .arg(&self.home);
        c
    }
    fn start(&mut self, extra: &[&str]) {
        let socket = TcpListener::bind("127.0.0.1:0").unwrap();
        let bind = socket.local_addr().unwrap();
        drop(socket);
        self.child = Some(
            self.cmd("--l2-seed")
                .arg("--l2-bind")
                .arg(bind.to_string())
                .args(extra)
                .stdout(Stdio::null())
                .spawn()
                .unwrap(),
        );
    }
    fn wait(&mut self, ready: impl Fn(&Value) -> bool) -> Value {
        let start = Instant::now();
        loop {
            assert!(
                self.child.as_mut().unwrap().try_wait().unwrap().is_none(),
                "seed stopped"
            );
            let r = self.cmd("--l2-status").output().unwrap();
            if r.status.success() {
                let v: Value = serde_json::from_slice(&r.stdout).unwrap();
                if ready(&v) {
                    return v;
                }
            }
            assert!(start.elapsed() < Duration::from_secs(40), "seed timed out");
            thread::sleep(Duration::from_millis(100));
        }
    }
    fn stop(&mut self) {
        assert!(self.cmd("--l2-stop").output().unwrap().status.success());
        assert!(self.child.take().unwrap().wait().unwrap().success());
    }
}
impl Drop for Seed {
    fn drop(&mut self) {
        if let Some(c) = self.child.as_mut() {
            let _ = c.kill();
            let _ = c.wait();
        }
        let _ = fs::remove_dir_all(&self.home);
    }
}
#[test]
fn public_seed_sync_restart_and_no_wallet() {
    let mut a = Seed::new();
    let mut b = Seed::new();
    a.start(&["--l2-pow"]);
    let s = a.wait(|v| v["height"].as_u64().unwrap() >= 2);
    b.start(&["--l2-peer", s["bind"].as_str().unwrap()]);
    let linked = b.wait(|v| v["height"].as_u64().unwrap() >= 2);
    assert_eq!(linked["connected"], 1);
    assert_eq!(linked["pow"], false);
    let ai = &linked["ai_pow"];
    assert_eq!(ai["device"], "OFF");
    assert_eq!(ai["blocks"], linked["height"]);
    assert_eq!(ai["version"], 2);
    assert_eq!(ai["expected_scenarios"], linked["work"]);
    assert_eq!(ai["model"], s["ai_pow"]["model"]);
    assert_eq!(ai["logits_q12"].as_array().unwrap().len(), 2);
    assert_eq!(linked["fp32"]["enabled"], false);
    assert!(
        !a.cmd("--l2-seed")
            .args(["--l2-bind", "127.0.0.1:41588"])
            .output()
            .unwrap()
            .status
            .success()
    );
    a.stop();
    let last = b.wait(|v| v["connected"] == 0);
    b.stop();
    let dir = b.home.join("l2-testnet");
    assert_eq!(
        fs::metadata(dir.join("relay.key"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    for f in [
        "node.sqlite",
        "chain.sqlite",
        "walletsql.dat",
        "SorachanCoin.conf",
        "paiq-peers.txt",
        "control.sock",
    ] {
        assert!(!dir.join(f).exists());
    }
    b.start(&[]);
    let restarted = b.wait(|_| true);
    for k in ["identity", "tip", "height", "work", "ai_pow"] {
        assert_eq!(last[k], restarted[k]);
    }
    b.stop();
    fs::rename(dir.join("relay.key"), dir.join("key.backup")).unwrap();
    assert!(
        !b.cmd("--l2-seed")
            .args(["--l2-bind", "127.0.0.1:41588"])
            .output()
            .unwrap()
            .status
            .success()
    );
    assert!(!dir.join("relay.key").exists());
}
#[test]
fn public_seed_fails_closed() {
    let a = Seed::new();
    let dir = a.home.join("l2-testnet");
    fs::create_dir(&dir).unwrap();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    let bad = |args: &[&str]| {
        let mut p = a
            .cmd("--l2-seed")
            .args(["--l2-bind", "127.0.0.1:41588"])
            .args(args)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        for _ in 0..50 {
            if let Some(s) = p.try_wait().unwrap() {
                assert!(!s.success());
                return;
            }
            thread::sleep(Duration::from_millis(30));
        }
        let _ = p.kill();
        let _ = p.wait();
        panic!("unsafe settings accepted");
    };
    bad(&["--rpcport", "41589"]);
    bad(&["--l2-memory-mib", "0"]);
    bad(&["--l2-fp32", "missing.gguf"]);
    bad(&["--l2-gguf-mine", "missing.gguf"]);
    bad(&["--l2-gguf-share", "missing.gguf"]);
    bad(&["--l2-gguf-verify", "missing.gguf"]);
    bad(&[
        "--l2-gguf-verify",
        "a",
        "--l2-gguf-verify",
        "b",
        "--l2-gguf-verify",
        "c",
    ]);
    bad(&["--l2-provider-gpu"]);
    bad(&["--l2-provider-gpu", "--l2-gguf-share", "missing.gguf"]);
    bad(&["--l2-pow", "--l2-gguf-mine", "missing.gguf"]);
    bad(&["--l2-gguf-share", "a.gguf", "--l2-gguf-mine", "b.gguf"]);
    assert!(!dir.join("relay.key").exists());
    symlink(dir.join("missing"), dir.join("relay.key")).unwrap();
    bad(&[]);
    assert!(!dir.join("missing").exists());
    assert!(!dir.join("paiq-public-Testnet.sqlite").exists());
}
