//! Single-process UI backend. No subprocess, config, TCP RPC or global node.
//! A profile is held exclusively until all network work has stopped.
use super::*;
use std::sync::atomic::AtomicU64;

// Unlock explicitly after Node and its databases have been dropped. A
// concurrent fork before exec can temporarily retain an inherited file
// description on Unix; closing our copy alone would then leave it locked.
struct ProfileLock(File);
impl Drop for ProfileLock {
    fn drop(&mut self) {
        let _ = self.0.unlock();
    }
}

pub(crate) struct Core {
    node: Shared,
    dir: PathBuf,
    offline: bool,
    network: sync::live::Service,
    mesh: crate::paiq::mesh::Mesh,
    workers: Vec<thread::JoinHandle<()>>,
    _guard: ProfileLock,
}

impl Core {
    pub(crate) fn open(
        net: Network,
        dir: &Path,
        peer: Option<&str>,
        progress: Arc<AtomicU64>,
        restoring: bool,
        automatic: bool,
    ) -> Result<Self> {
        if restoring && peer.is_some() {
            return Err("restore requires offline mode".into());
        }
        let dir = std::path::absolute(dir)?;
        let guard = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(dir.join("node.lock"))?;
        guard.try_lock().map_err(|_| "profile in use")?;
        let guard = ProfileLock(guard);
        let mut n = Node::open_core(net, &dir, restoring)?;
        n.desktop_progress = Some(progress);
        n.network.live.disabled = dir.join("p2p-no-listen").try_exists()?;
        if net == Network::Test && n.batch_active() && peer.is_some() {
            return Err("isolated test chain".into());
        }
        if automatic {
            // Auto-sync must not silently send payments queued earlier.
            n.network.pause_relay =
                n.db.prepare("SELECT txid FROM pending")?
                    .query_map([], |row| row.get(0))?
                    .collect::<rusqlite::Result<_>>()?;
        }
        let targets = match peer {
            Some("") if net == Network::Main => {
                n.network.book = Some(crate::node::discovery::Book::open(&dir)?);
                vec![]
            }
            Some("") => crate::node::discovery::SEEDS
                .iter()
                .map(|host| format!("{host}:{}", net.p2p_port()))
                .collect(),
            Some(host) => host.split(',').map(|p| p.trim().to_owned()).collect(),
            None => vec![],
        };
        let node = Arc::new(Mutex::new(n));
        let network = sync::live::Service::start(
            &node,
            targets,
            sync::live::Binding::options(None, peer.is_none()),
            peer.is_none(),
        )?;
        let mut core = Self {
            mesh: crate::paiq::mesh::Mesh::new(
                net,
                dir.clone(),
                crate::node::Layer2::wallet(Arc::downgrade(&node)),
            ),
            node: node.clone(),
            dir,
            offline: peer.is_none(),
            network,
            workers: vec![],
            _guard: guard,
        };
        core.workers.push(
            thread::Builder::new()
                .name("sora-lock".into())
                .spawn(move || {
                    loop {
                        thread::park_timeout(Duration::from_secs(1));
                        let Ok(mut n) = lock(&node) else { break };
                        if n.network.stopped {
                            break;
                        }
                        n.wallet.expire();
                    }
                })?,
        );
        Ok(core)
    }
    pub(crate) fn mesh(&self) -> crate::paiq::mesh::Mesh {
        self.mesh.clone()
    }
    pub(crate) fn anchor_payer(&self) -> crate::node::anchor::Payer {
        crate::node::anchor::Payer(Arc::downgrade(&self.node))
    }
    pub(crate) fn layer2(&self) -> crate::node::Layer2 {
        crate::node::Layer2::wallet(Arc::downgrade(&self.node))
    }
    pub(crate) fn request(
        &self,
        method: &str,
        params: &str,
    ) -> std::result::Result<Value, &'static str> {
        if params.len() > 65536
            || !method
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        {
            return Err("rejected");
        }
        let mut a: Vec<Value> = serde_json::from_str(params).map_err(|_| "rejected")?;
        let mut n = lock(&self.node).map_err(|_| "rejected")?;
        desktop::operation(&mut n, &self.dir, self.offline, method, &mut a)
            .map_err(|e| desktop::code(method, &e.to_string()))
    }
}
impl Drop for Core {
    fn drop(&mut self) {
        {
            let mut n = self.node.lock().unwrap_or_else(|e| e.into_inner());
            n.network.stopped = true;
            n.lock();
        }
        self.mesh.stop();
        self.network.stop();
        for h in self.workers.drain(..) {
            h.thread().unpark();
            let _ = h.join();
        }
    }
}
