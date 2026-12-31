//! Managed profiles and the serialized GUI worker. Only this worker owns
//! a daemon. Restores are staged outside every selectable profile.
use super::*;
use serde_json::json;
use std::{
    fs,
    io::{Read, Write},
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

type R<T> = Result<T, &'static str>;
pub(super) type Secret = zeroize::Zeroizing<String>;
const FILE: lang::Text = lang::FILE_ERROR;
const PROFILE: lang::Text = lang::PROFILE_ERROR;
const ARCHIVE: lang::Text = lang::ARCHIVE_ERROR;
const CREATED: lang::Text = lang::CREATED;
const BACKUP: lang::Text = lang::BAD_KEY;
pub(super) struct Storage {
    pub home: PathBuf,
    #[cfg(not(all(windows, feature = "daemon")))]
    pub exe: PathBuf,
    pub progress: Arc<AtomicU64>,
}
#[derive(Clone, Eq, PartialEq)]
pub(super) struct Profile {
    pub net: Network,
    pub name: String,
}
impl Profile {
    fn sub(&self) -> &'static str {
        if self.net == Network::Test {
            "testnet"
        } else {
            "mainnet"
        }
    }
    fn valid(&self) -> bool {
        (1..=32).contains(&self.name.len())
            && self
                .name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_'))
    }
}
fn private(dir: &Path) -> R<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(dir).map_err(|_| FILE.get())?;
    let meta = dir.symlink_metadata().map_err(|_| FILE.get())?;
    if !meta.is_dir() {
        return Err(FILE.get());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o077 != 0 {
            return Err(FILE.get());
        }
    }
    Ok(())
}
impl Storage {
    pub fn discover() -> R<Self> {
        let home = PathBuf::from(
            std::env::var_os(if cfg!(windows) { "APPDATA" } else { "HOME" }).ok_or(FILE.get())?,
        )
        .join(".sorachan-rust")
        .join(if CORE { "core" } else { "desktop" });
        #[cfg(not(all(windows, feature = "daemon")))]
        let exe = std::env::current_exe()
            .map_err(|_| FILE.get())?
            .with_file_name(if cfg!(windows) {
                "soracoind.exe"
            } else {
                "soracoind"
            });
        Ok(Self {
            home,
            #[cfg(not(all(windows, feature = "daemon")))]
            exe,
            progress: Arc::new(AtomicU64::new(0)),
        })
    }
    pub fn initial(&self, net: Option<Network>) -> Profile {
        let last = fs::read_to_string(self.home.join("current")).unwrap_or_default();
        let mut lines = last.lines();
        let prev = if lines.next() == Some("mainnet") {
            Network::Main
        } else {
            Network::Test
        };
        let mut p = Profile {
            net: net.unwrap_or(if CORE { Network::Main } else { prev }),
            name: lines.next().unwrap_or("default").into(),
        };
        if !p.valid() || p.net != prev || !self.db(&p).is_file() {
            p.name = "default".into()
        }
        p
    }
    fn root(&self, p: &Profile) -> PathBuf {
        self.home.join(format!("{}-{}", p.sub(), p.name))
    }
    pub fn db(&self, p: &Profile) -> PathBuf {
        self.root(p).join(p.sub()).join(CHAIN_FILE)
    }
    pub fn profiles(&self, net: Network) -> Vec<String> {
        let mut names = vec![];
        let mut p = Profile {
            net,
            name: String::new(),
        };
        for entry in fs::read_dir(&self.home).into_iter().flatten().flatten() {
            if let Some(name) = entry
                .file_name()
                .to_str()
                .and_then(|s| s.strip_prefix(&format!("{}-", p.sub())))
            {
                p.name = name.to_owned();
                if p.valid() && self.db(&p).is_file() {
                    names.push(p.name.clone())
                }
            }
        }
        names.sort();
        names
    }
    fn save(&self, p: &Profile) -> R<()> {
        let temp = self.home.join(format!(".current-{}", std::process::id()));
        let mut f = fs::File::create_new(&temp).map_err(|_| FILE.get())?;
        writeln!(f, "{}\n{}", p.sub(), p.name).map_err(|_| FILE.get())?;
        f.sync_all().map_err(|_| FILE.get())?;
        drop(f);
        fs::rename(temp, self.home.join("current")).map_err(|_| FILE.get())
    }
    fn open_profile(&self, p: &Profile) -> R<Client> {
        let auto = CORE && p.net == Network::Main;
        self.launch(p, &self.root(p), auto.then_some(""), false, auto)
    }
    fn launch(
        &self,
        p: &Profile,
        dir: &Path,
        peer: Option<&str>,
        restoring: bool,
        automatic: bool,
    ) -> R<Client> {
        if !p.valid() {
            return Err(PROFILE.get());
        }
        private(&self.home)?;
        private(dir)?;
        private(&dir.join(p.sub()))?;
        let file = dir.join(p.sub()).join(CHAIN_FILE);
        if file.is_symlink() {
            return Err(FILE.get());
        }
        #[cfg(all(windows, feature = "daemon"))]
        {
            Client::core(
                p.net,
                &dir.join(p.sub()),
                peer,
                self.progress.clone(),
                restoring,
                automatic,
            )
        }
        #[cfg(not(all(windows, feature = "daemon")))]
        {
            let _ = (restoring, automatic);
            Client::desktop(&self.exe, p.net, dir, peer, self.progress.clone())
        }
    }
    fn copy_snapshot(&self, source: &Path, dir: &Path) -> R<()> {
        private(dir)?;
        let source = source.canonicalize().map_err(|_| ARCHIVE.get())?;
        for suffix in ["-wal", "-journal"] {
            let mut path = source.clone().into_os_string();
            path.push(suffix);
            if Path::new(&path).try_exists().map_err(|_| ARCHIVE.get())?
                && fs::metadata(path).map_err(|_| ARCHIVE.get())?.len() > 0
            {
                return Err(ARCHIVE.get());
            }
        }
        let mut input = fs::File::open(&source).map_err(|_| ARCHIVE.get())?;
        if !input.metadata().map_err(|_| ARCHIVE.get())?.is_file() {
            return Err(ARCHIVE.get());
        }
        let mut header = [0; 16];
        input.read_exact(&mut header).map_err(|_| ARCHIVE.get())?;
        if &header != b"SQLite format 3\0" {
            return Err(ARCHIVE.get());
        }
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut out = options.open(dir.join(CHAIN_FILE)).map_err(|_| FILE.get())?;
        out.write_all(&header).map_err(|_| FILE.get())?;
        std::io::copy(&mut input, &mut out).map_err(|_| FILE.get())?;
        out.sync_all().map_err(|_| FILE.get())
    }
    fn restore(&self, p: &Profile, path: &Path, old: Option<Secret>, pass: Secret) -> R<Client> {
        if !p.valid() || self.root(p).try_exists().map_err(|_| FILE.get())? {
            return Err(PROFILE.get());
        }
        private(&self.home)?;
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| FILE.get())?
            .as_nanos();
        let dir = self
            .home
            .join(format!(".pending-{}-{stamp}", std::process::id()));
        fs::create_dir(&dir).map_err(|_| FILE.get())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).map_err(|_| FILE.get())?;
        }
        let result = (|| {
            if old.is_none() {
                self.copy_snapshot(path, &dir.join(p.sub()))?
            }
            let node = self
                .launch(p, &dir, None, old.is_none(), false)
                .map_err(|_| ARCHIVE.get())?;
            if let Some(old) = old {
                call(
                    &node,
                    "desktoplegacy",
                    &[path.to_str().ok_or(FILE.get())?, &old, &pass],
                )?;
            } else {
                call(&node, "desktopverify", &[&pass])?;
            }
            if node.local("desktopinfo", "[]")?["wallet"] != true {
                return Err(ARCHIVE.get());
            }
            drop(node);
            if self.root(p).try_exists().map_err(|_| FILE.get())? {
                return Err(PROFILE.get());
            }
            fs::rename(&dir, self.root(p)).map_err(|_| FILE.get())?;
            self.launch(p, &self.root(p), None, false, false)
        })();
        if result.is_err() {
            let _ = fs::remove_dir_all(&dir);
        }
        result
    }
}
fn call(c: &Client, method: &str, args: &[&str]) -> R<Value> {
    let params = Secret::new(serde_json::to_string(args).map_err(|_| FILE.get())?);
    c.local(method, &params)
}
pub(super) struct State {
    pub profile: Profile,
    pub info: Value,
}
pub(super) struct Report {
    pub result: Reply,
    pub state: Option<State>,
    pub silent: bool,
}
pub(super) struct Worker {
    pub jobs: mpsc::Sender<Job>,
    pub reports: Receiver<Report>,
    handle: std::thread::JoinHandle<()>,
}
impl Worker {
    pub fn start(storage: Arc<Storage>, p: Profile, path: Option<PathBuf>) -> Self {
        let (jobs, inbox) = mpsc::channel();
        let (outbox, reports) = mpsc::channel();
        let handle = std::thread::spawn(move || {
            let mut s = Session {
                storage,
                p,
                path,
                client: None,
            };
            for job in inbox {
                let silent = matches!(job, Job::Poll);
                if s.storage.progress.load(Ordering::Relaxed) == u64::MAX {
                    break;
                }
                let mut result = s.execute(job);
                let state = if s.path.is_none() {
                    match s.client.as_ref().map(|c| c.local("desktopinfo", "[]")) {
                        Some(Ok(info)) => Some(State {
                            profile: s.p.clone(),
                            info,
                        }),
                        Some(Err(e)) => {
                            s.client = None;
                            if result.is_ok() {
                                result = Err(e)
                            }
                            None
                        }
                        None => None,
                    }
                } else {
                    None
                };
                if outbox
                    .send(Report {
                        result,
                        state,
                        silent,
                    })
                    .is_err()
                {
                    break;
                }
            }
        });
        Self {
            jobs,
            reports,
            handle,
        }
    }
    pub fn shutdown(self) {
        drop(self.jobs);
        drop(self.reports);
        let _ = self.handle.join();
    }
}
struct Session {
    storage: Arc<Storage>,
    p: Profile,
    path: Option<PathBuf>,
    client: Option<Client>,
}
impl Session {
    fn switch(&mut self, p: Profile, c: Client) -> Reply {
        self.storage.save(&p)?;
        self.client = Some(c);
        self.p = p;
        Ok(Update::Switched)
    }
    fn execute(&mut self, job: Job) -> Reply {
        match job {
            Job::Restore(p, path, old, pass) => {
                let c = self.storage.restore(&p, &path, old, pass)?;
                self.switch(p, c)?;
                return Ok(Update::Restored);
            }
            Job::Open(p) if p != self.p => {
                let c = self.storage.open_profile(&p)?;
                return self.switch(p, c);
            }
            Job::Connect(ref peer) => {
                if peer.is_some()
                    && self
                        .client
                        .as_ref()
                        .ok_or(FILE.get())?
                        .local("desktopinfo", "[]")?["isolated"]
                        == true
                {
                    return Err(lang::TEST_ONLY.get());
                }
                self.client = None;
                self.client = Some(self.storage.launch(
                    &self.p,
                    &self.storage.root(&self.p),
                    peer.as_deref(),
                    false,
                    false,
                )?);
                return Ok(Update::Done(if peer.is_some() {
                    lang::STARTED.get()
                } else {
                    lang::WENT_OFFLINE.get()
                }));
            }
            _ => {}
        }
        if self.client.is_none() {
            if let Some(path) = &self.path {
                self.client = Some(Client::load(self.p.net, path)?)
            } else {
                let c = self.storage.open_profile(&self.p)?;
                self.storage.save(&self.p)?;
                self.client = Some(c);
            }
        }
        let c = self.client.as_ref().ok_or(FILE.get())?;
        match job {
            Job::Poll | Job::Open(_) => Ok(Update::Nothing),
            #[cfg(windows)]
            Job::Mint(pass, seconds) => {
                call(c, "desktopstake", &[&pass, &seconds.to_string()])?;
                Ok(Update::Done(lang::STAKE_STARTED.get()))
            }
            Job::Access(pass, create) => {
                if let Some(pass) = pass {
                    call(
                        c,
                        if create {
                            "createwallet"
                        } else {
                            "walletpassphrase"
                        },
                        &[&pass],
                    )?;
                    Ok(Update::Done(if create {
                        CREATED.get()
                    } else {
                        lang::UNLOCKED_FOR.get()
                    }))
                } else {
                    c.local("walletlock", "[]")?;
                    Ok(Update::Done(lang::LOCKED_NOW.get()))
                }
            }
            Job::Backup(file) => {
                let size = call(c, "desktopbackup", &[file.to_str().ok_or(FILE.get())?])?
                    .as_u64()
                    .ok_or(FILE.get())?;
                Ok(Update::Notice(tf!(BACKED_UP, size, file.display())))
            }
            Job::ImportPeers(file) => {
                let result = call(c, "desktopimportpeers", &[file.to_str().ok_or(FILE.get())?])?;
                Ok(Update::Notice(tf!(
                    PEERS_DONE,
                    result["records"],
                    result["accepted"],
                    result["added"],
                    result["saved"]
                )))
            }
            #[cfg(windows)]
            Job::Listen(on) => {
                call(c, "desktoplisten", &[if on { "on" } else { "off" }])?;
                Ok(Update::Done(lang::LISTEN_SAVED.get()))
            }
            Job::ClearPeers => {
                call(c, "desktopclearpeers", &[])?;
                Ok(Update::Done(lang::CLEARED.get()))
            }
            Job::ImportCpp(file) => {
                let v = call(c, "desktopcpp", &[file.to_str().ok_or(FILE.get())?])?;
                Ok(Update::Notice(tf!(
                    CPP_DONE,
                    v["added"],
                    v["height"],
                    v["hash"].as_str().ok_or(FILE.get())?
                )))
            }
            Job::Import(file) => {
                let count = call(c, "desktopimport", &[file.to_str().ok_or(FILE.get())?])?;
                Ok(Update::Notice(tf!(ADDED, count)))
            }
            #[cfg(windows)]
            Job::Label(page, mode, address, label) => {
                c.local("desktoplabel", &json!([mode, address, label]).to_string())
                    .map_err(|_| lang::BOOK_ERROR.get())?;
                lists::load(c, page)
            }
            #[cfg(windows)]
            Job::List(page) => lists::load(c, page),
            #[cfg(windows)]
            Job::Pow => c.local("desktoppow", "[]").map(|v| {
                #[cfg(feature = "daemon")]
                let link = c.layer2().zip(c.mesh()).zip(c.anchor_payer());
                #[cfg(not(feature = "daemon"))]
                let link = ();
                Update::Pow(v, link)
            }),
            Job::Addresses(offset) => {
                let v = c.local("desktopaddresses", &json!([offset]).to_string())?;
                let list: Vec<String> = serde_json::from_value(v).map_err(|_| FILE.get())?;
                for addr in &list {
                    self.p.net.address(addr)?;
                }
                Ok(Update::Addresses(list, offset))
            }
            Job::Pending => {
                let v = c.local("listpending", "[]")?;
                let rows = v.as_array().ok_or(FILE.get())?;
                let mut out = tf!(PENDING_COUNT, rows.len());
                for item in rows.iter().rev().take(6) {
                    let relay = match item["relay"].as_str() {
                        Some("echoed") => lang::RELAY_SEEN.get(),
                        Some("sent") => lang::RELAY_SENT.get(),
                        _ => lang::RELAY_UNKNOWN.get(),
                    };
                    out += &tf!(
                        RELAY,
                        relay,
                        item["address"].as_str().unwrap_or(""),
                        item["amount"],
                        item["fee"],
                        item["txid"].as_str().unwrap_or("")
                    );
                }
                Ok(Update::Notice(out))
            }
            Job::Quote(addr, amount, v4_only) => {
                let quote = call(
                    c,
                    "desktopquote",
                    &[
                        &addr,
                        &amount.to_string(),
                        if v4_only { "v4" } else { "auto" },
                    ],
                )?;
                Ok(Update::Quote(addr, amount, quote))
            }
            Job::Confirm(addr, amount, digest, v4_only, pass) => {
                if let Some(pass) = pass {
                    call(c, "walletpassphrase", &[&pass])?;
                }
                let v = call(
                    c,
                    "desktoppay",
                    &[
                        &addr,
                        &amount.to_string(),
                        &digest,
                        if v4_only { "v4" } else { "auto" },
                    ],
                )
                .map_err(|e| {
                    if e == "Desktop node disconnected" {
                        "Send status unknown. Check transaction history before retrying."
                    } else {
                        e
                    }
                });
                let locked = c.local("walletlock", "[]");
                let v = v?;
                locked.map_err(
                    |_| "Send status unknown. Check transaction history before retrying.",
                )?;
                let id = v.as_str().ok_or(FILE.get())?;
                sorachan::parse_hash(id)?;
                Ok(Update::Sent(id.to_owned()))
            }
            Job::Receive(pass, ml_dsa) => {
                if let Some(pass) = pass {
                    call(c, "walletpassphrase", &[&pass])?;
                }
                let result = if ml_dsa {
                    c.new_fips204_address()
                } else {
                    c.new_address()
                };
                c.local("walletlock", "[]")?;
                let addr = result?;
                let verify = call(c, "validateaddress", &[&addr])?;
                if verify["ismine"] != true
                    || verify["qaiversion"] != if ml_dsa { 4 } else { 0 }
                    || verify["address"] != addr
                {
                    return Err(BACKUP.get());
                }
                Ok(Update::Address(addr))
            }
            Job::Connect(_) | Job::Restore(..) => unreachable!(),
            other => super::execute(c, other),
        }
    }
}
