//! Local chat and temporary proofs stay offline. Only the two explicit
//! L2 dialogs receive a restricted capability for the current profile.
#[cfg(feature = "daemon")]
#[path = "layer.rs"]
pub(super) mod layer;
use super::*;
use sorachan::local_ai::chat::{self, Backend, Chat, Error, GIB};
use std::sync::atomic::AtomicBool;

fn memory() -> (u64, u64, u64) {
    use windows_sys::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};
    let mut m = MEMORYSTATUSEX {
        dwLength: std::mem::size_of::<MEMORYSTATUSEX>() as u32,
        ..Default::default()
    };
    // The native API only writes this fixed-size structure.
    if unsafe { GlobalMemoryStatusEx(&mut m) } == 0 {
        return (0, 0, 0);
    }
    (
        m.ullAvailPhys,
        m.ullTotalPhys,
        m.ullAvailPhys.min(m.ullAvailPageFile),
    )
}
pub(super) fn capacity(gflops: f64, gpu: bool, video: Option<(u64, Option<u64>)>) -> String {
    let (ram, total, usable) = memory();
    let (free, size, unit) = if gpu {
        let Some((free, size)) = video else {
            return "VRAM   —      /      FP32   —".into();
        };
        (free, size, "VRAM")
    } else {
        (ram, Some(total), "RAM")
    };
    let plan = chat::suggested_millions(usable, if gpu { Some(free) } else { None }, gflops);
    let size = size.map_or_else(|| "—".into(), |n| format!("{:.1}", n as f64 / GIB as f64));
    let fit = match plan {
        None => "<135M".to_string(),
        Some(n) if n >= 1000 => format!("{:.1}B", n as f64 / 1000.),
        Some(n) => format!("{n}M"),
    };
    tf!(
        AI_BUDGET,
        format!("{unit} {:.1}/{size} GiB", free as f64 / GIB as f64),
        fit
    )
}

struct Dialog<'a> {
    owner: HWND,
    handle: HWND,
    app: &'a Window,
    failed: Cell<bool>,
}
impl Drop for Dialog<'_> {
    fn drop(&mut self) {
        unsafe {
            EnableWindow(self.owner, 1);
            DestroyWindow(self.handle);
            SetForegroundWindow(self.owner);
        }
        ANSWER.set(0);
    }
}
impl<'a> Dialog<'a> {
    fn new(app: &'a Window, owner: HWND, title: &str) -> Option<Self> {
        unsafe {
            let style = WS_CAPTION | WS_SYSMENU | WS_POPUP | WS_CLIPCHILDREN;
            let mut rect = rectangle(0, 0, 860, 638);
            AdjustWindowRectEx(&mut rect, style, 0, WS_EX_DLGMODALFRAME);
            let mut outer = RECT::default();
            GetWindowRect(owner, &mut outer);
            let handle = CreateWindowExW(
                WS_EX_DLGMODALFRAME,
                w!("SoraDesktopPrompt"),
                wide(title).as_ptr(),
                style,
                outer.left,
                outer.top,
                rect.right - rect.left,
                rect.bottom - rect.top,
                owner,
                null_mut(),
                GetModuleHandleW(null()),
                null(),
            );
            if handle.is_null() {
                return None;
            }
            EnableWindow(owner, 0);
            Some(Self {
                owner,
                handle,
                app,
                failed: Cell::new(false),
            })
        }
    }
    fn child(
        &self,
        class: *const u16,
        style: u32,
        id: usize,
        pos: [i32; 4],
        text: &str,
        font: usize,
    ) -> HWND {
        unsafe {
            let [x, y, w, h] = pos.map(unit);
            let ctl = CreateWindowExW(
                0,
                class,
                wide(text).as_ptr(),
                style | WS_CHILD | WS_VISIBLE,
                x,
                y,
                w,
                h,
                self.handle,
                id as HMENU,
                GetModuleHandleW(null()),
                null(),
            );
            if ctl.is_null() {
                self.failed.set(true)
            }
            SendMessageW(
                ctl,
                WM_SETFONT,
                self.app.fonts[lang::script(None)][font] as usize,
                1,
            );
            ctl
        }
    }
    fn label(&self, pos: [i32; 4], text: &str, font: usize) -> HWND {
        self.child(
            w!("STATIC"),
            SS_CENTERIMAGE | 0x80 | 0x4000,
            if font == 3 { 514 } else { 0 },
            pos,
            text,
            font,
        )
    }
    fn button(&self, id: usize, pos: [i32; 4], text: &str) -> HWND {
        self.child(
            w!("BUTTON"),
            WS_TABSTOP | BS_OWNERDRAW as u32,
            id,
            pos,
            text,
            0,
        )
    }
    fn edit(&self, id: usize, pos: [i32; 4], limit: usize, read_only: bool) -> HWND {
        let mode = if pos[3] > 48 {
            WS_VSCROLL | (ES_AUTOVSCROLL | ES_MULTILINE | ES_WANTRETURN) as u32
        } else {
            ES_AUTOHSCROLL as u32
        };
        let style = WS_TABSTOP | WS_BORDER | mode | if read_only { ES_READONLY as u32 } else { 0 };
        let font = if matches!(id, 606 | 607 | 609 | 611 | 612 | 617..=619) {
            3
        } else {
            0
        };
        let ctl = self.child(w!("EDIT"), style, id, pos, "", font);
        unsafe {
            SendMessageW(ctl, EM_SETLIMITTEXT, limit, 0);
        }
        ctl
    }
    fn enable(&self, id: i32, on: bool) {
        unsafe {
            EnableWindow(GetDlgItem(self.handle, id), on.into());
        }
    }
    fn show(&self, focus: HWND) -> bool {
        if self.failed.get() {
            self.app.status(lang::CANNOT_OPEN.get());
            return false;
        }
        unsafe {
            ShowWindow(self.handle, SW_SHOW);
            SetFocus(focus);
        }
        true
    }
    fn event(&self, submit: HWND) -> usize {
        ANSWER.set(0);
        unsafe {
            let mut msg = MSG::default();
            if GetMessageW(&mut msg, null_mut(), 0, 0) <= 0 {
                PostQuitMessage(0);
                return 2;
            }
            if msg.message == WM_KEYDOWN
                && msg.wParam == 13
                && msg.hwnd == submit
                && !submit.is_null()
            {
                return 85;
            }
            if msg.message == WM_KEYDOWN
                && msg.wParam == 65
                && GetKeyState(17) < 0
                && GetDlgCtrlID(msg.hwnd) >= 600
            {
                SendMessageW(msg.hwnd, EM_SETSEL, 0, -1);
            } else if IsDialogMessageW(self.handle, &msg) == 0 {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }
        ANSWER.get()
    }
}

use windows_sys::Win32::UI::{
    Controls::{EM_SCROLLCARET, EM_SETSEL},
    Input::KeyboardAndMouse::GetKeyState,
};
enum Request {
    Open(PathBuf),
    Ask(String),
    Clear,
}
enum Reply {
    Ready(String),
    Text(String),
    Done(String, String),
    Failed(Error),
    #[cfg(feature = "daemon")]
    Fault(&'static str),
    #[cfg(feature = "daemon")]
    Approve([String; 2], mpsc::Sender<bool>),
}
fn chat_worker(gpu: bool, stop: Arc<AtomicBool>, jobs: Receiver<Request>, tx: mpsc::Sender<Reply>) {
    let mut loaded = None;
    let mut accelerator = None;
    let mut device = "CPU";
    let mut name = String::new();
    for job in jobs {
        let result = (|| {
            if let Request::Open(path) = job {
                accelerator = None;
                drop(loaded.take());
                let model = Chat::load(&path, chat::ram_budget(memory().2), &stop)?;
                if gpu {
                    accelerator = ai::gpu::Projector::open(model.params()).ok();
                }
                device = if accelerator.is_some() {
                    "GPU"
                } else if gpu {
                    "GPU → CPU"
                } else {
                    "CPU"
                };
                let basename = path.file_name().unwrap_or_default().to_string_lossy();
                name = format!(
                    "{}    ·    {:.0}M    ·    RAM ≈ {:.2} GiB    ·    {}",
                    device,
                    model.params() as f64 / 1e6,
                    model.ram() as f64 / GIB as f64,
                    basename
                );
                loaded = Some(model);
                return Ok(Reply::Ready(name.clone()));
            }
            let model = loaded.as_mut().ok_or(Error::Invalid)?;
            let Request::Ask(question) = job else {
                model.reset();
                return Ok(Reply::Ready(name.clone()));
            };
            let start = Instant::now();
            let mut run = |backend: &mut dyn Backend| {
                model.answer(&question, 160, backend, &stop, |s| {
                    let _ = tx.send(Reply::Text(s.replace('\0', "�")));
                })
            };
            let count = match &mut accelerator {
                Some(engine) => match run(engine) {
                    Err(Error::Compute) => {
                        accelerator = None;
                        device = "GPU → CPU";
                        name = name.replacen("GPU", device, 1);
                        run(&mut chat::Cpu)?
                    }
                    other => other?,
                },
                None => run(&mut chat::Cpu)?,
            };
            Ok(Reply::Done(
                name.clone(),
                format!(
                    "{device}   ·   {}/{} tokens   ·   {} tokens / {:.1} s",
                    model.used(),
                    model.context(),
                    count,
                    start.elapsed().as_secs_f64()
                ),
            ))
        })();
        if tx.send(result.unwrap_or_else(Reply::Failed)).is_err() {
            break;
        }
    }
}

fn scroll_text(w: HWND, s: &str) {
    set(w, &s.replace("\r\n", "\n").replace('\n', "\r\n"));
    unsafe {
        let end = GetWindowTextLengthW(w);
        SendMessageW(w, EM_SETSEL, end as usize, end as isize);
        SendMessageW(w, EM_SCROLLCARET, 0, 0);
    }
}
fn error(e: Error) -> &'static str {
    match e {
        Error::Memory => lang::CHAT_RAM.get(),
        Error::Cancelled => lang::CHAT_CANCEL.get(),
        Error::Context => lang::CHAT_FULL.get(),
        Error::Compute => lang::CHAT_MATH.get(),
        Error::NoAnswer => lang::CHAT_EMPTY.get(),
        _ => lang::CHAT_BAD.get(),
    }
}

pub(super) fn chat_dialog(app: &Window, owner: HWND, gpu: bool) {
    conversation(
        app,
        owner,
        gpu,
        lang::CHAT_PRIV.get(),
        "SORA   /   LOCAL AI",
        move |flag, rx, post| chat_worker(gpu, flag, rx, post),
    )
}
fn conversation(
    app: &Window,
    owner: HWND,
    gpu: bool,
    privacy: &str,
    mode: &str,
    worker: impl FnOnce(Arc<AtomicBool>, Receiver<Request>, mpsc::Sender<Reply>) + Send + 'static,
) {
    let Some(d) = Dialog::new(app, owner, lang::CHAT.get()) else {
        return;
    };
    d.label([24, 10, 396, 42], lang::CHAT.get(), 4);
    d.label(
        [401, 14, 435, 32],
        "ChatML   /   GGUF v3     ·     SmolLM2   /   Qwen2.5",
        3,
    );
    d.label([24, 55, 812, 28], privacy, 3);
    let open = d.button(82, [24, 92, 188, 42], lang::CHAT_LOAD.get());
    let title = d.label(
        [230, 92, 606, 42],
        if gpu {
            "GPU   /   OpenGL 4.3"
        } else {
            "CPU   /   FP32"
        },
        0,
    );
    let transcript = d.edit(600, [24, 149, 812, 301], 262144, true);
    let status = d.label([24, 457, 812, 37], lang::CHAT_HINT.get(), 0);
    let input = d.edit(601, [24, 503, 647, 41], 2048, false);
    d.button(85, [681, 503, 155, 41], lang::CHAT_SEND.get());
    d.button(83, [24, 572, 197, 42], lang::CHAT_NEW.get());
    d.button(84, [232, 572, 146, 42], lang::CHAT_STOP.get());
    d.label([397, 572, 254, 42], mode, 3);
    d.button(2, [675, 572, 161, 42], lang::CLOSE.get());
    let stop = Arc::new(AtomicBool::new(false));
    let flag = stop.clone();
    let (tx, rx) = mpsc::channel();
    let (post, results) = mpsc::channel();
    if !d.show(open) {
        return;
    }
    if std::thread::Builder::new()
        .name("sora-chat".into())
        .stack_size(8 * 1024 * 1024)
        .spawn(move || worker(flag, rx, post))
        .is_err()
    {
        set(status, lang::CANNOT_OPEN.get());
        return;
    }
    let mut busy = false;
    let mut ready = false;
    let mut history = String::new();
    let mut prefix = String::new();
    let mut current = String::new();
    let mut question = String::new();
    loop {
        loop {
            let reply = match results.try_recv() {
                Ok(reply) => reply,
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => {
                    app.status(lang::CANNOT_OPEN.get());
                    return;
                }
            };
            match reply {
                #[cfg(feature = "daemon")]
                Reply::Approve([a, b], response) => {
                    let _ = response
                        .send(app.confirm(&format!("{}\n\nA   {a}\nB   {b}", lang::P_PAIR.get())));
                    continue;
                }
                Reply::Ready(info) => {
                    ready = true;
                    set(title, &info);
                    set(status, lang::CHAT_HINT.get());
                }
                Reply::Text(piece) => {
                    current = piece;
                    scroll_text(transcript, &format!("{prefix}{current}"));
                    continue;
                }
                Reply::Done(title_text, info) => {
                    set(title, &title_text);
                    history = format!("{prefix}{current}\n\n");
                    scroll_text(transcript, &history);
                    set(status, &info);
                    question.clear();
                }
                #[cfg(feature = "daemon")]
                Reply::Fault(text) => {
                    ready = false;
                    set(status, text);
                    set(title, "L2   /   —");
                    set(input, &question);
                    scroll_text(transcript, &history);
                }
                Reply::Failed(err) => {
                    set(status, error(err));
                    if !ready {
                        set(title, "GGUF   /   FP32");
                    }
                    set(input, &question);
                    scroll_text(transcript, &history);
                }
            }
            busy = false;
            if ready {
                unsafe {
                    EnableWindow(input, 1);
                    SetFocus(input);
                }
            }
        }
        d.enable(82, !busy);
        d.enable(83, ready && !busy);
        d.enable(84, busy);
        d.enable(601, ready && !busy);
        d.enable(85, ready && !busy);
        let job = match d.event(input) {
            2 => break,
            84 => {
                stop.store(true, Ordering::Relaxed);
                continue;
            }
            82 if !busy => {
                let Some(path) = Window::file_for(d.handle, lang::CHAT_LOAD.get(), false) else {
                    continue;
                };
                ready = false;
                prefix.clear();
                current.clear();
                history.clear();
                question.clear();
                set(title, "GGUF   /   FP32");
                set(transcript, "");
                set(input, "");
                Request::Open(path)
            }
            83 if ready && !busy => {
                prefix.clear();
                current.clear();
                history.clear();
                question.clear();
                set(transcript, "");
                set(input, "");
                Request::Clear
            }
            85 if ready && !busy => {
                question = get(input);
                if question.trim().is_empty() {
                    continue;
                }
                current.clear();
                prefix = format!(
                    "{history}{}   ›   {question}\nAI   ›   ",
                    lang::CHAT_YOU.get()
                );
                set(input, "");
                scroll_text(transcript, &prefix);
                Request::Ask(question.clone())
            }
            _ => continue,
        };
        stop.store(false, Ordering::Relaxed);
        if tx.send(job).is_err() {
            app.status(lang::CANNOT_OPEN.get());
            break;
        }
        set(status, lang::AI_RUNNING.get());
        busy = true;
    }
    stop.store(true, Ordering::Relaxed);
}

#[cfg(feature = "daemon")]
pub(super) fn proofs(app: &Window, owner: HWND, net: Network) {
    use base64::{Engine, engine::general_purpose::STANDARD};
    use sorachan::paiq::{Scheme, SigningKey};
    enum Job {
        Generate(Scheme),
        Sign(String),
        Check(Scheme, String, String, String),
    }
    enum Proof {
        Key(String),
        Signed(String, String),
        Valid(bool),
        Failed,
    }
    let Some(d) = Dialog::new(app, owner, lang::L2_PROOFS.get()) else {
        return;
    };
    d.label([24, 10, 400, 39], lang::L2_PROOFS.get(), 4);
    let active = d.label([421, 10, 415, 39], net.name(), 1);
    d.label([24, 53, 812, 30], lang::L2_SCOPE.get(), 3);
    let first = d.button(86, [24, 93, 237, 42], "ZK   /   Schnorr OR");
    d.button(87, [272, 93, 350, 42], "SHA3-256   /   SLH-DSA-SHAKE-128f");
    d.button(88, [633, 93, 203, 42], "ML-DSA-65");
    d.label([24, 145, 812, 27], lang::L2_MSG.get(), 0);
    let msg = d.edit(602, [24, 176, 812, 66], 4096, false);
    d.label([24, 250, 812, 27], lang::L2_PK.get(), 0);
    let public = d.edit(603, [24, 280, 812, 68], 4096, false);
    d.label([24, 357, 812, 27], lang::L2_SIG.get(), 0);
    let sig = d.edit(604, [24, 387, 812, 118], 32767, false);
    let status = d.label([24, 513, 812, 42], lang::L2_SCOPE.get(), 0);
    d.button(89, [24, 572, 195, 42], lang::L2_SIGN.get());
    d.button(90, [230, 572, 195, 42], lang::L2_VERIFY.get());
    d.button(2, [675, 572, 161, 42], lang::CLOSE.get());
    if !d.show(first) {
        return;
    }
    let (tx, rx) = mpsc::channel();
    let (post, results) = mpsc::channel();
    let thread = std::thread::Builder::new()
        .name("sora-paiq".into())
        .stack_size(8 * 1024 * 1024)
        .spawn(move || {
            let mut key = None;
            for job in rx {
                let reply = (|| -> Option<Proof> {
                    Some(match job {
                        Job::Generate(which) => {
                            key = SigningKey::generate(which).ok();
                            Proof::Key(STANDARD.encode(key.as_ref()?.public()))
                        }
                        Job::Sign(body) => {
                            let k = key.as_ref()?;
                            let pk = k.public();
                            let signature = k.sign(net, body.as_bytes()).ok()?;
                            if !k.scheme().verify(net, &pk, body.as_bytes(), &signature) {
                                return None;
                            }
                            Proof::Signed(STANDARD.encode(pk), STANDARD.encode(signature))
                        }
                        Job::Check(which, body, pk, sign) => {
                            let decode = |s: String| {
                                STANDARD
                                    .decode(s.split_ascii_whitespace().collect::<String>())
                                    .ok()
                            };
                            Proof::Valid(decode(pk).zip(decode(sign)).is_some_and(|(pk, sig)| {
                                which.verify(net, &pk, body.as_bytes(), &sig)
                            }))
                        }
                    })
                })();
                if post.send(reply.unwrap_or(Proof::Failed)).is_err() {
                    break;
                }
            }
        });
    if thread.is_err() {
        return;
    }
    let mut scheme = None;
    let mut has_key = false;
    let mut busy = false;
    loop {
        if busy {
            match results.try_recv() {
                Ok(reply) => {
                    busy = false;
                    let text = match reply {
                        Proof::Key(pk) => {
                            has_key = true;
                            set(public, &pk);
                            lang::L2_READY
                        }
                        Proof::Signed(pk, s) => {
                            set(public, &pk);
                            set(sig, &s);
                            lang::L2_SIGNED
                        }
                        Proof::Valid(true) => lang::L2_VALID,
                        Proof::Valid(false) => lang::L2_INVALID,
                        Proof::Failed => lang::L2_FAILED,
                    };
                    set(status, text.get());
                }
                Err(TryRecvError::Disconnected) => break,
                _ => (),
            }
        }
        for id in [86, 87, 88, 602, 603, 604] {
            d.enable(id, !busy);
        }
        d.enable(89, !busy && has_key);
        d.enable(90, !busy && scheme.is_some());
        let event = d.event(null_mut());
        if event == 2 {
            break;
        }
        if busy {
            continue;
        }
        let job = match event {
            86..=88 => {
                let which = [Scheme::Knowledge, Scheme::Sha3Tree, Scheme::MlDsa65][event - 86];
                scheme = Some(which);
                has_key = false;
                set(
                    active,
                    &format!(
                        "{}    ·    {}",
                        net.name(),
                        ["ZK  /  Schnorr OR", "SHA3  /  SLH-DSA", "ML-DSA-65"][event - 86]
                    ),
                );
                set(public, "");
                set(sig, "");
                Job::Generate(which)
            }
            89 | 90 if scheme.is_some() => {
                let message = get(msg).replace("\r\n", "\n");
                if message.trim().is_empty() {
                    set(status, lang::L2_MSG.get());
                    continue;
                }
                if event == 89 {
                    Job::Sign(message)
                } else if let Some(which) = scheme {
                    Job::Check(which, message, get(public), get(sig))
                } else {
                    continue;
                }
            }
            602..=604 => {
                set(status, "");
                continue;
            }
            _ => continue,
        };
        if tx.send(job).is_err() {
            break;
        }
        busy = true;
        set(status, lang::AI_RUNNING.get());
    }
}
