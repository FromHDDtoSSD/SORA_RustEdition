//! Win32 dashboard. The node is locked only while acquiring a public snapshot.
//! A dropped receiver is safe even while a display driver is initializing.
use super::*;
use ai::{Output, Settings, Snapshot};
use sorachan::local_ai::Features;
use std::sync::atomic::AtomicBool;

pub(super) const MARK: isize = 0x4149;
thread_local! {
    static MODEL:Cell<u32>=const {Cell::new(0)};
    static DEVICE:Cell<u32>=const {Cell::new(0)};
}
pub(super) fn selected(id: u32) -> bool {
    (70..=75).contains(&id) && (id == MODEL.get() || id == DEVICE.get())
}
pub(super) unsafe fn paint(w: HWND) {
    unsafe {
        let mut ps = PAINTSTRUCT::default();
        let dc = BeginPaint(w, &mut ps);
        SetDCBrushColor(dc, WHITE);
        FillRect(dc, &ps.rcPaint, GetStockObject(DC_BRUSH));
        for x in [24, 437] {
            tile(dc, rectangle(x, 207, 399, 86), color(0xeff5fc), EDGE, 18);
        }
        tile(dc, rectangle(24, 393, 812, 99), CARD, CARD, 22);
        EndPaint(w, &ps);
    }
}
fn span(s: f64) -> String {
    if s < 0.001 {
        format!("{:.3e} s", s)
    } else if s < 60. {
        format!("{s:.2} s")
    } else if s < 3600. {
        format!("{:.2} min", s / 60.)
    } else if s < 86400. {
        format!("{:.2} h", s / 3600.)
    } else if s < 86400. * 100000. {
        format!("{:.2} d", s / 86400.)
    } else {
        format!("{:.3e} d", s / 86400.)
    }
}
fn speed(h: f64) -> String {
    for (unit, mul) in [
        ("EH/s", 1e18),
        ("PH/s", 1e15),
        ("TH/s", 1e12),
        ("GH/s", 1e9),
        ("MH/s", 1e6),
        ("kH/s", 1e3),
        ("H/s", 1.),
    ] {
        if h >= mul {
            return format!("{:.3} {unit}", h / mul);
        }
    }
    format!("{h:.2e} H/s")
}
fn cpu_name() -> String {
    #[cfg(target_arch = "x86_64")]
    {
        use std::arch::x86_64::__cpuid;
        // SAFETY: CPUID is mandatory on x86-64. Check support for the brand
        // leaves first. The function was unsafe on the minimum Rust version.
        #[allow(unused_unsafe)]
        unsafe {
            if __cpuid(0x80000000).eax >= 0x80000004 {
                let mut bytes = Vec::new();
                for leaf in 0x80000002..=0x80000004 {
                    let r = __cpuid(leaf);
                    for v in [r.eax, r.ebx, r.ecx, r.edx] {
                        bytes.extend(v.to_le_bytes());
                    }
                }
                let s = String::from_utf8_lossy(&bytes)
                    .replace('\0', "")
                    .replace("(R)", "")
                    .replace("(TM)", "");
                if !s.trim().is_empty() {
                    return s.split_whitespace().collect::<Vec<_>>().join(" ");
                }
            }
        }
    }
    std::env::consts::ARCH.into()
}

struct View {
    window: HWND,
    input: HWND,
    hint: HWND,
    status: HWND,
    gpu: HWND,
    scores: [HWND; 2],
    budgets: [HWND; 2],
    stats: [HWND; 3],
}
impl View {
    fn disable(&self, busy: bool) {
        for id in (70..=81).chain([91]) {
            unsafe {
                EnableWindow(GetDlgItem(self.window, id), (!busy).into());
            }
        }
    }
    fn clear(&self) {
        for item in self.stats {
            set(item, "—");
        }
        set(self.status, "");
    }
    fn update(&self, prefs: &Settings) {
        self.clear();
        MODEL.set(70 + prefs.choice as u32);
        DEVICE.set(74 + u32::from(prefs.gpu));
        let custom = unsafe { GetDlgItem(self.window, 73) };
        if prefs.choice == 3
            && let Some(model) = prefs.model()
        {
            set(
                custom,
                &format!(
                    "JSON   ·   PoW {}   ·   {}",
                    model.window,
                    7 * model.output.inputs + 2
                ),
            );
        } else {
            set(custom, lang::AI_JSON.get());
        }
        for id in 70..=75 {
            unsafe {
                InvalidateRect(GetDlgItem(self.window, id), null(), 1);
            }
        }
    }
    fn reset_bench(&self) {
        for item in self.scores.into_iter().chain(self.budgets) {
            set(item, "—");
        }
        set(self.hint, lang::AI_HELP.get());
    }
    fn display(&self, out: Output, f: Option<Features>, notice: &str) {
        for (i, score) in [out.cpu, out.gpu].into_iter().enumerate() {
            if let Some(s) = score {
                let rate = tf!(AI_SPEED, format!("{:.0}", s.per_sec));
                set(
                    self.budgets[i],
                    &tools::capacity(s.gflops, i == 1, out.vram),
                );
                set(
                    self.scores[i],
                    &format!("{:.2} GFLOP/s   ·   {rate}", s.gflops),
                );
            }
        }
        if !out.name.is_empty() {
            set(self.gpu, &format!("GPU   ·   {}", out.name));
        }
        if let Some(err) = out.problem {
            let reason = if err == "software" {
                lang::AI_SOFT.get()
            } else {
                lang::AI_FAIL_GPU.get()
            };
            set(self.budgets[1], "VRAM   —");
            set(self.scores[1], if err == "software" { "—" } else { err });
            set(self.hint, reason);
        } else if let (Some(cpu), Some(gpu)) = (out.cpu, out.gpu) {
            set(
                self.hint,
                &tf!(
                    AI_FAST,
                    if gpu.per_sec > cpu.per_sec {
                        "GPU"
                    } else {
                        "CPU"
                    }
                ),
            );
        }
        if let (Some([med, p90]), Some(f)) = (out.times, f) {
            set(self.stats[0], &speed(f.rate));
            set(self.stats[1], &span(med));
            set(self.stats[2], &span(p90));
            set(
                self.status,
                &format!(
                    "{}    ·    {}    {}      {}",
                    if out.used_gpu { "GPU" } else { "CPU" },
                    lang::AI_AVG.get(),
                    span(f.baseline),
                    if f.input[0].abs() >= 3. || f.input[1..].iter().any(|x| x.abs() >= 3.) {
                        lang::AI_CLIP.get()
                    } else {
                        ""
                    }
                ),
            );
        } else {
            set(self.status, notice);
        }
    }
}

static ACTIVE: AtomicBool = AtomicBool::new(false);
struct Busy;
impl Drop for Busy {
    fn drop(&mut self) {
        ACTIVE.store(false, Ordering::Release);
    }
}

impl Window {
    pub(crate) fn local_ai(
        &self,
        net: Network,
        home: &std::path::Path,
        data: &Snapshot,
        link: WalletLink,
    ) {
        // All widgets and GDI state are confined to the owner thread.
        unsafe {
            let instance = GetModuleHandleW(null());
            let style = WS_CAPTION | WS_SYSMENU | WS_POPUP | WS_CLIPCHILDREN;
            let mut bounds = rectangle(0, 0, 860, 638);
            AdjustWindowRectEx(&mut bounds, style, 0, WS_EX_DLGMODALFRAME);
            let mut owner = RECT::default();
            GetWindowRect(self.main, &mut owner);
            let (width, height) = (bounds.right - bounds.left, bounds.bottom - bounds.top);
            let dialog = CreateWindowExW(
                WS_EX_DLGMODALFRAME,
                w!("SoraDesktopPrompt"),
                wide(lang::LOCAL_AI.get()).as_ptr(),
                style,
                (owner.left + owner.right - width) / 2,
                (owner.top + owner.bottom - height) / 2,
                width,
                height,
                self.main,
                null_mut(),
                instance,
                null(),
            );
            if dialog.is_null() {
                self.status(lang::CANNOT_OPEN.get());
                return;
            }
            SetWindowLongPtrW(dialog, GWLP_USERDATA, MARK);
            let failed = Cell::new(false);
            let child = |class, flags, id: usize, pos: [i32; 4], text: &str, font: usize| {
                let [x, y, w, h] = pos.map(unit);
                let ctl = CreateWindowExW(
                    0,
                    class,
                    wide(text).as_ptr(),
                    flags | WS_CHILD | WS_VISIBLE,
                    x,
                    y,
                    w,
                    h,
                    dialog,
                    id as HMENU,
                    instance,
                    null(),
                );
                if ctl.is_null() {
                    failed.set(true);
                }
                SendMessageW(
                    ctl,
                    WM_SETFONT,
                    self.fonts[lang::script(None)][font] as usize,
                    1,
                );
                ctl
            };
            let label = |id, pos, text: &str, font| {
                child(
                    w!("STATIC"),
                    SS_CENTERIMAGE | 0x80 | 0x4000,
                    id,
                    pos,
                    text,
                    font,
                )
            };
            let action = |id, pos, text: &str| {
                child(
                    w!("BUTTON"),
                    WS_TABSTOP | BS_OWNERDRAW as u32,
                    id,
                    pos,
                    text,
                    0,
                )
            };
            label(0, [24, 9, 354, 38], lang::LOCAL_AI.get(), 4);
            label(
                514,
                [391, 11, 445, 34],
                &format!(
                    "{}    L1 #{}    ·    {}…{}    ·    0x{:08x}",
                    net.name(),
                    data.height,
                    &data.hash[..8],
                    &data.hash[56..],
                    data.bits
                ),
                3,
            );
            label(
                515,
                [24, 45, 812, 26],
                &format!(
                    "PoW   ·   {}     {}",
                    lang::AI_LOCAL.get(),
                    if data.ready {
                        ""
                    } else {
                        lang::AI_LOCAL_TIP.get()
                    }
                ),
                3,
            );
            label(0, [24, 76, 812, 28], lang::AI_WEIGHTS.get(), 1);
            for (i, (n, size)) in [(12, 114), (36, 226), (72, 450)].into_iter().enumerate() {
                action(
                    70 + i,
                    [24 + i as i32 * 200, 109, 190, 37],
                    &format!("PoW {n}    ·    {size}"),
                );
            }
            action(73, [624, 109, 212, 37], lang::AI_JSON.get());
            label(0, [24, 158, 105, 38], lang::AI_DEVICE.get(), 0);
            action(74, [132, 158, 110, 38], "CPU");
            action(75, [251, 158, 110, 38], "GPU");
            action(77, [437, 158, 399, 38], lang::AI_BENCH.get());
            label(
                512,
                [38, 210, 371, 24],
                &format!("CPU ×{}   ·   {}", ai::threads(), cpu_name()),
                3,
            );
            let gpu = label(512, [451, 210, 371, 24], "GPU   ·   OpenGL 4.3+", 3);
            let scores = [38, 451].map(|x| label(513, [x, 234, 371, 27], "—", 0));
            let budgets = [38, 451].map(|x| label(512, [x, 262, 371, 23], "", 3));
            let hint = label(514, [24, 297, 812, 28], lang::AI_HELP.get(), 3);
            label(0, [24, 335, 400, 25], lang::AI_HASHRATE.get(), 1);
            label(514, [24, 359, 400, 24], lang::AI_AUTO.get(), 3);
            let input = child(
                w!("EDIT"),
                WS_TABSTOP | WS_BORDER | ES_AUTOHSCROLL as u32,
                79,
                [433, 339, 124, 36],
                "",
                0,
            );
            SendMessageW(input, EM_SETLIMITTEXT, 32, 0);
            label(0, [565, 338, 65, 38], "MH/s", 0);
            let run = action(76, [635, 336, 201, 43], lang::AI_PREDICT.get());
            let stats = std::array::from_fn(|i| {
                let x = 46 + 267 * i as i32;
                label(
                    510,
                    [x, 403, 248, 27],
                    [
                        lang::AI_HASHRATE.get(),
                        lang::AI_MEDIAN.get(),
                        lang::AI_P90.get(),
                    ][i],
                    3,
                );
                label(511, [x, 432, 248, 45], "—", 4)
            });
            label(514, [24, 496, 812, 27], lang::AI_NOTE.get(), 3);
            let status = label(515, [24, 527, 812, 38], "", 0);
            action(78, [541, 577, 160, 40], lang::AI_SAVE.get());
            action(2, [711, 577, 125, 40], lang::CLOSE.get());
            action(80, [24, 577, 144, 40], lang::CHAT.get());
            #[cfg(feature = "daemon")]
            {
                action(81, [178, 577, 114, 40], "PAIQ L2");
                action(91, [302, 577, 229, 40], lang::CHAIN_AI.get());
            }
            if failed.get() {
                DestroyWindow(dialog);
                self.status(lang::CANNOT_OPEN.get());
                return;
            }
            let panel = View {
                window: dialog,
                input,
                hint,
                status,
                gpu,
                scores,
                budgets,
                stats,
            };
            let mut prefs = Settings::load(home);
            panel.update(&prefs);
            EnableWindow(self.main, 0);
            ShowWindow(dialog, SW_SHOW);
            SetFocus(run);
            self.ai_loop(&panel, &mut prefs, home, data, net, link);
            EnableWindow(self.main, 1);
            DestroyWindow(dialog);
            SetForegroundWindow(self.main);
            ANSWER.set(0);
        }
    }

    fn ai_loop(
        &self,
        view: &View,
        prefs: &mut Settings,
        home: &std::path::Path,
        data: &Snapshot,
        _net: Network,
        _link: WalletLink,
    ) {
        type Task = Receiver<Result<Output, &'static str>>;
        let mut task: Option<(Task, Option<Features>, String)> = None;
        let mut event = 77;
        loop {
            if event == 2 {
                break;
            }
            if let Some((rx, f, notice)) = &task {
                let reply = rx.try_recv();
                if !matches!(reply, Err(TryRecvError::Empty)) {
                    match reply {
                        Ok(Ok(out)) => view.display(out, *f, notice),
                        _ => set(view.status, lang::AI_BAD.get()),
                    }
                    task = None;
                    view.disable(false);
                }
            } else {
                match event {
                    70..=73 => {
                        let mut valid = true;
                        if event == 73 {
                            if let Some(path) =
                                Self::file_for(view.window, lang::AI_JSON.get(), false)
                            {
                                valid = prefs.load_weights(&path).is_some();
                            }
                        } else {
                            prefs.choice = event - 70;
                        }
                        view.update(prefs);
                        view.reset_bench();
                        if !valid {
                            set(view.status, lang::AI_BAD.get());
                        }
                    }
                    74 | 75 => {
                        prefs.gpu = event == 75;
                        view.update(prefs);
                    }
                    76 | 77 => {
                        view.clear();
                        if let Some(model) = prefs.model() {
                            let input = get(view.input);
                            let f = data.estimate(&model, &input);
                            let notice = if input.trim().is_empty() {
                                tf!(AI_NEED, model.window)
                            } else {
                                lang::AI_RANGE.get().to_owned()
                            };
                            let bench = event == 77;
                            if f.is_none() && !bench {
                                set(view.status, &notice);
                            } else if ACTIVE.swap(true, Ordering::AcqRel) {
                                set(view.status, lang::AI_RUNNING.get());
                            } else {
                                let gpu = prefs.gpu;
                                let (tx, rx) = mpsc::channel();
                                let busy = Busy;
                                let start = std::thread::Builder::new()
                                    .name("sora-local-ai".into())
                                    .spawn(move || {
                                        let result = ai::calculate(model, f, gpu, bench);
                                        drop(busy);
                                        let _ = tx.send(result);
                                    });
                                if start.is_ok() {
                                    if bench {
                                        view.reset_bench();
                                    }
                                    set(view.status, lang::AI_RUNNING.get());
                                    view.disable(true);
                                    task = Some((rx, f, notice));
                                } else {
                                    set(view.status, lang::CANNOT_OPEN.get());
                                }
                            }
                        } else {
                            set(view.status, lang::AI_BAD.get());
                        }
                    }
                    78 => set(
                        view.status,
                        if prefs.save(home).is_ok() {
                            lang::AI_SAVED.get()
                        } else {
                            lang::SAVE_FAIL.get()
                        },
                    ),
                    79 => view.clear(),
                    80 => tools::chat_dialog(self, view.window, prefs.gpu),
                    #[cfg(feature = "daemon")]
                    81 | 91 => {
                        if let Some(((wallet, mesh), payer)) = _link.clone() {
                            if event == 81 {
                                tools::layer::transactions(
                                    self,
                                    view.window,
                                    _net,
                                    wallet,
                                    mesh,
                                    payer,
                                )
                            } else {
                                tools::layer::settings(
                                    self,
                                    view.window,
                                    _net,
                                    wallet,
                                    mesh,
                                    payer,
                                    prefs.gpu,
                                )
                            }
                        } else if event == 81 {
                            tools::proofs(self, view.window, _net)
                        } else {
                            set(view.status, lang::CANNOT_OPEN.get())
                        }
                    }
                    _ => (),
                }
            }
            ANSWER.set(0);
            // Main window's timer also wakes this modal loop during compute.
            unsafe {
                let mut msg = MSG::default();
                if GetMessageW(&mut msg, null_mut(), 0, 0) <= 0 {
                    PostQuitMessage(0);
                    break;
                }
                if msg.message == WM_KEYDOWN && msg.wParam == 13 && msg.hwnd == view.input {
                    ANSWER.set(76);
                } else if IsDialogMessageW(view.window, &msg) == 0 {
                    TranslateMessage(&msg);
                    DispatchMessageW(&msg);
                }
            }
            event = ANSWER.get();
        }
    }
}
