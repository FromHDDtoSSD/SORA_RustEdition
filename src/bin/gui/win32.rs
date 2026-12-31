//! Win32 Unicode controls. The message loop owns all HWND and GDI handles.
use super::*;
#[path = "ai/panel.rs"]
mod panel;
#[path = "ai/tools.rs"]
mod tools;
// Owner drawing keeps native keyboard focus, accessible control labels and
// high-DPI GDI text while avoiding a framework or a browser runtime.
use windows_sys::Win32::{
    Graphics::Gdi::*,
    UI::Controls::{DRAWITEMSTRUCT, ODS_DISABLED, ODS_FOCUS, ODS_SELECTED},
};
const fn color(hex: u32) -> u32 {
    ((hex & 255) << 16) | (hex & 0xff00) | (hex >> 16)
}
const PAPER: u32 = color(0xf1f5fa);
const CARD: u32 = color(0x122d49);
const WHITE: u32 = color(0xffffff);
const INK: u32 = color(0x13304b);
const MUTED: u32 = color(0x506780);
const MINT: u32 = color(0x68e1c8);
const GOLD: u32 = color(0xffcf82);
const BLUE: u32 = color(0x155dbc);
const EDGE: u32 = color(0xcddbe9);
thread_local! {
    static SCALE:Cell<i32>=const{Cell::new(96)};
    static FILL:Cell<i32>=const{Cell::new(0)};
    static ACCENT:Cell<u32>=const{Cell::new(MINT)};
}
fn unit(v: i32) -> i32 {
    (v * SCALE.get() + 48) / 96
}
fn rectangle(x: i32, y: i32, w: i32, h: i32) -> RECT {
    RECT {
        left: unit(x),
        top: unit(y),
        right: unit(x + w),
        bottom: unit(y + h),
    }
}
unsafe fn tile(dc: HDC, r: RECT, fill: u32, stroke: u32, radius: i32) {
    unsafe {
        let old = SelectObject(dc, GetStockObject(DC_BRUSH));
        let pen = SelectObject(dc, GetStockObject(DC_PEN));
        SetDCBrushColor(dc, fill);
        SetDCPenColor(dc, stroke);
        RoundRect(
            dc,
            r.left,
            r.top,
            r.right,
            r.bottom,
            unit(radius),
            unit(radius),
        );
        SelectObject(dc, pen);
        SelectObject(dc, old);
    }
}
unsafe fn canvas(hwnd: HWND) {
    unsafe {
        let mut ps = PAINTSTRUCT::default();
        let dc = BeginPaint(hwnd, &mut ps);
        let mut client = RECT::default();
        GetClientRect(hwnd, &mut client);
        SetDCBrushColor(dc, PAPER);
        FillRect(dc, &client, GetStockObject(DC_BRUSH));
        let logo = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as HICON;
        if !logo.is_null() {
            DrawIconEx(
                dc,
                unit(24),
                unit(14),
                logo,
                unit(46),
                unit(46),
                0,
                null_mut(),
                DI_NORMAL,
            );
        }
        tile(dc, rectangle(22, 74, 920, 158), CARD, CARD, 28);
        tile(
            dc,
            rectangle(46, 171, 870, 5),
            color(0x2e4b69),
            color(0x2e4b69),
            4,
        );
        if FILL.get() > 0 {
            tile(
                dc,
                rectangle(46, 171, FILL.get().max(3), 5),
                ACCENT.get(),
                ACCENT.get(),
                4,
            );
        }
        let c = ACCENT.get();
        tile(dc, rectangle(46, 198, 10, 10), c, c, 10);
        tile(dc, rectangle(22, 294, 920, 311), WHITE, EDGE, 24);
        for i in 0..3 {
            tile(dc, rectangle(42, 360 + i * 60, 554, 36), WHITE, EDGE, 12);
        }
        tile(dc, rectangle(42, 613, 880, 36), WHITE, EDGE, 12);
        tile(
            dc,
            rectangle(22, 654, 125, 36),
            color(0xe7f4ff),
            color(0x93c6ef),
            22,
        );
        EndPaint(hwnd, &ps);
    }
}
unsafe fn brush(w: HWND, dc: HDC) -> LRESULT {
    unsafe {
        let (bg, text) = match GetDlgCtrlID(w) {
            510 => (CARD, color(0xbcd2e9)),
            511 => (CARD, WHITE),
            512 => (color(0xeff5fc), MUTED),
            513 => (color(0xeff5fc), BLUE),
            514 => (WHITE, MUTED),
            515 => (WHITE, color(0x006454)),
            302 => (CARD, color(0xbcd2e9)),
            303 => (CARD, ACCENT.get()),
            304..=307 => (CARD, color(0xbcd2e9)),
            308..=311 => (CARD, WHITE),
            312 => (PAPER, MUTED),
            318 => (color(0xe7f4ff), color(0x267454)),
            313 => (PAPER, INK),
            317 => (PAPER, INK),
            314 => (PAPER, color(0x007663)),
            315 | 316 => (WHITE, MUTED),
            300 => (WHITE, color(0x125d83)),
            _ => (WHITE, INK),
        };
        SetTextColor(dc, text);
        SetBkColor(dc, bg);
        SetDCBrushColor(dc, bg);
        GetStockObject(DC_BRUSH) as LRESULT
    }
}
unsafe fn button(item: &DRAWITEMSTRUCT) -> LRESULT {
    unsafe {
        let dc = item.hDC;
        let mut rect = item.rcItem;
        let id = item.CtlID;
        let label = get(item.hwndItem);
        let primary = matches!(
            id,
            104 | 106 | 112 | 42 | 76 | 80 | 85 | 89 | 94 | 205 | 208 | 212
        ) || panel::selected(id)
            || (matches!(id, 202..=204 | 210 | 211) && label.starts_with('◆'));
        let (mut bg, mut fg, mut border) = if primary {
            (BLUE, WHITE, BLUE)
        } else if matches!(id, 116 | 124) {
            (color(0xd8f6ed), color(0x006454), color(0x86d7c8))
        } else if matches!(
            id,
            103 | 110 | 111 | 125 | 77 | 81 | 82 | 90 | 91 | 93 | 95 | 96 | 207
        ) {
            (color(0xe4efff), BLUE, color(0xb0ceef))
        } else {
            (WHITE, INK, EDGE)
        };
        if item.itemState & ODS_DISABLED != 0 {
            bg = color(0xe8eef5);
            fg = color(0x75889c);
            border = EDGE;
        } else if item.itemState & ODS_SELECTED != 0 {
            bg = CARD;
            fg = WHITE;
            border = CARD;
        }
        let backdrop = if id <= 101
            || matches!(id, 202..=218)
            || (102..=107).contains(&id)
            || (109..=115).contains(&id)
        {
            WHITE
        } else {
            PAPER
        };
        SetDCBrushColor(dc, backdrop);
        FillRect(dc, &rect, GetStockObject(DC_BRUSH));
        tile(dc, rect, bg, border, 14);
        let old = SelectObject(dc, SendMessageW(item.hwndItem, WM_GETFONT, 0, 0) as _);
        SetTextColor(dc, fg);
        SetBkMode(dc, TRANSPARENT as i32);
        if (30..=37).contains(&id) && label.contains('\t') {
            let fields: Vec<_> = label.split('\t').collect();
            let stops: &[i32] = if fields.len() == 3 {
                &[12, 136, 322, 801]
            } else {
                &[12, 178, 278, 459, 590, 801]
            };
            for (i, (field, pair)) in fields.iter().zip(stops.windows(2)).enumerate() {
                let mut col = RECT {
                    left: unit(pair[0]),
                    right: unit(pair[1] - 8),
                    ..rect
                };
                if fg == INK && i == 0 {
                    SetTextColor(dc, BLUE);
                } else {
                    SetTextColor(dc, fg);
                }
                DrawTextW(
                    dc,
                    wide(field).as_mut_ptr(),
                    -1,
                    &mut col,
                    DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX | DT_END_ELLIPSIS,
                );
            }
        } else {
            let mut text = wide(&label);
            DrawTextW(
                dc,
                text.as_mut_ptr(),
                -1,
                &mut rect,
                DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX,
            );
        }
        SelectObject(dc, old);
        if item.itemState & ODS_FOCUS != 0 {
            InflateRect(&mut rect, -4, -4);
            DrawFocusRect(dc, &rect);
        }
        1
    }
}

use std::{
    cell::Cell,
    ptr::{null, null_mut},
};
use windows_sys::{
    Win32::{
        Foundation::{HWND, LPARAM, LRESULT, RECT, WPARAM},
        System::{
            LibraryLoader::GetModuleHandleW,
            SystemServices::{SS_BITMAP, SS_CENTERIMAGE},
        },
        UI::{
            Controls::{Dialogs::*, EM_SETLIMITTEXT},
            Input::KeyboardAndMouse::{EnableWindow, SetFocus},
            WindowsAndMessaging::*,
        },
    },
    core::w,
};

thread_local! {static EVENT:Cell<Event>=const{Cell::new(Event::Tick)};}
pub(super) fn fatal(s: &str) {
    unsafe {
        MessageBoxW(
            null_mut(),
            wide(s).as_ptr(),
            w!("SorachanCoin Core"),
            MB_ICONERROR | MB_OK,
        );
    }
}
fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}
unsafe extern "system" fn procedure(w: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    match msg {
        WM_PAINT => {
            unsafe { canvas(w) };
            0
        }
        WM_ERASEBKGND => 1,
        WM_DRAWITEM if lp != 0 => unsafe { button(&*(lp as *const DRAWITEMSTRUCT)) },
        WM_CTLCOLORSTATIC | WM_CTLCOLOREDIT => unsafe { brush(lp as HWND, wp as HDC) },
        WM_COMMAND => {
            let id = wp & 0xffff;
            let code = (wp >> 16) as u32;
            if code == BN_CLICKED && (100..100 + BUTTONS.len()).contains(&id) {
                EVENT.set(BUTTONS[id - 100].0);
            }
            if code == EN_CHANGE && (200..203).contains(&id) {
                EVENT.set(Event::Edited);
            }
            0
        }
        WM_DESTROY => {
            unsafe {
                let image = GetDlgItem(w, 301);
                if !image.is_null() {
                    let old = SendMessageW(image, STM_SETIMAGE, IMAGE_BITMAP as usize, 0);
                    if old != 0 {
                        DeleteObject(old as _);
                    }
                }
                PostQuitMessage(0)
            };
            0
        }
        _ => unsafe { DefWindowProcW(w, msg, wp, lp) },
    }
}

fn set(w: HWND, text: &str) {
    unsafe {
        if text.is_empty() || get(w) != text {
            SetWindowTextW(w, wide(text).as_ptr());
        }
    }
}
fn get(w: HWND) -> String {
    unsafe {
        let mut s = vec![0; GetWindowTextLengthW(w) as usize + 1];
        let len = GetWindowTextW(w, s.as_mut_ptr(), s.len() as i32);
        String::from_utf16_lossy(&s[..len as usize])
    }
}

thread_local! {static ANSWER:Cell<usize>=const{Cell::new(0)};}
unsafe extern "system" fn modal_proc(w: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    match msg {
        WM_PAINT if unsafe { GetWindowLongPtrW(w, GWLP_USERDATA) } == panel::MARK => {
            unsafe { panel::paint(w) };
            0
        }
        WM_COMMAND if matches!(wp & 0xffff, 79 | 602..=625) && ((wp >> 16) as u32) == EN_CHANGE => {
            ANSWER.set(wp & 0xffff);
            0
        }
        WM_CTLCOLORSTATIC | WM_CTLCOLOREDIT => unsafe { brush(lp as HWND, wp as HDC) },
        WM_DRAWITEM if lp != 0 => unsafe { button(&*(lp as *const DRAWITEMSTRUCT)) },
        WM_CLOSE => {
            ANSWER.set(2);
            0
        }
        WM_COMMAND if ((wp >> 16) as u32) == BN_CLICKED => {
            ANSWER.set(wp & 0xffff);
            0
        }
        _ => unsafe { DefWindowProcW(w, msg, wp, lp) },
    }
}
pub(super) struct Window {
    main: HWND,
    logo: HICON,
    net: HWND,
    chain: HWND,
    detail: HWND,
    entries: [HWND; 3],
    cipher: [HWND; 3],
    payments: Vec<HWND>,
    mailbox: Vec<HWND>,
    buttons: [HWND; BUTTONS.len()],
    stats: [HWND; 4],
    status: HWND,
    image: HWND,
    empty: HWND,
    uri: HWND,
    fonts: [[HFONT; 5]; 5],
    font_map: Vec<(HWND, usize)>,
}
impl Window {
    pub(super) fn open(net: Network) -> Result<Self, &'static str> {
        // SAFETY: all pointers to UTF-16 data are NUL-terminated and valid
        // through their respective calls. User32 copies class and label text.
        unsafe {
            SetProcessDPIAware();
            let mut work = RECT::default();
            SystemParametersInfoW(SPI_GETWORKAREA, 0, (&mut work as *mut RECT).cast(), 0);
            let dc = GetDC(null_mut());
            let dpi = GetDeviceCaps(dc, LOGPIXELSX as i32);
            ReleaseDC(null_mut(), dc);
            let dpi = dpi
                .min((work.right - work.left - 30) * 96 / 964)
                .min((work.bottom - work.top - 54) * 96 / 706)
                .max(72);
            SCALE.set(dpi);
            let px = unit;
            let instance = GetModuleHandleW(null());
            let name = w!("SoraRustWallet");
            // MAKEINTRESOURCEW(101) names our embedded RT_GROUP_ICON.
            let resource = 101usize as *const u16;
            let icon = |size| LoadImageW(instance, resource, IMAGE_ICON, size, size, LR_SHARED);
            let large = icon(GetSystemMetrics(SM_CXICON));
            let small = icon(GetSystemMetrics(SM_CXSMICON));
            let logo = LoadImageW(instance, resource, IMAGE_ICON, px(46), px(46), 0);
            if large.is_null() || small.is_null() || logo.is_null() {
                return Err("Missing SORA icon");
            }
            let class = WNDCLASSW {
                hIcon: large,
                lpfnWndProc: Some(procedure),
                hInstance: instance,
                lpszClassName: name,
                hCursor: LoadCursorW(null_mut(), IDC_ARROW),
                hbrBackground: GetSysColorBrush(COLOR_WINDOW),
                ..Default::default()
            };
            if RegisterClassW(&class) == 0 {
                return Err("Cannot register wallet window");
            }
            let modal = WNDCLASSW {
                hIcon: large,
                lpfnWndProc: Some(modal_proc),
                hInstance: instance,
                lpszClassName: w!("SoraDesktopPrompt"),
                hCursor: class.hCursor,
                hbrBackground: class.hbrBackground,
                ..Default::default()
            };
            if RegisterClassW(&modal) == 0 {
                return Err("Cannot register wallet dialogs");
            }
            let style = WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX | WS_CLIPCHILDREN;
            let mut rect = RECT {
                left: 0,
                top: 0,
                right: px(964),
                bottom: px(706),
            };
            AdjustWindowRect(&mut rect, style, 0);
            let main = CreateWindowExW(
                0,
                name,
                w!("SorachanCoin Core   •   v4.15.17"),
                style,
                (work.left + work.right - rect.right + rect.left) / 2,
                (work.top + work.bottom - rect.bottom + rect.top) / 2,
                rect.right - rect.left,
                rect.bottom - rect.top,
                null_mut(),
                null_mut(),
                instance,
                null(),
            );
            if main.is_null() {
                return Err("Cannot create wallet window");
            }
            SendMessageW(main, WM_SETICON, ICON_SMALL as usize, small as isize);
            SendMessageW(main, WM_SETICON, ICON_BIG as usize, large as isize);
            // Probe a representative glyph. GDI may silently substitute a
            // Latin font if the requested language pack is unavailable.
            let dc = GetDC(main);
            let fonts = [
                ("Segoe UI", "Segoe UI", 'A'),
                ("Yu Gothic UI", "Noto Sans CJK JP", 'あ'),
                ("Microsoft YaHei UI", "Noto Sans CJK SC", '简'),
                ("Microsoft JhengHei UI", "Noto Sans CJK TC", '體'),
                ("Malgun Gothic", "Noto Sans CJK KR", '한'),
            ]
            .map(|(primary, alternate, sample)| {
                let make = |face: &str, n, weight| {
                    CreateFontW(
                        -px(n),
                        0,
                        0,
                        0,
                        weight,
                        0,
                        0,
                        0,
                        1,
                        0,
                        0,
                        5,
                        0,
                        wide(face).as_ptr(),
                    )
                };
                let probe = make(primary, 16, 500);
                let old = SelectObject(dc, probe);
                let mut glyph = u16::MAX;
                GetGlyphIndicesW(
                    dc,
                    &(sample as u16),
                    1,
                    &mut glyph,
                    GGI_MARK_NONEXISTING_GLYPHS,
                );
                SelectObject(dc, old);
                DeleteObject(probe);
                let face = if glyph == u16::MAX {
                    alternate
                } else {
                    primary
                };
                [(16, 500), (18, 600), (25, 700), (14, 500), (22, 600)]
                    .map(|(n, weight)| make(face, n, weight))
            });
            ReleaseDC(main, dc);
            let font_map = std::cell::RefCell::new(Vec::new());
            let child = |class: *const u16,
                         text: &str,
                         flags: u32,
                         id: usize,
                         box_: [i32; 4],
                         font: usize| {
                let [x, y, w, h] = box_.map(px);
                let hwnd = CreateWindowExW(
                    0,
                    class,
                    wide(text).as_ptr(),
                    WS_CHILD | WS_VISIBLE | flags,
                    x,
                    y,
                    w,
                    h,
                    main,
                    id as HMENU,
                    instance,
                    null(),
                );
                let group = if matches!(id, 313 | 314 | 318) {
                    0
                } else {
                    lang::script(None)
                };
                if !matches!(id, 313 | 314 | 318) {
                    font_map.borrow_mut().push((hwnd, font));
                }
                SendMessageW(hwnd, WM_SETFONT, fonts[group][font] as usize, 1);
                hwnd
            };
            SetWindowLongPtrW(main, GWLP_USERDATA, logo as isize);
            child(
                w!("STATIC"),
                "SorachanCoin Core",
                SS_CENTERIMAGE,
                313,
                [83, 12, 257, 48],
                2,
            );
            let network = child(
                w!("STATIC"),
                net.name(),
                SS_CENTERIMAGE,
                314,
                [347, 14, 116, 44],
                1,
            );
            let chain = child(w!("STATIC"), "", SS_CENTERIMAGE, 302, [46, 80, 868, 29], 0);
            let detail = child(
                w!("STATIC"),
                lang::PREPARING.get(),
                SS_CENTERIMAGE,
                303,
                [68, 184, 850, 36],
                0,
            );
            let button_positions = [
                [818, 19, 124, 36],
                [699, 19, 110, 36],
                [147, 306, 76, 34],
                [42, 541, 195, 43],
                [248, 541, 348, 43],
                [232, 306, 92, 34],
                [443, 306, 153, 34],
                [333, 306, 101, 34],
                [554, 19, 136, 36],
                [182, 306, 171, 34],
                [42, 541, 278, 43],
                [333, 541, 280, 43],
                [626, 541, 294, 43],
                [368, 306, 180, 34],
                [560, 306, 178, 34],
                [750, 306, 170, 34],
                [22, 244, 88, 36],
                [119, 244, 110, 36],
                [238, 244, 82, 36],
                [329, 244, 117, 36],
                [455, 244, 102, 36],
                [677, 244, 155, 36],
                [841, 244, 101, 36],
                [566, 244, 102, 36],
                [435, 19, 110, 36],
                [743, 654, 199, 36],
            ];
            let buttons = std::array::from_fn(|i| {
                child(
                    w!("BUTTON"),
                    BUTTONS[i].1.get(),
                    WS_TABSTOP | BS_OWNERDRAW as u32,
                    100 + i,
                    button_positions[i],
                    0,
                )
            });
            let stats = std::array::from_fn(|i| {
                let x = [46, 312, 586, 812][i];
                let width = [259, 267, 220, 104][i];
                child(
                    w!("STATIC"),
                    if CORE {
                        ["ECDSA", "PQC - PAIQ", lang::HEIGHT.get(), lang::PEERS.get()][i]
                    } else {
                        [
                            lang::BALANCE.get(),
                            lang::STAKE.get(),
                            lang::HEIGHT.get(),
                            lang::PEERS.get(),
                        ][i]
                    },
                    SS_CENTERIMAGE,
                    304 + i,
                    [x, 109, width, 23],
                    3,
                );
                child(
                    w!("STATIC"),
                    "—",
                    SS_CENTERIMAGE,
                    308 + i,
                    [x, 132, width, 32],
                    4,
                )
            });
            let label =
                |text: &str, box_, font| child(w!("STATIC"), text, SS_CENTERIMAGE, 0, box_, font);
            let mut payments = vec![label(lang::PAYMENTS.get(), [42, 306, 99, 34], 1)];
            let edit = WS_TABSTOP | ES_AUTOHSCROLL as u32;
            let entries = std::array::from_fn(|i| {
                let y = 340 + i as i32 * 60;
                payments.push(child(
                    w!("STATIC"),
                    FIELDS[i].get(),
                    SS_CENTERIMAGE,
                    315,
                    [42, y, 530, 20],
                    3,
                ));
                let hwnd = child(w!("EDIT"), "", edit, 200 + i, [52, y + 27, 534, 23], 0);
                SendMessageW(hwnd, EM_SETLIMITTEXT, [128, 64, 256][i], 0);
                hwnd
            });
            payments.push(label(lang::PAY_QR.get(), [659, 306, 227, 34], 1));
            let image = child(
                w!("STATIC"),
                "",
                SS_BITMAP | SS_CENTERIMAGE,
                301,
                [633, 342, 270, 248],
                0,
            );
            let empty = child(
                w!("STATIC"),
                lang::EMPTY_QR.get(),
                1,
                316,
                [638, 437, 264, 68],
                0,
            );
            ShowWindow(image, SW_HIDE);
            payments.extend(entries);
            payments.extend(&buttons[2..8]);
            payments.push(empty);
            let mut mailbox = vec![label("PQC v3", [42, 306, 132, 34], 1)];
            let cipher = std::array::from_fn(|i| {
                let y = 340 + i as i32 * 60;
                mailbox.push(child(
                    w!("STATIC"),
                    CIPHER_FIELDS[i].get(),
                    SS_CENTERIMAGE,
                    315,
                    [42, y, 870, 20],
                    3,
                ));
                let hwnd = child(
                    w!("EDIT"),
                    "",
                    edit | WS_BORDER,
                    210 + i,
                    [42, y + 20, 878, 36],
                    0,
                );
                SendMessageW(hwnd, EM_SETLIMITTEXT, [128, 6760, 128][i], 0);
                hwnd
            });
            mailbox.extend(cipher);
            mailbox.extend(&buttons[9..16]);
            for w in &mailbox {
                ShowWindow(*w, SW_HIDE);
            }
            let uri = child(
                w!("EDIT"),
                "",
                edit | ES_READONLY as u32,
                300,
                [52, 620, 858, 24],
                0,
            );
            child(
                w!("STATIC"),
                "Rust Edition",
                SS_CENTERIMAGE | 1,
                318,
                [30, 659, 109, 26],
                1,
            );
            let status = child(w!("STATIC"), "", 0, 312, [153, 656, 582, 48], 0);
            if entries
                .iter()
                .chain(&payments)
                .chain(&mailbox)
                .chain(&buttons)
                .chain(&stats)
                .chain([&uri, &status, &image, &empty, &detail, &chain, &network])
                .any(|w| w.is_null())
            {
                DestroyWindow(main);
                return Err("Unable to create wallet controls");
            }
            if SetTimer(main, 1, 100, None) == 0 {
                DestroyWindow(main);
                return Err("Unable to start message timer");
            }
            ShowWindow(main, SW_SHOW);
            Ok(Self {
                main,
                logo,
                net: network,
                chain,
                detail,
                entries,
                cipher,
                payments,
                mailbox,
                buttons,
                stats,
                status,
                image,
                empty,
                uri,
                fonts,
                font_map: font_map.into_inner(),
            })
        }
    }
    pub(super) fn next(&self) -> Event {
        unsafe {
            let mut msg = MSG::default();
            if GetMessageW(&mut msg, null_mut(), 0, 0) <= 0 {
                return Event::Close;
            }
            if IsDialogMessageW(self.main, &msg) == 0 {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }
        EVENT.replace(Event::Tick)
    }
    pub(super) fn network(&self, net: Network, chain: &str, locked: bool) {
        set(self.net, net.name());
        set(self.chain, chain);
        set(
            self.buttons[19],
            if locked {
                lang::UNLOCK.get()
            } else {
                lang::LOCK.get()
            },
        );
    }
    pub(super) fn relabel(&self) {
        for &(hwnd, style) in &self.font_map {
            unsafe {
                SendMessageW(
                    hwnd,
                    WM_SETFONT,
                    self.fonts[lang::script(None)][style] as usize,
                    1,
                );
            }
        }
        for (hwnd, (_, label)) in self.buttons.iter().zip(BUTTONS) {
            set(*hwnd, label.get());
        }
        let captions = if CORE {
            ["ECDSA", "PQC - PAIQ"]
        } else {
            [lang::BALANCE.get(), lang::STAKE.get()]
        };
        for (i, caption) in [
            captions[0],
            captions[1],
            lang::HEIGHT.get(),
            lang::PEERS.get(),
        ]
        .iter()
        .enumerate()
        {
            set(unsafe { GetDlgItem(self.main, 304 + i as i32) }, caption);
        }
        for i in 0..3 {
            set(self.payments[1 + i], FIELDS[i].get());
            set(self.mailbox[1 + i], CIPHER_FIELDS[i].get());
        }
        set(self.payments[0], lang::PAYMENTS.get());
        set(self.payments[4], lang::PAY_QR.get());
        set(self.empty, lang::EMPTY_QR.get());
        if unsafe { IsWindowVisible(self.cipher[0]) } != 0 {
            set(self.buttons[8], lang::BACK_PAY.get());
            self.status(lang::CIPHER_WARNING.get());
        } else {
            self.status(INITIAL.get());
        }
    }
    pub(super) fn open_dir(&self, path: &std::path::Path) {
        use windows_sys::Win32::UI::Shell::ShellExecuteW;
        unsafe {
            if ShellExecuteW(
                self.main,
                w!("open"),
                wide(&path.to_string_lossy()).as_ptr(),
                null(),
                null(),
                SW_SHOWNORMAL,
            ) as usize
                <= 32
            {
                self.notice(&path.to_string_lossy());
            }
        }
    }
    pub(super) fn diagnostics(&self, v: &Value, text: &str) {
        let s = &v["sync"];
        let h = v["blocks"].as_u64().unwrap_or_default();
        let t = v["peerheight"].as_u64().unwrap_or_default();
        let bar = (870 * h.min(t)).checked_div(t).unwrap_or(0) as i32;
        let col = match s["phase"].as_str() {
            Some("retry" | "stale") | None => GOLD,
            Some("offline") => color(0xadc5df),
            _ => MINT,
        };
        let repaint = FILL.replace(bar) != bar;
        if ACCENT.replace(col) != col || repaint {
            unsafe {
                InvalidateRect(self.main, &rectangle(40, 167, 880, 62), 0);
            }
        }
        set(self.detail, text);
        if CORE {
            set(self.buttons[0], lang::SYNC_DETAIL.get());
        }
    }
    pub(super) fn clear_mail(&self) {
        for v in self.cipher {
            set(v, "")
        }
    }
    pub(super) fn file(&self, title: &str, save: bool) -> Option<PathBuf> {
        Self::file_for(self.main, title, save)
    }
    fn file_for(owner: HWND, title: &str, save: bool) -> Option<PathBuf> {
        use std::os::windows::ffi::OsStringExt;
        let title = wide(title);
        let mut buf = vec![0u16; 32768];
        if save {
            let initial = wide(&super::backup_name());
            buf[..initial.len()].copy_from_slice(&initial);
        }
        let mut info = OPENFILENAMEW {
            lStructSize: std::mem::size_of::<OPENFILENAMEW>() as u32,
            hwndOwner: owner,
            lpstrFile: buf.as_mut_ptr(),
            nMaxFile: buf.len() as u32,
            lpstrTitle: title.as_ptr(),
            Flags: OFN_PATHMUSTEXIST
                | OFN_DONTADDTORECENT
                | OFN_NOCHANGEDIR
                | OFN_HIDEREADONLY
                | OFN_EXPLORER
                | if save {
                    OFN_NOTESTFILECREATE
                } else {
                    OFN_FILEMUSTEXIST
                },
            ..Default::default()
        };
        let ok = unsafe {
            if save {
                GetSaveFileNameW(&mut info)
            } else {
                GetOpenFileNameW(&mut info)
            }
        };
        if ok == 0 {
            return None;
        }
        let length = buf.iter().position(|n| *n == 0)?;
        Some(PathBuf::from(std::ffi::OsString::from_wide(&buf[..length])))
    }
    pub(super) fn choose(&self, title: &str, choices: &[&str]) -> Option<usize> {
        let (id, _) = self.modal(title, choices, "", false, false, None)?;
        id.checked_sub(10).filter(|i| *i < choices.len())
    }
    pub(super) fn prompt(&self, title: &str, initial: &str, secret: bool) -> Option<Secret> {
        let (id, value) = self.modal(title, &[], initial, secret, false, None)?;
        (id == 1).then_some(value)
    }
    pub(super) fn report(&self, title: &str, body: &str) {
        let _ = self.modal(title, &[], &body.replace('\n', "\r\n"), false, true, None);
    }
    pub(super) fn table(&self, data: &lists::Table) -> Option<usize> {
        let (id, _) = self.modal(&data.title, &[], "", false, false, Some(data))?;
        (id >= 30).then_some(id)
    }
    fn modal(
        &self,
        title: &str,
        choices: &[&str],
        initial: &str,
        secret: bool,
        report: bool,
        table: Option<&lists::Table>,
    ) -> Option<(usize, Secret)> {
        unsafe {
            let instance = GetModuleHandleW(null());
            let dpi = SCALE.get();
            let px = |v: i32| v * dpi / 96;
            let style = WS_CAPTION | WS_SYSMENU | WS_POPUP;
            let height = if table.is_some() {
                554
            } else if report {
                486
            } else if choices.is_empty() {
                164
            } else {
                110 + 44 * choices.len() as i32
            };
            let mut rect = RECT {
                left: 0,
                top: 0,
                right: px(if table.is_some() {
                    850
                } else if report {
                    740
                } else {
                    600
                }),
                bottom: px(height),
            };
            AdjustWindowRect(&mut rect, style, 0);
            let mut owner = RECT::default();
            let active = windows_sys::Win32::UI::Input::KeyboardAndMouse::GetActiveWindow();
            let parent = if active.is_null() || GetAncestor(active, GA_ROOTOWNER) != self.main {
                self.main
            } else {
                active
            };
            GetWindowRect(parent, &mut owner);
            let width = rect.right - rect.left;
            let h = rect.bottom - rect.top;
            let dialog = CreateWindowExW(
                WS_EX_DLGMODALFRAME,
                w!("SoraDesktopPrompt"),
                w!("SorachanCoin"),
                style,
                (owner.left + owner.right - width) / 2,
                (owner.top + owner.bottom - h) / 2,
                width,
                h,
                parent,
                null_mut(),
                instance,
                null(),
            );
            if dialog.is_null() {
                return None;
            }
            let control = |class, text: &str, style, id: usize, pos: [i32; 4]| {
                let [x, y, w, h] = pos.map(px);
                let widget = CreateWindowExW(
                    0,
                    class,
                    wide(text).as_ptr(),
                    style
                        | WS_CHILD
                        | WS_VISIBLE
                        | if id == 1 || id == 2 || id >= 10 {
                            BS_OWNERDRAW as u32
                        } else {
                            0
                        },
                    x,
                    y,
                    w,
                    h,
                    dialog,
                    id as HMENU,
                    instance,
                    null(),
                );
                let choice = if title == lang::LANGUAGE.get() && id >= 11 {
                    Some(id - 11)
                } else {
                    None
                };
                SendMessageW(
                    widget,
                    WM_SETFONT,
                    self.fonts[lang::script(choice)][if table.is_some() && id != 0 {
                        3
                    } else {
                        usize::from((report || table.is_some()) && id == 0)
                    }] as usize,
                    1,
                );
                widget
            };
            control(w!("STATIC"), title, SS_CENTERIMAGE, 0, [18, 5, 563, 42]);
            let mut edit = null_mut();
            let mut focus = null_mut();
            if let Some(t) = table {
                control(w!("STATIC"), &t.subtitle, 0, 5, [21, 50, 812, 61]);
                let stops: &[i32] = if t.columns.len() == 3 {
                    &[12, 136, 322, 801]
                } else {
                    &[12, 178, 278, 459, 590, 801]
                };
                for (name, pair) in t.columns.iter().zip(stops.windows(2)) {
                    control(
                        w!("STATIC"),
                        name,
                        SS_CENTERIMAGE,
                        6,
                        [20 + pair[0], 111, pair[1] - pair[0], 26],
                    );
                }
                if t.rows.is_empty() {
                    control(
                        w!("STATIC"),
                        t.empty,
                        SS_CENTERIMAGE | 1,
                        5,
                        [20, 205, 810, 66],
                    );
                }
                for (i, line) in t.rows.iter().take(7).enumerate() {
                    let row = control(
                        w!("BUTTON"),
                        line,
                        WS_TABSTOP,
                        30 + i,
                        [20, 144 + 48 * i as i32, 810, 41],
                    );
                    if i == 0 {
                        focus = row;
                    }
                }
                if t.previous {
                    control(
                        w!("BUTTON"),
                        lang::PREV.get(),
                        WS_TABSTOP,
                        40,
                        [20, 500, 90, 36],
                    );
                }
                if t.next {
                    control(
                        w!("BUTTON"),
                        lang::NEXT.get(),
                        WS_TABSTOP,
                        41,
                        [120, 500, 90, 36],
                    );
                }
                if t.staking {
                    control(
                        w!("BUTTON"),
                        lang::DETAILS.get(),
                        WS_TABSTOP,
                        44,
                        [238, 500, 96, 36],
                    );
                    control(
                        w!("BUTTON"),
                        lang::REFRESH.get(),
                        WS_TABSTOP,
                        43,
                        [344, 500, 96, 36],
                    );
                }
                if let Some(text) = t.action {
                    control(w!("BUTTON"), text, WS_TABSTOP, 42, [463, 500, 224, 36]);
                }
            } else if report {
                let body = control(
                    w!("EDIT"),
                    initial,
                    WS_TABSTOP | WS_VSCROLL | ES_READONLY as u32 | ES_MULTILINE as u32,
                    3,
                    [20, 57, 700, 354],
                );
                if body.is_null() {
                    DestroyWindow(dialog);
                    return None;
                }
                if let Some(yes) = choices.first() {
                    control(w!("BUTTON"), yes, WS_TABSTOP, 10, [450, 432, 128, 36]);
                }
            } else if choices.is_empty() {
                edit = control(
                    w!("EDIT"),
                    initial,
                    WS_TABSTOP
                        | WS_BORDER
                        | ES_AUTOHSCROLL as u32
                        | if secret { ES_PASSWORD as u32 } else { 0 },
                    4,
                    [18, 60, 564, 32],
                );
                if edit.is_null() {
                    DestroyWindow(dialog);
                    return None;
                }
                SendMessageW(edit, EM_SETLIMITTEXT, 4096, 0);
                focus = edit;
                control(w!("BUTTON"), "OK", WS_TABSTOP, 1, [454, 110, 128, 36]);
            } else {
                for (i, label) in choices.iter().enumerate() {
                    let b = control(
                        w!("BUTTON"),
                        label,
                        WS_TABSTOP,
                        10 + i,
                        [18, 50 + 44 * i as i32, 564, 38],
                    );
                    if i == 0 {
                        focus = b;
                    }
                }
            }
            let close = control(
                w!("BUTTON"),
                if report && !choices.is_empty() {
                    lang::NO.get()
                } else if report || table.is_some() {
                    lang::CLOSE.get()
                } else {
                    lang::CANCEL.get()
                },
                WS_TABSTOP,
                2,
                [
                    if table.is_some() {
                        702
                    } else if report {
                        592
                    } else {
                        310
                    },
                    height - 54,
                    128,
                    36,
                ],
            );
            if report || focus.is_null() {
                focus = close;
            }
            ANSWER.set(0);
            EnableWindow(parent, 0);
            ShowWindow(dialog, SW_SHOW);
            SetFocus(focus);
            while ANSWER.get() == 0 {
                let mut msg = MSG::default();
                if GetMessageW(&mut msg, null_mut(), 0, 0) <= 0 {
                    PostQuitMessage(0);
                    break;
                }
                if msg.message == WM_KEYDOWN && msg.wParam == 13 && msg.hwnd == edit {
                    ANSWER.set(1);
                    break;
                }
                if IsDialogMessageW(dialog, &msg) == 0 {
                    TranslateMessage(&msg);
                    DispatchMessageW(&msg);
                }
            }
            let answer = ANSWER.get();
            let mut value = Secret::default();
            if !edit.is_null() {
                if answer == 1 {
                    let mut buf =
                        zeroize::Zeroizing::new(vec![0; GetWindowTextLengthW(edit) as usize + 1]);
                    let n = GetWindowTextW(edit, buf.as_mut_ptr(), buf.len() as i32);
                    if let Ok(text) = String::from_utf16(&buf[..n as usize]) {
                        value = Secret::new(text)
                    }
                }
                SetWindowTextW(edit, w!(""));
            }
            EnableWindow(parent, 1);
            DestroyWindow(dialog);
            SetForegroundWindow(parent);
            Some((answer, value))
        }
    }
    pub(super) fn input(&self) -> [String; 3] {
        self.entries.map(get)
    }
    pub(super) fn cipher_input(&self) -> [String; 3] {
        self.cipher.map(get)
    }
    pub(super) fn set_draft(&self, addr: &str) {
        set(self.cipher[1], "");
        set(self.cipher[2], addr);
    }
    pub(super) fn messages(&self, show: bool) {
        for (group, visible) in [(&self.payments, !show), (&self.mailbox, show)] {
            for w in group {
                unsafe {
                    ShowWindow(*w, if visible { SW_SHOW } else { SW_HIDE });
                }
            }
        }
        set(
            self.buttons[8],
            if show {
                lang::BACK_PAY.get()
            } else {
                BUTTONS[8].1.get()
            },
        );
    }
    pub(super) fn set_recipient(&self, s: &str) {
        set(self.entries[0], s);
        set(self.entries[2], "");
        self.preview("", None);
        EVENT.set(Event::Tick);
    }
    pub(super) fn set_address(&self, s: &str) {
        for (w, v) in self.entries.into_iter().zip([s, "", ""]) {
            set(w, v);
        }
        EVENT.set(Event::Tick);
    }
    pub(super) fn busy(&self, b: bool) {
        for w in self
            .entries
            .into_iter()
            .chain(self.buttons)
            .chain(self.cipher)
        {
            unsafe {
                EnableWindow(w, (!b).into());
            }
        }
    }
    pub(super) fn status(&self, s: &str) {
        set(self.status, s)
    }
    pub(super) fn summary(&self, s: &[String; 4]) {
        for (w, v) in self.stats.into_iter().zip(s) {
            set(w, v);
        }
    }
    pub(super) fn preview(&self, uri: &str, data: Option<&[u8]>) {
        set(self.uri, uri);
        unsafe {
            let bitmap = if let Some(rgb) = data {
                assert_eq!(rgb.len(), SIDE * SIDE * 3);
                let colors: Vec<u32> = rgb
                    .as_chunks::<3>()
                    .0
                    .iter()
                    .map(|p| u32::from_le_bytes([p[2], p[1], p[0], 0]))
                    .collect();
                CreateBitmap(SIDE as i32, SIDE as i32, 1, 32, colors.as_ptr().cast())
            } else {
                null_mut()
            };
            let old = SendMessageW(
                self.image,
                STM_SETIMAGE,
                IMAGE_BITMAP as usize,
                bitmap as isize,
            );
            if old != 0 {
                DeleteObject(old as _);
            }
            ShowWindow(self.empty, if bitmap.is_null() { SW_SHOW } else { SW_HIDE });
            ShowWindow(self.image, if bitmap.is_null() { SW_HIDE } else { SW_SHOW });
        }
    }
    pub(super) fn confirm(&self, s: &str) -> bool {
        // A scrollable, selectable summary with localized buttons. Only
        // an explicit Yes is accepted. Initial focus, Escape and X mean No.
        matches!(
            self.modal(
                lang::CONFIRM.get(),
                &[lang::YES.get()],
                &s.replace('\n', "\r\n"),
                false,
                true,
                None
            ),
            Some((10, _))
        )
    }
    pub(super) fn notice(&self, s: &str) {
        self.report("SorachanCoin", s);
    }
}
impl Drop for Window {
    fn drop(&mut self) {
        // Child controls have been destroyed when GetMessageW returns WM_QUIT.
        unsafe {
            DestroyIcon(self.logo);
        }
        for font in self.fonts.into_iter().flatten() {
            unsafe {
                DeleteObject(font);
            }
        }
    }
}
