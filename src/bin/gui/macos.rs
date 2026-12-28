//! Minimal AppKit bindings for 64-bit macOS. All objects stay on the main
//! thread. Passphrases use NSSecureTextField. Actions use the same
//! network checks, confirmations and local RPC worker as GTK and Win32.
use super::{BUTTONS, CIPHER_FIELDS, Event, FIELDS, Network, PathBuf, SIDE, Secret};
use std::{
    cell::RefCell,
    ffi::{CStr, CString, c_char, c_void},
    ptr::null_mut,
};

type Id = *mut c_void;
#[repr(C)]
#[derive(Clone, Copy)]
struct Rect {
    x: f64,
    y: f64,
    w: f64,
    h: f64,
}

#[link(name = "objc")]
unsafe extern "C" {
    fn objc_getClass(name: *const c_char) -> Id;
    fn sel_registerName(name: *const c_char) -> Id;
    fn objc_msgSend();
}
#[link(name = "AppKit", kind = "framework")]
unsafe extern "C" {
    static NSDeviceRGBColorSpace: Id;
}
#[link(name = "Foundation", kind = "framework")]
unsafe extern "C" {
    static NSDefaultRunLoopMode: Id;
}

// The exact, non-variadic ABI matters on Apple Silicon. No calls here
// return floating point or structs. CGRect is passed by value.
macro_rules! msg {
    ($obj:expr, $name:literal $(, $ty:ty => $arg:expr)* ; $ret:ty) => {{
        let call = std::mem::transmute::<unsafe extern "C" fn(),
            unsafe extern "C" fn(Id, Id $(, $ty)*) -> $ret>(objc_msgSend as unsafe extern "C" fn());
        call($obj, sel_registerName(concat!($name,"\0").as_ptr().cast()) $(,$arg)*)
    }};
}

fn class(name: &CStr) -> Id {
    let cls = unsafe { objc_getClass(name.as_ptr()) };
    assert!(!cls.is_null());
    cls
}
fn string(text: &str) -> Id {
    let s = CString::new(text.replace('\0', "�")).unwrap();
    unsafe { msg!(class(c"NSString"),"stringWithUTF8String:", *const c_char=>s.as_ptr();Id) }
}
fn set(obj: Id, text: &str) {
    unsafe { msg!(obj,"setStringValue:",Id=>string(text);()) }
}
fn read(obj: Id) -> String {
    unsafe {
        let value = msg!(obj,"stringValue";Id);
        let p = msg!(value,"UTF8String";*const c_char);
        if p.is_null() {
            return String::new();
        }
        CStr::from_ptr(p).to_string_lossy().into_owned()
    }
}
fn view(parent: Id, name: &CStr, x: f64, y: f64, w: f64, h: f64) -> Id {
    unsafe {
        let obj = msg!(class(name),"alloc";Id);
        let v = msg!(obj,"initWithFrame:",Rect=>Rect{x,y,w,h};Id);
        msg!(parent,"addSubview:",Id=>v;());
        msg!(v,"release";());
        v
    }
}
fn label(parent: Id, text: &str, x: f64, y: f64, w: f64, size: f64) -> Id {
    let v = view(parent, c"NSTextField", x, y, w, size + 9.);
    unsafe {
        msg!(v,"setEditable:",bool=>false;());
        msg!(v,"setBordered:",bool=>false;());
        msg!(v,"setDrawsBackground:",bool=>false;());
        let f = msg!(class(c"NSFont"),"systemFontOfSize:",f64=>size;Id);
        msg!(v,"setFont:",Id=>f;());
    }
    set(v, text);
    v
}
fn menus(app: Id) {
    unsafe {
        let bar = msg!(class(c"NSMenu"),"new";Id);
        for (name, items) in [
            ("SorachanCoin", &[("終了", c"terminate:", "q")][..]),
            (
                "編集",
                &[
                    ("取り消す", c"undo:", "z"),
                    ("切り取り", c"cut:", "x"),
                    ("コピー", c"copy:", "c"),
                    ("貼り付け", c"paste:", "v"),
                    ("すべてを選択", c"selectAll:", "a"),
                ][..],
            ),
        ] {
            let title = string(name);
            let root = msg!(bar,"addItemWithTitle:action:keyEquivalent:",Id=>title,Id=>null_mut(),Id=>string("");Id);
            let sub = msg!(msg!(class(c"NSMenu"),"alloc";Id),"initWithTitle:",Id=>title;Id);
            for (text, sel, key) in items {
                msg!(sub,"addItemWithTitle:action:keyEquivalent:",Id=>string(text),Id=>sel_registerName(sel.as_ptr()),Id=>string(key);Id);
            }
            msg!(root,"setSubmenu:",Id=>sub;());
            msg!(sub,"release";());
        }
        msg!(app,"setMainMenu:",Id=>bar;());
        msg!(bar,"release";());
    }
}
pub(super) struct Window {
    app: Id,
    window: Id,
    pool: RefCell<Id>,
    form: Id,
    mail: Id,
    entries: [Id; 3],
    cipher: [Id; 3],
    stats: [Id; 4],
    buttons: [Id; BUTTONS.len()],
    network: Id,
    chain: Id,
    uri: Id,
    status: Id,
    image: Id,
    last: RefCell<[String; 3]>,
}
impl Window {
    pub(super) fn open(net: Network) -> Result<Self, &'static str> {
        unsafe {
            let pool = msg!(class(c"NSAutoreleasePool"),"new";Id);
            let app = msg!(class(c"NSApplication"),"sharedApplication";Id);
            msg!(app,"setActivationPolicy:",isize=>0;bool);
            menus(app);
            msg!(app,"finishLaunching";());
            let win = msg!(class(c"NSWindow"),"alloc";Id);
            let window = msg!(win,"initWithContentRect:styleMask:backing:defer:",
                            Rect=>Rect{x:0.,y:0.,w:850.,h:640.},usize=>7,usize=>2,bool=>false;Id);
            if window.is_null() {
                msg!(pool,"drain";());
                return Err("AppKit window unavailable");
            }
            msg!(window,"setReleasedWhenClosed:",bool=>false;());
            msg!(window,"setTitle:",Id=>string(&format!("SorachanCoin   ·   {}",net.name()));());
            let root = msg!(window,"contentView";Id);
            let data = msg!(class(c"NSData"),"dataWithBytes:length:",*const u8=>crate::SORA_LOGO.as_ptr(),usize=>crate::SORA_LOGO.len();Id);
            let icon = msg!(msg!(class(c"NSImage"),"alloc";Id),"initWithData:",Id=>data;Id);
            if icon.is_null() {
                return Err("Missing SORA icon");
            }
            msg!(app,"setApplicationIconImage:",Id=>icon;());
            let logo = view(root, c"NSImageView", 20., 579., 46., 46.);
            msg!(logo,"setImage:",Id=>icon;());
            // Native title-bar accessory, independent of the document proxy.
            let accessory = msg!(class(c"NSTitlebarAccessoryViewController"),"new";Id);
            let badge = msg!(msg!(class(c"NSImageView"),"alloc";Id),"initWithFrame:",Rect=>Rect{x:0.,y:0.,w:24.,h:18.};Id);
            msg!(badge,"setImage:",Id=>icon;());
            msg!(accessory,"setView:",Id=>badge;());
            msg!(accessory,"setLayoutAttribute:",isize=>2;());
            msg!(window,"addTitlebarAccessoryViewController:",Id=>accessory;());
            msg!(badge,"release";());
            msg!(accessory,"release";());
            msg!(icon,"release";());
            label(root, "SorachanCoin", 76., 586., 180., 23.);
            let network = label(root, net.name(), 258., 589., 128., 16.);
            let chain = label(root, "", 22., 497., 806., 13.);
            let stats = std::array::from_fn(|i| {
                let x = 22. + i as f64 * 204.;
                label(
                    root,
                    ["利用可能残高", "ステーク", "ブロック高", "接続数"][i],
                    x,
                    474.,
                    198.,
                    12.,
                );
                label(root, "—", x, 445., 200., 18.)
            });
            let form = view(root, c"NSView", 20., 87., 810., 345.);
            let mail = view(root, c"NSView", 20., 87., 810., 345.);
            msg!(mail,"setHidden:",bool=>true;());
            label(form, "入出金", 0., 306., 116., 19.);
            label(form, "支払い用 QR", 564., 306., 236., 17.);
            label(mail, "PQC v3", 0., 306., 150., 19.);
            let fields = |parent, names: [&str; 3], width| {
                std::array::from_fn(|i| {
                    let y = 244. - i as f64 * 80.;
                    label(parent, names[i], 0., y + 29., width, 13.);
                    view(parent, c"NSTextField", 0., y, width, 26.)
                })
            };
            let entries = fields(form, FIELDS.map(|f| f.get()), 520.);
            let cipher = fields(mail, CIPHER_FIELDS.map(|f| f.get()), 806.);
            let image = view(form, c"NSImageView", 564., 66., SIDE as f64, SIDE as f64);
            let buttons = std::array::from_fn(|i| {
                // Non-momentary state is consumed in next() after dispatch.
                let (parent, x, y, w) = match i {
                    0 => (root, 692., 584., 138.),
                    1 => (root, 566., 584., 122.),
                    8 => (root, 408., 584., 154.),
                    16..=22 => (root, 18. + (i - 16) as f64 * 116., 535., 116.),
                    3 | 4 => (form, (i - 3) as f64 * 264., 8., 258.),
                    10..=12 => (mail, (i - 10) as f64 * 270., 8., 266.),
                    9 | 13..=15 => (
                        mail,
                        192. + (if i == 9 { 0 } else { i - 12 }) as f64 * 154.,
                        302.,
                        150.,
                    ),
                    _ => (
                        form,
                        117. + (match i {
                            2 => 0,
                            5 => 1,
                            7 => 2,
                            _ => 3,
                        }) as f64
                            * 102.,
                        302.,
                        101.,
                    ),
                };
                let b = view(parent, c"NSButton", x, y, w, 36.);
                msg!(b,"setButtonType:",usize=>2;());
                msg!(b,"setBezelStyle:",usize=>1;());
                msg!(b,"setTitle:",Id=>string(BUTTONS[i].1.get());());
                b
            });
            let uri = view(root, c"NSTextField", 20., 56., 810., 25.);
            msg!(uri,"setEditable:",bool=>false;());
            msg!(uri,"setSelectable:",bool=>true;());
            let status = label(root, "", 20., 19., 810., 13.);
            msg!(window,"center";());
            msg!(window,"makeKeyAndOrderFront:",Id=>null_mut();());
            msg!(app,"activateIgnoringOtherApps:",bool=>true;());
            Ok(Self {
                app,
                network,
                chain,
                window,
                pool: RefCell::new(pool),
                form,
                mail,
                entries,
                cipher,
                stats,
                buttons,
                uri,
                status,
                image,
                last: RefCell::default(),
            })
        }
    }

    pub(super) fn next(&self) -> Event {
        unsafe {
            // Bound temporary NSString/NSEvent lifetimes even when idle.
            msg!(*self.pool.borrow(),"drain";());
            self.pool
                .replace(msg!(class(c"NSAutoreleasePool"),"new";Id));
            let until = msg!(class(c"NSDate"),"dateWithTimeIntervalSinceNow:",f64=>0.08;Id);
            let event = msg!(self.app,"nextEventMatchingMask:untilDate:inMode:dequeue:",
                         usize=>usize::MAX,Id=>until,Id=>NSDefaultRunLoopMode,bool=>true;Id);
            if !event.is_null() {
                msg!(self.app,"sendEvent:",Id=>event;());
            }
            msg!(self.app,"updateWindows";());
            if !msg!(self.window,"isVisible";bool) {
                return Event::Close;
            }
            for (i, b) in self.buttons.iter().enumerate() {
                if msg!(*b,"state";isize) == 1 {
                    msg!(*b,"setState:",isize=>0;());
                    return BUTTONS[i].0;
                }
            }
            let inputs = self.input();
            if inputs != *self.last.borrow() {
                self.last.replace(inputs);
                return Event::Edited;
            }
            Event::Tick
        }
    }
    pub(super) fn network(&self, net: Network, chain: &str, locked: bool) {
        set(self.network, net.name());
        set(self.chain, chain);
        unsafe {
            msg!(self.window,"setTitle:",Id=>string(&format!("SorachanCoin   ·   {}",net.name()));());
            msg!(self.buttons[19],"setTitle:",Id=>string(if locked{"ロック解除"}else{"ロック"});());
        }
    }
    pub(super) fn clear_mail(&self) {
        for v in self.cipher {
            set(v, "")
        }
    }
    pub(super) fn file(&self, title: &str, save: bool) -> Option<PathBuf> {
        unsafe {
            let panel = if save {
                let p = msg!(class(c"NSSavePanel"),"savePanel";Id);
                msg!(p,"setNameFieldStringValue:",Id=>string(&super::backup_name());());
                p
            } else {
                let p = msg!(class(c"NSOpenPanel"),"openPanel";Id);
                msg!(p,"setAllowsMultipleSelection:",bool=>false;());
                msg!(p,"setCanChooseDirectories:",bool=>false;());
                p
            };
            msg!(panel,"setMessage:",Id=>string(title);());
            if msg!(panel,"runModal";isize) != 1 {
                return None;
            }
            let url = msg!(panel,"URL";Id);
            if !msg!(url,"isFileURL";bool) {
                return None;
            }
            let text = msg!(url,"path";Id);
            let p = msg!(text,"UTF8String";*const c_char);
            if p.is_null() {
                return None;
            }
            Some(PathBuf::from(CStr::from_ptr(p).to_str().ok()?))
        }
    }
    fn accessory(&self, title: &str, v: Id) -> bool {
        unsafe {
            let alert = msg!(class(c"NSAlert"),"new";Id);
            msg!(alert,"setMessageText:",Id=>string(title);());
            msg!(alert,"addButtonWithTitle:",Id=>string("OK");Id);
            msg!(alert,"addButtonWithTitle:",Id=>string("キャンセル");Id);
            msg!(alert,"setAccessoryView:",Id=>v;());
            let win = msg!(alert,"window";Id);
            msg!(win,"setInitialFirstResponder:",Id=>v;());
            let ok = msg!(alert,"runModal";isize) == 1000;
            msg!(alert,"release";());
            ok
        }
    }
    pub(super) fn prompt(&self, title: &str, initial: &str, secret: bool) -> Option<Secret> {
        unsafe {
            let obj = msg!(class(if secret{c"NSSecureTextField"}else{c"NSTextField"}),"alloc";Id);
            let edit = msg!(obj,"initWithFrame:",Rect=>Rect{x:0.,y:0.,w:410.,h:25.};Id);
            if edit.is_null() {
                return None;
            }
            set(edit, initial);
            let value = self.accessory(title, edit).then(|| Secret::new(read(edit)));
            set(edit, "");
            msg!(edit,"release";());
            value
        }
    }
    pub(super) fn choose(&self, title: &str, choices: &[&str]) -> Option<usize> {
        unsafe {
            let obj = msg!(class(c"NSPopUpButton"),"alloc";Id);
            let popup = msg!(obj,"initWithFrame:pullsDown:",Rect=>Rect{x:0.,y:0.,w:510.,h:30.},bool=>false;Id);
            if popup.is_null() {
                return None;
            }
            for item in choices {
                msg!(popup,"addItemWithTitle:",Id=>string(item);());
            }
            let ok = self.accessory(title, popup);
            let index = msg!(popup,"indexOfSelectedItem";isize) as usize;
            msg!(popup,"release";());
            (ok && index < choices.len()).then_some(index)
        }
    }
    pub(super) fn input(&self) -> [String; 3] {
        self.entries.map(read)
    }
    pub(super) fn cipher_input(&self) -> [String; 3] {
        self.cipher.map(read)
    }
    pub(super) fn set_address(&self, address: &str) {
        for (v, s) in self.entries.into_iter().zip([address, "", ""]) {
            set(v, s)
        }
        self.last.replace(self.input());
    }
    pub(super) fn set_draft(&self, addr: &str) {
        set(self.cipher[1], "");
        set(self.cipher[2], addr);
    }
    pub(super) fn messages(&self, show: bool) {
        unsafe {
            msg!(self.form,"setHidden:",bool=>show;());
            msg!(self.mail,"setHidden:",bool=>!show;());
            msg!(self.buttons[8],"setTitle:",Id=>string(if show {"入出金に戻る"}else{BUTTONS[8].1.get()});());
        }
    }
    pub(super) fn status(&self, s: &str) {
        set(self.status, s)
    }
    pub(super) fn busy(&self, b: bool) {
        for obj in self
            .buttons
            .into_iter()
            .chain(self.entries)
            .chain(self.cipher)
        {
            unsafe { msg!(obj,"setEnabled:",bool=>!b;()) }
        }
    }
    pub(super) fn summary(&self, s: &[String; 4]) {
        for (v, text) in self.stats.into_iter().zip(s) {
            set(v, text)
        }
    }
    pub(super) fn preview(&self, uri: &str, data: Option<&[u8]>) {
        set(self.uri, uri);
        unsafe {
            msg!(self.image,"setImage:",Id=>null_mut();());
            let Some(rgb) = data else { return };
            assert_eq!(rgb.len(), SIDE * SIDE * 3);
            let bitmap = msg!(class(c"NSBitmapImageRep"),"alloc";Id);
            let rep = msg!(bitmap,"initWithBitmapDataPlanes:pixelsWide:pixelsHigh:bitsPerSample:samplesPerPixel:hasAlpha:isPlanar:colorSpaceName:bytesPerRow:bitsPerPixel:",
                *mut *mut u8=>null_mut(),isize=>SIDE as isize,isize=>SIDE as isize,isize=>8,isize=>3,
                bool=>false,bool=>false,Id=>NSDeviceRGBColorSpace,isize=>(SIDE*3) as isize,isize=>24;Id);
            if rep.is_null() {
                return;
            }
            let pixels = msg!(rep,"bitmapData";*mut u8);
            if !pixels.is_null() {
                // AppKit allocates SIDE rows of exactly 3*SIDE bytes above.
                std::ptr::copy_nonoverlapping(rgb.as_ptr(), pixels, rgb.len());
                let image = msg!(class(c"NSImage"),"new";Id);
                msg!(image,"addRepresentation:",Id=>rep;());
                msg!(self.image,"setImage:",Id=>image;());
                msg!(image,"release";());
            }
            msg!(rep,"release";());
        }
    }
    fn dialog(&self, s: &str, question: bool) -> bool {
        unsafe {
            let alert = msg!(class(c"NSAlert"),"new";Id);
            msg!(alert,"setMessageText:",Id=>string("SorachanCoin");());
            msg!(alert,"setInformativeText:",Id=>string(s);());
            // The default Return action never confirms spending.
            msg!(alert,"addButtonWithTitle:",Id=>string(if question {"いいえ"}else{"OK"});Id);
            if question {
                msg!(alert,"addButtonWithTitle:",Id=>string("はい");Id);
            }
            let result = msg!(alert,"runModal";isize);
            msg!(alert,"release";());
            question && result == 1001
        }
    }
    pub(super) fn confirm(&self, s: &str) -> bool {
        self.dialog(s, true)
    }
    pub(super) fn notice(&self, s: &str) {
        self.dialog(s, false);
    }
}
impl Drop for Window {
    fn drop(&mut self) {
        unsafe {
            msg!(self.window,"release";());
            msg!(*self.pool.borrow(),"drain";());
        }
    }
}
