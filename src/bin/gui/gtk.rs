//! Small GTK 3 ABI surface. GTK owns child widgets. All calls and callbacks
//! run on the main thread, and no Rust reference is kept by a signal handler.
use super::*;
use std::{
    cell::Cell,
    ffi::{CStr, CString, c_char, c_void},
    ptr::null_mut,
};
type W = *mut c_void;
type Text = *const c_char;
type Callback = unsafe extern "C" fn(W, W);

#[link(name = "libgtk-3.so.0", kind = "dylib", modifiers = "+verbatim")]
unsafe extern "C" {
    fn gtk_dialog_new() -> W;
    fn gtk_dialog_get_content_area(w: W) -> W;
    fn gtk_dialog_add_button(w: W, text: Text, answer: i32) -> W;
    fn gtk_dialog_response(w: W, answer: i32);
    fn gtk_widget_get_toplevel(w: W) -> W;
    fn gtk_window_set_transient_for(w: W, parent: W);
    fn gtk_entry_set_visibility(w: W, visible: i32);
    fn gtk_entry_set_activates_default(w: W, active: i32);
    fn gtk_file_chooser_dialog_new(title: Text, parent: W, action: i32, first: Text, ...) -> W;
    fn gtk_file_chooser_set_current_name(w: W, name: Text);
    fn gtk_file_chooser_get_filename(w: W) -> *mut c_char;
    fn gtk_init_check(argc: *mut i32, argv: *mut *mut *mut c_char) -> i32;
    fn gtk_window_new(kind: i32) -> W;
    fn gtk_window_set_title(w: W, title: Text);
    fn gtk_window_set_default_icon(icon: W);
    fn gtk_window_set_icon(w: W, icon: W);
    fn gtk_window_set_default_size(w: W, width: i32, height: i32);
    fn gtk_window_set_position(w: W, p: i32);
    fn gtk_widget_get_screen(w: W) -> W;
    fn gtk_widget_set_size_request(w: W, width: i32, height: i32);
    fn gtk_widget_set_name(w: W, name: Text);
    fn gtk_widget_set_sensitive(w: W, enabled: i32);
    fn gtk_widget_show_all(w: W);
    fn gtk_widget_destroy(w: W);
    fn gtk_widget_set_visible(w: W, v: i32);
    fn gtk_widget_set_valign(w: W, v: i32);
    fn gtk_container_add(w: W, child: W);
    fn gtk_container_set_border_width(w: W, width: u32);
    fn gtk_box_new(orientation: i32, spacing: i32) -> W;
    fn gtk_box_pack_start(w: W, child: W, expand: i32, fill: i32, pad: u32);
    fn gtk_label_new(text: Text) -> W;
    fn gtk_label_set_xalign(w: W, x: f32);
    fn gtk_label_set_text(w: W, text: Text);
    fn gtk_label_set_selectable(w: W, v: i32);
    fn gtk_entry_new() -> W;
    fn gtk_entry_set_text(w: W, text: Text);
    fn gtk_entry_set_max_length(w: W, count: i32);
    fn gtk_entry_get_text(w: W) -> Text;
    fn gtk_entry_set_placeholder_text(w: W, text: Text);
    fn gtk_editable_set_editable(w: W, v: i32);
    fn gtk_button_set_label(w: W, text: Text);
    fn gtk_button_new_with_label(text: Text) -> W;
    fn gtk_image_new() -> W;
    fn gtk_image_set_from_pixbuf(w: W, data: W);
    fn gtk_main_iteration_do(blocking: i32) -> i32;
    fn gtk_css_provider_new() -> W;
    fn gtk_css_provider_load_from_data(w: W, css: Text, length: isize, error: *mut W) -> i32;
    fn gtk_style_context_add_provider_for_screen(screen: W, provider: W, priority: u32);
    fn gtk_message_dialog_new(
        parent: W,
        flags: i32,
        kind: i32,
        buttons: i32,
        format: Text,
        ...
    ) -> W;
    fn gtk_dialog_set_default_response(w: W, id: i32);
    fn gtk_dialog_run(w: W) -> i32;
}
#[link(name = "libgobject-2.0.so.0", kind = "dylib", modifiers = "+verbatim")]
unsafe extern "C" {
    fn g_signal_connect_data(
        w: W,
        name: Text,
        callback: Callback,
        data: W,
        destroy: W,
        flags: u32,
    ) -> usize;
    fn g_object_unref(w: W);
}
#[link(name = "libglib-2.0.so.0", kind = "dylib", modifiers = "+verbatim")]
unsafe extern "C" {
    fn g_free(p: W);
    fn g_timeout_add(ms: u32, callback: unsafe extern "C" fn(W) -> i32, data: W) -> u32;
    fn g_source_remove(id: u32) -> i32;
}
#[link(
    name = "libgdk_pixbuf-2.0.so.0",
    kind = "dylib",
    modifiers = "+verbatim"
)]
unsafe extern "C" {
    fn gdk_pixbuf_loader_new() -> W;
    fn gdk_pixbuf_loader_write(loader: W, buf: *const u8, len: usize, error: *mut W) -> i32;
    fn gdk_pixbuf_loader_close(loader: W, error: *mut W) -> i32;
    fn gdk_pixbuf_loader_get_pixbuf(loader: W) -> W;
    fn gdk_pixbuf_scale_simple(src: W, w: i32, h: i32, interpolation: i32) -> W;
    fn gdk_pixbuf_new(space: i32, alpha: i32, bits: i32, width: i32, height: i32) -> W;
    fn gdk_pixbuf_get_pixels(w: W) -> *mut u8;
    fn gdk_pixbuf_get_rowstride(w: W) -> i32;
}
thread_local! {static EVENT:Cell<Event>=const{Cell::new(Event::Tick)};}
const EVENTS: [Event; 25] = [
    Event::Close,
    Event::Edited,
    Event::Refresh,
    Event::History,
    Event::New,
    Event::NewQai,
    Event::NewMlDsa,
    Event::Generate,
    Event::Send,
    Event::NewV2,
    Event::Toggle,
    Event::Identity,
    Event::Draft,
    Event::Fund,
    Event::Publish,
    Event::Inbox,
    Event::SentMail,
    Event::Resume,
    Event::Sync,
    Event::Create,
    Event::Restore,
    Event::Lock,
    Event::Addresses,
    Event::Backup,
    Event::Settings,
];

unsafe extern "C" fn on_event(_: W, data: W) {
    if let Some(&e) = EVENTS.get(data as usize) {
        EVENT.set(e);
    }
}
unsafe extern "C" fn wake(_: W) -> i32 {
    1
}
unsafe fn bind(w: W, signal: &CStr, e: Event) {
    let id = EVENTS.iter().position(|v| *v == e).unwrap();
    unsafe {
        g_signal_connect_data(w, signal.as_ptr(), on_event, id as W, null_mut(), 0);
    }
}
fn c(s: &str) -> CString {
    CString::new(s).expect("GTK text cannot contain NUL")
}
unsafe fn add(parent: W, child: W, expand: bool, name: &str) -> W {
    unsafe {
        gtk_widget_set_name(child, c(name).as_ptr());
        gtk_box_pack_start(parent, child, expand.into(), 1, 0);
        child
    }
}
unsafe fn label(parent: W, s: &str, name: &str, expand: bool) -> W {
    unsafe {
        let l = add(parent, gtk_label_new(c(s).as_ptr()), expand, name);
        gtk_label_set_xalign(l, 0.);
        l
    }
}

// SAFETY: call on the GTK UI thread. The window and image retain the
// pixbuf references before their loader and temporary thumbnail are freed.
unsafe fn logo(main: W, top: W) -> Result<(), &'static str> {
    unsafe {
        let loader = gdk_pixbuf_loader_new();
        if loader.is_null() {
            return Err("PNG loader unavailable");
        }
        let written =
            gdk_pixbuf_loader_write(loader, SORA_LOGO.as_ptr(), SORA_LOGO.len(), null_mut());
        let closed = gdk_pixbuf_loader_close(loader, null_mut());
        let icon = gdk_pixbuf_loader_get_pixbuf(loader);
        if written == 0 || closed == 0 || icon.is_null() {
            g_object_unref(loader);
            return Err("PNG decode failed");
        }
        gtk_window_set_default_icon(icon);
        gtk_window_set_icon(main, icon);
        let small = gdk_pixbuf_scale_simple(icon, 48, 48, 2);
        g_object_unref(loader);
        if small.is_null() {
            return Err("PNG scaling failed");
        }
        let widget = add(top, gtk_image_new(), false, "logo");
        gtk_image_set_from_pixbuf(widget, small);
        g_object_unref(small);
        Ok(())
    }
}

pub(super) struct Window {
    main: W,
    net: W,
    chain: W,
    entries: [W; 3],
    cipher: [W; 3],
    center: W,
    messages: W,
    buttons: [W; BUTTONS.len()],
    stats: [W; 4],
    status: W,
    image: W,
    empty: W,
    uri: W,
    timer: u32,
}
impl Window {
    pub(super) fn open(net: Network) -> Result<Self, &'static str> {
        // SAFETY: gtk_init_check precedes GTK use. All widgets are created
        // once here and live until the top-level window emits destroy.
        unsafe {
            if gtk_init_check(null_mut(), null_mut()) == 0 {
                return Err("GTK could not open a display");
            }
            let main = gtk_window_new(0);
            gtk_window_set_title(main, c("SorachanCoin  ·  SORA Wallet").as_ptr());
            gtk_window_set_position(main, 1);
            gtk_window_set_default_size(main, 860, -1);
            let css = gtk_css_provider_new();
            let style = include_str!("gtk.css");
            if gtk_css_provider_load_from_data(
                css,
                style.as_ptr().cast(),
                style.len() as isize,
                null_mut(),
            ) == 0
            {
                return Err("GTK stylesheet error");
            }
            gtk_style_context_add_provider_for_screen(gtk_widget_get_screen(main), css, 600);
            g_object_unref(css);
            gtk_widget_set_name(main, c"sora".as_ptr());
            let root = gtk_box_new(1, 12);
            gtk_container_add(main, root);
            gtk_container_set_border_width(root, 22);

            let buttons = BUTTONS.map(|(e, text)| {
                let b = gtk_button_new_with_label(c(text.get()).as_ptr());
                bind(b, c"clicked", e);
                b
            });
            let top = add(root, gtk_box_new(0, 12), false, "top");
            logo(main, top)?;
            label(top, "SorachanCoin", "brand", false);
            let network = label(
                top,
                net.name(),
                if net == Network::Test {
                    "test"
                } else {
                    "network"
                },
                false,
            );
            label(top, "", "space", true);
            add(top, buttons[8], false, "secondary");
            add(top, buttons[1], false, "history");
            add(top, buttons[0], false, "primary");

            let toolbar = add(root, gtk_box_new(0, 7), false, "tools");
            for (i, b) in buttons.iter().enumerate().skip(16) {
                add(toolbar, *b, true, if i == 16 { "sync" } else { "tool" });
            }
            let chain = label(root, "", "chain", false);
            let band = add(root, gtk_box_new(0, 30), false, "band");
            let stats = ["利用可能残高", "ステーク", "ブロック高", "接続数"].map(|title| {
                let item = add(band, gtk_box_new(1, 4), true, "item");
                label(item, title, "caption", false);
                let value = label(item, "—", "stat", false);
                gtk_label_set_selectable(value, 1);
                value
            });
            let center = add(root, gtk_box_new(0, 24), true, "center");
            let form = add(center, gtk_box_new(1, 9), true, "form");
            let row = add(form, gtk_box_new(0, 10), false, "row");
            label(row, "入出金", "heading", true);
            add(row, buttons[2], false, "secondary");
            add(row, buttons[5], false, "secondary");
            add(row, buttons[7], false, "secondary");
            add(row, buttons[6], false, "primary");
            let entries = std::array::from_fn(|i| {
                label(form, FIELDS[i].get(), "field", false);
                let entry = add(form, gtk_entry_new(), false, "input");
                gtk_entry_set_placeholder_text(
                    entry,
                    c(["アドレスを貼り付ける", "0.000000", "受取人名や用途"][i]).as_ptr(),
                );
                gtk_entry_set_max_length(entry, [128, 64, 256][i]);
                bind(entry, c"changed", Event::Edited);
                entry
            });
            let actions = add(form, gtk_box_new(0, 12), false, "actions");
            add(actions, buttons[3], true, "primary");
            add(actions, buttons[4], true, "send");
            let panel = add(center, gtk_box_new(1, 6), false, "panel");
            gtk_widget_set_size_request(panel, 260, -1);
            gtk_widget_set_valign(panel, 3);
            label(panel, "支払い用QR", "heading", false);
            let empty = add(
                panel,
                gtk_label_new(c"アドレスを入力して\nQRを作成してください".as_ptr()),
                true,
                "empty",
            );
            gtk_widget_set_size_request(empty, SIDE as i32, SIDE as i32);
            let image = add(panel, gtk_image_new(), true, "qr");
            let messages = add(root, gtk_box_new(1, 9), true, "messages");
            let bar = add(messages, gtk_box_new(0, 10), false, "row");
            label(bar, "PQC v3", "heading", true);
            for i in [9, 13, 14, 15] {
                add(bar, buttons[i], false, "secondary");
            }
            let cipher = std::array::from_fn(|i| {
                label(messages, CIPHER_FIELDS[i].get(), "field", false);
                let w = add(messages, gtk_entry_new(), false, "input");
                gtk_entry_set_max_length(w, [128, 6760, 128][i]);
                w
            });
            let actions = add(messages, gtk_box_new(0, 12), false, "actions");
            for (i, style) in [(10, "primary"), (11, "secondary"), (12, "send")] {
                add(actions, buttons[i], true, style);
            }
            let uri = add(root, gtk_entry_new(), false, "uri");
            gtk_editable_set_editable(uri, 0);
            gtk_entry_set_placeholder_text(uri, c"支払いURI  ·  SorachanCoin:".as_ptr());
            let status = label(root, "", "status", false);
            bind(main, c"destroy", Event::Close);
            gtk_widget_show_all(root);
            gtk_widget_set_visible(messages, 0);
            gtk_widget_set_visible(image, 0);
            gtk_widget_set_visible(main, 1);
            let timer = g_timeout_add(100, wake, null_mut());
            Ok(Self {
                main,
                net: network,
                chain,
                entries,
                cipher,
                center,
                messages,
                buttons,
                stats,
                status,
                image,
                empty,
                uri,
                timer,
            })
        }
    }
    pub(super) fn next(&self) -> Event {
        unsafe {
            gtk_main_iteration_do(1);
        }
        EVENT.replace(Event::Tick)
    }
    pub(super) fn network(&self, net: Network, chain: &str, locked: bool) {
        unsafe {
            gtk_label_set_text(self.net, c(net.name()).as_ptr());
            gtk_widget_set_name(
                self.net,
                if net == Network::Test {
                    c"test".as_ptr()
                } else {
                    c"network".as_ptr()
                },
            );
            gtk_label_set_text(self.chain, c(chain).as_ptr());
            gtk_button_set_label(
                self.buttons[19],
                c(if locked {
                    "ロック解除"
                } else {
                    "ロック"
                })
                .as_ptr(),
            );
        }
    }
    pub(super) fn clear_mail(&self) {
        for entry in self.cipher {
            unsafe { gtk_entry_set_text(entry, c"".as_ptr()) }
        }
    }
    fn modal(&self, title: &str) -> (W, W) {
        unsafe {
            let w = gtk_dialog_new();
            gtk_window_set_transient_for(w, self.main);
            gtk_window_set_title(w, c"SorachanCoin".as_ptr());
            gtk_window_set_default_size(w, 460, -1);
            let area = gtk_dialog_get_content_area(w);
            gtk_container_set_border_width(area, 18);
            let body = add(area, gtk_box_new(1, 10), true, "form");
            label(body, title, "field", false);
            gtk_dialog_add_button(w, c"キャンセル".as_ptr(), -6);
            (w, body)
        }
    }
    pub(super) fn choose(&self, title: &str, choices: &[&str]) -> Option<usize> {
        unsafe extern "C" fn selected(button: W, data: W) {
            unsafe { gtk_dialog_response(gtk_widget_get_toplevel(button), data as i32) }
        }
        unsafe {
            let (w, body) = self.modal(title);
            for (n, s) in choices.iter().enumerate() {
                let b = add(
                    body,
                    gtk_button_new_with_label(c(s).as_ptr()),
                    false,
                    "option",
                );
                g_signal_connect_data(
                    b,
                    c"clicked".as_ptr(),
                    selected,
                    (n + 1) as W,
                    null_mut(),
                    0,
                );
            }
            gtk_widget_show_all(w);
            let res = gtk_dialog_run(w);
            gtk_widget_destroy(w);
            usize::try_from(res - 1).ok().filter(|n| *n < choices.len())
        }
    }
    pub(super) fn prompt(&self, title: &str, initial: &str, secret: bool) -> Option<Secret> {
        unsafe {
            let (w, body) = self.modal(title);
            let entry = add(body, gtk_entry_new(), true, "input");
            gtk_entry_set_visibility(entry, (!secret).into());
            gtk_entry_set_text(entry, c(initial).as_ptr());
            gtk_entry_set_activates_default(entry, 1);
            gtk_dialog_add_button(w, c"OK".as_ptr(), -5);
            gtk_dialog_set_default_response(w, -5);
            gtk_widget_show_all(w);
            let value = (gtk_dialog_run(w) == -5).then(|| {
                Secret::new(
                    CStr::from_ptr(gtk_entry_get_text(entry))
                        .to_string_lossy()
                        .into_owned(),
                )
            });
            gtk_entry_set_text(entry, c"".as_ptr());
            gtk_widget_destroy(w);
            value
        }
    }
    pub(super) fn file(&self, title: &str, save: bool) -> Option<PathBuf> {
        unsafe {
            let w = gtk_file_chooser_dialog_new(
                c(title).as_ptr(),
                self.main,
                save.into(),
                std::ptr::null(),
            );
            gtk_dialog_add_button(w, c"キャンセル".as_ptr(), -6);
            gtk_dialog_add_button(w, c(if save { "保存" } else { "開く" }).as_ptr(), -3);
            if save {
                gtk_file_chooser_set_current_name(w, c(&super::backup_name()).as_ptr());
            }
            gtk_dialog_set_default_response(w, -3);
            let mut path = None;
            if gtk_dialog_run(w) == -3 {
                let p = gtk_file_chooser_get_filename(w);
                if !p.is_null() {
                    path = CStr::from_ptr(p).to_str().ok().map(PathBuf::from);
                    g_free(p.cast());
                }
            }
            gtk_widget_destroy(w);
            path
        }
    }
    pub(super) fn input(&self) -> [String; 3] {
        self.entries.map(|w| unsafe {
            CStr::from_ptr(gtk_entry_get_text(w))
                .to_string_lossy()
                .into_owned()
        })
    }
    pub(super) fn cipher_input(&self) -> [String; 3] {
        self.cipher.map(|w| unsafe {
            CStr::from_ptr(gtk_entry_get_text(w))
                .to_string_lossy()
                .into_owned()
        })
    }
    pub(super) fn set_draft(&self, addr: &str) {
        unsafe {
            gtk_entry_set_text(self.cipher[1], c"".as_ptr());
            gtk_entry_set_text(self.cipher[2], c(addr).as_ptr());
        }
    }
    pub(super) fn messages(&self, show: bool) {
        unsafe {
            gtk_widget_set_visible(self.center, (!show).into());
            gtk_widget_set_visible(self.messages, show.into());
            gtk_button_set_label(
                self.buttons[8],
                c(if show {
                    "入出金に戻る"
                } else {
                    BUTTONS[8].1.get()
                })
                .as_ptr(),
            );
            gtk_entry_set_placeholder_text(
                self.uri,
                c(if show {
                    "「自分の宛先」で受信用アドレスを表示"
                } else {
                    "支払いURI  ·  SorachanCoin:"
                })
                .as_ptr(),
            );
        }
    }
    pub(super) fn set_address(&self, address: &str) {
        for (w, v) in self.entries.into_iter().zip([address, "", ""]) {
            unsafe {
                gtk_entry_set_text(w, c(v).as_ptr());
            }
        }
        EVENT.set(Event::Tick);
    }
    pub(super) fn status(&self, s: &str) {
        unsafe {
            gtk_label_set_text(self.status, c(s).as_ptr());
        }
    }
    pub(super) fn busy(&self, b: bool) {
        for w in self
            .buttons
            .into_iter()
            .chain(self.entries)
            .chain(self.cipher)
        {
            unsafe {
                gtk_widget_set_sensitive(w, (!b).into());
            }
        }
    }
    pub(super) fn summary(&self, s: &[String; 4]) {
        for (w, v) in self.stats.into_iter().zip(s) {
            unsafe {
                gtk_label_set_text(w, c(v).as_ptr());
            }
        }
    }
    pub(super) fn preview(&self, uri: &str, data: Option<&[u8]>) {
        unsafe {
            gtk_entry_set_text(self.uri, c(uri).as_ptr());
            gtk_widget_set_visible(self.empty, data.is_none().into());
            gtk_widget_set_visible(self.image, data.is_some().into());
            if let Some(rgb) = data {
                assert_eq!(rgb.len(), SIDE * SIDE * 3);
                let pix = gdk_pixbuf_new(0, 0, 8, SIDE as i32, SIDE as i32);
                assert!(!pix.is_null());
                let stride = gdk_pixbuf_get_rowstride(pix) as usize;
                let dest = gdk_pixbuf_get_pixels(pix);
                // Each allocated row contains SIDE complete RGB pixels.
                for (row, src) in rgb.as_chunks::<{ SIDE * 3 }>().0.iter().enumerate() {
                    std::ptr::copy_nonoverlapping(src.as_ptr(), dest.add(row * stride), src.len());
                }
                gtk_image_set_from_pixbuf(self.image, pix);
                g_object_unref(pix);
            }
        }
    }
    fn dialog(&self, s: &str, question: bool) -> bool {
        unsafe {
            let dialog = gtk_message_dialog_new(
                self.main,
                1,
                if question { 2 } else { 0 },
                if question { 4 } else { 2 },
                c"%s".as_ptr(),
                c(s).as_ptr(),
            );
            if question {
                gtk_dialog_set_default_response(dialog, -9);
            } // GTK_RESPONSE_NO
            let answer = gtk_dialog_run(dialog);
            gtk_widget_destroy(dialog);
            answer == -8 // GTK_RESPONSE_YES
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
            g_source_remove(self.timer);
        }
    }
}
