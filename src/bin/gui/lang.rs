//! Built-in UI strings. A language can be changed while the worker is running.
//! Keys, user labels, payment URIs and RPC values never go through a translator.
use std::sync::atomic::{AtomicUsize, Ordering};

static CURRENT: AtomicUsize = AtomicUsize::new(0);

#[derive(Clone, Copy)]
pub(super) struct Text<const N: usize = 0>([&'static str; 10]);
impl<const N: usize> Text<N> {
    pub(super) const fn fixed(s: &'static str) -> Self {
        Self([s; 10])
    }
    pub(super) fn get(self) -> &'static str {
        self.0[CURRENT.load(Ordering::Relaxed)]
    }
    pub(super) fn render(self, args: &[&dyn std::fmt::Display; N]) -> String {
        // Interpolate only the catalog, in one pass. Never reinterpret inserted values.
        let mut result = String::new();
        let mut parts = self.get().split('{');
        result.push_str(parts.next().unwrap_or_default());
        for part in parts {
            let (n, tail) = part.split_once('}').expect("checked language catalog");
            let index = n.parse::<usize>().expect("checked argument");
            use std::fmt::Write;
            write!(result, "{}{tail}", args[index]).unwrap();
        }
        result
    }
}
macro_rules! tf {
    ($name:ident $(,$arg:expr)* $(,)?) => {
        crate::lang::$name.render(&[$(&$arg as &dyn std::fmt::Display),*])
    };
}

#[cfg(any(windows, test))]
const CODES: [&str; 10] = [
    "ja", "en", "de", "fr", "zh-Hans", "zh-Hant", "ko", "id", "pt", "es",
];
#[cfg(windows)]
pub(super) fn script(option: Option<usize>) -> usize {
    match option.unwrap_or_else(|| CURRENT.load(Ordering::Relaxed)) {
        0 => 1,
        4 => 2,
        5 => 3,
        6 => 4,
        _ => 0,
    }
}
#[cfg(windows)]
pub(super) const NAMES: [&str; 10] = [
    "日本語   /   Japanese",
    "English",
    "Deutsch",
    "Français",
    "简体中文   /   Simplified Chinese",
    "繁體中文   /   Traditional Chinese",
    "한국어   /   Korean",
    "Bahasa Indonesia",
    "Português",
    "Español",
];

#[cfg(any(windows, test))]
fn resolve(code: &str, langid: u16) -> usize {
    if let Some(index) = CODES.iter().position(|&s| s == code) {
        return index;
    }
    match langid & 0x3ff {
        0x11 => 0,
        0x07 => 2,
        0x0c => 3,
        0x04 if matches!(langid, 0x0404 | 0x0c04 | 0x1404 | 0x7c04) => 5,
        0x04 => 4,
        0x12 => 6,
        0x21 => 7,
        0x16 => 8,
        0x0a => 9,
        _ => 1,
    }
}
#[cfg(windows)]
fn select(code: &str) {
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetUserDefaultUILanguage() -> u16;
    }
    CURRENT.store(
        resolve(code, unsafe { GetUserDefaultUILanguage() }),
        Ordering::Relaxed,
    );
}
#[cfg(windows)]
pub(super) fn init(home: &std::path::Path) {
    let saved = std::fs::read_to_string(home.join("language")).unwrap_or_default();
    select(saved.trim());
}
#[cfg(windows)]
pub(super) fn choose(home: &std::path::Path, choice: usize) -> std::io::Result<()> {
    use std::{fs, io::Write};
    let code = if choice == 0 {
        "auto"
    } else {
        CODES[choice - 1]
    };
    let temp = home.join(format!(".language-{}", std::process::id()));
    let mut file = fs::File::create_new(&temp)?;
    let saved = (|| {
        writeln!(file, "{code}")?;
        file.sync_all()?;
        drop(file);
        fs::rename(&temp, home.join("language"))
    })();
    if saved.is_err() {
        let _ = fs::remove_file(&temp);
    }
    saved?;
    select(code);
    Ok(())
}
macro_rules! catalog {
    ($($id:ident[$count:literal] => $entries:expr,)+) => {
        $(
            #[cfg_attr(not(windows),allow(dead_code))]
            pub(super) const $id: Text<$count> = Text($entries);
        )+
        #[test]
        fn every_language_has_the_same_arguments() {
            fn args(t:&str)->Vec<usize> {
                assert!(!t.trim().is_empty());
                let mut indices:Vec<_>=t.split('{').skip(1).map(|s|s.split_once('}').unwrap().0.parse::<usize>().unwrap()).collect();
                indices.sort_unstable();
                indices
            }
            for (id, count, translations) in [ $((stringify!($id), $count, $id.0)),+ ] {
                for entry in translations {
                    assert_eq!(args(entry), (0..count).collect::<Vec<usize>>(), "{id}");
                }
            }
        }
    }
}
include!("messages.rs");

#[test]
fn windows_display_language_and_override() {
    for (i, id) in [
        0x411, 0x809, 0xc07, 0xc0c, 0x804, 0x404, 0x412, 0x421, 0x416, 0x80a,
    ]
    .into_iter()
    .enumerate()
    {
        assert_eq!(resolve("auto", id), i);
        assert_eq!(resolve(CODES[i], 0x409), i);
    }
    for id in [0xc04, 0x1404, 0x7c04] {
        assert_eq!(resolve("", id), 5);
    }
    assert_eq!(resolve("invalid", 0x1004), 4);
    assert_eq!(resolve("", 0x415), 1);
    assert_eq!(
        Text::fixed("{1} / {0}").render(&[&"名", &"{0}"]),
        "{0} / 名"
    );
}
