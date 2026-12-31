//! Byte-level BPE, with explicit ChatML framing. Model-provided templates
//! are never evaluated, and typed role markers only produce ordinary text.
use super::{Error::*, Result};
use std::collections::HashMap;
pub(super) struct Bpe {
    table: Vec<Vec<u8>>,
    first: [usize; 256],
    merges: HashMap<(usize, usize), (usize, usize)>,
    start: usize,
    end: usize,
    qwen: bool,
}

pub(super) fn alphabet() -> [char; 256] {
    let mut extra = 256;
    std::array::from_fn(|n| match n {
        33..=126 | 161..=172 | 174..=255 => (n as u8) as char,
        _ => {
            extra += 1;
            char::from_u32(extra - 1).unwrap()
        }
    })
}

impl Bpe {
    pub(super) fn new(
        tokens: Vec<String>,
        rules: Vec<String>,
        types: Vec<i32>,
        qwen: bool,
        eos: usize,
    ) -> Result<Self> {
        if tokens.len() != types.len() {
            return Err(Invalid);
        }
        let ids: HashMap<_, _> = tokens
            .iter()
            .enumerate()
            .map(|(i, s)| (s.as_str(), i))
            .collect();
        if ids.len() != tokens.len() {
            return Err(Invalid);
        }
        let start = *ids.get("<|im_start|>").ok_or(Unsupported)?;
        let end = *ids.get("<|im_end|>").ok_or(Unsupported)?;
        if end != eos || types[start] == 1 || types[end] == 1 {
            return Err(Unsupported);
        }
        let mut first = [0; 256];
        let mut bytes = HashMap::new();
        for (i, c) in alphabet().into_iter().enumerate() {
            // Some SmolLM vocabularies omit unused byte values.
            first[i] = ids
                .get(c.to_string().as_str())
                .copied()
                .unwrap_or(usize::MAX);
            if first[i] != usize::MAX && types[first[i]] != 1 {
                return Err(Invalid);
            }
            bytes.insert(c, i as u8);
        }
        let mut table = Vec::with_capacity(tokens.len());
        for (s, &kind) in tokens.iter().zip(&types) {
            table.push(if kind == 1 {
                if s.is_empty() || s.len() > 1024 {
                    return Err(Invalid);
                }
                s.chars()
                    .map(|c| bytes.get(&c).copied().ok_or(Unsupported))
                    .collect::<Result<Vec<_>>>()?
            } else {
                vec![]
            });
        }
        let mut merges = HashMap::with_capacity(rules.len());
        for (rank, rule) in rules.iter().enumerate() {
            let (l, r) = rule.split_once(' ').ok_or(Invalid)?;
            let find = |s: &str| ids.get(s).copied().ok_or(Invalid);
            let merged = find(&format!("{l}{r}"))?;
            if types[merged] == 1 {
                merges.insert((find(l)?, find(r)?), (rank, merged));
            }
        }
        Ok(Self {
            table,
            first,
            merges,
            start,
            end,
            qwen,
        })
    }
    pub(super) fn fragment(&self, id: usize) -> &[u8] {
        &self.table[id]
    }
    fn piece(&self, text: &str, ids: &mut Vec<usize>) {
        let mut list = text
            .bytes()
            .map(|b| self.first[b as usize])
            .collect::<Vec<_>>();
        while let Some((_, i, merged)) = list
            .windows(2)
            .enumerate()
            .filter_map(|(i, p)| {
                self.merges
                    .get(&(p[0], p[1]))
                    .map(|&(rank, id)| (rank, i, id))
            })
            .min()
        {
            list[i] = merged;
            list.remove(i + 1);
        }
        ids.extend(list);
    }
    fn encode(&self, mut text: &str, ids: &mut Vec<usize>) {
        while !text.is_empty() {
            let size = split(text, self.qwen);
            self.piece(&text[..size], ids);
            text = &text[size..];
        }
    }
    pub(super) fn prompt(&self, text: &str, first: bool) -> Vec<usize> {
        let mut ids = vec![];
        if first {
            ids.push(self.start);
            self.encode("system\nYou are a helpful assistant.", &mut ids);
            ids.push(self.end);
        }
        self.encode("\n", &mut ids);
        ids.push(self.start);
        self.encode("user\n", &mut ids);
        self.encode(text, &mut ids);
        ids.push(self.end);
        self.encode("\n", &mut ids);
        ids.push(self.start);
        self.encode("assistant\n", &mut ids);
        ids
    }
    pub(super) fn end(&self) -> usize {
        self.end
    }
}

// Split before byte merging. Preserve leading spaces, contractions, newline
// boundaries and the single-number rule of Qwen2.
fn split(s: &str, qwen: bool) -> usize {
    let mut chars = s.chars();
    let first = chars.next().unwrap();
    if first == '\'' {
        for suffix in ["s", "t", "re", "ve", "m", "ll", "d"] {
            if chars
                .as_str()
                .get(..suffix.len())
                .is_some_and(|v| v == suffix || qwen && v.eq_ignore_ascii_case(suffix))
            {
                return 1 + suffix.len();
            }
        }
    }
    let punct = |c: char| !c.is_whitespace() && !c.is_alphanumeric();
    let next = chars.next();
    let prefix =
        if first == ' ' && next.is_some_and(|c| !c.is_whitespace() && (!qwen || !c.is_numeric())) {
            1
        } else if qwen
            && !first.is_alphanumeric()
            && !matches!(first, '\n' | '\r')
            && next.is_some_and(char::is_alphabetic)
        {
            first.len_utf8()
        } else {
            0
        };
    let rest = &s[prefix..];
    let c = rest.chars().next().unwrap();
    let count = |predicate: fn(char) -> bool| {
        rest.chars()
            .take_while(|&x| predicate(x))
            .map(char::len_utf8)
            .sum::<usize>()
    };
    prefix
        + if c.is_alphabetic() {
            count(char::is_alphabetic)
        } else if c.is_numeric() {
            if qwen {
                c.len_utf8()
            } else {
                count(char::is_numeric)
            }
        } else if punct(c) {
            let n = count(punct);
            if qwen {
                n + rest[n..]
                    .chars()
                    .take_while(|&ch| ch == '\r' || ch == '\n')
                    .count()
            } else {
                n
            }
        } else {
            let n = count(char::is_whitespace);
            if qwen && let Some(i) = rest[..n].rfind(['\n', '\r']) {
                return i + 1;
            }
            if n < rest.len() && n > c.len_utf8() {
                rest[..n].char_indices().next_back().unwrap().0
            } else {
                n
            }
        }
}

#[test]
fn split_boundaries() {
    for (s, t, q) in [
        (" 模型2", " 模型", true),
        (" 123", " 123", false),
        ("123", "1", true),
        ("  test", " ", false),
        ("!?\n\nOK", "!?\n\n", true),
        ("'re here", "'re", false),
    ] {
        assert_eq!(&s[..split(s, q)], t);
    }
}
