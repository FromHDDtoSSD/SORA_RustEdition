//! C++ block files and bootstrap.dat are append logs with side branches. Heights
//! only help group records. Select siblings by their actual header hashes
//! and let the ordinary importer validate *every* selected record.
use super::{Node, Result, height_prefix};
use crate::{
    Hash, Network,
    block::{Header, MAX_BLOCK, compact_size, take, vector},
};
use std::{
    fs::File,
    io::{BufReader, Read, Seek, SeekFrom},
    path::{Path, PathBuf},
};

#[derive(Clone, Copy)]
struct Location {
    part: usize,
    offset: u64,
    size: u32,
    height: u32,
}

fn height(mut b: &[u8]) -> Result<u32> {
    if b[4..36] == [0; 32] {
        return Ok(0);
    }
    take(&mut b, 80)?;
    compact_size(&mut b)?;
    take(&mut b, 8)?;
    if compact_size(&mut b)? != 1 {
        return Err("unexpected coinbase input count".into());
    }
    take(&mut b, 36)?;
    let script = vector(&mut b)?;
    let h = match script.first().copied() {
        Some(op @ 81..=96) => u32::from(op - 80),
        Some(n @ 1..=5) if script.len() > n as usize => {
            let mut value = [0; 8];
            value[..n as usize].copy_from_slice(&script[1..=n as usize]);
            u32::try_from(u64::from_le_bytes(value))?
        }
        _ => return Err("cannot index coinbase height".into()),
    };
    if h == 0 || !script.starts_with(&height_prefix(h)) {
        return Err("invalid archive height".into());
    }
    Ok(h)
}

pub(super) struct Archive {
    files: Vec<BufReader<File>>,
    part: usize,
    // Contiguous ranges in reverse chain order. Usually a few hundred.
    ranges: Vec<(usize, u64, u64)>,
    left: u64,
}
fn header(files: &mut [BufReader<File>], loc: Location) -> Result<Header> {
    let file = &mut files[loc.part];
    file.seek(SeekFrom::Start(loc.offset + 8))?;
    let mut raw = [0; 80];
    file.read_exact(&mut raw)?;
    Ok(Header::decode(&raw)?)
}
fn record(files: &mut [BufReader<File>], loc: Location) -> Result<Vec<u8>> {
    let file = &mut files[loc.part];
    file.seek(SeekFrom::Start(loc.offset))?;
    let mut bytes = vec![0; loc.size as usize];
    file.read_exact(&mut bytes)?;
    Ok(bytes)
}
impl Archive {
    pub(super) fn open(net: Network, paths: &[PathBuf], tip: Option<(u32, Hash)>) -> Result<Self> {
        let mut files = Vec::new();
        let mut records = Vec::new();
        for (part, path) in paths.iter().enumerate() {
            let mut file = BufReader::with_capacity(128 * 1024, File::open(path)?);
            let end = file.get_ref().metadata()?.len();
            let mut offset = 0;
            while offset < end {
                let mut prefix = [0; 8];
                file.read_exact(&mut prefix)?;
                let len = u32::from_le_bytes(prefix[4..].try_into()?) as usize;
                if prefix[..4] != net.magic()
                    || !(81..=MAX_BLOCK).contains(&len)
                    || end - offset < 8 + len as u64
                {
                    return Err(format!(
                        "bad archive record in part {} at byte {offset}",
                        part + 1
                    )
                    .into());
                }
                let mut first = [0; 256];
                let n = len.min(first.len());
                file.read_exact(&mut first[..n])?;
                let height =
                    height(&first[..n]).map_err(|e| format!("archive byte {offset}: {e}"))?;
                let size = len as u32 + 8;
                if tip.is_none_or(|(limit, _)| height <= limit) {
                    if records.len() >= 16_000_000 {
                        return Err("block archive index limit".into());
                    }
                    records.push(Location {
                        part,
                        height,
                        offset,
                        size,
                    });
                }
                offset += u64::from(size);
                file.seek_relative((len - n) as i64)?;
            }
            files.push(file);
        }
        records.sort_unstable_by_key(|r| r.height);
        if let Some((height, _)) = tip
            && (records.first().map(|r| r.height) != Some(0)
                || records.last().map(|r| r.height) != Some(height))
        {
            return Err("C++ block files do not cover genesis through hashBestChain".into());
        }
        let mut ranges: Vec<(usize, u64, u64)> = vec![];
        let mut child: Option<Location> = None;
        let mut siblings = 0;
        let mut duplicates = 0;
        while let Some(last) = records.last().copied() {
            if child.is_some_and(|c| last.height.checked_add(1) != Some(c.height)) {
                return Err(format!("gap after archive height {}", last.height).into());
            }
            let mut i = records.len() - 1;
            while i > 0 && records[i - 1].height == last.height {
                i -= 1;
            }
            let chosen = if i + 1 == records.len() && (child.is_some() || tip.is_none()) {
                last
            } else {
                // The C++ tip can have siblings at the same height and
                // orphan records above it. Never take the last file entry
                // as the tip or accept an unverified index hash.
                let expected = match child {
                    Some(loc) => header(&mut files, loc)?.previous,
                    None => {
                        tip.ok_or("ambiguous archive tip, provide a file with its successor")?
                            .1
                    }
                };
                let mut found = None;
                for &candidate in &records[i..] {
                    if header(&mut files, candidate)?.hash(net) == expected {
                        if let Some(other) = found {
                            if record(&mut files, other)? != record(&mut files, candidate)? {
                                return Err("conflicting bodies for the same header".into());
                            }
                            duplicates += 1;
                            continue;
                        }
                        found = Some(candidate);
                    }
                }
                siblings += records.len() - i - 1;
                found.ok_or_else(|| format!("no matching parent at height {}", last.height))?
            };
            records.truncate(i);
            if let Some((part, start, len)) = ranges.last_mut()
                && *part == chosen.part
                && chosen.offset + u64::from(chosen.size) == *start
            {
                *start = chosen.offset;
                *len += u64::from(chosen.size);
            } else {
                ranges.push((chosen.part, chosen.offset, u64::from(chosen.size)));
            }
            child = Some(chosen);
        }
        if siblings > 0 {
            eprintln!(
                "skipping {siblings} extra records ({duplicates} identical copies of selected blocks)"
            );
        }
        Ok(Self {
            files,
            part: 0,
            ranges,
            left: 0,
        })
    }
}

impl Read for Archive {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.left == 0 {
            let Some((part, pos, len)) = self.ranges.pop() else {
                return Ok(0);
            };
            self.part = part;
            self.files[part].seek(SeekFrom::Start(pos))?;
            self.left = len;
        }
        let n = (buf.len() as u64).min(self.left) as usize;
        let got = self.files[self.part].read(&mut buf[..n])?;
        if got == 0 && n != 0 {
            return Err(std::io::ErrorKind::UnexpectedEof.into());
        }
        self.left -= got as u64;
        Ok(got)
    }
}
impl Node {
    pub fn import_file(&mut self, path: &Path) -> Result<u32> {
        self.import(Archive::open(self.net, &[path.to_path_buf()], None)?)
    }
}
