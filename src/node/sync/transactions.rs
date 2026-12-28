//! Transaction inventory is independent of getblocks. Bound the amount of
//! work an optional exchange can add to one short-lived peer connection.
use super::*;
use std::collections::HashSet;
pub(super) const FRAME: usize = 50_000 * 36 + 9;
const REQUESTS: usize = 128;
const BYTES: usize = 2 * MAX_BLOCK;

pub(super) fn inventory_tx(ids: &[Hash]) -> Vec<u8> {
    let mut b = Vec::with_capacity(9 + 36 * ids.len());
    compact(&mut b, ids.len());
    for id in ids {
        b.extend(1u32.to_le_bytes());
        b.extend(id);
    }
    b
}
pub(super) fn items(mut data: &[u8]) -> Result<impl Iterator<Item = (u32, Hash)> + '_> {
    let count = compact_size(&mut data)?;
    if count > 50_000 || data.len() != count * 36 {
        return Err("invalid inventory size".into());
    }
    Ok(data.as_chunks::<36>().0.iter().map(|b| {
        (
            u32::from_le_bytes(b[..4].try_into().unwrap()),
            b[4..].try_into().unwrap(),
        )
    }))
}

#[derive(Default)]
pub(super) struct Flow {
    offers: Vec<Hash>,
    early: Vec<Vec<u8>>,
    requested: HashSet<Hash>,
    pending: HashSet<Hash>,
    bytes: usize,
    received: usize,
}
impl Flow {
    pub(super) fn unavailable(&mut self, raw: &[u8]) -> Result<()> {
        for (kind, id) in items(raw)? {
            if kind == 1 {
                self.pending.remove(&id);
            }
        }
        Ok(())
    }
    pub(super) fn announce(&mut self, raw: &[u8]) -> Result<()> {
        for (kind, id) in items(raw)? {
            if self.offers.len() >= 4096 {
                break;
            }
            if kind == 1 {
                self.offers.push(id);
            }
        }
        Ok(())
    }
    pub(super) fn buffer(&mut self, raw: Vec<u8>) {
        if self.received < REQUESTS && raw.len() + self.bytes <= BYTES {
            self.received += 1;
            self.bytes += raw.len();
            self.early.push(raw);
        }
    }
    pub(super) fn request(
        &mut self,
        node: &Shared,
        net: Network,
        s: &mut impl std::io::Write,
    ) -> Result<()> {
        if self.offers.is_empty() || self.requested.len() >= REQUESTS {
            return Ok(());
        }
        let mut ids = Vec::new();
        {
            let mut n = lock(node)?;
            n.expire_pool();
            for id in self.offers.drain(..) {
                if self.requested.len() >= REQUESTS {
                    break;
                }
                if !self.requested.contains(&id) && n.want_tx(&id)? {
                    self.requested.insert(id);
                    self.pending.insert(id);
                    ids.push(id);
                }
            }
        }
        if !ids.is_empty() {
            write_frame(net, s, "getdata", &inventory_tx(&ids))?;
        }
        Ok(())
    }
    pub(super) fn transaction(&mut self, node: &Shared, net: Network, raw: Vec<u8>) -> Result<()> {
        self.received += 1;
        self.bytes += raw.len();
        if self.received > REQUESTS || self.bytes > BYTES {
            return Err("peer transaction limit".into());
        }
        // Do not substitute a different tx for a requested hash.
        let id = net.hash(&raw);
        if !self.pending.is_empty() && !self.pending.remove(&id) {
            return Ok(());
        }
        let mut n = lock(node)?;
        if !n.network.stopped {
            self.accept(&mut n, id, raw);
        }
        Ok(())
    }
    fn accept(&mut self, n: &mut Node, id: Hash, raw: Vec<u8>) {
        // Ask only the sender for a missing parent. Keep the same request
        // budget and never advertise an unverified transaction ourselves.
        if matches!(n.receive_tx(raw), Ok(false))
            && let Some(parent) = n.pool.missing_parent(&id)
            && self.offers.len() < 4096
        {
            self.offers.push(parent);
        }
    }
    pub(super) fn collect(&mut self, node: &Shared, net: Network, s: &mut Socket) -> Result<()> {
        // No node lock while doing network I/O. Requests for older C++ nodes
        // with an empty mempool have no inv response. A nonce delimits that
        // case without using the 30-second block timeout.
        for raw in std::mem::take(&mut self.early) {
            let mut n = lock(node)?;
            if n.network.stopped {
                return Ok(());
            }
            self.accept(&mut n, net.hash(&raw), raw);
        }
        s.short_wait();
        let nonce = super::super::wallet::random::<8>()?;
        write_frame(net, s, "mempool", &[])?;
        self.request(node, net, s)?;
        write_frame(net, s, "ping", &nonce)?;
        let mut pong = false;
        let mut total = 0;
        for _ in 0..REQUESTS + 32 {
            let (cmd, data) = read_frame(net, s, FRAME)?;
            total += data.len();
            if total > BYTES + 2 * FRAME || lock(node)?.network.stopped {
                break;
            }
            match cmd.as_str() {
                "inv" => {
                    self.announce(&data)?;
                    self.request(node, net, s)?;
                }
                "tx" => {
                    self.transaction(node, net, data)?;
                    self.request(node, net, s)?;
                }
                "notfound" => self.unavailable(&data)?,
                "ping" if data.len() == 8 => write_frame(net, s, "pong", &data)?,
                "pong" if data == nonce => pong = true,
                "addr" => {
                    if let Some(book) = &mut lock(node)?.network.book {
                        book.learn(&data)?;
                    }
                }
                "checkpoint" if net == Network::Main => {
                    super::super::checkpoints::record(&*lock(node)?, &data)?
                }
                "reject" => break,
                _ => {}
            }
            if pong && self.pending.is_empty() {
                break;
            }
        }
        Ok(())
    }
}
#[cfg(test)]
pub(super) fn data(node: &Shared, net: Network, s: &mut TcpStream, request: &[u8]) -> Result<()> {
    let mut misses = vec![];
    let mut count = 0;
    let mut bytes = 0;
    let mut blocks = 0;
    for (kind, id) in items(request)? {
        match kind {
            1 => {
                count += 1;
                if count > REQUESTS {
                    return Err("too many transaction requests".into());
                }
                let raw = lock(node)?.pool.get(&id).map(<[u8]>::to_vec);
                if let Some(raw) = raw
                    && bytes + raw.len() <= BYTES
                {
                    bytes += raw.len();
                    write_frame(net, s, "tx", &raw)?;
                } else {
                    misses.push(id);
                }
            }
            2 => {
                blocks += 1;
                if blocks > 500 {
                    return Err("oversized block inventory".into());
                }
                let raw: Vec<u8> =
                    lock(node)?
                        .db
                        .query_row("SELECT raw FROM blocks WHERE hash=?", [id], |r| r.get(0))?;
                write_frame(net, s, "block", &raw)?;
            }
            _ => {}
        }
    }
    if !misses.is_empty() {
        write_frame(net, s, "notfound", &inventory_tx(&misses))?;
    }
    Ok(())
}
