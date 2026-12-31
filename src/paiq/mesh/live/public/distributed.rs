//! Opt-in GGUF coordinator. Provider traffic, signing and GL run outside
//! the ledger lock. Admission includes local CPU replay under the same lock
//! as received blocks. A generation and parent pin every commit.
use super::*;
use crate::local_ai::chat::Chat;
use compute::{Error as E, Projection};

struct Running<'a> {
    state: &'a Open,
    generation: u64,
}
impl Running<'_> {
    fn current(&self) -> bool {
        self.state
            .control
            .lock()
            .is_ok_and(|c| c.distributed && c.generation == self.generation)
    }
}
impl Drop for Running<'_> {
    fn drop(&mut self) {
        if let Ok(mut c) = self.state.control.lock()
            && c.generation == self.generation
        {
            c.distributed = false;
        }
    }
}
impl Mesh {
    /// Advertise one public session. Private groups and chat sessions
    /// cannot authorize projection receipts.
    pub fn share_work(
        &self,
        head: Projection,
        stop: &AtomicBool,
        progress: impl FnMut(Hash, u32),
    ) -> compute::Result<u32> {
        let n = self.live().map_err(|_| E::Offline)?.ok_or(E::Offline)?;
        if n.public.is_none() || head.profile().is_none() {
            return Err(E::Configuration);
        }
        if head.is_transformer() {
            self.register_transformer(&head).map_err(|_| E::Model)?;
        }
        n.provide(head, stop, progress)
    }
    /// Discover two public providers and commission one bounded session.
    /// Reconnects start a new contract and require a new opt-in by the caller.
    pub fn gguf_work(
        &self,
        model: &mut Chat,
        head: Projection,
        stop: &AtomicBool,
        progress: impl FnMut(Hash, u32, Option<usize>),
    ) -> compute::Result<u32> {
        if head.is_transformer() {
            return Err(E::Configuration);
        }
        self.run_gguf(Some(model), head, stop, progress)
    }
    pub fn transformer_work(
        &self,
        head: Projection,
        stop: &AtomicBool,
        progress: impl FnMut(Hash, u32, Option<usize>),
    ) -> compute::Result<u32> {
        self.register_transformer(&head).map_err(|_| E::Model)?;
        self.run_gguf(None, head, stop, progress)
    }
    fn run_gguf(
        &self,
        mut model: Option<&mut Chat>,
        head: Projection,
        stop: &AtomicBool,
        mut progress: impl FnMut(Hash, u32, Option<usize>),
    ) -> compute::Result<u32> {
        let n = self.live().map_err(|_| E::Offline)?.ok_or(E::Offline)?;
        let s = n.public.as_ref().ok_or(E::Configuration)?;
        let profile = head.profile().ok_or(E::Model)?;
        let generation = {
            let mut control = s.control.lock().map_err(|_| E::Io)?;
            if control.enabled || control.distributed {
                return Err(E::Configuration);
            }
            let generation = control.generation.wrapping_add(1);
            *control = Control {
                generation,
                distributed: true,
                ..Control::default()
            };
            generation
        };
        let running = Running {
            state: s,
            generation,
        };
        let active = || running.current() && !n.stopped() && !stop.load(Ordering::Acquire);
        let mut session = n.clone().discover(head, stop, |_| active())?;
        progress(session.id(), 0, None);
        let mut engine = fp::Engine::default();
        let mut blocks = 0;
        while active() && session.completed() < compute::JOBS {
            session.ready(stop)?;
            let parent = s.book.lock().map_err(|_| E::Io)?.tip();
            let (input, metadata) = if let Some(chat) = model.as_deref_mut() {
                let x = chat.work_input(&parent, stop).map_err(|_| E::Model)?;
                let m = session.metadata(&x)?;
                (Some(x), m)
            } else {
                (None, session.full_metadata()?)
            };
            let offset = metadata.len();
            let nonce = u64::from_le_bytes(*channel::random::<8>()?);
            let mut candidate = {
                let b = s.book.lock().map_err(|_| E::Io)?;
                if b.tip() != parent {
                    continue;
                }
                b.candidate(&n.room, nonce).map_err(|_| E::Integrity)?
            };
            candidate.bind(n.room.id, profile, metadata);
            while active() {
                let hit = candidate.search(&mut engine).map_err(|_| E::Integrity)?;
                if s.book.lock().map_err(|_| E::Io)?.tip() != parent {
                    break;
                }
                session.ready(stop)?;
                if !hit {
                    continue;
                }
                let (witness, token) = match &input {
                    Some(x) => session.complete_work(&candidate.win(), x, stop)?,
                    None => session.complete_layers(&candidate.win(), stop)?,
                };
                let start = inference::START + offset;
                let end = inference::START
                    + if input.is_some() {
                        profile.len()
                    } else {
                        transformer::SIZE
                    };
                candidate.packet[start..end].copy_from_slice(&witness);
                if !active() || !n.room.wallet.authorized() {
                    return Err(E::Cancelled);
                }
                let id = {
                    let mut b = s.book.lock().map_err(|_| E::Io)?;
                    let control = s.control.lock().map_err(|_| E::Io)?;
                    if control.generation != generation
                        || stop.load(Ordering::Acquire)
                        || n.stopped()
                    {
                        return Err(E::Cancelled);
                    }
                    b.refresh(&n.room).map_err(|_| E::Io)?;
                    if b.tip() != parent {
                        break;
                    }
                    b.block(&n.room, &candidate.packet, false)
                        .map_err(|_| E::Integrity)?
                };
                blocks += 1;
                progress(id, blocks, Some(token));
                break;
            }
        }
        Ok(blocks)
    }
}
