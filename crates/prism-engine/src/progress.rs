use prism_core::{Fault, Result, Source, Stats};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering::Relaxed};

/// A handle for a single static inspection. Read counts include random rereads.
/// The host owns threads and scheduling. The core needs neither threads nor atomics.
#[derive(Default)]
pub struct Progress {
    cancelled: AtomicBool,
    fields: AtomicU32,
    steps: AtomicU64,
    bytes: AtomicU64,
}
impl Progress {
    pub fn cancel(&self) {
        self.cancelled.store(true, Relaxed)
    }
    pub fn cancelled(&self) -> bool {
        self.cancelled.load(Relaxed)
    }
    pub fn fields(&self) -> u32 {
        self.fields.load(Relaxed)
    }
    pub fn steps(&self) -> u64 {
        self.steps.load(Relaxed)
    }
    pub fn read(&self) -> u64 {
        self.bytes.load(Relaxed)
    }
    pub fn source<'a>(&'a self, src: &'a dyn Source) -> impl Source + 'a {
        Observed {
            src,
            progress: self,
        }
    }
}
struct Observed<'a> {
    src: &'a dyn Source,
    progress: &'a Progress,
}
impl Source for Observed<'_> {
    fn len(&self) -> u64 {
        self.src.len()
    }
    fn borrow(&self, at: u64, len: usize) -> Option<&[u8]> {
        self.src.borrow(at, len)
    }
    fn read_at(&self, at: u64, dst: &mut [u8]) -> Result<()> {
        if self.progress.cancelled() {
            return Err(Fault::cancelled(at));
        }
        self.src.read_at(at, dst)
    }
    fn verify(&self) -> Result<()> {
        self.src.verify()
    }
    fn checkpoint(&self, stats: &Stats, at: u64) -> Result<()> {
        self.progress.fields.store(stats.fields, Relaxed);
        self.progress.steps.store(stats.steps, Relaxed);
        self.progress.bytes.store(stats.read, Relaxed);
        if self.progress.cancelled() {
            return Err(Fault::cancelled(at));
        }
        self.src.checkpoint(stats, at)
    }
}
