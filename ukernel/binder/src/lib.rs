//! A Binder driver in user space, for a guest that believes it has the kernel's.
//!
//! Clean-room: written from the UAPI header (`uapi.rs`), the protocol as libbinder uses
//! it, and black-box transcripts of a real kernel (`golden/`, recorded by
//! `tools/binder-golden.sh`, replayed by `loader/tests/cases/m2_10_*`). Nothing here
//! comes from the kernel's GPL driver, and the kernel's sources for it are not to be
//! consulted when changing this crate: when behaviour is in doubt, add a scenario to
//! `scen/` and record it.
//!
//! The crate is pure state. It knows guests only through `Caller`, and receive memory
//! only through `alloc::BufferSpace`. `appos-kernel` supplies both.

pub mod alloc;
mod driver;
pub mod lease;
pub mod objects;
mod smwatch;
#[cfg(test)]
mod tests;
pub mod uapi;

pub use alloc::{Allocator, BufferSpace};
pub use driver::{Driver, Ioctl, ProcId, MAX_AREA};
pub use smwatch::ManagerEvent;

/// How a thread's sleep ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sleep {
    Woken,
    /// A signal, or the thread is gone. Either way the call has to end.
    Interrupted,
}

/// The process that opened the device, for as long as the file lives.
pub trait Opener: Send + Sync {
    /// Its main thread's effective uid right now. Transactions carry this: not the
    /// uid at open and not the calling thread's, as the `sender` and `sender2`
    /// transcripts show.
    fn euid(&self) -> u32;
}

/// Rouses one thread from `Caller::sleep`. A wake that finds nobody asleep is kept
/// for the next sleep, which then returns at once.
pub trait Waker: Send + Sync {
    fn wake(&self);
}

/// Marks an open file readable for `poll`, for a process with work nobody is blocked
/// waiting for.
pub trait PollLevel: Send + Sync {
    fn raise(&self);
}

/// A guest file held on this side: a reference that keeps it open, opaque to the state
/// machine. A transaction carries these from the sender's fd table to the receiver's.
pub type GuestFile = Box<dyn std::any::Any + Send>;

/// The guest thread in a driver call. Errors are negative errnos.
pub trait Caller {
    fn pid(&self) -> i32;
    fn tid(&self) -> i32;
    fn euid(&self) -> u32;
    fn read_mem(&self, addr: u64, out: &mut [u8]) -> Result<(), i64>;
    /// As much as is mapped: the count of bytes before the first bad page.
    fn read_mem_short(&self, addr: u64, out: &mut [u8]) -> usize;
    fn write_mem(&self, addr: u64, data: &[u8]) -> Result<(), i64>;
    /// Several `read_mem`s, which a caller may serve in one trip. All of them, or an
    /// error that does not say which range failed: the driver then reads them again
    /// one by one where it matters which.
    fn read_mems(&self, ranges: &mut [(u64, &mut [u8])]) -> Result<(), i64> {
        for (addr, out) in ranges.iter_mut() {
            self.read_mem(*addr, out)?;
        }
        Ok(())
    }
    /// `write_mem` for each range in order, stopping at the first that fails, which it
    /// names by index. Memory ends as it would after those single calls.
    fn write_mems(&self, ranges: &[(u64, &[u8])]) -> Result<(), (usize, i64)> {
        for (i, (addr, data)) in ranges.iter().enumerate() {
            self.write_mem(*addr, data).map_err(|e| (i, e))?;
        }
        Ok(())
    }
    /// The same waker on every call from one thread.
    fn waker(&self) -> std::sync::Arc<dyn Waker>;
    /// Called without the driver's lock held. Must end on a `wake` or a signal.
    fn sleep(&self) -> Sleep;
    /// The file behind this thread's `fd`, which stays open in the guest.
    fn take_fd(&self, fd: i32) -> Result<GuestFile, i64>;
    /// A new close-on-exec fd in this thread's process for `file`.
    fn install_fd(&self, file: &GuestFile) -> Result<i32, i64>;
    fn close_fd(&self, fd: i32);
}
