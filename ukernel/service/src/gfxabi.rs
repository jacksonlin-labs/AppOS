//! The goldfish graphics devices' pure half (M3-05): the ioctl structures of
//! `goldfish_address_space`, `goldfish_sync` and `sync_file` as the guest's 64-bit UAPI
//! lays them out (little-endian, both guest architectures), the address-space block
//! allocator and per-open ranges, the stub host's PING answers, and the fence arithmetic
//! of a sync timeline. No fds, no guest memory, no locks: `gfxdev.rs` is the device half
//! that uses these.
//!
//! Sources: `research/src/aosp/device_generic_goldfish-opengl/shared/GoldfishAddressSpace/`
//! (`goldfish_address_space.h`, `goldfish_address_space_android.impl`),
//! `system/egl/goldfish_sync.h`, and the kernel's `include/uapi/linux/sync_file.h`
//! semantics as `drivers/dma-buf/sync_file.c` answers them.

use std::collections::{BTreeMap, VecDeque};

pub const PAGE: u64 = 4096;

const EINVAL: i32 = 22;
const ENOMEM: i32 = 12;
const ENXIO: i32 = 6;

fn bytes<const N: usize>(b: &[u8], offset: usize) -> [u8; N] {
    b[offset..offset + N].try_into().unwrap()
}

// goldfish_address_space: _IOWR('G', nr, T).
pub const AS_ALLOCATE_BLOCK: u64 = 0xc018_470a;
pub const AS_DEALLOCATE_BLOCK: u64 = 0xc008_470b;
pub const AS_PING: u64 = 0xc028_470c;
pub const AS_CLAIM_SHARED: u64 = 0xc010_470d;
pub const AS_UNCLAIM_SHARED: u64 = 0xc008_470e;
/// goldfish_sync: _IOWR('@', 0, struct goldfish_sync_ioctl_info), 24 bytes on a 64-bit kernel.
pub const SYNC_QUEUE_WORK: u64 = 0xc018_4000;
/// What `goldfish_sync.h` computes where the struct is 20 bytes (i386 alignment), and
/// sends first there: a 64-bit kernel answers ENOTTY and the library retries with
/// `SYNC_QUEUE_WORK` (its `sQueueWorkIoctlCmd64Kernel`).
pub const SYNC_QUEUE_WORK_20: u64 = 0xc014_4000;
// sync_file: _IOWR('>', nr, T).
pub const SYNC_IOC_MERGE: u64 = 0xc030_3e03;
pub const SYNC_IOC_FILE_INFO: u64 = 0xc038_3e04;

/// `GoldfishAddressSpaceSubdeviceType::HostMemoryAllocator`.
pub const SUBDEVICE_HOST_MEMORY_ALLOCATOR: u64 = 5;
/// `HOST_MEMORY_ALLOCATOR_COMMAND_ALLOCATE_ID` / `_UNALLOCATE_ID`, in PING's metadata.
pub const HMA_ALLOCATE: u64 = 1;
pub const HMA_UNALLOCATE: u64 = 2;
/// The metadata a PING the stub host cannot serve comes back with: -EINVAL as the guest
/// reads it (`static_cast<long>(request.metadata)`).
pub const PING_FAIL: u64 = (-22i64) as u64;

/// `sync_file_get_name`'s driver and timeline names for a goldfish fence.
pub const DRIVER_NAME: &[u8] = b"goldfish_sync";
pub const TIMELINE_NAME: &[u8] = b"timeline";

/// How many signal times a timeline keeps for `Timeline::timestamp`.
pub const STAMPS: usize = 256;

/// `strscpy` into a 32-byte name field: at most 31 bytes of `text` (up to its first NUL,
/// if any), then NUL, the rest zero.
pub fn name32(text: &[u8]) -> [u8; 32] {
    let mut name = [0; 32];
    let len = text
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(text.len())
        .min(31);
    name[..len].copy_from_slice(&text[..len]);
    name
}

/// struct goldfish_address_space_allocate_block { u64 size, offset, phys_addr; }
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AllocateBlock {
    pub size: u64,
    pub offset: u64,
    pub phys_addr: u64,
}
impl AllocateBlock {
    pub const SIZE: usize = 24;
    pub fn decode(b: &[u8; Self::SIZE]) -> Self {
        Self {
            size: u64::from_le_bytes(bytes(b, 0)),
            offset: u64::from_le_bytes(bytes(b, 8)),
            phys_addr: u64::from_le_bytes(bytes(b, 16)),
        }
    }
    pub fn encode(&self) -> [u8; Self::SIZE] {
        let mut b = [0; Self::SIZE];
        b[0..8].copy_from_slice(&self.size.to_le_bytes());
        b[8..16].copy_from_slice(&self.offset.to_le_bytes());
        b[16..24].copy_from_slice(&self.phys_addr.to_le_bytes());
        b
    }
}

/// struct address_space_ping { u64 offset, size, metadata; u32 resourceId, wait_fd,
/// wait_flags, direction; } — 40 bytes, fields in that order.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Ping {
    pub offset: u64,
    pub size: u64,
    pub metadata: u64,
    pub resource_id: u32,
    pub wait_fd: u32,
    pub wait_flags: u32,
    pub direction: u32,
}
impl Ping {
    pub const SIZE: usize = 40;
    pub fn decode(b: &[u8; Self::SIZE]) -> Self {
        Self {
            offset: u64::from_le_bytes(bytes(b, 0)),
            size: u64::from_le_bytes(bytes(b, 8)),
            metadata: u64::from_le_bytes(bytes(b, 16)),
            resource_id: u32::from_le_bytes(bytes(b, 24)),
            wait_fd: u32::from_le_bytes(bytes(b, 28)),
            wait_flags: u32::from_le_bytes(bytes(b, 32)),
            direction: u32::from_le_bytes(bytes(b, 36)),
        }
    }
    pub fn encode(&self) -> [u8; Self::SIZE] {
        let mut b = [0; Self::SIZE];
        b[0..8].copy_from_slice(&self.offset.to_le_bytes());
        b[8..16].copy_from_slice(&self.size.to_le_bytes());
        b[16..24].copy_from_slice(&self.metadata.to_le_bytes());
        b[24..28].copy_from_slice(&self.resource_id.to_le_bytes());
        b[28..32].copy_from_slice(&self.wait_fd.to_le_bytes());
        b[32..36].copy_from_slice(&self.wait_flags.to_le_bytes());
        b[36..40].copy_from_slice(&self.direction.to_le_bytes());
        b
    }
}

/// struct goldfish_address_space_claim_shared { u64 offset, size; }
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ClaimShared {
    pub offset: u64,
    pub size: u64,
}
impl ClaimShared {
    pub const SIZE: usize = 16;
    pub fn decode(b: &[u8; Self::SIZE]) -> Self {
        Self {
            offset: u64::from_le_bytes(bytes(b, 0)),
            size: u64::from_le_bytes(bytes(b, 8)),
        }
    }
    pub fn encode(&self) -> [u8; Self::SIZE] {
        let mut b = [0; Self::SIZE];
        b[0..8].copy_from_slice(&self.offset.to_le_bytes());
        b[8..16].copy_from_slice(&self.size.to_le_bytes());
        b
    }
}

/// struct goldfish_sync_ioctl_info { u64 host_glsync_handle_in, host_syncthread_handle_in;
/// int fence_fd_out; } — 24 bytes: fence_fd_out at 16..20, then 4 bytes of tail padding,
/// which `encode` writes as zero and `decode` ignores.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct QueueWork {
    pub glsync: u64,
    pub syncthread: u64,
    pub fence_fd_out: i32,
}
impl QueueWork {
    pub const SIZE: usize = 24;
    pub fn decode(b: &[u8; Self::SIZE]) -> Self {
        Self {
            glsync: u64::from_le_bytes(bytes(b, 0)),
            syncthread: u64::from_le_bytes(bytes(b, 8)),
            fence_fd_out: i32::from_le_bytes(bytes(b, 16)),
        }
    }
    pub fn encode(&self) -> [u8; Self::SIZE] {
        let mut b = [0; Self::SIZE];
        b[0..8].copy_from_slice(&self.glsync.to_le_bytes());
        b[8..16].copy_from_slice(&self.syncthread.to_le_bytes());
        b[16..20].copy_from_slice(&self.fence_fd_out.to_le_bytes());
        b
    }
}

/// struct sync_merge_data { char name[32]; s32 fd2; s32 fence; u32 flags; u32 pad; } — 48.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MergeData {
    pub name: [u8; 32],
    pub fd2: i32,
    pub fence: i32,
    pub flags: u32,
    pub pad: u32,
}
impl MergeData {
    pub const SIZE: usize = 48;
    pub fn decode(b: &[u8; Self::SIZE]) -> Self {
        Self {
            name: bytes(b, 0),
            fd2: i32::from_le_bytes(bytes(b, 32)),
            fence: i32::from_le_bytes(bytes(b, 36)),
            flags: u32::from_le_bytes(bytes(b, 40)),
            pad: u32::from_le_bytes(bytes(b, 44)),
        }
    }
    pub fn encode(&self) -> [u8; Self::SIZE] {
        let mut b = [0; Self::SIZE];
        b[0..32].copy_from_slice(&self.name);
        b[32..36].copy_from_slice(&self.fd2.to_le_bytes());
        b[36..40].copy_from_slice(&self.fence.to_le_bytes());
        b[40..44].copy_from_slice(&self.flags.to_le_bytes());
        b[44..48].copy_from_slice(&self.pad.to_le_bytes());
        b
    }
    /// `sync_file_ioctl_merge`: flags or pad set is EINVAL (as a positive errno).
    pub fn check(&self) -> Result<(), i32> {
        if self.flags != 0 || self.pad != 0 {
            Err(EINVAL)
        } else {
            Ok(())
        }
    }
}

/// struct sync_file_info { char name[32]; s32 status; u32 flags; u32 num_fences; u32 pad;
/// u64 sync_fence_info; } — 56.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FileInfo {
    pub name: [u8; 32],
    pub status: i32,
    pub flags: u32,
    pub num_fences: u32,
    pub pad: u32,
    pub sync_fence_info: u64,
}
impl FileInfo {
    pub const SIZE: usize = 56;
    pub fn decode(b: &[u8; Self::SIZE]) -> Self {
        Self {
            name: bytes(b, 0),
            status: i32::from_le_bytes(bytes(b, 32)),
            flags: u32::from_le_bytes(bytes(b, 36)),
            num_fences: u32::from_le_bytes(bytes(b, 40)),
            pad: u32::from_le_bytes(bytes(b, 44)),
            sync_fence_info: u64::from_le_bytes(bytes(b, 48)),
        }
    }
    pub fn encode(&self) -> [u8; Self::SIZE] {
        let mut b = [0; Self::SIZE];
        b[0..32].copy_from_slice(&self.name);
        b[32..36].copy_from_slice(&self.status.to_le_bytes());
        b[36..40].copy_from_slice(&self.flags.to_le_bytes());
        b[40..44].copy_from_slice(&self.num_fences.to_le_bytes());
        b[44..48].copy_from_slice(&self.pad.to_le_bytes());
        b[48..56].copy_from_slice(&self.sync_fence_info.to_le_bytes());
        b
    }
}

/// struct sync_fence_info { char obj_name[32]; char driver_name[32]; s32 status; u32 flags;
/// u64 timestamp_ns; } — 80.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FenceInfo {
    pub obj_name: [u8; 32],
    pub driver_name: [u8; 32],
    pub status: i32,
    pub flags: u32,
    pub timestamp_ns: u64,
}
impl FenceInfo {
    pub const SIZE: usize = 80;
    pub fn decode(b: &[u8; Self::SIZE]) -> Self {
        Self {
            obj_name: bytes(b, 0),
            driver_name: bytes(b, 32),
            status: i32::from_le_bytes(bytes(b, 64)),
            flags: u32::from_le_bytes(bytes(b, 68)),
            timestamp_ns: u64::from_le_bytes(bytes(b, 72)),
        }
    }
    pub fn encode(&self) -> [u8; Self::SIZE] {
        let mut b = [0; Self::SIZE];
        b[0..32].copy_from_slice(&self.obj_name);
        b[32..64].copy_from_slice(&self.driver_name);
        b[64..68].copy_from_slice(&self.status.to_le_bytes());
        b[68..72].copy_from_slice(&self.flags.to_le_bytes());
        b[72..80].copy_from_slice(&self.timestamp_ns.to_le_bytes());
        b
    }
}

/// Offsets of the device's shared area that ALLOCATE_BLOCK hands out, for the whole
/// instance: page-granular, first fit from the bottom, within `[0, limit)`.
pub struct BlockAlloc {
    limit: u64,
    /// start → size, disjoint.
    blocks: BTreeMap<u64, u64>,
}
impl BlockAlloc {
    /// `limit` is page-aligned and nonzero.
    pub fn new(limit: u64) -> Self {
        Self {
            limit,
            blocks: BTreeMap::new(),
        }
    }
    /// A block of `size` rounded up to PAGE, at the lowest offset where it fits: its
    /// (offset, rounded size). Err(EINVAL) for 0 or a size that overflows rounding;
    /// Err(ENOMEM) when no gap below `limit` holds it.
    pub fn alloc(&mut self, size: u64) -> Result<(u64, u64), i32> {
        if size == 0 {
            return Err(EINVAL);
        }
        let size = size.checked_add(PAGE - 1).ok_or(EINVAL)? / PAGE * PAGE;
        let mut offset = 0;
        for (&start, &len) in &self.blocks {
            if size <= start - offset {
                break;
            }
            offset = start + len;
        }
        if size > self.limit - offset {
            return Err(ENOMEM);
        }
        self.blocks.insert(offset, size);
        Ok((offset, size))
    }
    /// Free the block that starts exactly at `offset`: its size. Err(ENXIO) otherwise.
    pub fn free(&mut self, offset: u64) -> Result<u64, i32> {
        self.blocks.remove(&offset).ok_or(ENXIO)
    }
    pub fn len(&self) -> usize {
        self.blocks.len()
    }
}

/// The ranges one open file of the device holds: the blocks ALLOCATE gave it, or the
/// ranges it claimed with CLAIM_SHARED (one `Ranges` each). start → size, disjoint.
#[derive(Default)]
pub struct Ranges(BTreeMap<u64, u64>);
impl Ranges {
    /// Err(EINVAL) for size 0, `offset + size` overflowing, or overlapping a range held.
    pub fn insert(&mut self, offset: u64, size: u64) -> Result<(), i32> {
        if size == 0 {
            return Err(EINVAL);
        }
        let end = offset.checked_add(size).ok_or(EINVAL)?;
        if let Some((&start, &len)) = self.0.range(..=offset).next_back() {
            if start + len > offset {
                return Err(EINVAL);
            }
        }
        if self.0.range(offset..end).next().is_some() {
            return Err(EINVAL);
        }
        self.0.insert(offset, size);
        Ok(())
    }
    /// The range starting exactly at `offset`, removed: its size. Err(ENXIO) otherwise.
    pub fn remove(&mut self, offset: u64) -> Result<u64, i32> {
        self.0.remove(&offset).ok_or(ENXIO)
    }
    /// `as_blocks_check_if_mine`: `[offset, offset + len)` lies inside one range. A span
    /// over two adjacent ranges is not; `len` 0 or an overflowing end is not.
    pub fn covers(&self, offset: u64, len: u64) -> bool {
        if len == 0 {
            return false;
        }
        let Some(end) = offset.checked_add(len) else {
            return false;
        };
        self.0
            .range(..=offset)
            .next_back()
            .is_some_and(|(&start, &size)| end <= start + size)
    }
    /// Every range, ascending, removed.
    pub fn drain(&mut self) -> Vec<(u64, u64)> {
        std::mem::take(&mut self.0).into_iter().collect()
    }
    pub fn len(&self) -> usize {
        self.0.len()
    }
}

/// The stub host's answer to one PING, in place. `subdevice` is the open file's type.
/// - The first PING of an open (`subdevice` None) sets it to `p.metadata` and answers
///   with metadata unchanged (`set_address_space_subdevice_type` accepts 0 or the type).
/// - With HostMemoryAllocator: metadata `HMA_ALLOCATE` with size > 0 and
///   `HMA_UNALLOCATE` answer 0; `HMA_ALLOCATE` with size 0 and any other command answer
///   `PING_FAIL`.
/// - Any other subdevice answers `PING_FAIL`: there is no host behind it (the transport
///   is the pipe, so no Graphics/ASG context is ever used).
/// Then, whatever the answer, `p.offset` becomes `p.offset + phys_base` (wrapping), the
/// driver's guest-offset-to-physical conversion it copies back to the guest.
pub fn ping(subdevice: &mut Option<u64>, p: &mut Ping, phys_base: u64) {
    match *subdevice {
        None => *subdevice = Some(p.metadata),
        Some(SUBDEVICE_HOST_MEMORY_ALLOCATOR) => {
            p.metadata = match p.metadata {
                HMA_ALLOCATE if p.size > 0 => 0,
                HMA_UNALLOCATE => 0,
                _ => PING_FAIL,
            };
        }
        Some(_) => p.metadata = PING_FAIL,
    }
    p.offset = p.offset.wrapping_add(phys_base);
}

/// One fence: point `seqno` on the timeline whose fence context is `context`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FenceRef {
    pub context: u64,
    pub seqno: u64,
}

/// A goldfish_sync timeline. Each QUEUE_WORK takes the next point (1, 2, 3, ...), each
/// host CMD_SYNC_TIMELINE_INC moves the signaled value; point p is signaled once
/// value >= p. A timeline destroyed with points still waiting ends them with an error.
pub struct Timeline {
    value: u64,
    next: u64,
    /// (value after an inc, when), oldest first, at most `STAMPS`.
    stamps: VecDeque<(u64, u64)>,
    /// (value when destroyed, negative errno, when).
    destroyed: Option<(u64, i32, u64)>,
}
impl Timeline {
    pub fn new() -> Self {
        Self {
            value: 0,
            next: 0,
            stamps: VecDeque::new(),
            destroyed: None,
        }
    }
    /// The point the next fence waits for: one past the last handed out.
    pub fn point(&mut self) -> u64 {
        self.next = self.next.saturating_add(1);
        self.next
    }
    /// CMD_SYNC_TIMELINE_INC: value += n, saturating; an inc of 0 changes nothing and
    /// records no stamp. Records (new value, now_ns), dropping the oldest past `STAMPS`.
    /// Returns the new value. After `destroy` it changes nothing and returns the value.
    pub fn inc(&mut self, n: u32, now_ns: u64) -> u64 {
        if self.destroyed.is_none() && n != 0 {
            self.value = self.value.saturating_add(u64::from(n));
            self.stamps.push_back((self.value, now_ns));
            if self.stamps.len() > STAMPS {
                self.stamps.pop_front();
            }
        }
        self.value
    }
    pub fn value(&self) -> u64 {
        self.value
    }
    /// The last point handed out (0 before any).
    pub fn last_point(&self) -> u64 {
        self.next
    }
    /// dma_fence_get_status of point `seqno`: 1 once signaled (value >= seqno), the
    /// destroy errno for a point still unsignaled at destroy, else 0.
    pub fn status(&self, seqno: u64) -> i32 {
        if let Some((value, errno, _)) = self.destroyed {
            if seqno > value {
                return errno;
            }
        }
        if seqno <= self.value {
            1
        } else {
            0
        }
    }
    /// When point `seqno` was signaled: the stamp of the first recorded inc whose value
    /// reached it, the oldest kept stamp's time if it was reached before every kept one,
    /// the destroy time for a point the destroy ended, 0 while unsignaled.
    pub fn timestamp(&self, seqno: u64) -> u64 {
        if let Some((value, _, when)) = self.destroyed {
            if seqno > value {
                return when;
            }
        }
        if seqno > self.value {
            return 0;
        }
        self.stamps
            .iter()
            .find(|&&(value, _)| value >= seqno)
            .map_or(0, |&(_, when)| when)
    }
    /// The timeline is gone (the device file's last close). Points above the value end
    /// with `errno` (negative, e.g. -ENOENT). A second destroy changes nothing.
    pub fn destroy(&mut self, errno: i32, now_ns: u64) {
        if self.destroyed.is_none() {
            self.destroyed = Some((self.value, errno, now_ns));
        }
    }
}

/// `sync_file_merge`: the fences of both, sorted by context, one per context — the later
/// seqno where both have one. Each input is sorted by context with one fence per context.
pub fn merge(a: &[FenceRef], b: &[FenceRef]) -> Vec<FenceRef> {
    let mut fences = Vec::with_capacity(a.len() + b.len());
    let (mut i, mut j) = (0, 0);
    while i < a.len() && j < b.len() {
        match a[i].context.cmp(&b[j].context) {
            std::cmp::Ordering::Less => {
                fences.push(a[i]);
                i += 1;
            }
            std::cmp::Ordering::Greater => {
                fences.push(b[j]);
                j += 1;
            }
            std::cmp::Ordering::Equal => {
                fences.push(FenceRef {
                    context: a[i].context,
                    seqno: a[i].seqno.max(b[j].seqno),
                });
                i += 1;
                j += 1;
            }
        }
    }
    fences.extend_from_slice(&a[i..]);
    fences.extend_from_slice(&b[j..]);
    fences
}

/// dma_fence_get_status of a sync_file's fence (an array when merged) from its fences'
/// statuses: 0 while any is 0; else the first negative; else 1. Empty is 1.
pub fn set_status(statuses: &[i32]) -> i32 {
    if statuses.contains(&0) {
        0
    } else {
        statuses
            .iter()
            .copied()
            .find(|&status| status < 0)
            .unwrap_or(1)
    }
}

/// `sync_file_get_name` with no user name: "goldfish_sync-timeline<context>-<seqno>",
/// cut to fit `name32`.
pub fn fence_name(f: FenceRef) -> [u8; 32] {
    name32(format!("goldfish_sync-timeline{}-{}", f.context, f.seqno).as_bytes())
}

/// SYNC_IOC_FILE_INFO, as `sync_file_ioctl_fence_info` answers it. `req` is what the
/// guest passed, `name` the file's name, `fences` its (fence, status, timestamp_ns).
/// - flags or pad set: Err(EINVAL).
/// - `req.num_fences` 0: the header only — status `set_status` of the fences' statuses,
///   no fence infos (empty Vec).
/// - `req.num_fences` below the count: Err(EINVAL).
/// - else one FenceInfo per fence, in order: obj_name `name32("timeline<context>")`,
///   driver_name `name32(DRIVER_NAME)`, its status, flags 0, timestamp_ns as given when
///   status != 0 else 0; and the header's status folds them as the kernel does: start at
///   1, then `status = if status <= 0 { status } else { fence_status }`.
/// The header returned has `name`, the status, flags 0, num_fences = the count, pad 0,
/// and `sync_fence_info` unchanged from `req`.
pub fn file_info(
    req: &FileInfo,
    name: [u8; 32],
    fences: &[(FenceRef, i32, u64)],
) -> Result<(FileInfo, Vec<FenceInfo>), i32> {
    if req.flags != 0 || req.pad != 0 {
        return Err(EINVAL);
    }
    let count = fences.len() as u32;
    if req.num_fences != 0 && req.num_fences < count {
        return Err(EINVAL);
    }
    let (status, infos) = if req.num_fences == 0 {
        let statuses: Vec<_> = fences.iter().map(|&(_, status, _)| status).collect();
        (set_status(&statuses), Vec::new())
    } else {
        let mut status = 1;
        let infos = fences
            .iter()
            .map(|&(f, fence_status, timestamp)| {
                status = if status <= 0 { status } else { fence_status };
                FenceInfo {
                    obj_name: name32(format!("timeline{}", f.context).as_bytes()),
                    driver_name: name32(DRIVER_NAME),
                    status: fence_status,
                    flags: 0,
                    timestamp_ns: if fence_status != 0 { timestamp } else { 0 },
                }
            })
            .collect();
        (status, infos)
    };
    Ok((
        FileInfo {
            name,
            status,
            flags: 0,
            num_fences: count,
            pad: 0,
            sync_fence_info: req.sync_fence_info,
        },
        infos,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    const fn iowr(ty: u8, nr: u8, size: u64) -> u64 {
        (3 << 30) | (size << 16) | ((ty as u64) << 8) | nr as u64
    }

    #[test]
    fn ioctl_numbers_and_sizes() {
        for (cmd, ty, nr, size) in [
            (AS_ALLOCATE_BLOCK, b'G', 10, AllocateBlock::SIZE),
            (AS_DEALLOCATE_BLOCK, b'G', 11, 8),
            (AS_PING, b'G', 12, Ping::SIZE),
            (AS_CLAIM_SHARED, b'G', 13, ClaimShared::SIZE),
            (AS_UNCLAIM_SHARED, b'G', 14, 8),
            (SYNC_QUEUE_WORK, b'@', 0, QueueWork::SIZE),
            (SYNC_QUEUE_WORK_20, b'@', 0, 20),
            (SYNC_IOC_MERGE, b'>', 3, MergeData::SIZE),
            (SYNC_IOC_FILE_INFO, b'>', 4, FileInfo::SIZE),
        ] {
            assert_eq!(cmd, iowr(ty, nr, size as u64));
            assert_eq!((cmd >> 16) & 0x3fff, size as u64);
        }
        assert_eq!(FenceInfo::SIZE, 80);
    }

    #[test]
    fn allocateblock_layout_and_roundtrip() {
        let value = AllocateBlock {
            size: 0x1020_3040_5060_7001,
            offset: 0x1020_3040_5060_7002,
            phys_addr: 0x1020_3040_5060_7003,
        };
        let b = value.encode();
        assert_eq!(&b[0..8], &value.size.to_le_bytes());
        assert_eq!(&b[8..16], &value.offset.to_le_bytes());
        assert_eq!(&b[16..24], &value.phys_addr.to_le_bytes());
        assert_eq!(AllocateBlock::decode(&b), value);
    }

    #[test]
    fn ping_layout_and_roundtrip() {
        let value = Ping {
            offset: 0x1020_3040_5060_7001,
            size: 0x1020_3040_5060_7002,
            metadata: 0x1020_3040_5060_7003,
            resource_id: 0x5060_7004,
            wait_fd: 0x5060_7005,
            wait_flags: 0x5060_7006,
            direction: 0x5060_7007,
        };
        let b = value.encode();
        assert_eq!(&b[0..8], &value.offset.to_le_bytes());
        assert_eq!(&b[8..16], &value.size.to_le_bytes());
        assert_eq!(&b[16..24], &value.metadata.to_le_bytes());
        assert_eq!(&b[24..28], &value.resource_id.to_le_bytes());
        assert_eq!(&b[28..32], &value.wait_fd.to_le_bytes());
        assert_eq!(&b[32..36], &value.wait_flags.to_le_bytes());
        assert_eq!(&b[36..40], &value.direction.to_le_bytes());
        assert_eq!(Ping::decode(&b), value);
    }

    #[test]
    fn claimshared_layout_and_roundtrip() {
        let value = ClaimShared {
            offset: 0x1020_3040_5060_7001,
            size: 0x1020_3040_5060_7002,
        };
        let b = value.encode();
        assert_eq!(&b[0..8], &value.offset.to_le_bytes());
        assert_eq!(&b[8..16], &value.size.to_le_bytes());
        assert_eq!(ClaimShared::decode(&b), value);
    }

    #[test]
    fn queuework_layout_and_roundtrip() {
        let value = QueueWork {
            glsync: 0x1020_3040_5060_7001,
            syncthread: 0x1020_3040_5060_7002,
            fence_fd_out: -0x1020_3003,
        };
        let b = value.encode();
        assert_eq!(&b[0..8], &value.glsync.to_le_bytes());
        assert_eq!(&b[8..16], &value.syncthread.to_le_bytes());
        assert_eq!(&b[16..20], &value.fence_fd_out.to_le_bytes());
        assert_eq!(QueueWork::decode(&b), value);
        assert_eq!(&b[20..24], &[0; 4]);
        let mut padded = b;
        padded[20..24].fill(0xff);
        assert_eq!(QueueWork::decode(&padded), value);
    }

    #[test]
    fn mergedata_layout_and_roundtrip() {
        let value = MergeData {
            name: [65; 32],
            fd2: -0x1020_3002,
            fence: -0x1020_3003,
            flags: 0x5060_7004,
            pad: 0x5060_7005,
        };
        let b = value.encode();
        assert_eq!(&b[0..32], &value.name);
        assert_eq!(&b[32..36], &value.fd2.to_le_bytes());
        assert_eq!(&b[36..40], &value.fence.to_le_bytes());
        assert_eq!(&b[40..44], &value.flags.to_le_bytes());
        assert_eq!(&b[44..48], &value.pad.to_le_bytes());
        assert_eq!(MergeData::decode(&b), value);
    }

    #[test]
    fn fileinfo_layout_and_roundtrip() {
        let value = FileInfo {
            name: [65; 32],
            status: -0x1020_3002,
            flags: 0x5060_7003,
            num_fences: 0x5060_7004,
            pad: 0x5060_7005,
            sync_fence_info: 0x1020_3040_5060_7006,
        };
        let b = value.encode();
        assert_eq!(&b[0..32], &value.name);
        assert_eq!(&b[32..36], &value.status.to_le_bytes());
        assert_eq!(&b[36..40], &value.flags.to_le_bytes());
        assert_eq!(&b[40..44], &value.num_fences.to_le_bytes());
        assert_eq!(&b[44..48], &value.pad.to_le_bytes());
        assert_eq!(&b[48..56], &value.sync_fence_info.to_le_bytes());
        assert_eq!(FileInfo::decode(&b), value);
    }

    #[test]
    fn fenceinfo_layout_and_roundtrip() {
        let value = FenceInfo {
            obj_name: [65; 32],
            driver_name: [66; 32],
            status: -0x1020_3003,
            flags: 0x5060_7004,
            timestamp_ns: 0x1020_3040_5060_7005,
        };
        let b = value.encode();
        assert_eq!(&b[0..32], &value.obj_name);
        assert_eq!(&b[32..64], &value.driver_name);
        assert_eq!(&b[64..68], &value.status.to_le_bytes());
        assert_eq!(&b[68..72], &value.flags.to_le_bytes());
        assert_eq!(&b[72..80], &value.timestamp_ns.to_le_bytes());
        assert_eq!(FenceInfo::decode(&b), value);
    }

    #[test]
    fn names_terminate_truncate_and_zero_fill() {
        let mut short = [0; 32];
        short[..3].copy_from_slice(b"abc");
        assert_eq!(name32(b"abc"), short);
        let mut full = [b'x'; 32];
        full[31] = 0;
        assert_eq!(name32(&[b'x'; 31]), full);
        assert_eq!(name32(&[b'x'; 80]), full);
        assert_eq!(name32(b"abc\0def"), short);
        assert_eq!(name32(b""), [0; 32]);
        assert_eq!(name32(b"\0abc"), [0; 32]);
    }

    #[test]
    fn block_allocator_rounding_first_fit_and_errors() {
        let mut alloc = BlockAlloc::new(5 * PAGE);
        assert_eq!(alloc.len(), 0);
        assert_eq!(alloc.alloc(1), Ok((0, PAGE)));
        assert_eq!(alloc.alloc(PAGE + 1), Ok((PAGE, 2 * PAGE)));
        assert_eq!(alloc.alloc(PAGE), Ok((3 * PAGE, PAGE)));
        assert_eq!(alloc.free(PAGE), Ok(2 * PAGE));
        assert_eq!(alloc.alloc(2), Ok((PAGE, PAGE)));
        assert_eq!(alloc.alloc(PAGE), Ok((2 * PAGE, PAGE)));
        assert_eq!(alloc.alloc(PAGE), Ok((4 * PAGE, PAGE)));
        assert_eq!(alloc.len(), 5);
        assert_eq!(alloc.alloc(1), Err(12));
        assert_eq!(alloc.free(PAGE + 1), Err(6));
        assert_eq!(alloc.free(5 * PAGE), Err(6));
        assert_eq!(alloc.alloc(0), Err(22));
        assert_eq!(alloc.alloc(u64::MAX), Err(22));
        assert_eq!(alloc.free(0), Ok(PAGE));
        assert_eq!(alloc.alloc(PAGE), Ok((0, PAGE)));
        assert_eq!(BlockAlloc::new(PAGE).alloc(PAGE + 1), Err(12));
        assert_eq!(
            BlockAlloc::new(u64::MAX - (PAGE - 1)).alloc(u64::MAX - (PAGE - 1)),
            Ok((0, u64::MAX - (PAGE - 1)))
        );
    }

    #[test]
    fn ranges_overlap_adjacency_coverage_and_drain() {
        let mut ranges = Ranges::default();
        assert_eq!(ranges.insert(20, 10), Ok(()));
        assert_eq!(ranges.insert(10, 10), Ok(()));
        for (offset, size) in [
            (10, 10),
            (9, 2),
            (15, 10),
            (29, 2),
            (5, 30),
            (0, 0),
            (u64::MAX, 1),
        ] {
            assert_eq!(ranges.insert(offset, size), Err(22));
        }
        assert_eq!(ranges.len(), 2);
        assert!(ranges.covers(10, 10));
        assert!(ranges.covers(21, 9));
        assert!(!ranges.covers(15, 10));
        assert!(!ranges.covers(10, 0));
        assert!(!ranges.covers(u64::MAX, 1));
        assert!(!ranges.covers(0, 1));
        assert!(!ranges.covers(30, 1));
        assert_eq!(ranges.remove(11), Err(6));
        assert_eq!(ranges.remove(20), Ok(10));
        assert_eq!(ranges.remove(20), Err(6));
        assert_eq!(ranges.insert(30, 5), Ok(()));
        assert_eq!(ranges.insert(20, 10), Ok(()));
        assert_eq!(ranges.drain(), vec![(10, 10), (20, 10), (30, 5)]);
        assert_eq!(ranges.len(), 0);
        assert!(ranges.drain().is_empty());
        assert!(!ranges.covers(10, 1));
    }

    #[test]
    fn ping_type_commands_and_physical_offset() {
        let mut subdevice = None;
        let mut p = Ping {
            offset: 7,
            size: 8,
            metadata: SUBDEVICE_HOST_MEMORY_ALLOCATOR,
            resource_id: 11,
            wait_fd: 12,
            wait_flags: 13,
            direction: 14,
        };
        let before = p;
        ping(&mut subdevice, &mut p, 100);
        assert_eq!(subdevice, Some(SUBDEVICE_HOST_MEMORY_ALLOCATOR));
        assert_eq!(
            p,
            Ping {
                offset: 107,
                ..before
            }
        );
        for (command, size, response) in [
            (HMA_ALLOCATE, 1, 0),
            (HMA_UNALLOCATE, 0, 0),
            (HMA_ALLOCATE, 0, PING_FAIL),
            (999, 1, PING_FAIL),
        ] {
            p.metadata = command;
            p.size = size;
            p.offset = u64::MAX;
            ping(&mut subdevice, &mut p, 2);
            assert_eq!(p.metadata, response);
            assert_eq!(p.offset, 1);
            assert_eq!(
                (p.resource_id, p.wait_fd, p.wait_flags, p.direction),
                (11, 12, 13, 14)
            );
        }
        subdevice = None;
        p.metadata = 0;
        ping(&mut subdevice, &mut p, 0);
        assert_eq!(subdevice, Some(0));
        assert_eq!(p.metadata, 0);
        for ty in [0, 1, 9] {
            subdevice = Some(ty);
            p.metadata = HMA_ALLOCATE;
            p.size = 1;
            ping(&mut subdevice, &mut p, 0);
            assert_eq!(p.metadata, PING_FAIL);
            assert_eq!(subdevice, Some(ty));
        }
    }

    #[test]
    fn timeline_points_signals_zero_inc_and_saturation() {
        let mut t = Timeline::new();
        assert_eq!(t.value(), 0);
        assert_eq!(t.last_point(), 0);
        assert_eq!([t.point(), t.point(), t.point()], [1, 2, 3]);
        assert_eq!(t.last_point(), 3);
        for point in 1..=3 {
            assert_eq!(t.status(point), 0);
            assert_eq!(t.timestamp(point), 0);
        }
        for value in 1..=3 {
            assert_eq!(t.inc(1, value * 10), value);
            for point in 1..=3 {
                assert_eq!(t.status(point), if point <= value { 1 } else { 0 });
            }
        }
        let stamps = t.stamps.clone();
        assert_eq!(t.inc(0, 999), 3);
        assert_eq!(t.stamps, stamps);
        t.value = u64::MAX - 1;
        assert_eq!(t.inc(2, 100), u64::MAX);
        assert_eq!(t.inc(u32::MAX, 101), u64::MAX);
        assert_eq!(t.timestamp(u64::MAX), 100);
        t.next = u64::MAX - 1;
        assert_eq!(t.point(), u64::MAX);
        assert_eq!(t.point(), u64::MAX);
        assert_eq!(t.last_point(), u64::MAX);
    }

    #[test]
    fn timeline_first_stamp_and_retention() {
        let mut t = Timeline::new();
        t.inc(2, 10);
        t.inc(3, 20);
        assert_eq!(t.timestamp(1), 10);
        assert_eq!(t.timestamp(2), 10);
        assert_eq!(t.timestamp(3), 20);
        assert_eq!(t.timestamp(5), 20);
        assert_eq!(t.timestamp(6), 0);
        for i in 0..STAMPS {
            t.inc(1, 100 + i as u64);
        }
        assert_eq!(t.stamps.len(), STAMPS);
        assert_eq!(t.timestamp(1), 100);
        assert_eq!(t.timestamp(5), 100);
        assert_eq!(t.timestamp(6), 100);
        assert_eq!(t.timestamp(t.value()), 100 + STAMPS as u64 - 1);
        assert_eq!(t.timestamp(t.value() + 1), 0);
    }

    #[test]
    fn timeline_destroy_preserves_signals_and_is_idempotent() {
        let mut t = Timeline::new();
        for _ in 0..3 {
            t.point();
        }
        t.inc(1, 10);
        t.destroy(-2, 50);
        assert_eq!(t.status(1), 1);
        assert_eq!(t.timestamp(1), 10);
        for point in [2, 3, 4, u64::MAX] {
            assert_eq!(t.status(point), -2);
            assert_eq!(t.timestamp(point), 50);
        }
        let stamps = t.stamps.clone();
        assert_eq!(t.inc(9, 99), 1);
        assert_eq!(t.inc(0, 100), 1);
        assert_eq!(t.stamps, stamps);
        assert_eq!(t.last_point(), 3);
        t.destroy(-22, 200);
        assert_eq!(t.status(2), -2);
        assert_eq!(t.timestamp(2), 50);
    }

    #[test]
    fn merge_sorted_deduplicated_and_empty() {
        let a = [
            FenceRef {
                context: 1,
                seqno: 9,
            },
            FenceRef {
                context: 3,
                seqno: 2,
            },
            FenceRef {
                context: 6,
                seqno: 1,
            },
        ];
        let b = [
            FenceRef {
                context: 2,
                seqno: 3,
            },
            FenceRef {
                context: 3,
                seqno: 5,
            },
            FenceRef {
                context: 6,
                seqno: 1,
            },
            FenceRef {
                context: 9,
                seqno: 4,
            },
        ];
        let expected = vec![a[0], b[0], b[1], a[2], b[3]];
        assert_eq!(merge(&a, &b), expected);
        assert_eq!(merge(&b, &a), expected);
        assert_eq!(merge(&a, &a), a);
        assert_eq!(merge(&[], &a), a);
        assert_eq!(merge(&a, &[]), a);
        assert!(merge(&[], &[]).is_empty());
    }

    #[test]
    fn status_set_all_branches_and_fence_names() {
        assert_eq!(set_status(&[]), 1);
        assert_eq!(set_status(&[1, 1]), 1);
        assert_eq!(set_status(&[1, 0]), 0);
        assert_eq!(set_status(&[-2, 0, -3]), 0);
        assert_eq!(set_status(&[0, -2]), 0);
        assert_eq!(set_status(&[1, -3, -2]), -3);
        assert_eq!(
            fence_name(FenceRef {
                context: 12,
                seqno: 34
            }),
            name32(b"goldfish_sync-timeline12-34")
        );
        assert_eq!(
            fence_name(FenceRef {
                context: u64::MAX,
                seqno: u64::MAX
            }),
            name32(b"goldfish_sync-timeline18446744073709551615-18446744073709551615")
        );
    }

    fn request(num_fences: u32) -> FileInfo {
        FileInfo {
            name: name32(b"request"),
            status: 99,
            flags: 0,
            num_fences,
            pad: 0,
            sync_fence_info: 0x1234_5678_90ab_cdef,
        }
    }

    #[test]
    fn merge_and_file_info_validate_flags_and_padding() {
        let mut merge = MergeData {
            name: name32(b"merge"),
            fd2: 5,
            fence: -1,
            flags: 0,
            pad: 0,
        };
        assert_eq!(merge.check(), Ok(()));
        merge.flags = 1;
        assert_eq!(merge.check(), Err(22));
        merge.flags = 0;
        merge.pad = 1;
        assert_eq!(merge.check(), Err(22));
        for (flags, pad) in [(1, 0), (0, 1), (1, 1)] {
            let req = FileInfo {
                flags,
                pad,
                ..request(0)
            };
            assert_eq!(file_info(&req, [0; 32], &[]), Err(22));
        }
    }

    #[test]
    fn file_info_header_only_and_capacity() {
        let fences = [
            (
                FenceRef {
                    context: 1,
                    seqno: 1,
                },
                -2,
                42,
            ),
            (
                FenceRef {
                    context: 2,
                    seqno: 1,
                },
                0,
                99,
            ),
        ];
        let name = name32(b"merged");
        let req = request(0);
        let (header, infos) = file_info(&req, name, &fences).unwrap();
        assert_eq!(
            header,
            FileInfo {
                name,
                status: 0,
                num_fences: 2,
                ..req
            }
        );
        assert!(infos.is_empty());
        assert_eq!(file_info(&request(1), name, &fences), Err(22));
        let (header, infos) = file_info(&request(0), name, &[]).unwrap();
        assert_eq!(header.status, 1);
        assert_eq!(header.num_fences, 0);
        assert!(infos.is_empty());
        let (header, infos) = file_info(&request(5), name, &[]).unwrap();
        assert_eq!(header.status, 1);
        assert_eq!(header.num_fences, 0);
        assert!(infos.is_empty());
    }

    #[test]
    fn file_info_full_fold_names_timestamps_and_pointer() {
        let refs = [
            FenceRef {
                context: 12,
                seqno: 1,
            },
            FenceRef {
                context: 34,
                seqno: 2,
            },
            FenceRef {
                context: 56,
                seqno: 3,
            },
        ];
        for (statuses, expected) in [
            ([1, 1, 1], 1),
            ([1, -2, 0], -2),
            ([1, 0, -2], 0),
            ([-3, -2, 1], -3),
        ] {
            let fences: Vec<_> = refs
                .iter()
                .zip(statuses)
                .enumerate()
                .map(|(i, (&f, status))| (f, status, 100 + i as u64))
                .collect();
            let req = request(4);
            let name = name32(b"merged-file");
            let (header, infos) = file_info(&req, name, &fences).unwrap();
            assert_eq!(
                header,
                FileInfo {
                    name,
                    status: expected,
                    num_fences: 3,
                    ..req
                }
            );
            assert_eq!(infos.len(), 3);
            for (i, info) in infos.iter().enumerate() {
                assert_eq!(
                    info.obj_name,
                    name32(format!("timeline{}", refs[i].context).as_bytes())
                );
                assert_eq!(info.driver_name, name32(b"goldfish_sync"));
                assert_eq!(info.status, statuses[i]);
                assert_eq!(info.flags, 0);
                assert_eq!(
                    info.timestamp_ns,
                    if statuses[i] == 0 { 0 } else { 100 + i as u64 }
                );
            }
        }
    }
}
