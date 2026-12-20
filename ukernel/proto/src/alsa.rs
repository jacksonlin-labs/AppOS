//! M8-01 (docs/12 §11.3, §6.2): the ALSA ABI of `/dev/snd/controlC0` and `/dev/snd/pcmC0D0p`
//! as the guest's audio HAL drives it through libtinyalsav2, the PCM state machine behind
//! `pcmC0D0p`, and the header of the `appos.pcm` stream the shell App plays.
//!
//! Pure: byte layouts and state, no I/O. Every buffer handed to a function here holds bytes
//! a guest wrote (an ioctl argument) and is untrusted: nothing may panic on any content.
//!
//! Layouts are the LP64 Linux UAPI (`sound/asound.h`, SNDRV_PCM_VERSION 2.0.18), identical on
//! aarch64 and x86_64 (checked by compiling offsetof probes for both with the NDK). Little
//! endian throughout.
//!
//! What libtinyalsav2 (android14-release, `pcm.c` / `mixer.c`) sends, and so what this module
//! must answer, in order:
//! - mixer_open: CTL CARD_INFO, CTL ELEM_LIST with space 0 (the count; zero controls here, so
//!   tinyalsa stops there).
//! - pcm_open (PCM_OUT | PCM_MONOTONIC, no PCM_MMAP): PCM INFO, HW_PARAMS (RW_INTERLEAVED,
//!   S16_LE, channels / rate / periods exact, period_size a minimum), SW_PARAMS (reads back
//!   `boundary`), mmap of the status / control pages (refused by the service, so tinyalsa
//!   falls back to SYNC_PTR), TTSTAMP(MONOTONIC).
//! - pcm_prepare: PREPARE, then SYNC_PTR with flags APPL | AVAIL_MIN (reads appl_ptr).
//! - pcm_write: WRITEI_FRAMES, blocking (tinyalsa clears O_NONBLOCK), all frames or -EIO.
//! - pcm_close: nothing but close(2).

/// A positive errno, as the service turns it into the guest's result.
pub type Errno = i32;

pub const EINVAL: Errno = 22;
pub const EBADFD: Errno = 77;
pub const EBUSY: Errno = 16;
pub const EPIPE: Errno = 32;

// -- ioctl numbers (`unsigned int cmd`, the register's low 32 bits) --------------------------

pub const PCM_IOCTL_PVERSION: u32 = 0x8004_4100;
pub const PCM_IOCTL_INFO: u32 = 0x8120_4101;
pub const PCM_IOCTL_TSTAMP: u32 = 0x4004_4102;
pub const PCM_IOCTL_TTSTAMP: u32 = 0x4004_4103;
pub const PCM_IOCTL_USER_PVERSION: u32 = 0x4004_4104;
pub const PCM_IOCTL_HW_REFINE: u32 = 0xC260_4110;
pub const PCM_IOCTL_HW_PARAMS: u32 = 0xC260_4111;
pub const PCM_IOCTL_HW_FREE: u32 = 0x0000_4112;
pub const PCM_IOCTL_SW_PARAMS: u32 = 0xC088_4113;
pub const PCM_IOCTL_STATUS: u32 = 0x8098_4120;
pub const PCM_IOCTL_DELAY: u32 = 0x8008_4121;
pub const PCM_IOCTL_HWSYNC: u32 = 0x0000_4122;
pub const PCM_IOCTL_SYNC_PTR: u32 = 0xC088_4123;
pub const PCM_IOCTL_STATUS_EXT: u32 = 0xC098_4124;
pub const PCM_IOCTL_PREPARE: u32 = 0x0000_4140;
pub const PCM_IOCTL_RESET: u32 = 0x0000_4141;
pub const PCM_IOCTL_START: u32 = 0x0000_4142;
pub const PCM_IOCTL_DROP: u32 = 0x0000_4143;
pub const PCM_IOCTL_DRAIN: u32 = 0x0000_4144;
pub const PCM_IOCTL_PAUSE: u32 = 0x4004_4145;
pub const PCM_IOCTL_WRITEI_FRAMES: u32 = 0x4018_4150;
pub const PCM_IOCTL_READI_FRAMES: u32 = 0x8018_4151;
pub const PCM_IOCTL_LINK: u32 = 0x4004_4160;
pub const PCM_IOCTL_UNLINK: u32 = 0x0000_4161;

pub const CTL_IOCTL_PVERSION: u32 = 0x8004_5500;
pub const CTL_IOCTL_CARD_INFO: u32 = 0x8178_5501;
pub const CTL_IOCTL_ELEM_LIST: u32 = 0xC050_5510;
pub const CTL_IOCTL_ELEM_INFO: u32 = 0xC110_5511;
pub const CTL_IOCTL_SUBSCRIBE_EVENTS: u32 = 0xC004_5516;

/// SNDRV_PCM_VERSION and SNDRV_CTL_VERSION, the PVERSION answers.
pub const PCM_VERSION: u32 = 0x0002_0012;
pub const CTL_VERSION: u32 = 0x0002_0009;

/// The name a trace line gives `cmd`: "HW_PARAMS", "CTL_CARD_INFO", ...; "?" for another.
pub fn ioctl_name(cmd: u32) -> &'static str {
    match cmd {
        PCM_IOCTL_PVERSION => "PVERSION",
        PCM_IOCTL_INFO => "INFO",
        PCM_IOCTL_TSTAMP => "TSTAMP",
        PCM_IOCTL_TTSTAMP => "TTSTAMP",
        PCM_IOCTL_USER_PVERSION => "USER_PVERSION",
        PCM_IOCTL_HW_REFINE => "HW_REFINE",
        PCM_IOCTL_HW_PARAMS => "HW_PARAMS",
        PCM_IOCTL_HW_FREE => "HW_FREE",
        PCM_IOCTL_SW_PARAMS => "SW_PARAMS",
        PCM_IOCTL_STATUS => "STATUS",
        PCM_IOCTL_DELAY => "DELAY",
        PCM_IOCTL_HWSYNC => "HWSYNC",
        PCM_IOCTL_SYNC_PTR => "SYNC_PTR",
        PCM_IOCTL_STATUS_EXT => "STATUS_EXT",
        PCM_IOCTL_PREPARE => "PREPARE",
        PCM_IOCTL_RESET => "RESET",
        PCM_IOCTL_START => "START",
        PCM_IOCTL_DROP => "DROP",
        PCM_IOCTL_DRAIN => "DRAIN",
        PCM_IOCTL_PAUSE => "PAUSE",
        PCM_IOCTL_WRITEI_FRAMES => "WRITEI_FRAMES",
        PCM_IOCTL_READI_FRAMES => "READI_FRAMES",
        PCM_IOCTL_LINK => "LINK",
        PCM_IOCTL_UNLINK => "UNLINK",
        CTL_IOCTL_PVERSION => "CTL_PVERSION",
        CTL_IOCTL_CARD_INFO => "CTL_CARD_INFO",
        CTL_IOCTL_ELEM_LIST => "CTL_ELEM_LIST",
        CTL_IOCTL_ELEM_INFO => "CTL_ELEM_INFO",
        CTL_IOCTL_SUBSCRIBE_EVENTS => "CTL_SUBSCRIBE_EVENTS",
        _ => "?",
    }
}

// -- struct sizes ---------------------------------------------------------------------------

pub const HW_PARAMS_SIZE: usize = 608;
pub const SW_PARAMS_SIZE: usize = 136;
pub const SYNC_PTR_SIZE: usize = 136;
pub const XFERI_SIZE: usize = 24;
pub const PCM_INFO_SIZE: usize = 288;
pub const CARD_INFO_SIZE: usize = 376;
pub const ELEM_LIST_SIZE: usize = 80;

// -- PCM states (snd_pcm_state_t) -----------------------------------------------------------

pub const STATE_OPEN: u32 = 0;
pub const STATE_SETUP: u32 = 1;
pub const STATE_PREPARED: u32 = 2;
pub const STATE_RUNNING: u32 = 3;
pub const STATE_XRUN: u32 = 4;
pub const STATE_DRAINING: u32 = 5;
pub const STATE_PAUSED: u32 = 6;

/// SNDRV_PCM_SYNC_PTR_* flags.
pub const SYNC_PTR_HWSYNC: u32 = 1;
pub const SYNC_PTR_APPL: u32 = 2;
pub const SYNC_PTR_AVAIL_MIN: u32 = 4;

/// SNDRV_PCM_TSTAMP_TYPE_* (TTSTAMP's argument): GETTIMEOFDAY, MONOTONIC, MONOTONIC_RAW.
pub const TSTAMP_TYPE_LAST: i32 = 2;

// -- what this device takes -----------------------------------------------------------------

/// Channels, inclusive (docs/12 §11.3: the primary output is mono or stereo).
pub const CHANNELS_MIN: u32 = 1;
pub const CHANNELS_MAX: u32 = 2;
/// Frames per second, inclusive (the policy's 8000–48000 Hz).
pub const RATE_MIN: u32 = 8000;
pub const RATE_MAX: u32 = 48000;
/// Frames per period, inclusive.
pub const PERIOD_MIN: u32 = 16;
pub const PERIOD_MAX: u32 = 16384;
/// Periods per buffer, inclusive.
pub const PERIODS_MIN: u32 = 2;
pub const PERIODS_MAX: u32 = 64;
/// The ring the service keeps per open PCM is the buffer: its bytes are bounded.
pub const BUFFER_BYTES_MAX: u64 = 1 << 20;
/// The only format: SNDRV_PCM_FORMAT_S16_LE, 2 bytes a sample.
pub const FORMAT_S16_LE: u32 = 2;
/// The only access: SNDRV_PCM_ACCESS_RW_INTERLEAVED (no mmap of the data area).
pub const ACCESS_RW_INTERLEAVED: u32 = 3;

/// The configuration HW_PARAMS settled on. Format S16_LE, access RW_INTERLEAVED, always.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Config {
    pub rate: u32,
    pub channels: u32,
    pub period_frames: u32,
    pub periods: u32,
}

impl Config {
    /// Bytes of one frame: 2 × channels.
    pub fn frame_bytes(&self) -> u32 {
        self.channels.saturating_mul(2)
    }
    /// period_frames × periods.
    pub fn buffer_frames(&self) -> u64 {
        u64::from(self.period_frames) * u64::from(self.periods)
    }
    /// One period's duration in ns, rounded up; at least 1.
    pub fn period_ns(&self) -> u64 {
        (u64::from(self.period_frames) * 1_000_000_000)
            .div_ceil(u64::from(self.rate).max(1))
            .max(1)
    }
    /// Frames that `ns` nanoseconds are at `rate`, rounded down (no overflow for any u64 ns).
    pub fn frames_in(&self, ns: u64) -> u64 {
        ((u128::from(ns) * u128::from(self.rate)) / 1_000_000_000).min(u128::from(u64::MAX)) as u64
    }
}

// -- HW_PARAMS / HW_REFINE -------------------------------------------------------------------

/// HW_PARAMS (and HW_REFINE): refine the guest's `struct snd_pcm_hw_params` in place to the one
/// configuration this device will run, or EINVAL when its constraints leave none.
///
/// Layout: `flags` u32 @0; `masks[3]` (8 × u32 each) @4 for ACCESS, FORMAT, SUBFORMAT; `mres[5]`
/// @100; `intervals[12]` @260, each `{min u32, max u32, bits u32}` with bits openmin 1, openmax 2,
/// integer 4, empty 8, for SAMPLE_BITS, FRAME_BITS, CHANNELS, RATE, PERIOD_TIME (µs), PERIOD_SIZE,
/// PERIOD_BYTES, PERIODS, BUFFER_TIME (µs), BUFFER_SIZE, BUFFER_BYTES, TICK_TIME (params 8..=19);
/// `ires[9]` @404; `rmask` @512; `cmask` @516; `info` @520; `msbits` @524; `rate_num` @528;
/// `rate_den` @532; `fifo_size` u64 @536; reserved to 608.
///
/// The choice: ACCESS must allow RW_INTERLEAVED, FORMAT S16_LE, SUBFORMAT STD (bit 0); an
/// interval is [min, max] narrowed by openmin / openmax, empty if its empty bit is set or it
/// ends up min > max. CHANNELS, RATE, PERIOD_SIZE and PERIODS are each intersected with the
/// limits above and take the smallest value left. SAMPLE_BITS must allow 16 and FRAME_BITS
/// 16 × channels; PERIOD_BYTES, BUFFER_SIZE, BUFFER_BYTES must allow the values the choice
/// implies and the buffer must fit BUFFER_BYTES_MAX; PERIOD_TIME and BUFFER_TIME must overlap
/// [floor, ceil] of the implied µs; TICK_TIME is not checked. Any miss → EINVAL, `p` untouched.
///
/// Written back on success: each mask holds exactly its chosen bit; every interval is the chosen
/// value [v, v] with only `integer` set, except PERIOD_TIME and BUFFER_TIME which are
/// [floor, ceil] of the µs (integer set only when exact) and TICK_TIME [0, 0]; rmask 0; cmask
/// 0x000F_FF07 (every parameter); info SNDRV_PCM_INFO_INTERLEAVED | BLOCK_TRANSFER
/// (0x0000_0100 | 0x0001_0000); msbits 16; rate_num the rate, rate_den 1; fifo_size 0. `flags`,
/// `mres`, `ires` and the reserved bytes are left as they were.
pub fn hw_refine(p: &mut [u8; HW_PARAMS_SIZE]) -> Result<Config, Errno> {
    // Work on a copy: even a late constraint failure must preserve all guest bytes.
    let mut refined = *p;
    for (mask, bit) in [(0, ACCESS_RW_INTERLEAVED), (1, FORMAT_S16_LE), (2, 0)] {
        if read_u32(p, 4 + mask * 32) & (1 << bit) == 0 {
            return Err(EINVAL);
        }
    }
    let choose = |index, low, high| -> Result<u32, Errno> {
        let (min, max) = interval(p, index)?;
        let min = min.max(low);
        if min > max.min(high) {
            return Err(EINVAL);
        }
        Ok(min)
    };
    let cfg = Config {
        channels: choose(2, CHANNELS_MIN, CHANNELS_MAX)?,
        rate: choose(3, RATE_MIN, RATE_MAX)?,
        period_frames: choose(5, PERIOD_MIN, PERIOD_MAX)?,
        periods: choose(7, PERIODS_MIN, PERIODS_MAX)?,
    };
    let period_bytes = u64::from(cfg.period_frames) * u64::from(cfg.frame_bytes());
    let buffer_frames = cfg.buffer_frames();
    let buffer_bytes = buffer_frames * u64::from(cfg.frame_bytes());
    if buffer_bytes > BUFFER_BYTES_MAX {
        return Err(EINVAL);
    }
    let period_us = u64::from(cfg.period_frames) * 1_000_000;
    let buffer_us = buffer_frames * 1_000_000;
    let rate = u64::from(cfg.rate);
    let values = [
        (16, 16),
        (16 * cfg.channels, 16 * cfg.channels),
        (cfg.channels, cfg.channels),
        (cfg.rate, cfg.rate),
        ((period_us / rate) as u32, period_us.div_ceil(rate) as u32),
        (cfg.period_frames, cfg.period_frames),
        (period_bytes as u32, period_bytes as u32),
        (cfg.periods, cfg.periods),
        ((buffer_us / rate) as u32, buffer_us.div_ceil(rate) as u32),
        (buffer_frames as u32, buffer_frames as u32),
        (buffer_bytes as u32, buffer_bytes as u32),
        (0, 0),
    ];
    for (i, &(min, max)) in values.iter().enumerate() {
        if i != 11 {
            let (requested_min, requested_max) = interval(p, i)?;
            if requested_min > max || requested_max < min {
                return Err(EINVAL);
            }
        }
        let offset = 260 + i * 12;
        write_u32(&mut refined, offset, min);
        write_u32(&mut refined, offset + 4, max);
        write_u32(&mut refined, offset + 8, if min == max { 4 } else { 0 });
    }
    for (mask, bit) in [(0, ACCESS_RW_INTERLEAVED), (1, FORMAT_S16_LE), (2, 0)] {
        let offset = 4 + mask * 32;
        refined[offset..offset + 32].fill(0);
        write_u32(&mut refined, offset, 1 << bit);
    }
    for (offset, value) in [
        (512, 0),
        (516, 0x000F_FF07),
        (520, 0x0001_0100),
        (524, 16),
        (528, cfg.rate),
        (532, 1),
    ] {
        write_u32(&mut refined, offset, value);
    }
    write_u64(&mut refined, 536, 0);
    *p = refined;
    Ok(cfg)
}

// These offsets come from the fixed layouts above, never from a guest field.
fn read_u32(p: &[u8], offset: usize) -> u32 {
    let mut bytes = [0; 4];
    bytes.copy_from_slice(&p[offset..offset + 4]);
    u32::from_le_bytes(bytes)
}

fn read_u64(p: &[u8], offset: usize) -> u64 {
    let mut bytes = [0; 8];
    bytes.copy_from_slice(&p[offset..offset + 8]);
    u64::from_le_bytes(bytes)
}

fn write_u32(p: &mut [u8], offset: usize, value: u32) {
    p[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

fn write_u64(p: &mut [u8], offset: usize, value: u64) {
    p[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}

fn interval(p: &[u8; HW_PARAMS_SIZE], index: usize) -> Result<(u32, u32), Errno> {
    let offset = 260 + index * 12;
    let mut min = read_u32(p, offset);
    let mut max = read_u32(p, offset + 4);
    let bits = read_u32(p, offset + 8);
    if bits & 8 != 0 {
        return Err(EINVAL);
    }
    if bits & 1 != 0 {
        min = min.checked_add(1).ok_or(EINVAL)?;
    }
    if bits & 2 != 0 {
        max = max.checked_sub(1).ok_or(EINVAL)?;
    }
    if min > max {
        return Err(EINVAL);
    }
    Ok((min, max))
}

// -- SW_PARAMS -------------------------------------------------------------------------------

/// What SW_PARAMS set, as far as this device uses it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SwParams {
    pub avail_min: u64,
    pub start_threshold: u64,
    pub stop_threshold: u64,
}

/// The kernel's boundary for a buffer: buffer_frames doubled while `boundary * 2 <= i64::MAX -
/// buffer_frames` (snd_pcm_hw_params). Pointers wrap at it. `buffer_frames` ≥ 1.
pub fn boundary(buffer_frames: u64) -> u64 {
    // Zero is outside the contract, but must not make the doubling loop spin forever.
    if buffer_frames == 0 {
        return 0;
    }
    let limit = (i64::MAX as u64).saturating_sub(buffer_frames);
    let mut value = buffer_frames;
    while let Some(next) = value.checked_mul(2) {
        if next > limit {
            break;
        }
        value = next;
    }
    value
}

/// SW_PARAMS on `struct snd_pcm_sw_params`: `tstamp_mode` i32 @0, `period_step` u32 @4,
/// `sleep_min` u32 @8, `avail_min` u64 @16, `xfer_align` @24, `start_threshold` @32,
/// `stop_threshold` @40, `silence_threshold` @48, `silence_size` @56, `boundary` @64, `proto`
/// u32 @72, `tstamp_type` u32 @76, reserved to 136.
///
/// EINVAL when tstamp_mode is not 0 or 1, tstamp_type > TSTAMP_TYPE_LAST, avail_min is 0,
/// silence_threshold > the buffer, or silence_size > the boundary. On success `boundary` @64 is
/// written with `boundary(cfg.buffer_frames())` and nothing else changes.
pub fn sw_params(p: &mut [u8; SW_PARAMS_SIZE], cfg: &Config) -> Result<SwParams, Errno> {
    let buffer = cfg.buffer_frames();
    let limit = boundary(buffer);
    let mode = read_u32(p, 0);
    let avail_min = read_u64(p, 16);
    if mode > 1
        || read_u32(p, 76) > TSTAMP_TYPE_LAST as u32
        || avail_min == 0
        || read_u64(p, 48) > buffer
        || read_u64(p, 56) > limit
    {
        return Err(EINVAL);
    }
    let sw = SwParams {
        avail_min,
        start_threshold: read_u64(p, 32),
        stop_threshold: read_u64(p, 40),
    };
    write_u64(p, 64, limit);
    Ok(sw)
}

// -- SYNC_PTR --------------------------------------------------------------------------------

/// The guest's half of `struct snd_pcm_sync_ptr`: `flags` u32 @0; the control part's
/// `appl_ptr` u64 @72 and `avail_min` u64 @80.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SyncPtrIn {
    pub flags: u32,
    pub appl_ptr: u64,
    pub avail_min: u64,
}

/// The device's half: written into the status part @8 (`state` i32 @8, `hw_ptr` u64 @16,
/// `tstamp` timespec @24 {sec i64, nsec i64}, `suspended_state` i32 @40 = 0, `audio_tstamp`
/// timespec @48 = the same as tstamp) and the control part @72 (`appl_ptr` @72, `avail_min` @80).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SyncPtrOut {
    pub state: u32,
    pub hw_ptr: u64,
    pub tstamp_ns: u64,
    pub appl_ptr: u64,
    pub avail_min: u64,
}

pub fn sync_ptr_decode(p: &[u8; SYNC_PTR_SIZE]) -> SyncPtrIn {
    SyncPtrIn {
        flags: read_u32(p, 0),
        appl_ptr: read_u64(p, 72),
        avail_min: read_u64(p, 80),
    }
}

/// Writes `out` as above; `flags` and every other byte stay as they were.
pub fn sync_ptr_encode(p: &mut [u8; SYNC_PTR_SIZE], out: &SyncPtrOut) {
    write_u32(p, 8, out.state);
    write_u64(p, 16, out.hw_ptr);
    let sec = out.tstamp_ns / 1_000_000_000;
    let nsec = out.tstamp_ns % 1_000_000_000;
    write_u64(p, 24, sec);
    write_u64(p, 32, nsec);
    write_u32(p, 40, 0);
    write_u64(p, 48, sec);
    write_u64(p, 56, nsec);
    write_u64(p, 72, out.appl_ptr);
    write_u64(p, 80, out.avail_min);
}

// -- WRITEI_FRAMES ---------------------------------------------------------------------------

/// `struct snd_xferi`: `result` i64 @0, `buf` pointer @8, `frames` u64 @16.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Xferi {
    pub buf: u64,
    pub frames: u64,
}

pub fn xferi_decode(p: &[u8; XFERI_SIZE]) -> Xferi {
    Xferi {
        buf: read_u64(p, 8),
        frames: read_u64(p, 16),
    }
}

/// `result` @0 as i64 little endian; the rest stays.
pub fn xferi_set_result(p: &mut [u8; XFERI_SIZE], result: i64) {
    p[..8].copy_from_slice(&result.to_le_bytes());
}

// -- PCM INFO, CTL CARD_INFO, CTL ELEM_LIST ---------------------------------------------------

/// `struct snd_pcm_info` of card 0 device 0's playback stream: `device` 0 @0, `subdevice` 0 @4,
/// `stream` 0 (PLAYBACK) @8, `card` 0 @12, `id` @16 "virtio-snd" NUL-padded to 64, `name` @80
/// "virtio-snd" NUL-padded to 80, `subname` @160 "subdevice #0" padded to 32, `dev_class` 0
/// @192, `dev_subclass` 0 @196, `subdevices_count` 1 @200, `subdevices_avail` 0 @204, the rest 0.
pub fn pcm_info() -> [u8; PCM_INFO_SIZE] {
    let mut p = [0; PCM_INFO_SIZE];
    p[16..26].copy_from_slice(b"virtio-snd");
    p[80..90].copy_from_slice(b"virtio-snd");
    p[160..172].copy_from_slice(b"subdevice #0");
    write_u32(&mut p, 200, 1);
    p
}

/// `struct snd_ctl_card_info` of card 0: `card` 0 @0, `id` @8 "virtiosnd" (16), `driver` @24
/// "virtio_snd" (16), `name` @40 "VirtIO SoundCard" (32), `longname` @72 "VirtIO SoundCard at
/// AppOS" (80), `mixername` @168 "" (80), `components` @248 "" (128); every string NUL-padded
/// and NUL-terminated within its field; the rest 0.
pub fn card_info() -> [u8; CARD_INFO_SIZE] {
    let mut p = [0; CARD_INFO_SIZE];
    p[8..17].copy_from_slice(b"virtiosnd");
    p[24..34].copy_from_slice(b"virtio_snd");
    p[40..56].copy_from_slice(b"VirtIO SoundCard");
    p[72..97].copy_from_slice(b"VirtIO SoundCard at AppOS");
    p
}

/// CTL ELEM_LIST on `struct snd_ctl_elem_list` (`offset` u32 @0, `space` u32 @4, `used` u32 @8,
/// `count` u32 @12, `pids` pointer @16, reserved to 80): this card has no controls, so `used`
/// and `count` become 0 whatever `offset` / `space` ask, `pids` is never written through, and
/// nothing else changes.
pub fn elem_list(p: &mut [u8; ELEM_LIST_SIZE]) {
    write_u32(p, 8, 0);
    write_u32(p, 12, 0);
}

// -- the PCM state machine -------------------------------------------------------------------

/// One open `pcmC0D0p`: state, configuration and the two frame pointers, which run modulo the
/// boundary as the kernel's do. `queued` = appl_ptr − hw_ptr (mod boundary) frames sit in the
/// ring; the device consumes them (`consumed`), the guest adds them (`wrote`).
///
/// Deliberate difference from the kernel: no XRUN. When the ring runs empty the stream stays
/// RUNNING with hw_ptr = appl_ptr, so a writer never sees EPIPE (the HAL paces itself by its own
/// clock, and an underrun here is only silence). stop_threshold is kept and not used.
#[derive(Clone, Debug)]
pub struct Pcm {
    state: u32,
    config: Option<Config>,
    sw: Option<SwParams>,
    boundary: u64,
    hw_ptr: u64,
    appl_ptr: u64,
    avail_min: u64,
}

impl Default for Pcm {
    fn default() -> Pcm {
        Pcm::new()
    }
}

impl Pcm {
    /// OPEN, no configuration, pointers 0.
    pub fn new() -> Pcm {
        Pcm {
            state: STATE_OPEN,
            config: None,
            sw: None,
            boundary: 0,
            hw_ptr: 0,
            appl_ptr: 0,
            avail_min: 0,
        }
    }
    pub fn state(&self) -> u32 {
        self.state
    }
    pub fn config(&self) -> Option<Config> {
        self.config
    }
    pub fn hw_ptr(&self) -> u64 {
        self.hw_ptr
    }
    pub fn appl_ptr(&self) -> u64 {
        self.appl_ptr
    }
    pub fn avail_min(&self) -> u64 {
        self.avail_min
    }
    pub fn boundary(&self) -> u64 {
        self.boundary
    }

    /// HW_PARAMS settled `cfg`: allowed in OPEN, SETUP, PREPARED (else EBADFD). → SETUP; the
    /// boundary is `boundary(cfg.buffer_frames())`; pointers 0; avail_min = period_frames;
    /// sw params reset to start_threshold = buffer / 2, stop_threshold = buffer.
    pub fn hw_params(&mut self, cfg: Config) -> Result<(), Errno> {
        if !matches!(self.state, STATE_OPEN | STATE_SETUP | STATE_PREPARED) {
            return Err(EBADFD);
        }
        let buffer = cfg.buffer_frames();
        self.state = STATE_SETUP;
        self.config = Some(cfg);
        self.boundary = boundary(buffer);
        self.hw_ptr = 0;
        self.appl_ptr = 0;
        self.avail_min = u64::from(cfg.period_frames);
        self.sw = Some(SwParams {
            avail_min: self.avail_min,
            start_threshold: buffer / 2,
            stop_threshold: buffer,
        });
        Ok(())
    }
    /// HW_FREE: allowed in OPEN, SETUP, PREPARED (else EBADFD). → OPEN, configuration dropped.
    pub fn hw_free(&mut self) -> Result<(), Errno> {
        if !matches!(self.state, STATE_OPEN | STATE_SETUP | STATE_PREPARED) {
            return Err(EBADFD);
        }
        *self = Self::new();
        Ok(())
    }
    /// SW_PARAMS (already checked by `sw_params`): EBADFD in OPEN. Keeps it; avail_min becomes
    /// sw.avail_min capped to the buffer.
    pub fn set_sw(&mut self, sw: SwParams) -> Result<(), Errno> {
        let cfg = self.config.ok_or(EBADFD)?;
        self.sw = Some(sw);
        self.avail_min = sw.avail_min.min(cfg.buffer_frames());
        Ok(())
    }
    pub fn sw(&self) -> Option<SwParams> {
        self.sw
    }
    /// PREPARE: EBADFD in OPEN, EBUSY in RUNNING / DRAINING / PAUSED. Otherwise → PREPARED with
    /// hw_ptr = hw_ptr mod buffer_frames and appl_ptr = hw_ptr (the ring is empty).
    pub fn prepare(&mut self) -> Result<(), Errno> {
        let cfg = self.config.ok_or(EBADFD)?;
        if matches!(self.state, STATE_RUNNING | STATE_DRAINING | STATE_PAUSED) {
            return Err(EBUSY);
        }
        self.hw_ptr = self.hw_ptr.checked_rem(cfg.buffer_frames()).unwrap_or(0);
        self.appl_ptr = self.hw_ptr;
        self.state = STATE_PREPARED;
        Ok(())
    }
    /// START: PREPARED → RUNNING; EBADFD in any other state.
    pub fn start(&mut self) -> Result<(), Errno> {
        if self.state != STATE_PREPARED {
            return Err(EBADFD);
        }
        self.state = STATE_RUNNING;
        Ok(())
    }
    /// DROP: EBADFD in OPEN; SETUP stays SETUP; any other state → SETUP with appl_ptr = hw_ptr.
    pub fn drop_frames(&mut self) -> Result<(), Errno> {
        if self.state == STATE_OPEN {
            return Err(EBADFD);
        }
        if self.state != STATE_SETUP {
            self.appl_ptr = self.hw_ptr;
            self.state = STATE_SETUP;
        }
        Ok(())
    }
    /// DRAIN, asked again until it says done: EBADFD in OPEN or SETUP. PREPARED → SETUP, done.
    /// RUNNING (or DRAINING) with nothing queued → SETUP, done; with frames queued → DRAINING,
    /// not done (Ok(false)); the caller waits for `consumed` and asks again.
    pub fn drain(&mut self) -> Result<bool, Errno> {
        match self.state {
            STATE_PREPARED => {
                self.state = STATE_SETUP;
                Ok(true)
            }
            STATE_RUNNING | STATE_DRAINING => {
                if self.queued() == 0 {
                    self.state = STATE_SETUP;
                    Ok(true)
                } else {
                    self.state = STATE_DRAINING;
                    Ok(false)
                }
            }
            _ => Err(EBADFD),
        }
    }
    /// RESET: in PREPARED, RUNNING, PAUSED appl_ptr = hw_ptr (the ring is emptied); EBADFD in
    /// any other state.
    pub fn reset(&mut self) -> Result<(), Errno> {
        if !matches!(self.state, STATE_PREPARED | STATE_RUNNING | STATE_PAUSED) {
            return Err(EBADFD);
        }
        self.appl_ptr = self.hw_ptr;
        Ok(())
    }
    /// Frames in the ring: appl_ptr − hw_ptr modulo the boundary; 0 without a configuration.
    pub fn queued(&self) -> u64 {
        if self.config.is_none() || self.boundary == 0 {
            return 0;
        }
        let boundary = u128::from(self.boundary);
        ((u128::from(self.appl_ptr) + boundary - u128::from(self.hw_ptr)) % boundary) as u64
    }
    /// Frames the ring can take: buffer − queued; 0 without a configuration.
    pub fn room(&self) -> u64 {
        self.config
            .map_or(0, |cfg| cfg.buffer_frames().saturating_sub(self.queued()))
    }
    /// DELAY's answer, queued as i64: EBADFD in OPEN or SETUP.
    pub fn delay(&self) -> Result<i64, Errno> {
        if matches!(self.state, STATE_OPEN | STATE_SETUP) {
            return Err(EBADFD);
        }
        Ok(self.queued().min(i64::MAX as u64) as i64)
    }
    /// Before a WRITEI_FRAMES may copy anything: Ok in PREPARED and RUNNING (and DRAINING is
    /// EBADFD, as it is in OPEN / SETUP / PAUSED); EPIPE in XRUN (never entered, kept for the
    /// kernel's answer).
    pub fn can_write(&self) -> Result<(), Errno> {
        match self.state {
            STATE_PREPARED | STATE_RUNNING => Ok(()),
            STATE_XRUN => Err(EPIPE),
            _ => Err(EBADFD),
        }
    }
    /// `frames` (≤ room) were copied into the ring: appl_ptr advances (mod boundary). In PREPARED
    /// the stream starts once queued ≥ start_threshold (at least 1): → RUNNING, and the return
    /// value is true exactly when this call started it.
    pub fn wrote(&mut self, frames: u64) -> bool {
        self.appl_ptr = advance(self.appl_ptr, frames, self.boundary);
        let threshold = self.sw.map_or(1, |sw| sw.start_threshold.max(1));
        if self.state == STATE_PREPARED && self.queued() >= threshold {
            self.state = STATE_RUNNING;
            true
        } else {
            false
        }
    }
    /// The device took `frames` from the ring (capped to queued): hw_ptr advances (mod boundary).
    /// Only meaningful in RUNNING or DRAINING; a no-op otherwise.
    pub fn consumed(&mut self, frames: u64) {
        if matches!(self.state, STATE_RUNNING | STATE_DRAINING) {
            self.hw_ptr = advance(self.hw_ptr, frames.min(self.queued()), self.boundary);
        }
    }
    /// SYNC_PTR, the guest's half: EBADFD in OPEN. Without SYNC_PTR_APPL in flags the guest's
    /// appl_ptr would be applied: one ≥ the boundary is EINVAL; any other value different from
    /// ours is ignored (RW access: appl_ptr only moves by WRITEI_FRAMES, the data area is not
    /// mapped). Without SYNC_PTR_AVAIL_MIN its avail_min is taken, capped to the buffer.
    pub fn sync_ptr(&mut self, input: &SyncPtrIn) -> Result<(), Errno> {
        let cfg = self.config.ok_or(EBADFD)?;
        if input.flags & SYNC_PTR_APPL == 0 && input.appl_ptr >= self.boundary {
            return Err(EINVAL);
        }
        if input.flags & SYNC_PTR_AVAIL_MIN == 0 {
            self.avail_min = input.avail_min.min(cfg.buffer_frames());
        }
        Ok(())
    }
    /// The device's half of SYNC_PTR at `tstamp_ns`.
    pub fn sync_ptr_out(&self, tstamp_ns: u64) -> SyncPtrOut {
        SyncPtrOut {
            state: self.state,
            hw_ptr: self.hw_ptr,
            tstamp_ns,
            appl_ptr: self.appl_ptr,
            avail_min: self.avail_min,
        }
    }
}

fn advance(pointer: u64, frames: u64, boundary: u64) -> u64 {
    if boundary == 0 {
        return 0;
    }
    ((u128::from(pointer) + u128::from(frames)) % u128::from(boundary)) as u64
}

// -- the `appos.pcm` stream (docs/12 §6.2) ---------------------------------------------------

/// The stream's first bytes, before the raw PCM: magic "APCM", version u16 = 1, channels u16,
/// rate u32, period_frames u32, format u16 = STREAM_FORMAT_S16_LE, reserved u16 = 0; little
/// endian, 20 bytes. `loader/app/src/com/jacksonlin/labs/appos/Audio.java` reads the same.
pub const STREAM_MAGIC: [u8; 4] = *b"APCM";
pub const STREAM_VERSION: u16 = 1;
pub const STREAM_FORMAT_S16_LE: u16 = 1;
pub const STREAM_HEADER_SIZE: usize = 20;

pub fn stream_header(cfg: &Config) -> [u8; STREAM_HEADER_SIZE] {
    let mut p = [0; STREAM_HEADER_SIZE];
    p[..4].copy_from_slice(&STREAM_MAGIC);
    p[4..6].copy_from_slice(&STREAM_VERSION.to_le_bytes());
    p[6..8].copy_from_slice(&(cfg.channels as u16).to_le_bytes());
    write_u32(&mut p, 8, cfg.rate);
    write_u32(&mut p, 12, cfg.period_frames);
    p[16..18].copy_from_slice(&STREAM_FORMAT_S16_LE.to_le_bytes());
    p
}

/// The header back: None for a wrong magic, version, format, reserved field, or a value outside
/// the device's limits (channels, rate, period_frames); periods in the result is 0 (not sent).
pub fn parse_stream_header(b: &[u8; STREAM_HEADER_SIZE]) -> Option<Config> {
    if b[..4] != STREAM_MAGIC
        || u16::from_le_bytes([b[4], b[5]]) != STREAM_VERSION
        || u16::from_le_bytes([b[16], b[17]]) != STREAM_FORMAT_S16_LE
        || b[18..20] != [0, 0]
    {
        return None;
    }
    let channels = u32::from(u16::from_le_bytes([b[6], b[7]]));
    let rate = read_u32(b, 8);
    let period_frames = read_u32(b, 12);
    if !(CHANNELS_MIN..=CHANNELS_MAX).contains(&channels)
        || !(RATE_MIN..=RATE_MAX).contains(&rate)
        || !(PERIOD_MIN..=PERIOD_MAX).contains(&period_frames)
    {
        return None;
    }
    Some(Config {
        channels,
        rate,
        period_frames,
        periods: 0,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg() -> Config {
        Config {
            rate: 48000,
            channels: 2,
            period_frames: 1920,
            periods: 4,
        }
    }

    // tinyalsa param_init: only the first two words of each 256-bit mask are set.
    fn param_init() -> [u8; HW_PARAMS_SIZE] {
        let mut p = [0; HW_PARAMS_SIZE];
        for mask in 0..3 {
            write_u32(&mut p, 4 + mask * 32, u32::MAX);
            write_u32(&mut p, 8 + mask * 32, u32::MAX);
        }
        for i in 0..12 {
            set_interval(&mut p, i, 0, u32::MAX, 0);
        }
        write_u32(&mut p, 512, u32::MAX);
        write_u32(&mut p, 520, u32::MAX);
        p
    }

    fn set_interval(p: &mut [u8; HW_PARAMS_SIZE], i: usize, min: u32, max: u32, bits: u32) {
        let offset = 260 + i * 12;
        write_u32(p, offset, min);
        write_u32(p, offset + 4, max);
        write_u32(p, offset + 8, bits);
    }

    fn tinyalsa_hw() -> [u8; HW_PARAMS_SIZE] {
        let mut p = param_init();
        p[4..68].fill(0);
        write_u32(&mut p, 4, 1 << 3);
        write_u32(&mut p, 36, 1 << 2);
        set_interval(&mut p, 5, 1920, u32::MAX, 0);
        set_interval(&mut p, 2, 2, 2, 4);
        set_interval(&mut p, 7, 4, 4, 4);
        set_interval(&mut p, 3, 48000, 48000, 4);
        p
    }

    fn assert_rejected(mut p: [u8; HW_PARAMS_SIZE]) {
        let original = p;
        assert_eq!(hw_refine(&mut p), Err(EINVAL));
        assert_eq!(p, original);
    }

    fn tinyalsa_sw() -> [u8; SW_PARAMS_SIZE] {
        let mut p = [0; SW_PARAMS_SIZE];
        write_u32(&mut p, 0, 1);
        write_u32(&mut p, 4, 1);
        write_u64(&mut p, 16, 1920);
        write_u64(&mut p, 24, 960);
        write_u64(&mut p, 32, 3840);
        write_u64(&mut p, 40, 7680);
        p
    }

    fn prepared() -> Pcm {
        let mut pcm = Pcm::new();
        pcm.hw_params(cfg()).unwrap();
        pcm.prepare().unwrap();
        pcm
    }

    // Reach otherwise unused kernel states without adding a production API.
    fn in_state(state: u32) -> Pcm {
        if state == STATE_OPEN {
            return Pcm::new();
        }
        let mut pcm = prepared();
        pcm.state = state;
        pcm
    }

    #[test]
    fn ioctl_names_cover_all_commands() {
        for (cmd, name) in [
            (PCM_IOCTL_PVERSION, "PVERSION"),
            (PCM_IOCTL_INFO, "INFO"),
            (PCM_IOCTL_TSTAMP, "TSTAMP"),
            (PCM_IOCTL_TTSTAMP, "TTSTAMP"),
            (PCM_IOCTL_USER_PVERSION, "USER_PVERSION"),
            (PCM_IOCTL_HW_REFINE, "HW_REFINE"),
            (PCM_IOCTL_HW_PARAMS, "HW_PARAMS"),
            (PCM_IOCTL_HW_FREE, "HW_FREE"),
            (PCM_IOCTL_SW_PARAMS, "SW_PARAMS"),
            (PCM_IOCTL_STATUS, "STATUS"),
            (PCM_IOCTL_DELAY, "DELAY"),
            (PCM_IOCTL_HWSYNC, "HWSYNC"),
            (PCM_IOCTL_SYNC_PTR, "SYNC_PTR"),
            (PCM_IOCTL_STATUS_EXT, "STATUS_EXT"),
            (PCM_IOCTL_PREPARE, "PREPARE"),
            (PCM_IOCTL_RESET, "RESET"),
            (PCM_IOCTL_START, "START"),
            (PCM_IOCTL_DROP, "DROP"),
            (PCM_IOCTL_DRAIN, "DRAIN"),
            (PCM_IOCTL_PAUSE, "PAUSE"),
            (PCM_IOCTL_WRITEI_FRAMES, "WRITEI_FRAMES"),
            (PCM_IOCTL_READI_FRAMES, "READI_FRAMES"),
            (PCM_IOCTL_LINK, "LINK"),
            (PCM_IOCTL_UNLINK, "UNLINK"),
            (CTL_IOCTL_PVERSION, "CTL_PVERSION"),
            (CTL_IOCTL_CARD_INFO, "CTL_CARD_INFO"),
            (CTL_IOCTL_ELEM_LIST, "CTL_ELEM_LIST"),
            (CTL_IOCTL_ELEM_INFO, "CTL_ELEM_INFO"),
            (CTL_IOCTL_SUBSCRIBE_EVENTS, "CTL_SUBSCRIBE_EVENTS"),
        ] {
            assert_eq!(ioctl_name(cmd), name);
        }
        assert_eq!(ioctl_name(0), "?");
        assert_eq!(ioctl_name(u32::MAX), "?");
    }

    #[test]
    fn config_sizes_and_time_rounding() {
        assert_eq!(cfg().frame_bytes(), 4);
        assert_eq!(cfg().buffer_frames(), 7680);
        assert_eq!(cfg().period_ns(), 40_000_000);
        assert_eq!(cfg().frames_in(39_999_999), 1919);
        assert_eq!(cfg().frames_in(40_000_000), 1920);
        let mono = Config {
            channels: 1,
            rate: 44100,
            ..cfg()
        };
        assert_eq!(mono.frame_bytes(), 2);
        assert_eq!(mono.period_ns(), 43_537_415);
        assert_eq!(mono.frames_in(0), 0);
        assert_eq!(mono.frames_in(1_000_000_000), 44100);
        assert_eq!(cfg().frames_in(u64::MAX), 885_443_715_538_058);
    }

    #[test]
    fn config_extreme_values_do_not_overflow() {
        let max = Config {
            rate: u32::MAX,
            channels: u32::MAX,
            period_frames: u32::MAX,
            periods: u32::MAX,
        };
        assert_eq!(max.frame_bytes(), u32::MAX);
        assert_eq!(max.buffer_frames(), 18_446_744_065_119_617_025);
        assert_eq!(max.period_ns(), 1_000_000_000);
        assert_eq!(max.frames_in(u64::MAX), u64::MAX);
        let zero = Config {
            rate: 0,
            channels: 0,
            period_frames: 0,
            periods: 0,
        };
        assert_eq!(zero.period_ns(), 1);
        assert_eq!(zero.frames_in(u64::MAX), 0);
    }

    #[test]
    fn hw_refine_tinyalsa_request_and_every_output_field() {
        let mut p = tinyalsa_hw();
        // Opaque fields must survive byte-for-byte, even when nonzero.
        for range in [0..4, 100..260, 404..512, 544..608] {
            p[range].fill(0xa5);
        }
        let before = p;
        assert_eq!(hw_refine(&mut p), Ok(cfg()));
        for (mask, chosen) in [(0, 8), (1, 4), (2, 1)] {
            for word in 0..8 {
                assert_eq!(
                    read_u32(&p, 4 + mask * 32 + word * 4),
                    if word == 0 { chosen } else { 0 }
                );
            }
        }
        let values = [
            16, 32, 2, 48000, 40000, 1920, 7680, 4, 160000, 7680, 30720, 0,
        ];
        for (i, value) in values.into_iter().enumerate() {
            assert_eq!(read_u32(&p, 260 + i * 12), value);
            assert_eq!(read_u32(&p, 264 + i * 12), value);
            assert_eq!(read_u32(&p, 268 + i * 12), 4);
        }
        for (offset, value) in [
            (512, 0),
            (516, 0x000F_FF07),
            (520, 0x0001_0100),
            (524, 16),
            (528, 48000),
            (532, 1),
        ] {
            assert_eq!(read_u32(&p, offset), value);
        }
        assert_eq!(read_u64(&p, 536), 0);
        for range in [0..4, 100..260, 404..512, 544..608] {
            assert_eq!(p[range.clone()], before[range]);
        }
        let refined = p;
        assert_eq!(hw_refine(&mut p), Ok(cfg()));
        assert_eq!(p, refined);
    }

    #[test]
    fn hw_refine_mono_44100_fractional_times() {
        let mut p = tinyalsa_hw();
        set_interval(&mut p, 2, 1, 1, 4);
        set_interval(&mut p, 3, 44100, 44100, 4);
        assert_eq!(
            hw_refine(&mut p),
            Ok(Config {
                channels: 1,
                rate: 44100,
                ..cfg()
            })
        );
        for (i, min, max, bits) in [
            (1, 16, 16, 4),
            (4, 43537, 43538, 0),
            (6, 3840, 3840, 4),
            (8, 174149, 174150, 0),
            (10, 15360, 15360, 4),
        ] {
            assert_eq!(read_u32(&p, 260 + i * 12), min);
            assert_eq!(read_u32(&p, 264 + i * 12), max);
            assert_eq!(read_u32(&p, 268 + i * 12), bits);
        }
    }

    #[test]
    fn hw_refine_unconstrained_chooses_device_lower_limits() {
        let mut p = param_init();
        assert_eq!(
            hw_refine(&mut p),
            Ok(Config {
                channels: 1,
                rate: 8000,
                period_frames: 16,
                periods: 2
            })
        );
        assert_eq!(read_u32(&p, 308), 2000); // PERIOD_TIME
        assert_eq!(read_u32(&p, 356), 4000); // BUFFER_TIME
    }

    #[test]
    fn hw_refine_rejects_s32_only() {
        let mut p = tinyalsa_hw();
        write_u32(&mut p, 36, 1 << 10);
        assert_rejected(p);
    }

    #[test]
    fn hw_refine_rejects_mmap_access_only() {
        let mut p = tinyalsa_hw();
        write_u32(&mut p, 4, 1);
        assert_rejected(p);
    }

    #[test]
    fn hw_refine_rejects_subformat_and_high_mask_words() {
        let mut p = tinyalsa_hw();
        write_u32(&mut p, 68, 2);
        assert_rejected(p);
        let mut p = tinyalsa_hw();
        write_u32(&mut p, 36, 0);
        write_u32(&mut p, 40, 1 << 2);
        assert_rejected(p);
    }

    #[test]
    fn hw_refine_rejects_channels_outside_limits() {
        for (min, max) in [(3, 8), (0, 0), (u32::MAX, u32::MAX)] {
            let mut p = tinyalsa_hw();
            set_interval(&mut p, 2, min, max, 4);
            assert_rejected(p);
        }
    }

    #[test]
    fn hw_refine_rejects_rates_outside_limits() {
        for (min, max) in [(96000, u32::MAX), (0, 7999)] {
            let mut p = tinyalsa_hw();
            set_interval(&mut p, 3, min, max, 4);
            assert_rejected(p);
        }
    }

    #[test]
    fn hw_refine_rejects_period_size_and_count_outside_limits() {
        for (i, min, max) in [
            (5, PERIOD_MAX + 1, u32::MAX),
            (5, 0, PERIOD_MIN - 1),
            (7, PERIODS_MAX + 1, u32::MAX),
            (7, 0, PERIODS_MIN - 1),
        ] {
            let mut p = tinyalsa_hw();
            set_interval(&mut p, i, min, max, 0);
            assert_rejected(p);
        }
    }

    #[test]
    fn hw_refine_buffer_limit_is_inclusive() {
        let mut p = tinyalsa_hw();
        set_interval(&mut p, 5, 16384, 16384, 4);
        set_interval(&mut p, 7, 16, 16, 4);
        assert!(hw_refine(&mut p).is_ok());
        assert_eq!(read_u32(&p, 380), 1 << 20);
        let mut p = tinyalsa_hw();
        set_interval(&mut p, 5, 16384, 16384, 4);
        set_interval(&mut p, 7, 17, 17, 4);
        assert_rejected(p);
    }

    #[test]
    fn hw_refine_checks_every_derived_constraint() {
        for (i, wrong) in [
            (0, 32),
            (1, 16),
            (6, 7679),
            (9, 7679),
            (10, 30719),
            (4, 39999),
            (8, 159999),
        ] {
            let mut p = tinyalsa_hw();
            set_interval(&mut p, i, wrong, wrong, 4);
            assert_rejected(p);
        }
    }

    #[test]
    fn hw_refine_accepts_overlapping_fractional_time_ranges() {
        for (period_us, buffer_us) in [(43537, 174150), (43538, 174149)] {
            let mut p = tinyalsa_hw();
            set_interval(&mut p, 3, 44100, 44100, 4);
            set_interval(&mut p, 4, period_us, period_us, 4);
            set_interval(&mut p, 8, buffer_us, buffer_us, 4);
            assert!(hw_refine(&mut p).is_ok());
            assert_eq!(read_u32(&p, 308), 43537);
            assert_eq!(read_u32(&p, 312), 43538);
        }
    }

    #[test]
    fn hw_refine_empty_and_reversed_intervals_are_atomic_errors() {
        for i in 0..11 {
            let mut p = tinyalsa_hw();
            set_interval(&mut p, i, 0, u32::MAX, 8);
            assert_rejected(p);
            let mut p = tinyalsa_hw();
            set_interval(&mut p, i, 10, 9, 0);
            assert_rejected(p);
        }
    }

    #[test]
    fn hw_refine_open_endpoints_cannot_overflow_or_create_empty_ranges() {
        for (min, max, bits) in [
            (2, 2, 1),
            (2, 2, 2),
            (1, 2, 3),
            (u32::MAX, u32::MAX, 1),
            (0, 0, 2),
        ] {
            let mut p = tinyalsa_hw();
            set_interval(&mut p, 2, min, max, bits);
            assert_rejected(p);
        }
    }

    #[test]
    fn hw_refine_open_endpoints_choose_smallest_remaining_values() {
        let mut p = tinyalsa_hw();
        set_interval(&mut p, 2, 0, 2, 3);
        set_interval(&mut p, 3, 7999, 48001, 3);
        set_interval(&mut p, 5, 1919, u32::MAX, 1);
        set_interval(&mut p, 7, 3, 5, 3);
        assert_eq!(
            hw_refine(&mut p),
            Ok(Config {
                channels: 1,
                rate: 8000,
                ..cfg()
            })
        );
    }

    #[test]
    fn hw_refine_ignores_tick_time_constraints() {
        let mut p = tinyalsa_hw();
        set_interval(&mut p, 11, u32::MAX, 0, 15);
        assert_eq!(hw_refine(&mut p), Ok(cfg()));
        assert_eq!(&p[392..404], &[0, 0, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0]);
    }

    #[test]
    fn boundary_7680_matches_hand_doubling() {
        // 7680 * 2^50 fits i64::MAX - 7680; 7680 * 2^51 does not.
        let expected = 8_646_911_284_551_352_320;
        assert_eq!(boundary(7680), expected);
        assert!(expected <= i64::MAX as u64 - 7680);
        assert!(u128::from(expected) * 2 > (i64::MAX as u128) - 7680);
        assert_eq!(expected / 7680, 1 << 50);
        assert_eq!(boundary(1), 1 << 62);
        assert_eq!(boundary(0), 0);
        assert_eq!(boundary(u64::MAX), u64::MAX);
    }

    #[test]
    fn sw_params_tinyalsa_only_writes_boundary() {
        let mut p = tinyalsa_sw();
        p[80..].fill(0xa5);
        let mut expected = p;
        expected[64..72].copy_from_slice(&8_646_911_284_551_352_320_u64.to_le_bytes());
        assert_eq!(
            sw_params(&mut p, &cfg()),
            Ok(SwParams {
                avail_min: 1920,
                start_threshold: 3840,
                stop_threshold: 7680
            })
        );
        assert_eq!(p, expected);
    }

    #[test]
    fn sw_params_rejects_bad_timestamp_fields_without_mutation() {
        for (offset, value) in [(0, 2), (0, u32::MAX), (76, 3), (76, u32::MAX)] {
            let mut p = tinyalsa_sw();
            write_u32(&mut p, offset, value);
            let original = p;
            assert_eq!(sw_params(&mut p, &cfg()), Err(EINVAL));
            assert_eq!(p, original);
        }
    }

    #[test]
    fn sw_params_rejects_zero_avail_and_excess_silence_without_mutation() {
        for (offset, value) in [(16, 0), (48, 7681), (56, boundary(7680) + 1)] {
            let mut p = tinyalsa_sw();
            write_u64(&mut p, offset, value);
            let original = p;
            assert_eq!(sw_params(&mut p, &cfg()), Err(EINVAL));
            assert_eq!(p, original);
        }
    }

    #[test]
    fn sw_params_accepts_limits_and_unconstrained_fields() {
        let mut p = tinyalsa_sw();
        write_u32(&mut p, 0, 0);
        write_u32(&mut p, 76, 2);
        for offset in [16, 24, 32, 40] {
            write_u64(&mut p, offset, u64::MAX);
        }
        write_u64(&mut p, 48, 7680);
        write_u64(&mut p, 56, boundary(7680));
        assert_eq!(
            sw_params(&mut p, &cfg()),
            Ok(SwParams {
                avail_min: u64::MAX,
                start_threshold: u64::MAX,
                stop_threshold: u64::MAX
            })
        );
    }

    #[test]
    fn sync_ptr_layout_and_untouched_bytes() {
        let mut p = [0xa5; SYNC_PTR_SIZE];
        write_u32(&mut p, 0, SYNC_PTR_APPL | SYNC_PTR_HWSYNC);
        write_u64(&mut p, 72, 0x0807_0605_0403_0201);
        write_u64(&mut p, 80, 0x100f_0e0d_0c0b_0a09);
        assert_eq!(
            sync_ptr_decode(&p),
            SyncPtrIn {
                flags: 3,
                appl_ptr: 0x0807_0605_0403_0201,
                avail_min: 0x100f_0e0d_0c0b_0a09
            }
        );
        let before = p;
        sync_ptr_encode(
            &mut p,
            &SyncPtrOut {
                state: STATE_RUNNING,
                hw_ptr: 0x1817_1615_1413_1211,
                tstamp_ns: 12_345_678_901,
                appl_ptr: 17,
                avail_min: 19,
            },
        );
        assert_eq!(&p[8..12], &[3, 0, 0, 0]);
        assert_eq!(&p[16..24], &[17, 18, 19, 20, 21, 22, 23, 24]);
        for offset in [24, 48] {
            assert_eq!(read_u64(&p, offset), 12);
            assert_eq!(read_u64(&p, offset + 8), 345_678_901);
        }
        assert_eq!(read_u32(&p, 40), 0);
        assert_eq!(read_u64(&p, 72), 17);
        assert_eq!(read_u64(&p, 80), 19);
        for range in [0..8, 12..16, 44..48, 64..72, 88..136] {
            assert_eq!(p[range.clone()], before[range]);
        }
        sync_ptr_encode(
            &mut p,
            &SyncPtrOut {
                state: u32::MAX,
                hw_ptr: u64::MAX,
                tstamp_ns: u64::MAX,
                appl_ptr: u64::MAX,
                avail_min: u64::MAX,
            },
        );
        assert_eq!(read_u64(&p, 24), 18_446_744_073);
        assert_eq!(read_u64(&p, 32), 709_551_615);
    }

    #[test]
    fn xferi_decode_and_signed_result_preserve_other_fields() {
        let mut p = [0xff; XFERI_SIZE];
        write_u64(&mut p, 8, 0x0807_0605_0403_0201);
        write_u64(&mut p, 16, u64::MAX);
        assert_eq!(
            xferi_decode(&p),
            Xferi {
                buf: 0x0807_0605_0403_0201,
                frames: u64::MAX
            }
        );
        let before = p;
        for result in [i64::MIN, -i64::from(EINVAL), 0, 1920, i64::MAX] {
            xferi_set_result(&mut p, result);
            assert_eq!(&p[..8], &result.to_le_bytes());
            assert_eq!(&p[8..], &before[8..]);
        }
    }

    #[test]
    fn pcm_info_has_exact_strings_counts_and_zero_padding() {
        let p = pcm_info();
        let mut expected = [0; PCM_INFO_SIZE];
        expected[16..26].copy_from_slice(b"virtio-snd");
        expected[80..90].copy_from_slice(b"virtio-snd");
        expected[160..172].copy_from_slice(b"subdevice #0");
        expected[200] = 1;
        assert_eq!(p, expected);
    }

    #[test]
    fn card_info_has_exact_strings_and_zero_padding() {
        let p = card_info();
        for (offset, size, value) in [
            (8, 16, "virtiosnd"),
            (24, 16, "virtio_snd"),
            (40, 32, "VirtIO SoundCard"),
            (72, 80, "VirtIO SoundCard at AppOS"),
        ] {
            assert_eq!(&p[offset..offset + value.len()], value.as_bytes());
            assert!(p[offset + value.len()..offset + size]
                .iter()
                .all(|&b| b == 0));
        }
        assert_eq!(&p[..8], &[0; 8]);
        assert!(p[152..].iter().all(|&b| b == 0));
    }

    #[test]
    fn elem_list_zeroes_counts_without_touching_pointer_or_reserved() {
        for (offset, space) in [(0, 0), (u32::MAX, u32::MAX), (5, 123)] {
            let mut p = [0xff; ELEM_LIST_SIZE];
            write_u32(&mut p, 0, offset);
            write_u32(&mut p, 4, space);
            let mut expected = p;
            expected[8..16].fill(0);
            elem_list(&mut p);
            assert_eq!(p, expected);
        }
    }

    #[test]
    fn pcm_lifecycle_autostart_queue_room_delay_and_drop() {
        let mut pcm = Pcm::default();
        assert_eq!(pcm.state(), STATE_OPEN);
        assert_eq!(pcm.config(), None);
        assert_eq!(pcm.sw(), None);
        assert_eq!(
            (
                pcm.hw_ptr(),
                pcm.appl_ptr(),
                pcm.avail_min(),
                pcm.boundary()
            ),
            (0, 0, 0, 0)
        );
        assert_eq!((pcm.queued(), pcm.room()), (0, 0));
        pcm.hw_params(cfg()).unwrap();
        assert_eq!(pcm.state(), STATE_SETUP);
        assert_eq!(pcm.config(), Some(cfg()));
        assert_eq!(pcm.boundary(), boundary(7680));
        assert_eq!(pcm.avail_min(), 1920);
        assert_eq!(
            pcm.sw(),
            Some(SwParams {
                avail_min: 1920,
                start_threshold: 3840,
                stop_threshold: 7680
            })
        );
        let mut sw = tinyalsa_sw();
        pcm.set_sw(sw_params(&mut sw, &cfg()).unwrap()).unwrap();
        pcm.prepare().unwrap();
        assert_eq!(pcm.state(), STATE_PREPARED);
        assert_eq!(pcm.can_write(), Ok(()));
        assert!(!pcm.wrote(1920));
        assert_eq!(pcm.state(), STATE_PREPARED);
        assert!(pcm.wrote(1920));
        assert_eq!(pcm.state(), STATE_RUNNING);
        assert!(!pcm.wrote(1));
        pcm.consumed(1000);
        assert_eq!((pcm.hw_ptr(), pcm.appl_ptr()), (1000, 3841));
        assert_eq!(
            (pcm.queued(), pcm.room(), pcm.delay()),
            (2841, 4839, Ok(2841))
        );
        pcm.drop_frames().unwrap();
        assert_eq!(pcm.state(), STATE_SETUP);
        assert_eq!(pcm.appl_ptr(), pcm.hw_ptr());
        assert_eq!((pcm.queued(), pcm.room()), (0, 7680));
        pcm.drop_frames().unwrap();
        assert_eq!(pcm.state(), STATE_SETUP);
    }

    #[test]
    fn pcm_open_rejects_configuration_dependent_operations() {
        let mut pcm = Pcm::new();
        assert_eq!(pcm.prepare(), Err(EBADFD));
        assert_eq!(pcm.start(), Err(EBADFD));
        assert_eq!(pcm.drop_frames(), Err(EBADFD));
        assert_eq!(pcm.drain(), Err(EBADFD));
        assert_eq!(pcm.reset(), Err(EBADFD));
        assert_eq!(pcm.delay(), Err(EBADFD));
        assert_eq!(pcm.can_write(), Err(EBADFD));
        assert_eq!(
            pcm.set_sw(SwParams {
                avail_min: 1,
                start_threshold: 1,
                stop_threshold: 1
            }),
            Err(EBADFD)
        );
        assert_eq!(
            pcm.sync_ptr(&SyncPtrIn {
                flags: 0,
                appl_ptr: 0,
                avail_min: 1
            }),
            Err(EBADFD)
        );
    }

    #[test]
    fn pcm_hw_params_and_free_allowed_states() {
        for state in [STATE_OPEN, STATE_SETUP, STATE_PREPARED] {
            let mut pcm = in_state(state);
            pcm.hw_params(cfg()).unwrap();
            assert_eq!(pcm.state(), STATE_SETUP);
            assert_eq!((pcm.hw_ptr(), pcm.appl_ptr()), (0, 0));
            let mut pcm = in_state(state);
            pcm.hw_free().unwrap();
            assert_eq!(pcm.state(), STATE_OPEN);
            assert_eq!(pcm.config(), None);
            assert_eq!(pcm.sw(), None);
            assert_eq!(
                (
                    pcm.boundary(),
                    pcm.hw_ptr(),
                    pcm.appl_ptr(),
                    pcm.avail_min()
                ),
                (0, 0, 0, 0)
            );
        }
        for state in [STATE_RUNNING, STATE_DRAINING, STATE_PAUSED, STATE_XRUN] {
            let mut pcm = in_state(state);
            assert_eq!(pcm.hw_params(cfg()), Err(EBADFD));
            assert_eq!(pcm.hw_free(), Err(EBADFD));
            assert_eq!(pcm.state(), state);
        }
    }

    #[test]
    fn pcm_reconfigure_resets_pointers_and_software_params() {
        let mut pcm = prepared();
        pcm.set_sw(SwParams {
            avail_min: u64::MAX,
            start_threshold: 1,
            stop_threshold: 1,
        })
        .unwrap();
        assert_eq!(pcm.avail_min(), 7680);
        assert_eq!(pcm.sw().unwrap().avail_min, u64::MAX);
        assert!(pcm.wrote(100));
        pcm.consumed(20);
        pcm.drop_frames().unwrap();
        let new = Config {
            channels: 1,
            rate: 8000,
            period_frames: 16,
            periods: 2,
        };
        pcm.hw_params(new).unwrap();
        assert_eq!(pcm.config(), Some(new));
        assert_eq!((pcm.hw_ptr(), pcm.appl_ptr(), pcm.avail_min()), (0, 0, 16));
        assert_eq!(
            pcm.sw(),
            Some(SwParams {
                avail_min: 16,
                start_threshold: 16,
                stop_threshold: 32
            })
        );
    }

    #[test]
    fn pcm_prepare_busy_states_and_pointer_normalization() {
        for state in [STATE_RUNNING, STATE_DRAINING, STATE_PAUSED] {
            let mut pcm = in_state(state);
            assert_eq!(pcm.prepare(), Err(EBUSY));
            assert_eq!(pcm.state(), state);
        }
        for state in [STATE_SETUP, STATE_PREPARED, STATE_XRUN] {
            let mut pcm = in_state(state);
            pcm.hw_ptr = 7683;
            pcm.appl_ptr = 7690;
            pcm.prepare().unwrap();
            assert_eq!(pcm.state(), STATE_PREPARED);
            assert_eq!((pcm.hw_ptr(), pcm.appl_ptr()), (3, 3));
        }
    }

    #[test]
    fn pcm_start_and_can_write_state_matrix() {
        for state in [
            STATE_OPEN,
            STATE_SETUP,
            STATE_PREPARED,
            STATE_RUNNING,
            STATE_XRUN,
            STATE_DRAINING,
            STATE_PAUSED,
        ] {
            let mut pcm = in_state(state);
            assert_eq!(
                pcm.can_write(),
                match state {
                    STATE_PREPARED | STATE_RUNNING => Ok(()),
                    STATE_XRUN => Err(EPIPE),
                    _ => Err(EBADFD),
                }
            );
            assert_eq!(
                pcm.start(),
                if state == STATE_PREPARED {
                    Ok(())
                } else {
                    Err(EBADFD)
                }
            );
            assert_eq!(
                pcm.state(),
                if state == STATE_PREPARED {
                    STATE_RUNNING
                } else {
                    state
                }
            );
        }
    }

    #[test]
    fn pcm_zero_start_threshold_still_requires_one_frame() {
        let mut pcm = prepared();
        pcm.set_sw(SwParams {
            avail_min: 1,
            start_threshold: 0,
            stop_threshold: 0,
        })
        .unwrap();
        assert!(!pcm.wrote(0));
        assert!(pcm.wrote(1));
        assert!(!pcm.wrote(1));
        pcm.consumed(u64::MAX);
        assert_eq!(pcm.state(), STATE_RUNNING);
        assert_eq!(pcm.queued(), 0);
        assert_eq!(pcm.delay(), Ok(0));
        assert_eq!(pcm.can_write(), Ok(()));
    }

    #[test]
    fn pcm_high_start_threshold_allows_manual_start() {
        let mut pcm = prepared();
        pcm.set_sw(SwParams {
            avail_min: 1,
            start_threshold: u64::MAX,
            stop_threshold: 0,
        })
        .unwrap();
        assert!(!pcm.wrote(7680));
        assert_eq!(pcm.room(), 0);
        assert_eq!(pcm.state(), STATE_PREPARED);
        pcm.start().unwrap();
        assert_eq!(pcm.state(), STATE_RUNNING);
        pcm.consumed(u64::MAX);
        assert_eq!(pcm.queued(), 0);
    }

    #[test]
    fn pcm_consumed_is_noop_outside_running_or_draining() {
        for state in [
            STATE_OPEN,
            STATE_SETUP,
            STATE_PREPARED,
            STATE_PAUSED,
            STATE_XRUN,
        ] {
            let mut pcm = in_state(state);
            let before = (pcm.hw_ptr(), pcm.appl_ptr());
            pcm.consumed(u64::MAX);
            assert_eq!((pcm.hw_ptr(), pcm.appl_ptr()), before);
        }
    }

    #[test]
    fn pcm_drain_prepared_finishes_without_consuming() {
        let mut pcm = prepared();
        assert!(!pcm.wrote(1));
        assert_eq!(pcm.drain(), Ok(true));
        assert_eq!(pcm.state(), STATE_SETUP);
        assert_eq!(pcm.queued(), 1);
    }

    #[test]
    fn pcm_drain_empty_running_finishes() {
        let mut pcm = prepared();
        pcm.start().unwrap();
        assert_eq!(pcm.drain(), Ok(true));
        assert_eq!(pcm.state(), STATE_SETUP);
    }

    #[test]
    fn pcm_drain_waits_for_consumption_and_then_finishes() {
        let mut pcm = prepared();
        assert!(pcm.wrote(3840));
        assert_eq!(pcm.drain(), Ok(false));
        assert_eq!(pcm.state(), STATE_DRAINING);
        assert_eq!(pcm.can_write(), Err(EBADFD));
        pcm.consumed(1000);
        assert_eq!(pcm.drain(), Ok(false));
        assert_eq!(pcm.delay(), Ok(2840));
        pcm.consumed(u64::MAX);
        assert_eq!(pcm.state(), STATE_DRAINING);
        assert_eq!(pcm.drain(), Ok(true));
        assert_eq!(pcm.state(), STATE_SETUP);
        for state in [STATE_OPEN, STATE_SETUP, STATE_PAUSED, STATE_XRUN] {
            assert_eq!(in_state(state).drain(), Err(EBADFD));
        }
    }

    #[test]
    fn pcm_reset_and_drop_state_matrix() {
        for state in [
            STATE_OPEN,
            STATE_SETUP,
            STATE_PREPARED,
            STATE_RUNNING,
            STATE_XRUN,
            STATE_DRAINING,
            STATE_PAUSED,
        ] {
            let mut pcm = in_state(state);
            if state != STATE_OPEN {
                pcm.hw_ptr = 5;
                pcm.appl_ptr = 10;
            }
            assert_eq!(
                pcm.reset(),
                if matches!(state, STATE_PREPARED | STATE_RUNNING | STATE_PAUSED) {
                    Ok(())
                } else {
                    Err(EBADFD)
                }
            );
            assert_eq!(pcm.state(), state);
            if matches!(state, STATE_PREPARED | STATE_RUNNING | STATE_PAUSED) {
                assert_eq!(pcm.queued(), 0);
            }
            assert_eq!(
                pcm.drop_frames(),
                if state == STATE_OPEN {
                    Err(EBADFD)
                } else {
                    Ok(())
                }
            );
            if state != STATE_OPEN {
                assert_eq!(pcm.state(), STATE_SETUP);
                assert_eq!(pcm.queued(), if state == STATE_SETUP { 5 } else { 0 });
            }
        }
    }

    #[test]
    fn pcm_sync_ptr_flags_control_updates_and_ignore_different_appl() {
        for flags in [
            0,
            SYNC_PTR_HWSYNC,
            SYNC_PTR_APPL,
            SYNC_PTR_AVAIL_MIN,
            SYNC_PTR_APPL | SYNC_PTR_AVAIL_MIN,
        ] {
            let mut pcm = prepared();
            pcm.sync_ptr(&SyncPtrIn {
                flags,
                appl_ptr: 123,
                avail_min: u64::MAX,
            })
            .unwrap();
            assert_eq!(pcm.appl_ptr(), 0);
            assert_eq!(
                pcm.avail_min(),
                if flags & SYNC_PTR_AVAIL_MIN == 0 {
                    7680
                } else {
                    1920
                }
            );
        }
        let mut pcm = prepared();
        pcm.sync_ptr(&SyncPtrIn {
            flags: 0,
            appl_ptr: 0,
            avail_min: 0,
        })
        .unwrap();
        assert_eq!(pcm.avail_min(), 0);
    }

    #[test]
    fn pcm_sync_ptr_rejects_out_of_boundary_only_when_appl_is_applied() {
        let mut pcm = prepared();
        for appl_ptr in [pcm.boundary(), u64::MAX] {
            assert_eq!(
                pcm.sync_ptr(&SyncPtrIn {
                    flags: 0,
                    appl_ptr,
                    avail_min: 1
                }),
                Err(EINVAL)
            );
            assert_eq!(pcm.avail_min(), 1920);
            pcm.sync_ptr(&SyncPtrIn {
                flags: SYNC_PTR_APPL | SYNC_PTR_AVAIL_MIN,
                appl_ptr,
                avail_min: 1,
            })
            .unwrap();
            assert_eq!(pcm.appl_ptr(), 0);
            assert_eq!(pcm.avail_min(), 1920);
        }
        pcm.sync_ptr(&SyncPtrIn {
            flags: 0,
            appl_ptr: pcm.boundary() - 1,
            avail_min: 2,
        })
        .unwrap();
        assert_eq!(pcm.appl_ptr(), 0);
        assert_eq!(pcm.avail_min(), 2);
    }

    #[test]
    fn pcm_sync_ptr_out_reports_current_state_and_time() {
        let mut pcm = prepared();
        pcm.wrote(3840);
        pcm.consumed(10);
        let out = pcm.sync_ptr_out(987_654_321);
        assert_eq!(
            out,
            SyncPtrOut {
                state: STATE_RUNNING,
                hw_ptr: 10,
                tstamp_ns: 987_654_321,
                appl_ptr: 3840,
                avail_min: 1920
            }
        );
    }

    #[test]
    fn pcm_pointers_wrap_at_boundary_and_keep_queue_correct() {
        let mut pcm = Pcm::new();
        pcm.hw_params(Config {
            rate: 8000,
            channels: 1,
            period_frames: 16,
            periods: 2,
        })
        .unwrap();
        pcm.prepare().unwrap();
        pcm.start().unwrap();
        let boundary = pcm.boundary();
        // Test-only positioning immediately before the real boundary avoids 2^58 iterations.
        pcm.hw_ptr = boundary - 8;
        pcm.appl_ptr = boundary - 8;
        assert!(!pcm.wrote(16));
        assert_eq!(
            (pcm.appl_ptr(), pcm.queued(), pcm.room(), pcm.delay()),
            (8, 16, 16, Ok(16))
        );
        pcm.consumed(4);
        assert_eq!(
            (pcm.hw_ptr(), pcm.queued(), pcm.room()),
            (boundary - 4, 12, 20)
        );
        pcm.consumed(8);
        assert_eq!((pcm.hw_ptr(), pcm.queued()), (4, 4));
        pcm.wrote(28);
        assert_eq!((pcm.queued(), pcm.room()), (32, 0));
        pcm.consumed(u64::MAX);
        assert_eq!((pcm.hw_ptr(), pcm.appl_ptr(), pcm.queued()), (36, 36, 0));
        assert_eq!(pcm.state(), STATE_RUNNING);
    }

    #[test]
    fn stream_header_golden_bytes_and_roundtrip() {
        let header = stream_header(&cfg());
        assert_eq!(
            header,
            [b'A', b'P', b'C', b'M', 1, 0, 2, 0, 0x80, 0xbb, 0, 0, 0x80, 7, 0, 0, 1, 0, 0, 0]
        );
        assert_eq!(
            parse_stream_header(&header),
            Some(Config {
                periods: 0,
                ..cfg()
            })
        );
        for (channels, rate, period_frames) in [(1, 8000, 16), (2, 48000, 16384)] {
            let cfg = Config {
                channels,
                rate,
                period_frames,
                periods: 64,
            };
            assert_eq!(
                parse_stream_header(&stream_header(&cfg)),
                Some(Config { periods: 0, ..cfg })
            );
        }
    }

    #[test]
    fn stream_header_rejects_bad_identity_and_reserved_fields() {
        for offset in [0, 1, 2, 3, 4, 5, 16, 17, 18, 19] {
            let mut b = stream_header(&cfg());
            b[offset] ^= 0xff;
            assert_eq!(parse_stream_header(&b), None);
        }
    }

    #[test]
    fn stream_header_rejects_values_outside_each_limit() {
        for channels in [0, 3, u16::MAX] {
            let mut b = stream_header(&cfg());
            b[6..8].copy_from_slice(&channels.to_le_bytes());
            assert_eq!(parse_stream_header(&b), None);
        }
        for (offset, values) in [
            (8, [0, 7999, 48001, u32::MAX]),
            (12, [0, 15, 16385, u32::MAX]),
        ] {
            for value in values {
                let mut b = stream_header(&cfg());
                write_u32(&mut b, offset, value);
                assert_eq!(parse_stream_header(&b), None);
            }
        }
    }

    #[test]
    fn untrusted_random_bytes_do_not_panic() {
        fn fill(p: &mut [u8], state: &mut u64) {
            for byte in p {
                *state ^= *state << 13;
                *state ^= *state >> 7;
                *state ^= *state << 17;
                *byte = *state as u8;
            }
        }
        let mut state = 0x1234_5678_9abc_def0;
        for _ in 0..4096 {
            let mut hw = [0; HW_PARAMS_SIZE];
            let mut sw = [0; SW_PARAMS_SIZE];
            let mut sync = [0; SYNC_PTR_SIZE];
            let mut xfer = [0; XFERI_SIZE];
            let mut list = [0; ELEM_LIST_SIZE];
            fill(&mut hw, &mut state);
            fill(&mut sw, &mut state);
            fill(&mut sync, &mut state);
            fill(&mut xfer, &mut state);
            fill(&mut list, &mut state);
            let _ = hw_refine(&mut hw);
            let _ = sw_params(&mut sw, &cfg());
            let _ = sync_ptr_decode(&sync);
            let _ = xferi_decode(&xfer);
            elem_list(&mut list);
            // Keep masks permissive to exercise interval validation as well.
            for offset in [4, 36, 68] {
                write_u32(&mut hw, offset, u32::MAX);
            }
            let _ = hw_refine(&mut hw);
        }
    }
}
