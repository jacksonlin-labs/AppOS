//! Image-root boot inputs. Never publish the developer's adb key.
//! M4-04 (CR M4-04-1): without `androidboot.qemu.virtiowifi`, as an emulator started
//! without VirtioWifi: there is no wlan0 here, and with it init.ranchu.rc starts
//! ranchu-net, whose dhcpclient_wifi exits every 5 s for want of one.
//! M9-04: `androidboot.vbmeta.*` comes from the store's `layout.json` via
//! `crate::layoutfacts::bootconfig_text` instead of hardcoded Android 14 constants.
use crate::{
    channel::Call,
    shm::NodeAttrs,
    vfs::{File, OpenFile, Vfs},
};
use appos_proto::NODE_F_SYNC;
use appos_unpack::facts::LayoutFacts;
use std::sync::Arc;

pub const CMDLINE: &str = "console=ttynull stack_depot_disable=on cgroup_disable=pressure kasan.page_alloc.sample=10 kasan.stacktrace=off kvm-arm.mode=protected bootconfig ioremap_guard 8250.nr_uarts=1 no_timer_check console=ttyAMA0,38400 keep_bootcon earlyprintk=ttyAMA0 loop.max_part=7 printk.devkmsg=on bootconfig mac80211_hwsim.radios=0\n";

/// M3-07: an instance whose service attached to the App's display boots as the emulator
/// does without `-no-boot-anim`: `androidboot.debug.sf.nobootanimation = "1"` reads `"0"`,
/// so SurfaceFlinger's bootanim draws a first frame. Without a display it stays `"1"`.
static DISPLAY: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

pub fn set_display(on: bool) {
    DISPLAY.store(on, std::sync::atomic::Ordering::Relaxed);
}

pub(crate) fn copy_text(text: &[u8], pos: u64, out: &mut [u8]) -> usize {
    let pos = pos.min(text.len() as u64) as usize;
    let n = out.len().min(text.len() - pos);
    out[..n].copy_from_slice(&text[pos..pos + n]);
    n
}

struct Text(Arc<str>);
impl File for Text {
    fn read(&self, _: &OpenFile, _: &Call, pos: u64, out: &mut [u8]) -> Result<usize, i64> {
        Ok(copy_text(self.0.as_bytes(), pos, out))
    }
    fn write(&self, _: &OpenFile, _: &Call, _: u64, _: &[u8]) -> Result<usize, i64> {
        Err(-i64::from(libc::EACCES))
    }
}

pub fn register(vfs: &Arc<Vfs>, layout: Option<&LayoutFacts>) {
    let boot_no_display: Arc<str> = crate::layoutfacts::bootconfig_text(layout, false).into();
    let boot_with_display: Arc<str> = crate::layoutfacts::bootconfig_text(layout, true).into();
    let cmdline: Arc<str> = CMDLINE.into();

    for (i, path) in ["/proc/bootconfig", "/proc/cmdline"].into_iter().enumerate() {
        let attrs = NodeAttrs {
            path: path.into(),
            link: None,
            mode: libc::S_IFREG | 0o444,
            rdev: 0,
            uid: 0,
            gid: 0,
            flags: NODE_F_SYNC,
            dev: 5,
            ino: 0x20800 + i as u64,
            size: 0,
        };
        let no_disp = boot_no_display.clone();
        let with_disp = boot_with_display.clone();
        let cmd = cmdline.clone();
        let open = move |flags: u32| -> Result<Arc<dyn File>, i64> {
            if flags & libc::O_ACCMODE as u32 != 0 {
                return Err(-i64::from(libc::EACCES));
            }
            let text = if i == 0 {
                if DISPLAY.load(std::sync::atomic::Ordering::Relaxed) {
                    with_disp.clone()
                } else {
                    no_disp.clone()
                }
            } else {
                cmd.clone()
            };
            Ok(Arc::new(Text(text)))
        };
        vfs.register(&attrs, Arc::new(open))
            .expect("boot input node");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use appos_unpack::facts::GOLDEN_AOSP34_JSON;

    const GOLDEN_BOOTCONFIG: &str = include_str!("../golden/aosp34-bootconfig.txt");
    const NO_ANIM: &str = "androidboot.debug.sf.nobootanimation = \"1\"\n";
    const ANIM: &str = "androidboot.debug.sf.nobootanimation = \"0\"\n";

    #[test]
    fn display_turns_the_boot_animation_on() {
        let facts = LayoutFacts::parse(GOLDEN_AOSP34_JSON).unwrap();
        let base = crate::layoutfacts::bootconfig_text(Some(&facts), false);
        assert_eq!(base, GOLDEN_BOOTCONFIG);
        assert!(base.contains(NO_ANIM));
        let shown = crate::layoutfacts::bootconfig_text(Some(&facts), true);
        assert!(shown.contains(ANIM) && !shown.contains(NO_ANIM));
        assert_eq!(shown.len(), base.len());
        assert_eq!(shown.replacen(ANIM, NO_ANIM, 1), base);
    }

    #[test]
    fn bootconfig_uses_layout_vbmeta() {
        let mut facts = LayoutFacts::parse(GOLDEN_AOSP34_JSON).unwrap();
        facts.vbmeta.as_mut().unwrap().digest = "836f26adcab3883794ba405c6bf019f74afbdc3c9d76bdb26cb1ea1672ffa8e8".into();
        facts.vbmeta.as_mut().unwrap().size = 6720;
        let text = crate::layoutfacts::bootconfig_text(Some(&facts), false);
        assert!(text.contains("androidboot.vbmeta.digest = \"836f26adcab3883794ba405c6bf019f74afbdc3c9d76bdb26cb1ea1672ffa8e8\"\n"));
        assert!(text.contains("androidboot.vbmeta.size = \"6720\"\n"));
        assert_eq!(text.lines().count(), 28);

        let no_vbmeta = crate::layoutfacts::bootconfig_text(None, false);
        assert!(!no_vbmeta.contains("androidboot.vbmeta."));
        assert_eq!(no_vbmeta.lines().count(), 25);
    }

    #[test]
    fn captured_cmdline() {
        assert_eq!(CMDLINE, concat!(
            "console=ttynull stack_depot_disable=on cgroup_disable=pressure ",
            "kasan.page_alloc.sample=10 kasan.stacktrace=off kvm-arm.mode=protected ",
            "bootconfig ioremap_guard 8250.nr_uarts=1 no_timer_check ",
            "console=ttyAMA0,38400 keep_bootcon earlyprintk=ttyAMA0 loop.max_part=7 ",
            "printk.devkmsg=on bootconfig mac80211_hwsim.radios=0\n"));
    }
}
