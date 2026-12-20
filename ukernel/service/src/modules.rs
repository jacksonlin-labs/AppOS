//! Instance-local module illusion. ELF metadata is inspected; no module code executes.
use std::fmt::Write as _;

fn canonical(name: &str) -> String {
    name.replace('-', "_")
}
fn module_name(name: &str) -> Result<String, i32> {
    if name.is_empty()
        || name.len() >= 56
        || name == "."
        || name == ".."
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-.".contains(&b))
    {
        return Err(libc::ENOEXEC);
    }
    Ok(canonical(name))
}
fn bytes(b: &[u8], off: u64, len: u64) -> Result<&[u8], i32> {
    let end = off.checked_add(len).ok_or(libc::ENOEXEC)?;
    if end > b.len() as u64 {
        return Err(libc::ENOEXEC);
    }
    Ok(&b[off as usize..end as usize])
}
fn u16at(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes(b[off..off + 2].try_into().unwrap())
}
fn u32at(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(b[off..off + 4].try_into().unwrap())
}
fn u64at(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(b[off..off + 8].try_into().unwrap())
}
fn cstr(b: &[u8]) -> Result<&str, i32> {
    let end = b.iter().position(|&b| b == 0).ok_or(libc::ENOEXEC)?;
    std::str::from_utf8(&b[..end]).map_err(|_| libc::ENOEXEC)
}

#[derive(Debug, PartialEq, Eq)]
pub struct Info {
    pub name: String,
    pub depends: Vec<String>,
}
pub fn parse(image: &[u8]) -> Result<Info, i32> {
    let h = bytes(image, 0, 64)?;
    if &h[..4] != b"\x7fELF" || h[4] != 2 || h[5] != 1 || h[6] != 1 {
        return Err(libc::ENOEXEC);
    }
    let off = u64at(h, 40);
    let stride = u16at(h, 58) as usize;
    let count = u16at(h, 60) as usize;
    let strings = u16at(h, 62) as usize;
    if stride != 64 || count == 0 || strings >= count {
        return Err(libc::ENOEXEC);
    }
    let sections = bytes(image, off, (stride * count) as u64)?;
    let sh = &sections[strings * stride..][..stride];
    let names = bytes(image, u64at(sh, 24), u64at(sh, 32))?;
    let mut modinfo = None;
    let mut this_module = None;
    for sh in sections.chunks_exact(stride) {
        let start = u32at(sh, 0) as usize;
        let name = cstr(names.get(start..).ok_or(libc::ENOEXEC)?)?;
        if name == ".modinfo" || name == ".gnu.linkonce.this_module" {
            let data = bytes(image, u64at(sh, 24), u64at(sh, 32))?;
            if name == ".modinfo" {
                modinfo = Some(data);
            } else {
                this_module = Some(data);
            }
        }
    }
    let info = modinfo.ok_or(libc::ENOEXEC)?;
    let mut name = None;
    let mut depends = Vec::new();
    for item in info.split(|&b| b == 0).filter(|b| !b.is_empty()) {
        if let Some(value) = item.strip_prefix(b"name=") {
            name = Some(module_name(
                std::str::from_utf8(value).map_err(|_| libc::ENOEXEC)?,
            )?);
        } else if let Some(value) = item.strip_prefix(b"depends=") {
            for dep in value.split(|&b| b == b',').filter(|b| !b.is_empty()) {
                let dep = module_name(std::str::from_utf8(dep).map_err(|_| libc::ENOEXEC)?)?;
                if !depends.contains(&dep) {
                    depends.push(dep);
                }
            }
        }
    }
    if name.is_none() {
        // ELF64 struct module: enum state + alignment, list_head, then name[56].
        let data = this_module.ok_or(libc::ENOEXEC)?;
        name = Some(module_name(cstr(bytes(data, 24, 56)?)?)?);
    }
    Ok(Info {
        name: name.unwrap(),
        depends,
    })
}

#[derive(Debug)]
pub(crate) struct Module {
    info: Info,
    pub size: u64,
    pub refcount: u32,
    #[allow(dead_code)] // Retained for future parameter projection; never applied to the host.
    params: Vec<u8>,
}
#[derive(Default, Debug)]
pub struct Table {
    loaded: Vec<Module>,
}
impl Table {
    pub fn get(&self, name: &str) -> Option<&Module> {
        self.loaded.iter().find(|m| m.info.name == canonical(name))
    }
    pub fn load(&mut self, image: &[u8], params: Vec<u8>, flags: u32) -> Result<String, i32> {
        if flags & !3 != 0 {
            return Err(libc::EINVAL);
        }
        let info = parse(image)?;
        if self.get(&info.name).is_some() {
            return Err(libc::EEXIST);
        }
        if info.depends.iter().any(|dep| self.get(dep).is_none()) {
            return Err(libc::ENOENT);
        }
        for m in &mut self.loaded {
            if info.depends.contains(&m.info.name) {
                m.refcount += 1;
            }
        }
        let name = info.name.clone();
        self.loaded.push(Module {
            info,
            size: (image.len() as u64).div_ceil(4096) * 4096,
            refcount: 0,
            params,
        });
        Ok(name)
    }
    pub fn delete(&mut self, name: &str, flags: u32) -> Result<(), i32> {
        if flags & !((libc::O_NONBLOCK | libc::O_TRUNC) as u32) != 0 {
            return Err(libc::EINVAL);
        }
        let at = self
            .loaded
            .iter()
            .position(|m| m.info.name == canonical(name))
            .ok_or(libc::ENOENT)?;
        if self.loaded[at].refcount != 0 {
            return Err(libc::EWOULDBLOCK);
        }
        let removed = self.loaded.remove(at);
        for m in &mut self.loaded {
            if removed.info.depends.contains(&m.info.name) {
                m.refcount -= 1;
            }
        }
        Ok(())
    }
    pub fn text(&self) -> String {
        let mut out = String::new();
        for m in self.loaded.iter().rev() {
            let mut deps = String::new();
            for user in self
                .loaded
                .iter()
                .rev()
                .filter(|user| user.info.depends.contains(&m.info.name))
            {
                write!(deps, "{},", user.info.name).unwrap();
            }
            if deps.is_empty() {
                deps.push('-');
            }
            writeln!(
                out,
                "{} {} {} {} Live 0x0000000000000000 (E)",
                m.info.name, m.size, m.refcount, deps
            )
            .unwrap();
        }
        out
    }
}

/// The files to insmod for a `modules.load`, as libmodprobe's `InsmodWithDeps` does it:
/// a module's `modules.dep` line lists what it needs, and the last of those goes first.
/// Names are as the lists give them, relative to the modules directory.
pub fn boot_order(load: &str, dep: &str) -> Vec<String> {
    // modules.dep names files by path, modules.load by name: the file name is the key.
    fn base(p: &str) -> &str {
        p.rsplit('/').next().unwrap_or(p)
    }
    let mut deps: std::collections::HashMap<&str, Vec<&str>> = std::collections::HashMap::new();
    for line in dep.lines() {
        if let Some((module, needs)) = line.split_once(':') {
            deps.insert(base(module.trim()), needs.split_whitespace().map(base).collect());
        }
    }
    fn visit<'a>(m: &'a str, deps: &std::collections::HashMap<&'a str, Vec<&'a str>>, out: &mut Vec<String>, depth: usize) {
        if depth > 64 || out.iter().any(|o| o == m) {
            return;
        }
        for d in deps.get(m).map(Vec::as_slice).unwrap_or(&[]).iter().rev() {
            visit(d, deps, out, depth + 1);
        }
        if !out.iter().any(|o| o == m) {
            out.push(m.to_owned());
        }
    }
    let mut out = Vec::new();
    for m in load.lines().map(str::trim).filter(|l| !l.is_empty()) {
        visit(m, &deps, &mut out, 0);
    }
    out
}

#[cfg(test)]
mod tests {
    #[test]
    fn boot_order_puts_deps_first() {
        let load = "a.ko
b.ko
c.ko
";
        let dep = "/m/a.ko:
/m/b.ko: /m/d.ko /m/e.ko
/m/e.ko: /m/d.ko
/m/c.ko: /m/a.ko
/m/d.ko:
";
        assert_eq!(super::boot_order(load, dep), ["a.ko", "d.ko", "e.ko", "b.ko", "c.ko"]);
    }
    use super::*;
    fn put(b: &mut [u8], off: usize, n: u64, width: usize) {
        b[off..off + width].copy_from_slice(&n.to_le_bytes()[..width]);
    }
    fn elf(info: &[u8], fallback: Option<&str>) -> Vec<u8> {
        let names = b"\0.shstrtab\0.modinfo\0.gnu.linkonce.this_module\0";
        let mut b = vec![0; 64 + 4 * 64];
        b[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        put(&mut b, 40, 64, 8);
        put(&mut b, 58, 64, 2);
        put(&mut b, 60, 4, 2);
        put(&mut b, 62, 1, 2);
        for (idx, name, data) in [(1, 1, names.as_slice()), (2, 11, info)] {
            let len = b.len() as u64;
            put(&mut b, 64 + idx * 64, name, 4);
            put(&mut b, 64 + idx * 64 + 24, len, 8);
            put(&mut b, 64 + idx * 64 + 32, data.len() as u64, 8);
            b.extend_from_slice(data);
        }
        if let Some(name) = fallback {
            let len = b.len() as u64;
            put(&mut b, 64 + 3 * 64, 20, 4);
            put(&mut b, 64 + 3 * 64 + 24, len, 8);
            put(&mut b, 64 + 3 * 64 + 32, 80, 8);
            b.resize(b.len() + 80, 0);
            b[len as usize + 24..len as usize + 24 + name.len()].copy_from_slice(name.as_bytes());
        }
        b
    }
    #[test]
    fn modinfo_and_fallback() {
        let b = elf(
            b"license=GPL\0name=appos-b\0depends=appos-a,other,appos_a\0",
            None,
        );
        assert_eq!(
            parse(&b),
            Ok(Info {
                name: "appos_b".into(),
                depends: vec!["appos_a".into(), "other".into()]
            })
        );
        assert_eq!(
            parse(&elf(b"depends=\0", Some("virtio_blk"))).unwrap().name,
            "virtio_blk"
        );
        assert_eq!(
            parse(&elf(b"name=preferred\0", Some("other")))
                .unwrap()
                .name,
            "preferred"
        );
        assert_eq!(parse(&elf(b"depends=\0", None)), Err(libc::ENOEXEC));
    }
    #[test]
    fn malformed_elf() {
        let valid = elf(b"name=a\0depends=\0", None);
        for end in 0..valid.len() {
            assert_eq!(parse(&valid[..end]), Err(libc::ENOEXEC), "{end}");
        }
        for (off, val, width) in [
            (4, 1, 1),
            (5, 2, 1),
            (40, u64::MAX, 8),
            (58, 63, 2),
            (62, 4, 2),
            (64 + 2 * 64, 1, 4),
            (64 + 2 * 64 + 32, u64::MAX, 8),
        ] {
            let mut b = valid.clone();
            put(&mut b, off, val, width);
            assert_eq!(parse(&b), Err(libc::ENOEXEC));
        }
        for name in ["", "../escape", "a\nb", ".", ".."] {
            assert_eq!(
                parse(&elf(format!("name={name}\0").as_bytes(), None)),
                Err(libc::ENOEXEC)
            );
        }
    }
    #[test]
    fn load_unload_and_proc_text() {
        let a = elf(b"name=usbip_core\0depends=\0", None);
        let b = elf(b"name=vhci-hcd\0depends=usbip-core\0", None);
        let mut t = Table::default();
        assert_eq!(t.load(&b, vec![], 0), Err(libc::ENOENT));
        assert!(t.text().is_empty());
        t.load(&a, b"debug=1".to_vec(), 3).unwrap();
        t.load(&b, vec![], 0).unwrap();
        assert_eq!(t.get("usbip-core").unwrap().params, b"debug=1");
        assert_eq!(t.text(), "vhci_hcd 4096 0 - Live 0x0000000000000000 (E)\nusbip_core 4096 1 vhci_hcd, Live 0x0000000000000000 (E)\n");
        assert_eq!(t.load(&a, vec![], 0), Err(libc::EEXIST));
        assert_eq!(
            t.delete("usbip_core", libc::O_TRUNC as u32),
            Err(libc::EWOULDBLOCK)
        );
        assert_eq!(t.delete("vhci_hcd", 1), Err(libc::EINVAL));
        t.delete("vhci-hcd", libc::O_NONBLOCK as u32).unwrap();
        assert_eq!(t.get("usbip_core").unwrap().refcount, 0);
        t.delete("usbip-core", 0).unwrap();
        assert!(t.text().is_empty());
        assert_eq!(t.delete("usbip_core", 0), Err(libc::ENOENT));
        assert_eq!(t.load(&a, vec![], 4), Err(libc::EINVAL));
        let mut big = a;
        big.resize(4097, 0);
        t.load(&big, vec![], 0).unwrap();
        assert_eq!(t.get("usbip_core").unwrap().size, 8192);
    }
    #[test]
    fn captured_format_and_reverse_holders() {
        let mut core = elf(b"name=usbip_core\0depends=\0", None);
        core.resize(28672, 0);
        let mut vhci = elf(b"name=vhci_hcd\0depends=usbip_core\0", None);
        vhci.resize(40960, 0);
        let mut t = Table::default();
        t.load(&core, vec![], 0).unwrap();
        t.load(&vhci, vec![], 0).unwrap();
        assert_eq!(t.text(), "vhci_hcd 40960 0 - Live 0x0000000000000000 (E)\nusbip_core 28672 1 vhci_hcd, Live 0x0000000000000000 (E)\n");
        let extra = elf(b"name=extra\0depends=usbip_core,vhci_hcd\0", None);
        t.load(&extra, vec![], 0).unwrap();
        assert!(t
            .text()
            .ends_with("usbip_core 28672 2 extra,vhci_hcd, Live 0x0000000000000000 (E)\n"));
        t.delete("extra", 0).unwrap();
        assert_eq!(t.get("usbip_core").unwrap().refcount, 1);
        assert_eq!(t.get("vhci_hcd").unwrap().refcount, 0);
    }
}
