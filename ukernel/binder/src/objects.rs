//! Walk transaction objects and plan copies and pointer fixups.
//! Validation stops at the first invalid object.

use crate::uapi::*;

const EINVAL: i64 = 22;
const EFAULT: i64 = 14;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    Binder {
        at: usize,
        strong: bool,
        flags: u32,
        ptr: u64,
        cookie: u64,
    },
    Handle {
        at: usize,
        strong: bool,
        handle: u32,
    },
    Fd {
        at: usize,
        fd: i32,
    },
    Buffer {
        at: usize,
        src: u64,
        len: u64,
        sg: u64,
        fix: Option<u64>,
    },
    FdArray {
        at: usize,
        src: u64,
        count: u64,
        sg: u64,
    },
    Bad(i64),
}

struct Buffer {
    at: usize,
    src: u64,
    len: u64,
    sg: u64,
    parent: Option<(usize, u64)>,
}

struct Walk<'a> {
    data: &'a [u8],
    buffers: Vec<Option<Buffer>>,
    extra: u64,
    used: u64,
    floor: u64,
    last: Option<usize>,
    min: u64,
}

impl Walk<'_> {
    fn parent(&self, index: u64) -> Result<&Buffer, i64> {
        let index = usize::try_from(index).map_err(|_| EINVAL)?;
        self.buffers
            .get(index)
            .and_then(Option::as_ref)
            .ok_or(EINVAL)
    }

    fn ordered(&self, target: usize, offset: u64) -> bool {
        let Some(mut cur) = self.last else {
            return false;
        };
        // A buffer at data offset zero cannot be fixed into, as golden sg mode 17 shows.
        if self.buffers[cur].as_ref().expect("last buffer").at == 0 {
            return false;
        }
        let mut min = self.min;
        while cur != target {
            let Some((parent, offset)) = self.buffers[cur].as_ref().expect("buffer").parent else {
                return false;
            };
            min = offset + 8;
            cur = parent;
        }
        offset >= min
    }

    fn next(&mut self, off: u64) -> Result<Step, i64> {
        if !off.is_multiple_of(4) {
            return Err(EINVAL);
        }
        if off < self.floor
            || off
                .checked_add(8)
                .is_none_or(|end| end > self.data.len() as u64)
        {
            return Err(EFAULT);
        }
        let at = off as usize;
        let ty = u32_at(self.data, at);
        let size = match ty {
            BINDER_TYPE_BINDER
            | BINDER_TYPE_WEAK_BINDER
            | BINDER_TYPE_HANDLE
            | BINDER_TYPE_WEAK_HANDLE
            | BINDER_TYPE_FD => SIZE_FLAT,
            BINDER_TYPE_PTR => SIZE_BUFFER_OBJECT,
            BINDER_TYPE_FDA => SIZE_FD_ARRAY,
            _ => return Err(EINVAL),
        };
        let end = off.checked_add(size as u64).ok_or(EINVAL)?;
        if end > self.data.len() as u64 {
            return Err(EINVAL);
        }
        self.floor = end;
        let flags = u32_at(self.data, at + 4);
        let word = u64_at(self.data, at + 8);
        let mut buffer = None;
        let step = match ty {
            BINDER_TYPE_BINDER | BINDER_TYPE_WEAK_BINDER => Step::Binder {
                at,
                strong: ty == BINDER_TYPE_BINDER,
                flags,
                ptr: word,
                cookie: u64_at(self.data, at + 16),
            },
            BINDER_TYPE_HANDLE | BINDER_TYPE_WEAK_HANDLE => Step::Handle {
                at,
                strong: ty == BINDER_TYPE_HANDLE,
                handle: word as u32,
            },
            BINDER_TYPE_FD => Step::Fd {
                at,
                fd: word as i32,
            },
            BINDER_TYPE_PTR => {
                let len = u64_at(self.data, at + 16);
                let aligned = len.checked_add(7).ok_or(EINVAL)? & !7;
                let sg = self.used;
                self.used = self.used.checked_add(aligned).ok_or(EINVAL)?;
                if self.used > self.extra {
                    return Err(EINVAL);
                }
                let mut parent = None;
                let mut fix = None;
                if flags & BINDER_BUFFER_FLAG_HAS_PARENT != 0 {
                    let index = u64_at(self.data, at + 24);
                    let offset = u64_at(self.data, at + 32);
                    let p = self.parent(index)?;
                    if p.len < 8 || offset > p.len - 8 || !self.ordered(index as usize, offset) {
                        return Err(EINVAL);
                    }
                    fix = Some(p.sg + offset);
                    parent = Some((index as usize, offset));
                }
                buffer = Some(Buffer {
                    at,
                    src: word,
                    len,
                    sg,
                    parent,
                });
                self.last = Some(self.buffers.len());
                self.min = 0;
                Step::Buffer {
                    at,
                    src: word,
                    len,
                    sg,
                    fix,
                }
            }
            BINDER_TYPE_FDA => {
                let index = u64_at(self.data, at + 16);
                let offset = u64_at(self.data, at + 24);
                let p = self.parent(index)?;
                if !self.ordered(index as usize, offset) || !offset.is_multiple_of(4) {
                    return Err(EINVAL);
                }
                let bytes = word.checked_mul(4).ok_or(EINVAL)?;
                if bytes > p.len || offset > p.len - bytes {
                    return Err(EINVAL);
                }
                let step = Step::FdArray {
                    at,
                    src: p.src.wrapping_add(offset),
                    count: word,
                    sg: p.sg + offset,
                };
                self.last = Some(index as usize);
                self.min = offset + bytes;
                step
            }
            _ => unreachable!("known object type"),
        };
        self.buffers.push(buffer);
        Ok(step)
    }
}

pub fn plan(data: &[u8], offsets: &[u8], extra: u64) -> Vec<Step> {
    if !offsets.len().is_multiple_of(8) || !extra.is_multiple_of(8) {
        return vec![Step::Bad(EINVAL)];
    }
    let mut walk = Walk {
        data,
        buffers: Vec::new(),
        extra,
        used: 0,
        floor: 0,
        last: None,
        min: 0,
    };
    let mut steps = Vec::new();
    for raw in offsets.chunks_exact(8) {
        match walk.next(u64_at(raw, 0)) {
            Ok(step) => steps.push(step),
            Err(errno) => {
                steps.push(Step::Bad(errno));
                break;
            }
        }
    }
    steps
}

pub fn place(step: &Step, bytes: &[u8], data: &mut [u8], extra: &mut [u8], base: u64) {
    let Step::Buffer { at, sg, fix, .. } = *step else {
        return;
    };
    let pointer = (base + sg).to_le_bytes();
    let sg = sg as usize;
    extra[sg..sg + bytes.len()].copy_from_slice(bytes);
    data[at + 8..at + 16].copy_from_slice(&pointer);
    if let Some(fix) = fix {
        let fix = fix as usize;
        extra[fix..fix + 8].copy_from_slice(&pointer);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn flat(ty: u32, word: u64) -> Vec<u8> {
        let mut bytes = vec![0; SIZE_FLAT];
        bytes[..4].copy_from_slice(&ty.to_le_bytes());
        bytes[4..8].copy_from_slice(&0x1234_u32.to_le_bytes());
        bytes[8..16].copy_from_slice(&word.to_le_bytes());
        bytes[16..24].copy_from_slice(&0x5678_u64.to_le_bytes());
        bytes
    }

    fn buffer(len: u64, parent: Option<(u64, u64)>) -> Vec<u8> {
        let mut bytes = vec![0; SIZE_BUFFER_OBJECT];
        bytes[..4].copy_from_slice(&BINDER_TYPE_PTR.to_le_bytes());
        bytes[8..16].copy_from_slice(&0x1000_u64.to_le_bytes());
        bytes[16..24].copy_from_slice(&len.to_le_bytes());
        if let Some((parent, offset)) = parent {
            bytes[4..8].copy_from_slice(&BINDER_BUFFER_FLAG_HAS_PARENT.to_le_bytes());
            bytes[24..32].copy_from_slice(&parent.to_le_bytes());
            bytes[32..40].copy_from_slice(&offset.to_le_bytes());
        }
        bytes
    }

    fn fda(count: u64, parent: u64, offset: u64) -> Vec<u8> {
        let mut bytes = vec![0; SIZE_FD_ARRAY];
        bytes[..4].copy_from_slice(&BINDER_TYPE_FDA.to_le_bytes());
        bytes[8..16].copy_from_slice(&count.to_le_bytes());
        bytes[16..24].copy_from_slice(&parent.to_le_bytes());
        bytes[24..32].copy_from_slice(&offset.to_le_bytes());
        bytes
    }

    fn transaction(objects: &[Vec<u8>]) -> (Vec<u8>, Vec<u8>) {
        let mut data = vec![0; 8];
        let mut offsets = Vec::new();
        for object in objects {
            offsets.extend_from_slice(&(data.len() as u64).to_le_bytes());
            data.extend_from_slice(object);
        }
        (data, offsets)
    }

    fn planned(objects: &[Vec<u8>], extra: u64) -> Vec<Step> {
        let (data, offsets) = transaction(objects);
        plan(&data, &offsets, extra)
    }

    #[test]
    fn flat_objects_preserve_fields_and_decode_low_words() {
        let types = [
            BINDER_TYPE_BINDER,
            BINDER_TYPE_WEAK_BINDER,
            BINDER_TYPE_HANDLE,
            BINDER_TYPE_WEAK_HANDLE,
            BINDER_TYPE_FD,
        ];
        let word = 0x1234_5678_ffff_fffe;
        let objects: Vec<_> = types.iter().map(|&ty| flat(ty, word)).collect();
        assert_eq!(
            planned(&objects, 0),
            vec![
                Step::Binder {
                    at: 8,
                    strong: true,
                    flags: 0x1234,
                    ptr: word,
                    cookie: 0x5678
                },
                Step::Binder {
                    at: 32,
                    strong: false,
                    flags: 0x1234,
                    ptr: word,
                    cookie: 0x5678
                },
                Step::Handle {
                    at: 56,
                    strong: true,
                    handle: 0xffff_fffe
                },
                Step::Handle {
                    at: 80,
                    strong: false,
                    handle: 0xffff_fffe
                },
                Step::Fd { at: 104, fd: -2 },
            ]
        );
    }

    #[test]
    fn pointer_fixups_follow_the_active_parent_chain() {
        let cases = [
            (vec![None, Some((0, 16)), Some((0, 8))], Some(2)),
            (vec![None, Some((0, 8)), Some((0, 16))], None),
            (vec![None, Some((0, 8)), Some((0, 8))], Some(2)),
            (vec![None, Some((0, 8)), Some((1, 0)), Some((0, 16))], None),
            (
                vec![None, Some((0, 8)), Some((1, 0)), Some((0, 8))],
                Some(3),
            ),
            (
                vec![None, Some((0, 8)), Some((0, 16)), Some((1, 0))],
                Some(3),
            ),
            (vec![None, None, Some((0, 8))], Some(2)),
        ];
        for (parents, bad) in cases {
            let objects: Vec<_> = parents.iter().map(|&parent| buffer(32, parent)).collect();
            let steps = planned(&objects, 1024);
            let count = bad.unwrap_or(parents.len());
            let mut expected: Vec<_> = parents[..count]
                .iter()
                .enumerate()
                .map(|(i, parent)| Step::Buffer {
                    at: 8 + i * SIZE_BUFFER_OBJECT,
                    src: 0x1000,
                    len: 32,
                    sg: i as u64 * 32,
                    fix: parent.map(|(p, offset)| p * 32 + offset),
                })
                .collect();
            if bad.is_some() {
                expected.push(Step::Bad(EINVAL));
            }
            assert_eq!(steps, expected, "{parents:?}");
        }
    }

    #[test]
    fn fd_arrays_use_the_parent_copy_and_advance_the_order() {
        let steps = planned(
            &[
                buffer(32, None),
                buffer(32, Some((0, 8))),
                fda(2, 1, 8),
                fda(1, 1, 16),
                fda(0, 1, 20),
            ],
            64,
        );
        assert_eq!(
            steps[2..],
            [
                Step::FdArray {
                    at: 88,
                    src: 0x1008,
                    count: 2,
                    sg: 40
                },
                Step::FdArray {
                    at: 120,
                    src: 0x1010,
                    count: 1,
                    sg: 48
                },
                Step::FdArray {
                    at: 152,
                    src: 0x1014,
                    count: 0,
                    sg: 52
                },
            ]
        );
        assert_eq!(
            planned(&[buffer(32, None), fda(2, 0, 8), fda(1, 0, 12)], 32)[2],
            Step::Bad(EINVAL)
        );
        assert_eq!(
            planned(
                &[buffer(32, None), buffer(32, Some((0, 8))), fda(1, 0, 0)],
                64
            )[2],
            Step::Bad(EINVAL)
        );
    }

    #[test]
    fn fd_arrays_validate_alignment_count_bounds_and_parent() {
        for (count, parent, offset) in [
            (2, 0, 7),
            (1 << 40, 0, 0),
            (u64::MAX, 0, 0),
            (1, 1, 0),
            (1, 5, 0),
            (1, u64::MAX, 0),
            (9, 0, 0),
            (2, 0, 28),
        ] {
            assert_eq!(
                planned(&[buffer(32, None), fda(count, parent, offset)], 32)[1],
                Step::Bad(EINVAL),
                "{count}, {parent}, {offset}"
            );
        }
        assert_eq!(
            planned(&[flat(BINDER_TYPE_FD, 1), fda(1, 0, 0)], 0)[1],
            Step::Bad(EINVAL)
        );
        assert_eq!(planned(&[fda(0, 0, 0)], 0), [Step::Bad(EINVAL)]);
        assert!(matches!(
            planned(&[buffer(32, None), fda(0, 0, 32)], 32)[1],
            Step::FdArray {
                count: 0,
                sg: 32,
                ..
            }
        ));
        assert_eq!(
            planned(&[buffer(32, None), fda(0, 0, 36)], 32)[1],
            Step::Bad(EINVAL)
        );
    }

    #[test]
    fn pointer_parents_and_extra_space_are_validated() {
        for (len, parent, offset) in [
            (32, 1, 0),
            (32, 5, 0),
            (32, u64::MAX, 0),
            (24, 0, 24),
            (7, 0, 0),
            (32, 0, u64::MAX),
        ] {
            assert_eq!(
                planned(
                    &[buffer(len, None), buffer(32, Some((parent, offset)))],
                    128
                )[1],
                Step::Bad(EINVAL)
            );
        }
        assert_eq!(
            planned(&[flat(BINDER_TYPE_BINDER, 1), buffer(32, Some((0, 0)))], 32)[1],
            Step::Bad(EINVAL)
        );
        assert_eq!(
            planned(&[buffer(32, None), buffer(32, Some((0, 8)))], 56)[1],
            Step::Bad(EINVAL)
        );
        assert_eq!(planned(&[buffer(32, None)], 49), [Step::Bad(EINVAL)]);
        assert_eq!(
            planned(&[buffer(u64::MAX, None)], u64::MAX - 7),
            [Step::Bad(EINVAL)]
        );
        assert_eq!(
            planned(&[buffer(u64::MAX - 7, None), buffer(8, None)], u64::MAX - 7)[1],
            Step::Bad(EINVAL)
        );
        assert_eq!(
            planned(
                &[buffer(32, None), buffer(20, Some((0, 4))), buffer(0, None)],
                56
            )[1..],
            [
                Step::Buffer {
                    at: 48,
                    src: 0x1000,
                    len: 20,
                    sg: 32,
                    fix: Some(4)
                },
                Step::Buffer {
                    at: 88,
                    src: 0x1000,
                    len: 0,
                    sg: 56,
                    fix: None
                },
            ]
        );
    }

    #[test]
    fn root_fields_and_other_flag_bits_are_ignored() {
        let mut root = buffer(8, Some((u64::MAX, u64::MAX)));
        root[4..8].copy_from_slice(&0x8000_0000_u32.to_le_bytes());
        assert_eq!(
            planned(&[root], 8),
            [Step::Buffer {
                at: 8,
                src: 0x1000,
                len: 8,
                sg: 0,
                fix: None,
            }]
        );
        let mut child = buffer(8, Some((0, 0)));
        child[4..8].copy_from_slice(&0x8000_0001_u32.to_le_bytes());
        assert!(matches!(
            planned(&[buffer(8, None), child], 16)[1],
            Step::Buffer { fix: Some(0), .. }
        ));
    }

    #[test]
    fn zero_data_offset_quirk_rejects_fixups() {
        let mut data = buffer(32, None);
        data.extend(buffer(32, Some((0, 0))));
        let offsets = [0_u64.to_le_bytes(), 40_u64.to_le_bytes()].concat();
        assert_eq!(
            plan(&data, &offsets, 64),
            [
                Step::Buffer {
                    at: 0,
                    src: 0x1000,
                    len: 32,
                    sg: 0,
                    fix: None
                },
                Step::Bad(EINVAL),
            ]
        );
        data.truncate(40);
        data.extend(fda(1, 0, 0));
        assert_eq!(plan(&data, &offsets, 32)[1], Step::Bad(EINVAL));
    }

    #[test]
    fn malformed_offsets_and_objects_stop_at_the_first_error() {
        assert!(plan(&[], &[], 0).is_empty());
        assert_eq!(plan(&[], &[0; 7], 0), [Step::Bad(EINVAL)]);
        assert_eq!(plan(&[], &[], 1), [Step::Bad(EINVAL)]);
        let data = flat(BINDER_TYPE_BINDER, 1);
        for (off, errno) in [
            (1, EINVAL),
            (2, EINVAL),
            (20, EFAULT),
            (24, EFAULT),
            (u64::MAX - 3, EFAULT),
            (4, EINVAL),
        ] {
            assert_eq!(plan(&data, &off.to_le_bytes(), 0), [Step::Bad(errno)]);
        }
        assert_eq!(plan(&[0; 8], &0_u64.to_le_bytes(), 0), [Step::Bad(EINVAL)]);
        for (ty, size) in [
            (BINDER_TYPE_BINDER, SIZE_FLAT),
            (BINDER_TYPE_WEAK_BINDER, SIZE_FLAT),
            (BINDER_TYPE_HANDLE, SIZE_FLAT),
            (BINDER_TYPE_WEAK_HANDLE, SIZE_FLAT),
            (BINDER_TYPE_FD, SIZE_FLAT),
            (BINDER_TYPE_PTR, SIZE_BUFFER_OBJECT),
            (BINDER_TYPE_FDA, SIZE_FD_ARRAY),
        ] {
            let mut data = vec![0; size - 1];
            data[..4].copy_from_slice(&ty.to_le_bytes());
            assert_eq!(plan(&data, &0_u64.to_le_bytes(), 64), [Step::Bad(EINVAL)]);
        }
        let (mut data, _) = transaction(&[flat(BINDER_TYPE_FD, 7), flat(BINDER_TYPE_FD, 8)]);
        for second in [8_u64, 12, 28] {
            let offsets = [
                8_u64.to_le_bytes(),
                second.to_le_bytes(),
                1_u64.to_le_bytes(),
            ]
            .concat();
            assert_eq!(
                plan(&data, &offsets, 0),
                [Step::Fd { at: 8, fd: 7 }, Step::Bad(EFAULT)]
            );
        }
        data[32..36].fill(0);
        let offsets = [
            8_u64.to_le_bytes(),
            32_u64.to_le_bytes(),
            1_u64.to_le_bytes(),
        ]
        .concat();
        assert_eq!(
            plan(&data, &offsets, 0),
            [Step::Fd { at: 8, fd: 7 }, Step::Bad(EINVAL)]
        );
    }

    #[test]
    fn offsets_need_only_four_byte_alignment() {
        let mut data = vec![0; 4];
        data.extend(flat(BINDER_TYPE_FD, 3));
        assert_eq!(
            plan(&data, &4_u64.to_le_bytes(), 0),
            [Step::Fd { at: 4, fd: 3 }]
        );
    }

    #[test]
    fn fd_array_source_address_wraps() {
        let mut root = buffer(32, None);
        root[8..16].copy_from_slice(&(u64::MAX - 3).to_le_bytes());
        assert_eq!(
            planned(&[root, fda(1, 0, 8)], 32)[1],
            Step::FdArray {
                at: 48,
                src: 4,
                count: 1,
                sg: 8
            }
        );
    }

    #[test]
    fn placement_copies_bytes_and_fixes_both_pointers() {
        let (mut data, offsets) = transaction(&[buffer(32, None), buffer(20, Some((0, 4)))]);
        let steps = plan(&data, &offsets, 56);
        let mut extra = vec![0xcc; 56];
        place(&steps[0], &[0xaa; 32], &mut data, &mut extra, 0x2000);
        place(&steps[1], &[0xbb; 20], &mut data, &mut extra, 0x2000);
        assert_eq!(u64_at(&data, 16), 0x2000);
        assert_eq!(u64_at(&data, 56), 0x2020);
        let mut expected = vec![0xaa; 32];
        expected[4..12].copy_from_slice(&0x2020_u64.to_le_bytes());
        expected.extend([0xbb; 20]);
        expected.extend([0xcc; 4]);
        assert_eq!(extra, expected);
        let before = data.clone();
        for step in [
            Step::Binder {
                at: usize::MAX,
                strong: true,
                flags: 0,
                ptr: 0,
                cookie: 0,
            },
            Step::Handle {
                at: usize::MAX,
                strong: true,
                handle: 0,
            },
            Step::Fd {
                at: usize::MAX,
                fd: 0,
            },
            Step::FdArray {
                at: usize::MAX,
                src: 0,
                count: 1,
                sg: u64::MAX,
            },
            Step::Bad(EINVAL),
        ] {
            place(&step, &[], &mut data, &mut extra, 0x2000);
        }
        assert_eq!(data, before);
        assert_eq!(extra, expected);
    }
}
