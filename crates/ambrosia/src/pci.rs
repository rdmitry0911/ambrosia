//! A PCI function's memory BARs as the firmware before Ambrosia assigned
//! them, for `DeviceTree` > `Add` > `PciFunction` (`config.rs`): where each
//! BAR is, how large, and the ranges in it a device tree node's `reg` names.
//!
//! On a machine whose firmware enumerates PCIe before Ambrosia runs, such as
//! AAVMF on QEMU's `virt`, every BAR has its address when Ambrosia starts, and
//! the kernel keeps an address it finds on the root bus. A kernel driver that
//! attaches to a device tree node, not to the PCI function, finds its
//! registers through the node's `reg`, so the node must name the address the
//! BAR has. Nothing turns the function's memory decoding on for such a driver,
//! since no PCI driver of the kernel's owns the function, so Ambrosia turns it
//! on, with bus mastering, as a PCI driver's start would ([`enable`]).
//!
//! The accesses go through [`ConfigSpace`], which the firmware implements on
//! its ECAM; the logic here touches no machine.

use crate::config::PciFunction;
use alloc::vec::Vec;
use core::fmt;

/// A function's place on the bus: bus, device and function.
pub type Bdf = (u8, u8, u8);

/// The configuration space of the functions on the bus.
pub trait ConfigSpace {
    /// The 32-bit register at `offset`, a multiple of 4, of function `at`;
    /// all ones where there is no function.
    fn read32(&mut self, at: Bdf, offset: u16) -> u32;
    /// Writes `v` to the 32-bit register at `offset` of function `at`.
    fn write32(&mut self, at: Bdf, offset: u16, v: u32);
}

/// The command register's memory decoding bit.
pub const COMMAND_MEMORY: u16 = 1 << 1;
/// The command register's bus mastering bit.
pub const COMMAND_BUS_MASTER: u16 = 1 << 2;

const ID: u16 = 0x00;
const COMMAND: u16 = 0x04;
const HEADER_TYPE_DWORD: u16 = 0x0c;
const BAR0: u16 = 0x10;

/// Why a `PciFunction` names no ranges Ambrosia can give a node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// No function answers at its place.
    NoFunction,
    /// The function is not an endpoint (header type 0): its header type.
    NotEndpoint(u8),
    /// The BAR is the upper half of a 64-bit BAR before it: its index.
    UpperHalf(u8),
    /// The BAR is not implemented, or is an I/O BAR: its index.
    NotMemory(u8),
    /// The BAR has no address: its index.
    Unassigned(u8),
    /// The BAR does not lie wholly inside the PCIe memory window: its index.
    OutsideWindow(u8),
    /// A range runs past the end of its BAR: the range's index in `Bars`.
    PastBar(usize),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::NoFunction => f.write_str("no function answers there"),
            Error::NotEndpoint(t) => write!(f, "header type {t:#x}, not an endpoint's 0"),
            Error::UpperHalf(b) => write!(f, "BAR{b} is the upper half of a 64-bit BAR"),
            Error::NotMemory(b) => write!(f, "BAR{b} is not a memory BAR"),
            Error::Unassigned(b) => write!(f, "BAR{b} has no address"),
            Error::OutsideWindow(b) => write!(f, "BAR{b} is not inside the PCIe memory window"),
            Error::PastBar(i) => write!(f, "Bars[{i}] runs past the end of its BAR"),
        }
    }
}

/// A memory BAR: its index, address and size.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bar {
    /// Its index, 0 to 5.
    pub index: u8,
    /// Its address.
    pub base: u64,
    /// Its size, a power of two.
    pub size: u64,
}

/// What [`resolve`] found: each range's physical address and size, in the
/// order of `Bars`, and each range's BAR.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Found {
    /// The ranges, `(address, size)`.
    pub ranges: Vec<(u64, u64)>,
    /// The BAR each range is in.
    pub bars: Vec<Bar>,
}

/// Reads, sizes and checks the BARs `f` names, each inside `window`, the PCIe
/// memory window `(base, size)`, and gives the ranges `f` takes from them.
/// It sizes a BAR as the PCI specification says, with the function's
/// decoding off and its BAR and command register put back after, and
/// changes nothing else.
pub fn resolve(
    cs: &mut impl ConfigSpace,
    f: &PciFunction,
    window: (u64, u64),
) -> Result<Found, Error> {
    let at = (f.bus, f.device, f.function);
    if cs.read32(at, ID) & 0xffff == 0xffff {
        return Err(Error::NoFunction);
    }
    let header = ((cs.read32(at, HEADER_TYPE_DWORD) >> 16) & 0x7f) as u8;
    if header != 0 {
        return Err(Error::NotEndpoint(header));
    }
    let mut found = Found {
        ranges: Vec::with_capacity(f.bars.len()),
        bars: Vec::with_capacity(f.bars.len()),
    };
    for (i, r) in f.bars.iter().enumerate() {
        let bar = memory_bar(cs, at, r.bar)?;
        let end = bar.base.checked_add(bar.size);
        let window_end = window.0.checked_add(window.1);
        let inside =
            matches!((end, window_end), (Some(e), Some(we)) if bar.base >= window.0 && e <= we);
        if !inside {
            return Err(Error::OutsideWindow(r.bar));
        }
        match r.offset.checked_add(r.size) {
            Some(e) if e <= bar.size => {}
            _ => return Err(Error::PastBar(i)),
        }
        found.ranges.push((bar.base + r.offset, r.size));
        found.bars.push(bar);
    }
    Ok(found)
}

/// BAR `index` of `at`, which must be a memory BAR with an address.
fn memory_bar(cs: &mut impl ConfigSpace, at: Bdf, index: u8) -> Result<Bar, Error> {
    if index > 5 {
        return Err(Error::NotMemory(index));
    }
    // A 64-bit BAR takes the next one as its upper half, so walk from BAR 0.
    let mut i = 0u8;
    while i < index {
        let v = cs.read32(at, bar_offset(i));
        i += if v & 1 == 0 && (v >> 1) & 3 == 2 {
            2
        } else {
            1
        };
    }
    if i != index {
        return Err(Error::UpperHalf(index));
    }
    let off = bar_offset(index);
    let low = cs.read32(at, off);
    if low & 1 != 0 {
        return Err(Error::NotMemory(index));
    }
    let wide = (low >> 1) & 3 == 2;
    if wide && index == 5 {
        return Err(Error::NotMemory(index));
    }

    // Size it with decoding off, then put back what was there.
    let command = cs.read32(at, COMMAND) & 0xffff;
    cs.write32(at, COMMAND, command & !u32::from(COMMAND_MEMORY | 1));
    cs.write32(at, off, 0xffff_ffff);
    let low_mask = cs.read32(at, off) & !0xf;
    let mut mask = u64::from(low_mask);
    cs.write32(at, off, low);
    let mut base = u64::from(low & !0xf);
    if wide {
        let high = cs.read32(at, off + 4);
        cs.write32(at, off + 4, 0xffff_ffff);
        mask |= u64::from(cs.read32(at, off + 4)) << 32;
        cs.write32(at, off + 4, high);
        base |= u64::from(high) << 32;
    } else {
        mask |= 0xffff_ffff_0000_0000;
    }
    cs.write32(at, COMMAND, command);

    // An unimplemented BAR reads back zero; only a 64-bit one of 4 GiB or
    // more has no writable bit in its lower half.
    if (low_mask == 0 && !wide) || mask == u64::MAX {
        return Err(Error::NotMemory(index));
    }
    if base == 0 {
        return Err(Error::Unassigned(index));
    }
    Ok(Bar {
        index,
        base,
        size: (!mask).wrapping_add(1),
    })
}

fn bar_offset(index: u8) -> u16 {
    BAR0 + 4 * u16::from(index)
}

/// Turns on memory decoding and bus mastering of function `at`, and gives its
/// command register before and after. The status register, the upper half
/// of the same word, is written as zeroes, which clear nothing.
pub fn enable(cs: &mut impl ConfigSpace, at: Bdf) -> (u16, u16) {
    let before = (cs.read32(at, COMMAND) & 0xffff) as u16;
    cs.write32(
        at,
        COMMAND,
        u32::from(before | COMMAND_MEMORY | COMMAND_BUS_MASTER),
    );
    let after = (cs.read32(at, COMMAND) & 0xffff) as u16;
    (before, after)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::PciRange;

    /// One function's configuration space: its registers, and each BAR's
    /// size mask, which a write of all ones reads back as a real BAR does.
    struct Function {
        regs: [u32; 64],
        masks: [u32; 6],
        writes: Vec<(u16, u32)>,
    }

    impl Function {
        fn new(bars: &[(u32, u32)]) -> Function {
            let mut f = Function {
                regs: [0; 64],
                masks: [0; 6],
                writes: Vec::new(),
            };
            f.regs[0] = 0xeeee_106b;
            f.regs[1] = 0x0010_0000; // status: capabilities list
            for (i, &(value, mask)) in bars.iter().enumerate() {
                f.regs[4 + i] = value;
                f.masks[i] = mask;
            }
            f
        }
    }

    struct Bus(Vec<(Bdf, Function)>);

    impl ConfigSpace for Bus {
        fn read32(&mut self, at: Bdf, offset: u16) -> u32 {
            match self.0.iter().find(|(b, _)| *b == at) {
                Some((_, f)) => f.regs[usize::from(offset / 4)],
                None => 0xffff_ffff,
            }
        }
        fn write32(&mut self, at: Bdf, offset: u16, v: u32) {
            let Some((_, f)) = self.0.iter_mut().find(|(b, _)| *b == at) else {
                return;
            };
            f.writes.push((offset, v));
            let i = usize::from(offset / 4);
            if (4..10).contains(&i) {
                let m = f.masks[i - 4];
                // Writable address bits; the type bits stay.
                f.regs[i] = (v & m) | (f.regs[i] & !m & 0xf);
            } else if i == 1 {
                f.regs[1] = (f.regs[1] & 0xffff_0000) | (v & 0xffff);
            } else {
                f.regs[i] = v;
            }
        }
    }

    fn function(bars: &[(u8, u64, u64)]) -> PciFunction {
        PciFunction {
            bus: 0,
            device: 2,
            function: 0,
            bars: bars
                .iter()
                .map(|&(bar, offset, size)| PciRange { bar, offset, size })
                .collect(),
        }
    }

    const WINDOW: (u64, u64) = (0x1000_0000, 0x2eff_0000);

    /// A 16 KiB 32-bit BAR at 0x10510000, as AAVMF placed it, gives a range
    /// at its start and one inside it; the BAR and the command register are
    /// as they were after sizing.
    #[test]
    fn ranges_in_a_32_bit_bar() {
        let mut bus = Bus(vec![(
            (0, 2, 0),
            Function::new(&[(0x1051_0000, 0xffff_c000)]),
        )]);
        let found = resolve(
            &mut bus,
            &function(&[(0, 0, 0x4000), (0, 0x230, 0x1038)]),
            WINDOW,
        )
        .unwrap();
        assert_eq!(found.ranges, [(0x1051_0000, 0x4000), (0x1051_0230, 0x1038)]);
        let bar = Bar {
            index: 0,
            base: 0x1051_0000,
            size: 0x4000,
        };
        assert_eq!(found.bars, [bar, bar]);
        let f = &bus.0[0].1;
        assert_eq!(f.regs[4], 0x1051_0000, "the BAR is put back");
        assert_eq!(f.regs[1] & 0xffff, 0, "decoding stays as it was");
        assert!(
            f.writes.iter().any(|&(o, v)| o == COMMAND && v & 2 == 0),
            "decoding is off while the BAR is sized"
        );
    }

    /// A 64-bit BAR takes the next as its upper half: its address has both,
    /// and the next index is no BAR of its own.
    #[test]
    fn a_64_bit_bar() {
        let bars = [
            (0x0000_000c | 0x8000_0000, 0xfff0_0000),
            (0x0000_0000, 0xffff_ffff),
            (0x1051_4000, 0xffff_f000),
        ];
        let mut bus = Bus(vec![((0, 2, 0), Function::new(&bars))]);
        let found = resolve(
            &mut bus,
            &function(&[(0, 0x10, 0x100), (2, 0, 0x1000)]),
            (0, 1 << 33),
        )
        .unwrap();
        assert_eq!(found.ranges, [(0x8000_0010, 0x100), (0x1051_4000, 0x1000)]);
        assert_eq!(found.bars[0].size, 0x10_0000);
        assert_eq!(
            resolve(&mut bus, &function(&[(1, 0, 0x10)]), (0, 1 << 33)),
            Err(Error::UpperHalf(1))
        );
    }

    #[test]
    fn refusals() {
        let one = |bars: &[(u32, u32)], f: &PciFunction| {
            let mut bus = Bus(vec![((0, 2, 0), Function::new(bars))]);
            resolve(&mut bus, f, WINDOW)
        };
        let bar0 = [(0x1051_0000, 0xffff_c000)];
        assert_eq!(
            one(
                &bar0,
                &PciFunction {
                    device: 3,
                    ..function(&[(0, 0, 4)])
                }
            ),
            Err(Error::NoFunction)
        );
        // An I/O BAR, an unimplemented one, one with no address.
        assert_eq!(
            one(&[(0xc001, 0xffff_ffe0)], &function(&[(0, 0, 4)])),
            Err(Error::NotMemory(0))
        );
        assert_eq!(
            one(&bar0, &function(&[(1, 0, 4)])),
            Err(Error::NotMemory(1))
        );
        assert_eq!(
            one(&[(0, 0xffff_c000)], &function(&[(0, 0, 4)])),
            Err(Error::Unassigned(0))
        );
        // Outside the window, and a range past the BAR's end.
        assert_eq!(
            one(&[(0x4000_0000, 0xffff_c000)], &function(&[(0, 0, 4)])),
            Err(Error::OutsideWindow(0))
        );
        assert_eq!(
            one(&bar0, &function(&[(0, 0, 4), (0, 0x3ff0, 0x20)])),
            Err(Error::PastBar(1))
        );
        assert_eq!(
            one(&bar0, &function(&[(0, u64::MAX, 2)])),
            Err(Error::PastBar(0))
        );
        // A bridge.
        let mut bus = Bus(vec![((0, 2, 0), Function::new(&bar0))]);
        bus.0[0].1.regs[3] = 0x0001_0000;
        assert_eq!(
            resolve(&mut bus, &function(&[(0, 0, 4)]), WINDOW),
            Err(Error::NotEndpoint(1))
        );
        assert_eq!(
            Error::PastBar(1).to_string(),
            "Bars[1] runs past the end of its BAR"
        );
    }

    /// Enabling sets memory decoding and bus mastering and keeps the other
    /// command bits; the status half is written as zeroes.
    #[test]
    fn enables_decoding_and_bus_mastering() {
        let mut bus = Bus(vec![(
            (0, 2, 0),
            Function::new(&[(0x1051_0000, 0xffff_c000)]),
        )]);
        bus.0[0].1.regs[1] |= 0x0400; // interrupts disabled
        assert_eq!(enable(&mut bus, (0, 2, 0)), (0x0400, 0x0406));
        let f = &bus.0[0].1;
        assert_eq!(f.writes, [(COMMAND, 0x0000_0406)]);
        assert_eq!(f.regs[1], 0x0010_0406);
    }
}
