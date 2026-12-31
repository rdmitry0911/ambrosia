//! The machine the image runs on: where its RAM, UART, config block and PCIe
//! are. vmapple's layout is the default; the `virt` feature builds for QEMU's
//! stock `virt` machine with `highmem=off`, which keeps every device, the
//! PCIe ECAM and window, and RAM below 4 GiB.

#[cfg(not(feature = "virt"))]
mod layout {
    /// Where RAM starts: at 4 GiB, above the PCIe window.
    pub const RAM_BASE: u64 = 0x1_0000_0000;
    /// RAM the firmware keeps for itself at RAM's start: none, its region
    /// and the config block are below RAM.
    pub const FIRMWARE_RAM: u64 = 0;
    /// Below this, memory is the firmware region and the config block:
    /// normal memory, not devices.
    pub const LOW_RAM_END: u64 = 0x0060_0000;
    /// The PL011 the log goes to.
    pub const UART: usize = 0x2001_0000;
    /// The machine's config block (QEMU's `hw/vmapple/cfg.c`).
    pub const CFG: usize = 0x0040_0000;
    /// The PCIe ECAM, buses 0 to 255: base and size.
    pub const ECAM: (u64, u64) = (0x4000_0000, 0x1000_0000);
    /// The PCIe MMIO window: base and size. The kernel places every BAR
    /// below 4 GiB, aligned to its size, so the window runs from the end of
    /// ECAM up to RAM, which starts at 4 GiB.
    pub const PCIE_WINDOW: (u64, u64) = (0x5000_0000, RAM_BASE - 0x5000_0000);
}

#[cfg(feature = "virt")]
mod layout {
    /// Where `virt`'s RAM starts.
    pub const RAM_BASE: u64 = 0x4000_0000;
    /// RAM the firmware keeps for itself: QEMU's device tree, which `virt`
    /// copies to RAM's first MiB when it boots no kernel, the image at
    /// RAM + 2 MiB (link-virt.ld) and the config block at RAM + 3 MiB, both
    /// put there with `-device loader`. The kernel gets RAM from here on.
    pub const FIRMWARE_RAM: u64 = 4 << 20;
    /// No normal memory below RAM.
    pub const LOW_RAM_END: u64 = 0;
    /// `virt`'s PL011.
    pub const UART: usize = 0x0900_0000;
    /// The config block, in vmapple's layout, loaded by `-device loader`.
    pub const CFG: usize = (RAM_BASE + (3 << 20)) as usize;
    /// `virt`'s low ECAM (`highmem=off`), buses 0 to 15.
    pub const ECAM: (u64, u64) = (0x3f00_0000, 0x0100_0000);
    /// `virt`'s 32-bit PCIe MMIO window.
    pub const PCIE_WINDOW: (u64, u64) = (0x1000_0000, 0x2eff_0000);
    /// The AES engines' registers, 2 x 16 KiB of the firmware's RAM after
    /// the config block: `virt` has no AES engine, a software one in the
    /// guest keeps them (`aes_regs`).
    pub const AES_REGS: u64 = RAM_BASE + (3 << 20) + 0x1_0000;
    /// The GICv3 distributor, which the software engine raises its
    /// interrupt through.
    pub const GICD: u64 = 0x0800_0000;
    /// The AES engine's interrupt in the template, INTID 0x32: SPI 18,
    /// which no `virt` device uses but virtio-mmio transport 2.
    pub const AES_INTID: u32 = 0x32;
}

pub use layout::*;

/// Where arm-io's devices are, when not where the template has them.
#[cfg(not(feature = "virt"))]
pub fn io() -> Option<ambrosia::tree::IoLayout> {
    None
}

/// `virt`'s devices (hw/arm/virt.c, base_memmap and a15irqmap; an INTID is
/// the SPI + 32).
#[cfg(feature = "virt")]
pub fn io() -> Option<ambrosia::tree::IoLayout> {
    Some(ambrosia::tree::IoLayout {
        gic_dist: (0x0800_0000, 0x0001_0000),
        gic_redist: (0x080a_0000, 0x00f6_0000),
        uart: (0x0900_0000, 0x1000),
        rtc: (0x0901_0000, 0x1000),
        gpio: (0x0903_0000, 0x1000, 32 + 7),
        ecam: (ECAM.0, ECAM.1, 15),
        intx: 32 + 3,
        msi: None,
        aes: Some(AES_REGS),
        timebase: None,
    })
}

/// Sets up the AES engines' registers as QEMU's vmapple engine resets them
/// (hw/vmapple/aes.c: STATUS 0x3f80, Q_STATUS 2), and the software engine's
/// parameters at the end of the first block: the GICv3 distributor's
/// address at +0x3ff0 and the engine's INTID at +0x3ff8.
#[cfg(feature = "virt")]
pub fn aes_regs() {
    let base = AES_REGS as usize;
    // SAFETY: firmware RAM below what the kernel gets (FIRMWARE_RAM), normal
    // memory in the identity map, which nothing else uses.
    unsafe {
        core::ptr::write_bytes(base as *mut u8, 0, 0x8000);
        core::ptr::write_volatile((base + 0x0c) as *mut u32, 0x3f80);
        core::ptr::write_volatile((base + 0x24) as *mut u32, 2);
        core::ptr::write_volatile((base + 0x3ff0) as *mut u64, GICD);
        core::ptr::write_volatile((base + 0x3ff8) as *mut u32, AES_INTID);
    }
    crate::mmu::clean(AES_REGS, 0x8000);
}

/// No AES engine to stand in for on vmapple.
#[cfg(not(feature = "virt"))]
pub fn aes_regs() {}
