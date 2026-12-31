//! Ambrosia as a UEFI application, for QEMU's stock `virt` machine
//! (`highmem=off`, GICv3 without an ITS) on stock AAVMF: the firmware loads
//! it from the ESP as `\EFI\BOOT\BOOTAA64.EFI`, and it boots macOS as the
//! firmware image does, with the configuration where OpenCore keeps its own
//! (`esp.rs`) and the disks through the firmware's drivers (`disk.rs`).
//!
//! RAM: the kernel gets it from the bottom of the lowest free stretch of the
//! firmware's memory map to the top of the highest, less a margin for what
//! the firmware allocates while Ambrosia runs. Ambrosia reserves at once the
//! bottom, the software AES engine's registers (`machine.rs` of the firmware
//! has why), kept below the kernel's RAM, and its static memory, 512 MiB;
//! and the top, the heap, a GiB at most, and the carveouts' room above it.
//! The boot writes only those; the firmware's memory in between, this
//! application's among it, is the kernel's once it runs.

#![no_std]
#![no_main]

extern crate alloc;

#[path = "../../firmware/src/mmio.rs"]
mod mmio;
#[path = "../../firmware/src/uart.rs"]
#[macro_use]
mod uart;
#[path = "../../firmware/src/heap.rs"]
#[allow(dead_code)]
mod heap;
#[path = "../../firmware/src/keys.rs"]
mod keys;

mod disk;
mod efi;
mod esp;
mod fdt;

/// What `uart.rs` takes from the firmware's machine: `virt`'s PL011, which
/// AAVMF maps as a device.
mod machine {
    pub const UART: usize = 0x0900_0000;
}

/// No early console: the log goes to the UART alone.
mod screen {
    pub fn print(_: core::fmt::Arguments<'_>) {}
}

use alloc::format;
use alloc::string::{String, ToString};
use ambrosia::block::BlockDevice;
use ambrosia::boot::{self, Memory};
use ambrosia::config::Config;
use ambrosia::files;
use ambrosia::pci::{self, Bdf, ConfigSpace};
use ambrosia::tree::{IoLayout, Machine};
use core::arch::{asm, global_asm};

#[global_allocator]
static HEAP: heap::Bump = heap::Bump::new();

/// `virt`'s low ECAM (`highmem=off`), buses 0 to 15.
const ECAM: (u64, u64) = (0x3f00_0000, 0x0100_0000);
/// `virt`'s 32-bit PCIe MMIO window.
const PCIE_WINDOW: (u64, u64) = (0x1000_0000, 0x2eff_0000);

/// The configuration space through `virt`'s ECAM, which AAVMF maps as
/// device memory: a function's 4 KiB at `bus << 20 | device << 15 |
/// function << 12`, all ones for a bus the ECAM doesn't cover.
struct Ecam;

impl Ecam {
    fn at((bus, device, function): Bdf, offset: u16) -> Option<usize> {
        let off = (u64::from(bus) << 20)
            | (u64::from(device & 0x1f) << 15)
            | (u64::from(function & 7) << 12)
            | u64::from(offset & 0xffc);
        (off < ECAM.1).then_some((ECAM.0 + off) as usize)
    }
}

impl ConfigSpace for Ecam {
    fn read32(&mut self, at: Bdf, offset: u16) -> u32 {
        match Ecam::at(at, offset) {
            // SAFETY: a register of the ECAM, aligned to 4.
            Some(a) => unsafe { mmio::read32(a) },
            None => u32::MAX,
        }
    }
    fn write32(&mut self, at: Bdf, offset: u16, v: u32) {
        if let Some(a) = Ecam::at(at, offset) {
            // SAFETY: a register of the ECAM, aligned to 4.
            unsafe { mmio::write32(a, v) }
        }
    }
}
/// The GICv3 distributor, which the software AES engine raises its
/// interrupt through.
const GICD: u64 = 0x0800_0000;
/// The AES engine's interrupt in the template, INTID 0x32.
const AES_INTID: u32 = 0x32;

/// What the firmware may still allocate, above the top stretch.
const MARGIN: u64 = 128 << 20;
/// The boot's carveouts, at the top of the kernel's RAM, above the heap.
const CARVEOUTS: u64 = 256 << 20;
/// The kernel's static memory, from the start of its RAM.
const STATIC: u64 = 512 << 20;
/// The most the heap takes.
const HEAP_MAX: u64 = 1 << 30;
/// The least heap the boot reads its files into.
const MIN_HEAP: u64 = 256 << 20;

/// The memory map's buffer, used before the heap exists.
static mut MAP: [u8; 0x10000] = [0; 0x10000];

global_asm!(
    r#"
// enter_kernel(entry, boot_args): interrupts masked, the MMU and caches off,
// as the kernel expects them at entry, and a jump to it with x0 at its boot
// arguments, x30 at the entry and every other register zero, as iBoot does.
// The caller has cleaned to the point of coherency all the kernel reads.
    .text
    .global ambrosia_enter_kernel
ambrosia_enter_kernel:
    msr     daifset, #0xf
    mov     x19, x0
    mov     x20, x1
    mrs     x2, sctlr_el1
    bic     x2, x2, #(1 << 0)
    bic     x2, x2, #(1 << 2)
    bic     x2, x2, #(1 << 12)
    msr     sctlr_el1, x2
    isb
    ic      iallu
    tlbi    vmalle1
    dsb     sy
    isb
    msr     vbar_el1, xzr
    msr     ttbr0_el1, xzr
    msr     tcr_el1, xzr
    isb
    mov     x0, x20
    mov     x30, x19
    .irp    r, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29
    mov     x\r, xzr
    .endr
    br      x30
"#
);

unsafe extern "C" {
    fn ambrosia_enter_kernel(entry: u64, boot_args: u64) -> !;
}

/// The kernel's RAM, as the boot writes it: identity mapped by the
/// firmware. The boot may write only the two stretches reserved for it, the
/// static memory at the bottom and the carveouts at the top: in between are
/// the firmware's memory, this application and its stack, which the kernel
/// gets once it runs.
struct Ram {
    writable: [(u64, u64); 2],
}

impl Memory for Ram {
    fn bytes(&mut self, pa: u64, len: usize) -> Option<&mut [u8]> {
        let end = pa.checked_add(len as u64)?;
        if !self.writable.iter().any(|&(lo, hi)| pa >= lo && end <= hi) {
            return None;
        }
        // SAFETY: RAM reserved from the firmware for the boot, outside the
        // heap; the boot asks for each range while it holds no other slice
        // of it.
        Some(unsafe { core::slice::from_raw_parts_mut(pa as *mut u8, len) })
    }
}

fn timer() -> u64 {
    let t: u64;
    // SAFETY: reads the virtual counter.
    unsafe { asm!("mrs {}, cntvct_el0", out(reg) t) };
    t
}

/// Cleans and invalidates `[start, start + len)` to the point of coherency.
fn clean(start: u64, len: u64) {
    let ctr: u64;
    // SAFETY: reads the cache type register.
    unsafe { asm!("mrs {}, ctr_el0", out(reg) ctr) };
    let line = 4u64 << ((ctr >> 16) & 0xf);
    let mut a = start & !(line - 1);
    while a < start + len {
        // SAFETY: a cache maintenance operation on a mapped address.
        unsafe { asm!("dc civac, {}", in(reg) a) };
        a += line;
    }
    // SAFETY: a barrier.
    unsafe { asm!("dsb sy") };
}

/// The memory map: its buffer's used length, key and descriptor size.
fn memory_map(bs: &efi::BootServices) -> Result<(usize, usize, usize), efi::Status> {
    let (mut size, mut key, mut desc, mut ver) = (0x10000usize, 0, 0, 0);
    // SAFETY: the static buffer, which only this function writes.
    let s = unsafe {
        (bs.get_memory_map)(
            &mut size,
            (&raw mut MAP).cast(),
            &mut key,
            &mut desc,
            &mut ver,
        )
    };
    if s == efi::SUCCESS {
        Ok((size, key, desc))
    } else {
        Err(s)
    }
}

fn descriptors(size: usize, desc: usize) -> impl Iterator<Item = efi::MemoryDescriptor> {
    (0..size / desc).map(move |i| {
        // SAFETY: `size` bytes of the map, read unaligned at each stride.
        unsafe {
            ((&raw const MAP)
                .cast::<u8>()
                .add(i * desc)
                .cast::<efi::MemoryDescriptor>())
            .read_unaligned()
        }
    })
}

/// The kernel's RAM and what is reserved of it at once, before the firmware
/// allocates any more.
struct Layout {
    /// The AES engine's registers, below the kernel's RAM.
    aes: u64,
    /// The kernel's RAM: from the bottom of the lowest free stretch to the
    /// top of the highest, less the margin.
    ram: (u64, u64),
    /// Its static memory, reserved: the kernel and what the boot places with
    /// it, below this.
    limit: u64,
    /// The heap, reserved at the top, below the carveouts' room.
    heap: (u64, u64),
}

fn allocate_at(bs: &efi::BootServices, lo: u64, hi: u64) -> Result<(), &'static str> {
    let mut at = lo;
    // SAFETY: allocates free pages at `at`, which the memory map gave.
    let s = unsafe {
        (bs.allocate_pages)(
            efi::ALLOCATE_ADDRESS,
            efi::LOADER_DATA,
            ((hi - lo) / efi::PAGE) as usize,
            &mut at,
        )
    };
    if s == efi::SUCCESS {
        Ok(())
    } else {
        log!("can't reserve {lo:#x}-{hi:#x}: {s:#x}");
        Err("can't reserve the kernel's memory")
    }
}

/// Reserves the bottom of the lowest free stretch with room for the static
/// memory and the AES engine, and the top of the highest with room for the
/// heap and the carveouts, less the margin. AAVMF keeps itself near 4 GiB,
/// which splits the RAM of a guest with more: the kernel's RAM spans its
/// memory, which is free once the kernel runs. It runs before the heap
/// exists: its errors allocate nothing.
fn reserve(bs: &efi::BootServices) -> Result<Layout, &'static str> {
    let (size, _, desc) = memory_map(bs).map_err(|_| "no memory map")?;
    let free = || {
        descriptors(size, desc)
            .filter(|d| d.ty == efi::CONVENTIONAL)
            .map(|d| {
                (
                    d.physical_start,
                    d.physical_start + d.number_of_pages * efi::PAGE,
                )
            })
    };
    let need_low = (4 << 20) + STATIC;
    let low = free()
        .filter(|&(lo, hi)| hi.saturating_sub(lo.next_multiple_of(4 << 20)) >= need_low)
        .min_by_key(|&(lo, _)| lo)
        .ok_or("no free stretch for the kernel's static memory")?;
    let aes = low.0.next_multiple_of(0x4000);
    let ram_base = (aes + 0x8000).next_multiple_of(4 << 20);
    let limit = ram_base + STATIC;
    // The heap's room in a stretch, above the static memory if that is in it.
    let room = |(lo, hi): (u64, u64)| {
        (hi.saturating_sub(MARGIN) & !0x3fff)
            .saturating_sub(lo.max(limit))
            .saturating_sub(CARVEOUTS)
    };
    let high = free()
        .filter(|&r| room(r) >= MIN_HEAP)
        .max_by_key(|&(_, hi)| hi)
        .ok_or("no free stretch for the heap")?;
    log!(
        "free memory: {:#x}-{:#x} for the kernel, {:#x}-{:#x} for the heap",
        low.0,
        low.1,
        high.0,
        high.1
    );
    let ram_end = high.1.saturating_sub(MARGIN) & !0x3fff;
    let heap_lo = (ram_end - CARVEOUTS - HEAP_MAX.min(room(high))) & !0x3fff;
    let heap = (heap_lo, ram_end - CARVEOUTS);
    allocate_at(bs, aes, limit)?;
    allocate_at(bs, heap.0, ram_end)?;
    Ok(Layout {
        aes,
        ram: (ram_base, ram_end),
        limit,
        heap,
    })
}

/// Sets up the software AES engine's registers at `base` as QEMU's vmapple
/// engine resets them, and its parameters (the firmware's `aes_regs`).
fn aes_regs(base: u64) {
    let b = base as usize;
    // SAFETY: reserved RAM below the kernel's, which nothing else uses.
    unsafe {
        core::ptr::write_bytes(b as *mut u8, 0, 0x8000);
        core::ptr::write_volatile((b + 0x0c) as *mut u32, 0x3f80);
        core::ptr::write_volatile((b + 0x24) as *mut u32, 2);
        core::ptr::write_volatile((b + 0x3ff0) as *mut u64, GICD);
        core::ptr::write_volatile((b + 0x3ff8) as *mut u32, AES_INTID);
    }
}

/// `virt`'s devices (hw/arm/virt.c), with the AES engine's registers at
/// `aes`.
fn io(aes: u64) -> IoLayout {
    IoLayout {
        gic_dist: (0x0800_0000, 0x0001_0000),
        gic_redist: (0x080a_0000, 0x00f6_0000),
        uart: (0x0900_0000, 0x1000),
        rtc: (0x0901_0000, 0x1000),
        gpio: (0x0903_0000, 0x1000, 32 + 7),
        ecam: (ECAM.0, ECAM.1, 15),
        intx: 32 + 3,
        // `msi=gicv2m`: SPIs 48 to 111.
        msi: Some((0x0802_0000, 0x1000)),
        aes: Some(aes),
        timebase: Some(cntfrq()),
    }
}

/// The generic timer's frequency.
fn cntfrq() -> u64 {
    let f: u64;
    // SAFETY: reads the counter's frequency register.
    unsafe { asm!("mrs {}, cntfrq_el0", out(reg) f) };
    f
}

/// A random number from the firmware's RNG, if it has one.
fn rng(bs: &efi::BootServices) -> Option<u32> {
    let mut p: *mut core::ffi::c_void = core::ptr::null_mut();
    // SAFETY: looks up the protocol; `p` gets its interface.
    if unsafe { (bs.locate_protocol)(&efi::RNG, core::ptr::null(), &mut p) } != efi::SUCCESS {
        return None;
    }
    let mut v = [0u8; 4];
    let rng = p.cast::<efi::Rng>();
    // SAFETY: the RNG protocol found above, filling 4 bytes.
    let s = unsafe { ((*rng).get_rng)(rng, core::ptr::null(), 4, v.as_mut_ptr()) };
    (s == efi::SUCCESS).then(|| u32::from_le_bytes(v))
}

/// The root and aux disks: the aux disk starts with Virtualization.framework's
/// `HUFA` header, and the root disk is the first other one with a macOS
/// install the boot can read.
fn read_disks(bs: &efi::BootServices) -> Result<files::BootFiles, String> {
    let mut disks = disk::all(bs);
    let mut sector = [0u8; 512];
    let aux_at = disks
        .iter_mut()
        .position(|d| d.read(0, &mut sector).is_ok() && sector.starts_with(b"HUFA"))
        .ok_or("no aux disk (no disk starts with HUFA)")?;
    let mut aux = disks.remove(aux_at);
    log!("aux disk: {} MiB", aux.size() >> 20);
    let mut last = String::from("no other disk");
    for mut root in disks {
        if root.read(1, &mut sector).is_err() || !sector.starts_with(b"EFI PART") {
            continue;
        }
        match files::read_all(&mut root, &mut aux, &mut |a| log!("{a}")) {
            Ok(f) => {
                log!("root disk: {} MiB", root.size() >> 20);
                return Ok(f);
            }
            Err(e) => last = e.to_string(),
        }
    }
    Err(format!("no root disk with a macOS install: {last}"))
}

/// Everything up to ExitBootServices; an error returns to the firmware,
/// which goes on to its next boot option.
fn load(image: efi::Handle, st: &efi::SystemTable, bs: &efi::BootServices) -> Result<(), String> {
    let el: u64;
    // SAFETY: reads the current exception level.
    unsafe { asm!("mrs {}, CurrentEL", out(reg) el) };
    if (el >> 2) & 3 != 1 {
        return Err(format!(
            "running at EL{}, not EL1: start QEMU without virtualization=on",
            (el >> 2) & 3
        ));
    }
    // SAFETY: turns off the boot manager's watchdog, as a loader may.
    unsafe { (bs.set_watchdog_timer)(0, 0, 0, core::ptr::null()) };

    let Layout {
        aes,
        ram: (ram_base, ram_end),
        limit,
        heap: (heap_start, heap_end),
    } = reserve(bs).map_err(String::from)?;
    // What the boot writes starts as fresh RAM would: the firmware may have
    // left anything there.
    for (lo, hi) in [(ram_base, limit), (heap_end, ram_end)] {
        // SAFETY: reserved stretches, which nothing else uses.
        unsafe { core::ptr::write_bytes(lo as *mut u8, 0, (hi - lo) as usize) };
    }
    // SAFETY: called once, before the first allocation, on reserved RAM.
    unsafe { HEAP.init(heap_start as usize, heap_end as usize) };
    log!(
        "RAM {ram_base:#x}-{ram_end:#x}, static memory to {limit:#x}, heap {heap_start:#x}-{heap_end:#x}, AES registers {aes:#x}"
    );
    aes_regs(aes);

    let bundle = esp::bundle(bs, image)?;
    let mut config = Config::read(&bundle).map_err(|e| format!("bad configuration: {e}"))?;
    // A node's PciFunction: its BARs as the firmware assigned them, read
    // while the firmware still runs, so a function that isn't there returns
    // to it with the reason.
    for (i, n) in config.tree_nodes.iter_mut().enumerate() {
        let Some(f) = &n.pci else { continue };
        let found = pci::resolve(&mut Ecam, f, PCIE_WINDOW).map_err(|e| {
            format!(
                "DeviceTree.Add[{i}].PciFunction {:02x}:{:02x}.{}: {e}",
                f.bus, f.device, f.function
            )
        })?;
        for (b, r) in found.bars.iter().zip(&found.ranges) {
            log!(
                "{}: {:02x}:{:02x}.{} BAR{} {:#x}+{:#x}, reg {:#x}+{:#x}",
                n.path,
                f.bus,
                f.device,
                f.function,
                b.index,
                b.base,
                b.size,
                r.0,
                r.1
            );
        }
        n.reg = Some(found.ranges);
    }
    log!(
        "configuration: {} kexts, {} patches, {} redirects",
        config.kexts.len(),
        config.patches.len(),
        config.redirects.len()
    );
    let ecid = config
        .ecid
        .ok_or("the configuration has no Misc > Security > ApECID, the guest's ECID")?;
    let mut found = read_disks(bs)?;
    if let Some(kc) = esp::kernelcache(bs, image)? {
        log!(
            "kernel collection from the ESP: \\EFI\\OC\\kernelcache, {} bytes",
            kc.len()
        );
        found.kernel = kc;
    }
    let rnd = rng(bs).unwrap_or(timer() as u32);
    let cpus = fdt::cpus(st).unwrap_or(1);
    log!("{cpus} CPUs, ECID {ecid:#x}");

    // From here on the firmware is gone: an error halts.
    let (_, key, _) = memory_map(bs).map_err(|s| format!("no memory map: {s:#x}"))?;
    // SAFETY: no firmware call follows, but a retried GetMemoryMap.
    let mut s = unsafe { (bs.exit_boot_services)(image, key) };
    if s != efi::SUCCESS {
        let (_, key, _) = memory_map(bs).map_err(|s| format!("no memory map: {s:#x}"))?;
        // SAFETY: as above, with the map's current key.
        s = unsafe { (bs.exit_boot_services)(image, key) };
    }
    if s != efi::SUCCESS {
        return Err(format!("ExitBootServices: {s:#x}"));
    }
    // Memory decoding and bus mastering for each PciFunction, once the
    // firmware is gone and can't turn them off again: no PCI driver of the
    // kernel's will, for a function a node's driver owns.
    for n in &config.tree_nodes {
        if let Some(f) = &n.pci {
            let (before, after) = pci::enable(&mut Ecam, (f.bus, f.device, f.function));
            log!(
                "{}: {:02x}:{:02x}.{} command {before:#06x} -> {after:#06x}",
                n.path,
                f.bus,
                f.device,
                f.function
            );
            if after & pci::COMMAND_MEMORY == 0 {
                log!("{}: the function's memory decoding stays off", n.path);
                halt()
            }
        }
    }

    let m = Machine {
        ram_base,
        ram_size: ram_end - ram_base,
        pcie_window: PCIE_WINDOW,
        cpus,
        ecid,
        rnd,
        serial: config.serial.clone().unwrap_or_else(|| "1234".into()),
        model: "VM0001".into(),
        region: "D/A".into(),
        soc_name: "Apple M1 (Virtual)".into(),
        display: None,
        display_nodes: config.display_nodes.clone(),
        avp_rtc: false,
        io: Some(io(aes)),
    };
    let seed = boot::seed(m.rnd, timer());
    keys::set(&boot::pac_keys(&seed));
    let mut ram = Ram {
        writable: [(ram_base, limit), (heap_end, ram_end)],
    };
    let handoff = match boot::prepare(
        &m,
        &found.files(),
        &config,
        &mut ram,
        limit,
        &seed,
        &mut |a| log!("{a}"),
    ) {
        Ok(h) => h,
        Err(e) => {
            log!("boot failed: {e}");
            halt()
        }
    };
    // What the kernel and the starting CPUs read with their caches off: the
    // two stretches the boot wrote, and the AES registers.
    clean(aes, 0x8000);
    clean(ram_base, limit - ram_base);
    clean(heap_end, ram_end - heap_end);
    log!("entering the kernel at {:#x}", handoff.entry);
    // SAFETY: the kernel is placed and its memory clean; this never returns.
    unsafe { ambrosia_enter_kernel(handoff.entry, handoff.boot_args) }
}

fn halt() -> ! {
    loop {
        // SAFETY: waits for an interrupt, with all of them masked.
        unsafe { asm!("msr daifset, #0xf", "wfi") };
    }
}

#[unsafe(no_mangle)]
extern "efiapi" fn efi_main(image: efi::Handle, st: *mut efi::SystemTable) -> efi::Status {
    log!("Ambrosia {} (UEFI)", env!("CARGO_PKG_VERSION"));
    // SAFETY: the firmware passes its system table, whose boot services
    // stay until ExitBootServices.
    let st = unsafe { &*st };
    // SAFETY: as above.
    let bs = unsafe { &*st.boot_services };
    match load(image, st, bs) {
        Ok(()) => efi::SUCCESS,
        Err(e) => {
            log!("{e}");
            efi::UNSUPPORTED
        }
    }
}

#[panic_handler]
fn panic(info: &core::panic::PanicInfo<'_>) -> ! {
    log!("panic: {info}");
    halt()
}
