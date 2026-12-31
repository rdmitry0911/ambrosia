//! virtio-blk over virtio-mmio, for QEMU's stock `virt` machine, which has no
//! vmapple firmware disk interface. The firmware finds the `root` and `aux`
//! drives among `virt`'s 32 virtio-mmio transports by their serial numbers
//! (`-device virtio-blk-device,drive=...,serial=root`), and reads them with
//! one polled request at a time. It needs the modern transport, version 2
//! (`-global virtio-mmio.force-legacy=false`).
//!
//! Every register access goes through `mmio`, one plain load or store with a
//! syndrome. The rings are RAM, identity mapped, so their addresses are the
//! physical ones the device reads.

use crate::mmio;
use ambrosia::block::{BlockDevice, SECTOR};
use core::ptr::{addr_of, addr_of_mut, read_volatile, write_volatile};

const BASE: usize = 0x0a00_0000;
const STRIDE: usize = 0x200;
const TRANSPORTS: usize = 32;

const MAGIC: usize = 0x000;
const VERSION: usize = 0x004;
const DEVICE_ID: usize = 0x008;
const DEVICE_FEATURES: usize = 0x010;
const DEVICE_FEATURES_SEL: usize = 0x014;
const DRIVER_FEATURES: usize = 0x020;
const DRIVER_FEATURES_SEL: usize = 0x024;
const QUEUE_SEL: usize = 0x030;
const QUEUE_NUM_MAX: usize = 0x034;
const QUEUE_NUM: usize = 0x038;
const QUEUE_READY: usize = 0x044;
const QUEUE_NOTIFY: usize = 0x050;
const INTERRUPT_STATUS: usize = 0x060;
const INTERRUPT_ACK: usize = 0x064;
const STATUS: usize = 0x070;
const QUEUE_DESC: usize = 0x080;
const QUEUE_DRIVER: usize = 0x090;
const QUEUE_DEVICE: usize = 0x0a0;

const MAGIC_VIRT: u32 = 0x7472_6976;
const ID_BLOCK: u32 = 2;

const S_ACKNOWLEDGE: u32 = 1;
const S_DRIVER: u32 = 2;
const S_DRIVER_OK: u32 = 4;
const S_FEATURES_OK: u32 = 8;
/// VIRTIO_F_VERSION_1, bit 32: bit 0 of feature word 1.
const F_VERSION_1: u32 = 1;

const T_IN: u32 = 0;
const T_GET_ID: u32 = 8;
const DESC_NEXT: u16 = 1;
const DESC_WRITE: u16 = 2;

const QSIZE: usize = 4;
/// Requests of up to 4 MiB at a time.
const MAX_REQUEST: usize = 4 << 20;

#[repr(C)]
#[derive(Clone, Copy)]
struct Desc {
    addr: u64,
    len: u32,
    flags: u16,
    next: u16,
}

#[repr(C)]
struct Header {
    kind: u32,
    reserved: u32,
    sector: u64,
}

/// One device's queue and the request it carries: the descriptor table, the
/// driver (available) ring, the device (used) ring, the header and status.
#[repr(C, align(4096))]
struct Queue {
    desc: [Desc; QSIZE],
    avail_flags: u16,
    avail_idx: u16,
    avail_ring: [u16; QSIZE],
    _pad: [u8; 512],
    used_flags: u16,
    used_idx: u16,
    used_ring: [[u32; 2]; QSIZE],
    header: Header,
    status: u8,
}

const EMPTY: Queue = Queue {
    desc: [Desc {
        addr: 0,
        len: 0,
        flags: 0,
        next: 0,
    }; QSIZE],
    avail_flags: 0,
    avail_idx: 0,
    avail_ring: [0; QSIZE],
    _pad: [0; 512],
    used_flags: 0,
    used_idx: 0,
    used_ring: [[0; 2]; QSIZE],
    header: Header {
        kind: 0,
        reserved: 0,
        sector: 0,
    },
    status: 0,
};

/// A queue for each drive the firmware reads.
static mut QUEUES: [Queue; 2] = [EMPTY, EMPTY];

/// Why a drive can't be found or read.
#[derive(Debug)]
pub enum Error {
    /// No virtio-blk device has this serial number.
    NotFound(&'static str),
    /// The device refused the features or the queue the driver needs.
    Setup(usize),
    /// A read failed, by the sector it started at.
    Read(u64),
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Error::NotFound(s) => write!(f, "no virtio-blk device with serial {s:?}"),
            Error::Setup(at) => write!(f, "the virtio-mmio device at {at:#x} refused the setup"),
            Error::Read(s) => write!(f, "the request at sector {s} failed"),
        }
    }
}

/// A virtio-blk drive, read as a [`BlockDevice`].
pub struct Disk {
    base: usize,
    queue: usize,
    last_used: u16,
}

fn reg(base: usize, off: usize) -> u32 {
    // SAFETY: a virtio-mmio register, device memory in the identity map.
    unsafe { mmio::read32(base + off) }
}

fn set(base: usize, off: usize, v: u32) {
    // SAFETY: as for `reg`; the driver writes registers in the order the
    // virtio specification gives.
    unsafe { mmio::write32(base + off, v) }
}

fn set64(base: usize, off: usize, v: u64) {
    set(base, off, v as u32);
    set(base, off + 4, (v >> 32) as u32);
}

fn barrier() {
    // SAFETY: a barrier only.
    unsafe { core::arch::asm!("dsb sy") };
}

impl Disk {
    /// Sets up the device at `base` with queue `queue`.
    fn open(base: usize, queue: usize) -> Result<Disk, Error> {
        set(base, STATUS, 0);
        set(base, STATUS, S_ACKNOWLEDGE | S_DRIVER);
        set(base, DEVICE_FEATURES_SEL, 1);
        if reg(base, DEVICE_FEATURES) & F_VERSION_1 == 0 {
            return Err(Error::Setup(base));
        }
        set(base, DRIVER_FEATURES_SEL, 1);
        set(base, DRIVER_FEATURES, F_VERSION_1);
        set(base, DRIVER_FEATURES_SEL, 0);
        set(base, DRIVER_FEATURES, 0);
        set(base, STATUS, S_ACKNOWLEDGE | S_DRIVER | S_FEATURES_OK);
        if reg(base, STATUS) & S_FEATURES_OK == 0 {
            return Err(Error::Setup(base));
        }
        set(base, QUEUE_SEL, 0);
        if (reg(base, QUEUE_NUM_MAX) as usize) < QSIZE {
            return Err(Error::Setup(base));
        }
        // SAFETY: each queue belongs to one `Disk`, made once, on one CPU.
        let q = unsafe { &mut *addr_of_mut!(QUEUES[queue]) };
        *q = EMPTY;
        set(base, QUEUE_NUM, QSIZE as u32);
        set64(base, QUEUE_DESC, addr_of!(q.desc) as u64);
        set64(base, QUEUE_DRIVER, addr_of!(q.avail_flags) as u64);
        set64(base, QUEUE_DEVICE, addr_of!(q.used_flags) as u64);
        set(base, QUEUE_READY, 1);
        set(
            base,
            STATUS,
            S_ACKNOWLEDGE | S_DRIVER | S_FEATURES_OK | S_DRIVER_OK,
        );
        Ok(Disk {
            base,
            queue,
            last_used: 0,
        })
    }

    /// Finds the virtio-blk device whose serial number is `serial` and sets
    /// it up with queue `queue`.
    pub fn find(serial: &'static str, queue: usize) -> Result<Disk, Error> {
        for i in 0..TRANSPORTS {
            let base = BASE + i * STRIDE;
            if reg(base, MAGIC) != MAGIC_VIRT
                || reg(base, VERSION) != 2
                || reg(base, DEVICE_ID) != ID_BLOCK
            {
                continue;
            }
            let mut disk = Disk::open(base, queue)?;
            let mut id = [0u8; 20];
            disk.request(T_GET_ID, 0, &mut id)?;
            let end = id.iter().position(|&c| c == 0).unwrap_or(id.len());
            if &id[..end] == serial.as_bytes() {
                return Ok(disk);
            }
            set(base, STATUS, 0);
        }
        Err(Error::NotFound(serial))
    }

    /// One request: a header, a buffer the device fills, a status byte.
    fn request(&mut self, kind: u32, sector: u64, buf: &mut [u8]) -> Result<(), Error> {
        // SAFETY: the queue is this disk's alone, used on one CPU; the
        // device reads the descriptors and header and writes `buf`, the
        // status and the used ring, all identity-mapped RAM, between the
        // notify and the used index's update.
        unsafe {
            let q = &mut *addr_of_mut!(QUEUES[self.queue]);
            q.header = Header {
                kind,
                reserved: 0,
                sector,
            };
            write_volatile(&mut q.status, 0xff);
            q.desc[0] = Desc {
                addr: addr_of!(q.header) as u64,
                len: size_of::<Header>() as u32,
                flags: DESC_NEXT,
                next: 1,
            };
            q.desc[1] = Desc {
                addr: buf.as_mut_ptr() as u64,
                len: buf.len() as u32,
                flags: DESC_WRITE | DESC_NEXT,
                next: 2,
            };
            q.desc[2] = Desc {
                addr: addr_of!(q.status) as u64,
                len: 1,
                flags: DESC_WRITE,
                next: 0,
            };
            let idx = read_volatile(&q.avail_idx);
            write_volatile(&mut q.avail_ring[idx as usize % QSIZE], 0);
            barrier();
            write_volatile(&mut q.avail_idx, idx.wrapping_add(1));
            barrier();
            set(self.base, QUEUE_NOTIFY, 0);
            while read_volatile(&q.used_idx) == self.last_used {
                core::hint::spin_loop();
            }
            barrier();
            self.last_used = self.last_used.wrapping_add(1);
            set(
                self.base,
                INTERRUPT_ACK,
                reg(self.base, INTERRUPT_STATUS),
            );
            if read_volatile(&q.status) != 0 {
                return Err(Error::Read(sector));
            }
        }
        Ok(())
    }
}

impl BlockDevice for Disk {
    type Error = Error;

    fn read(&mut self, sector: u64, buf: &mut [u8]) -> Result<(), Error> {
        let mut done = 0;
        while done < buf.len() {
            let len = (buf.len() - done).min(MAX_REQUEST);
            let at = sector + (done / SECTOR) as u64;
            self.request(T_IN, at, &mut buf[done..done + len])?;
            done += len;
        }
        Ok(())
    }
}
