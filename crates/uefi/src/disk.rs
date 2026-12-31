//! The guest's disks, through the firmware's Block I/O: each whole disk the
//! firmware has a driver for, read in 512-byte sectors whatever its block
//! size.

use crate::efi::{self, BlockIo, BootServices, Status};
use alloc::alloc::{Layout, alloc, dealloc};
use alloc::vec::Vec;
use ambrosia::block::{BlockDevice, SECTOR};
use core::fmt;
use core::ptr;

/// The most one firmware read asks for.
const CHUNK: usize = 1 << 20;

/// A whole disk.
pub struct Disk {
    io: *mut BlockIo,
    media_id: u32,
    block: usize,
    align: usize,
    last: u64,
}

/// A read the firmware failed, with its status.
#[derive(Debug, Clone, Copy)]
pub struct ReadError(pub Status);

impl fmt::Display for ReadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Block I/O status {:#x}", self.0)
    }
}

impl Disk {
    /// The disk's size, in bytes.
    pub fn size(&self) -> u64 {
        (self.last + 1) * self.block as u64
    }

    /// Reads `buf.len()` bytes from byte `at`, which a whole number of
    /// blocks covers: straight into `buf` when it is aligned for the
    /// firmware and the range is in whole blocks, through a bounce buffer
    /// otherwise.
    fn read_at(&mut self, at: u64, buf: &mut [u8]) -> Result<(), ReadError> {
        let block = self.block as u64;
        let mut done = 0;
        while done < buf.len() {
            let pos = at + done as u64;
            let lba = pos / block;
            let skip = (pos % block) as usize;
            let want = (buf.len() - done).min(CHUNK);
            let span = (skip + want).div_ceil(self.block) * self.block;
            if lba + (span / self.block) as u64 > self.last + 1 {
                return Err(ReadError(efi::LOAD_ERROR));
            }
            let dst = buf[done..].as_mut_ptr();
            if skip == 0 && span == want && (dst as usize).is_multiple_of(self.align) {
                self.blocks(lba, dst, span)?;
            } else {
                let layout = Layout::from_size_align(span, self.align.max(16))
                    .map_err(|_| ReadError(efi::LOAD_ERROR))?;
                // SAFETY: a non-zero size; freed below.
                let bounce = unsafe { alloc(layout) };
                if bounce.is_null() {
                    return Err(ReadError(efi::LOAD_ERROR));
                }
                let r = self.blocks(lba, bounce, span);
                if r.is_ok() {
                    // SAFETY: `span` bytes were read into `bounce`, and
                    // `skip + want <= span`; `dst` has `want` bytes left.
                    unsafe { ptr::copy_nonoverlapping(bounce.add(skip), dst, want) };
                }
                // SAFETY: allocated above with `layout`.
                unsafe { dealloc(bounce, layout) };
                r?;
            }
            done += want;
        }
        Ok(())
    }

    fn blocks(&mut self, lba: u64, dst: *mut u8, len: usize) -> Result<(), ReadError> {
        // SAFETY: the firmware's protocol, which stays installed until
        // ExitBootServices, before which every read happens; `dst` has `len`
        // bytes, a whole number of blocks, aligned as the media asks.
        let s = unsafe { ((*self.io).read_blocks)(self.io, self.media_id, lba, len, dst) };
        if s == efi::SUCCESS {
            Ok(())
        } else {
            Err(ReadError(s))
        }
    }
}

impl BlockDevice for Disk {
    type Error = ReadError;

    fn read(&mut self, sector: u64, buf: &mut [u8]) -> Result<(), ReadError> {
        let at = sector
            .checked_mul(SECTOR as u64)
            .ok_or(ReadError(efi::LOAD_ERROR))?;
        self.read_at(at, buf)
    }
}

/// Connects every driver to every controller: a boot manager connects only
/// what it boots from, as AAVMF does with QEMU's boot order, and the disks
/// have no Block I/O until then.
fn connect_all(bs: &BootServices) {
    let mut n = 0;
    let mut handles: *mut efi::Handle = ptr::null_mut();
    // SAFETY: the firmware fills `n` and `handles`, a pool buffer freed below.
    let s = unsafe {
        (bs.locate_handle_buffer)(
            efi::ALL_HANDLES,
            ptr::null(),
            ptr::null(),
            &mut n,
            &mut handles,
        )
    };
    if s != efi::SUCCESS {
        return;
    }
    for i in 0..n {
        // SAFETY: each handle of the buffer, connected recursively; a handle
        // no driver takes just returns an error.
        unsafe { (bs.connect_controller)(*handles.add(i), ptr::null_mut(), ptr::null(), 1) };
    }
    // SAFETY: the pool buffer LocateHandleBuffer gave.
    unsafe { (bs.free_pool)(handles.cast()) };
}

/// Every whole disk with media, in the firmware's order.
pub fn all(bs: &BootServices) -> Vec<Disk> {
    connect_all(bs);
    let mut n = 0;
    let mut handles: *mut efi::Handle = ptr::null_mut();
    // SAFETY: the firmware fills `n` and `handles`, a pool buffer freed below.
    let s = unsafe {
        (bs.locate_handle_buffer)(
            efi::BY_PROTOCOL,
            &efi::BLOCK_IO,
            ptr::null(),
            &mut n,
            &mut handles,
        )
    };
    let mut disks = Vec::new();
    if s != efi::SUCCESS {
        return disks;
    }
    for i in 0..n {
        let mut io: *mut core::ffi::c_void = ptr::null_mut();
        // SAFETY: `handles` has `n` entries; the protocol pointer comes back
        // in `io`.
        let s = unsafe { (bs.handle_protocol)(*handles.add(i), &efi::BLOCK_IO, &mut io) };
        if s != efi::SUCCESS || io.is_null() {
            continue;
        }
        let io = io.cast::<BlockIo>();
        // SAFETY: Block I/O's media, which its driver keeps.
        let m = unsafe { &*(*io).media };
        if m.logical_partition != 0 || m.media_present == 0 || m.block_size == 0 {
            continue;
        }
        disks.push(Disk {
            io,
            media_id: m.media_id,
            block: m.block_size as usize,
            align: (m.io_align as usize).max(1),
            last: m.last_block,
        });
    }
    // SAFETY: the pool buffer LocateHandleBuffer gave.
    unsafe { (bs.free_pool)(handles.cast()) };
    disks
}
