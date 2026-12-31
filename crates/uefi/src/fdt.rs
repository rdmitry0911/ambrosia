//! The one thing read from the machine's description: how many CPUs it has.
//! AAVMF installs QEMU's flattened device tree as a configuration table
//! when the machine has no ACPI, and QEMU's ACPI tables otherwise; the
//! MADT then has a GICC structure per CPU.

use crate::efi::{Guid, SystemTable};

/// The configuration table GUID of a device tree blob.
const DTB: Guid = Guid(
    0xb1b6_21d5,
    0xf19c,
    0x41a5,
    [0x83, 0x0b, 0xd9, 0x15, 0x2c, 0x69, 0xaa, 0xe0],
);

#[repr(C)]
struct ConfigurationTable {
    guid: Guid,
    table: *const u8,
}

const BEGIN_NODE: u32 = 1;
const END_NODE: u32 = 2;
const PROP: u32 = 3;
const NOP: u32 = 4;
const END: u32 = 9;

/// The configuration table of `guid`, if the firmware has one.
fn table(st: &SystemTable, guid: Guid) -> Option<*const u8> {
    let tables = st.configuration_table.cast::<ConfigurationTable>();
    (0..st.number_of_table_entries).find_map(|i| {
        // SAFETY: the firmware's table of `number_of_table_entries` entries.
        let t = unsafe { &*tables.add(i) };
        (t.guid == guid).then_some(t.table)
    })
}

/// The device tree blob, if the firmware has one.
fn blob(st: &SystemTable) -> Option<&'static [u8]> {
    let t = table(st, DTB)?;
    // SAFETY: a device tree's header, whose total size follows the magic;
    // the firmware keeps the blob for the boot.
    let head = unsafe { core::slice::from_raw_parts(t, 8) };
    if be(head, 0)? != 0xd00d_feed {
        return None;
    }
    let size = be(head, 4)? as usize;
    // SAFETY: as above, `size` bytes.
    Some(unsafe { core::slice::from_raw_parts(t, size) })
}

fn be(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

/// The machine's CPUs: from the device tree, else from ACPI.
pub fn cpus(st: &SystemTable) -> Option<u32> {
    blob(st).and_then(tree_cpus).or_else(|| acpi_cpus(st))
}

/// The ACPI 2.0 table GUID, of the RSDP.
const ACPI_20: Guid = Guid(
    0x8868_e871,
    0xe4f1,
    0x11d3,
    [0xbc, 0x22, 0x00, 0x80, 0xc7, 0x3c, 0x88, 0x81],
);

/// `len` bytes of firmware memory at `pa`.
fn mem(pa: u64, len: usize) -> &'static [u8] {
    // SAFETY: ACPI tables, which the firmware keeps for the boot and maps.
    unsafe { core::slice::from_raw_parts(pa as *const u8, len) }
}

fn le32(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

fn le64(b: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(at..at + 8)?.try_into().ok()?))
}

/// The enabled GICC structures of the MADT the XSDT lists.
fn acpi_cpus(st: &SystemTable) -> Option<u32> {
    let rsdp = mem(table(st, ACPI_20)? as u64, 36);
    if &rsdp[..8] != b"RSD PTR " || rsdp[15] < 2 {
        return None;
    }
    let xsdt_at = le64(rsdp, 24)?;
    let xsdt = mem(xsdt_at, le32(mem(xsdt_at, 8), 4)? as usize);
    let madt_at = (36..xsdt.len())
        .step_by(8)
        .filter_map(|o| le64(xsdt, o))
        .find(|&t| mem(t, 4) == b"APIC")?;
    let madt = mem(madt_at, le32(mem(madt_at, 8), 4)? as usize);
    let (mut at, mut n) = (44, 0);
    while at + 2 <= madt.len() {
        let (ty, len) = (madt[at], madt[at + 1] as usize);
        if len < 2 {
            return None;
        }
        // GICC, its flags' bit 0 Enabled.
        if ty == 0x0b && le32(madt, at + 12)? & 1 != 0 {
            n += 1;
        }
        at += len;
    }
    (n > 0).then_some(n)
}

/// The number of `cpu@` nodes under `/cpus`.
fn tree_cpus(b: &[u8]) -> Option<u32> {
    let mut at = be(b, 8)? as usize;
    let (mut depth, mut in_cpus, mut n) = (0u32, false, 0u32);
    loop {
        match be(b, at)? {
            BEGIN_NODE => {
                let name_at = at + 4;
                let len = b.get(name_at..)?.iter().position(|&c| c == 0)?;
                let name = &b[name_at..name_at + len];
                depth += 1;
                if depth == 2 {
                    in_cpus = name == b"cpus";
                } else if depth == 3 && in_cpus && name.starts_with(b"cpu@") {
                    n += 1;
                }
                at = (name_at + len + 1).next_multiple_of(4);
            }
            END_NODE => {
                depth = depth.checked_sub(1)?;
                at += 4;
            }
            PROP => {
                let len = be(b, at + 4)? as usize;
                at = (at + 12 + len).next_multiple_of(4);
            }
            NOP => at += 4,
            END => return (n > 0).then_some(n),
            _ => return None,
        }
    }
}
