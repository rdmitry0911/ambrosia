//! Ambrosia's configuration: the bundle's `config.plist`, which names the
//! kexts to add and the patches to apply, as OpenCore's `config.plist`
//! does on x86-64, and the graphics driver module to start.
//!
//! ```text
//! <dict>
//!   <key>BootArgs</key>          <string>-v</string>  (optional, default none)
//!   <key>Kernel</key>
//!   <dict>
//!     <key>Add</key>
//!     <array>
//!       <dict>
//!         <key>BundlePath</key>  <string>Kexts/Example.kext</string>
//!         <key>Enabled</key>     <true/>           (optional, default true)
//!       </dict>
//!     </array>
//!     <key>Patch</key>
//!     <array>
//!       <dict>
//!         <key>Identifier</key>  <string>com.apple.kernel</string>
//!         <key>Find</key>        <data>...</data>
//!         <key>Replace</key>     <data>...</data> (as long as Find)
//!         <key>Count</key>       <integer>1</integer> (optional; 0, the
//!                                                     default, is every match)
//!         <key>Expect</key>      <integer>1</integer> (optional; the boot
//!                                                     stops unless this many
//!                                                     matched)
//!         <key>Enabled</key>     <true/>           (optional, default true)
//!       </dict>
//!     </array>
//!     <key>ExportVtableDiscriminators</key>       (optional)
//!     <array>
//!       <string>__ZTV9IOService</string>
//!     </array>
//!   </dict>
//!   <key>Graphics</key>                           (optional)
//!   <dict>
//!     <key>Driver</key>  <string>Drivers/display.elf</string> (optional,
//!                                                     default none)
//!     <key>DisplayNode</key> <string>display0</string> (optional,
//!                                                     default none;
//!                                                     or an array of them)
//!   </dict>
//!   <key>DeviceTree</key>                         (optional)
//!   <dict>
//!     <key>Add</key>
//!     <array>
//!       <dict>
//!         <key>Path</key>        <string>/arm-io/example</string>
//!         <key>Properties</key>                   (optional, default none)
//!         <dict>
//!           <key>compatible</key> <string>example,device</string>
//!         </dict>
//!         <key>PciFunction</key>                  (optional)
//!         <dict>
//!           <key>Bus</key>       <integer>0</integer>   (optional, default 0)
//!           <key>Device</key>    <integer>2</integer>
//!           <key>Function</key>  <integer>0</integer>   (optional, default 0)
//!           <key>Bars</key>
//!           <array>
//!             <dict>
//!               <key>Bar</key>    <integer>0</integer>
//!               <key>Offset</key> <integer>0</integer>   (optional, default 0)
//!               <key>Size</key>   <integer>16384</integer>
//!             </dict>
//!           </array>
//!         </dict>
//!         <key>Enabled</key>     <true/>           (optional, default true)
//!       </dict>
//!     </array>
//!   </dict>
//! </dict>
//! ```
//!
//! `BootArgs` is the kernel's command line. A guest needs none, but they help
//! in debugging: `serial=3 -v` puts the kernel's log on the UART.
//!
//! A kext's `BundlePath` is its bundle's directory in the configuration
//! bundle. Its Info.plist is at `Contents/Info.plist` there, and its
//! executable, if it has one, is the `CFBundleExecutable` the Info.plist
//! names, under `Contents/MacOS/`. A patch's `Identifier` names the kernel
//! collection entry it applies to, by the entry's bundle identifier
//! (`com.apple.kernel` for the kernel itself).
//!
//! `Kernel` > `ExportVtableDiscriminators` lists vtable symbols of the
//! kernel collection whose per-slot pointer authentication discriminators
//! Ambrosia hands over to injected code under `/chosen/ambrosia`
//! (`vtdisc.rs`; docs/internals/handover.md, "Vtable discriminators").
//!
//! `Graphics` > `Driver` is the path in the bundle of the graphics driver
//! module to start: an ELF file in the format `elf.rs` loads, with the
//! interface `graphics.rs` gives (docs/graphics-drivers.md). It drives a
//! display device, on which Ambrosia's log then shows as an early console,
//! and which the kernel is handed. With no driver, the log goes only to the
//! UART.
//!
//! `Graphics` > `DisplayNode` names the device tree nodes that Ambrosia adds
//! under `/arm-io` for the displays the driver's device drives, with
//! `device_type` `display-subsystem`, for a kernel display driver that
//! attaches to them (`tree.rs`). It is one name, display 0's, or an array of
//! names, display 0's first. Ambrosia adds a node for each display the device
//! drives, as far as the names go, and only when the driver drives a display.
//!
//! `DeviceTree` > `Add` adds nodes to the device tree, after Ambrosia has
//! filled it in (`tree.rs`), each at its `Path` and with its `Properties`, a
//! string's value with its NUL and data's as it is. It is for a kernel driver
//! that attaches to a node the guest's tree lacks and must find from the
//! boot's start, before any added kext runs. Ambrosia names no node itself:
//! the configuration gives each one whole.
//!
//! A node's `PciFunction` gives it a `reg` for a kernel driver that attaches
//! to the node and drives a PCI function's registers: one range for each of
//! `Bars`, `Size` bytes from `Offset` into BAR `Bar` of the function, at the
//! address the firmware before Ambrosia assigned the BAR (`pci.rs`).
//! Ambrosia turns the function's memory decoding and bus mastering on, as no
//! PCI driver of the kernel's will. Only a firmware that assigns BARs before
//! Ambrosia runs can give one, AAVMF on QEMU's `virt`; elsewhere the node
//! stops the boot.

use crate::bundle::{self, Bundle};
use crate::plist::{self, Value};
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt;

/// A kext to add, read from the bundle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Kext<'a> {
    /// Its `BundlePath`.
    pub path: String,
    /// Its `CFBundleIdentifier`.
    pub id: String,
    /// Its Info.plist, as the bundle holds it.
    pub info: &'a [u8],
    /// Its executable, if its Info.plist names one.
    pub executable: Option<&'a [u8]>,
    /// From `Early`: placed in the Boot KC, for a kext the kernel needs before
    /// user space, rather than in the Auxiliary KC.
    pub early: bool,
}

/// A patch to apply to one kernel collection entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Patch {
    /// The bundle identifier of the entry it applies to.
    pub identifier: String,
    /// The bytes to find.
    pub find: Vec<u8>,
    /// The bytes to put in their place, as many as `find`.
    pub replace: Vec<u8>,
    /// How many matches to replace, from the entry's start: 0 is all.
    pub count: u64,
    /// The number of matches the patch must replace, or the boot stops:
    /// `None`, with no `Expect` key, replaces what it finds and never stops.
    pub expect: Option<u64>,
}

/// A function of the kernel collection whose callers go to a placed kext's
/// function instead, from `Kernel` > `Redirect`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Redirect {
    /// The bundle identifier of the entry that defines `symbol`.
    pub identifier: String,
    /// The function's symbol in the kernel collection.
    pub symbol: String,
    /// The symbol, exported by a placed kext, that takes its calls.
    pub to: String,
}

/// A node `DeviceTree` > `Add` adds to the device tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TreeNode {
    /// Its `Path`: `/`, then the names from the root down to its own, none
    /// empty, such as `/arm-io/example`. Its parent is the node the path names
    /// without its last name, and its `name` property is that last name.
    pub path: String,
    /// Its `Properties` but `name`, in order: each one's name, of 1 to 31
    /// bytes, and its value as the tree holds it.
    pub properties: Vec<(String, Vec<u8>)>,
    /// Its `PciFunction`, whose BARs give its `reg`, if any.
    pub pci: Option<PciFunction>,
    /// The physical ranges, `(address, size)`, in the order of the
    /// function's `Bars`, that the firmware found for `pci` before the boot
    /// lays out the tree (`pci.rs`). `None` until then, and on a firmware
    /// that finds none.
    pub reg: Option<Vec<(u64, u64)>>,
}

/// A PCI function whose BARs give a `DeviceTree` > `Add` node its `reg`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PciFunction {
    /// Its `Bus`, 0 to 255.
    pub bus: u8,
    /// Its `Device`, 0 to 31.
    pub device: u8,
    /// Its `Function`, 0 to 7.
    pub function: u8,
    /// Its `Bars`, one range of the node's `reg` each, in order; at least one.
    pub bars: Vec<PciRange>,
}

/// A range in one of a PCI function's BARs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PciRange {
    /// The BAR's index, 0 to 5.
    pub bar: u8,
    /// Where the range starts in the BAR.
    pub offset: u64,
    /// The range's size, not 0.
    pub size: u64,
}

/// The graphics driver module to start, read from the bundle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Driver<'a> {
    /// Its path in the bundle.
    pub path: String,
    /// Its ELF file.
    pub elf: &'a [u8],
}

/// What the configuration asks for. With no bundle, it is the default: no
/// command line, kexts, patches or graphics driver.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Config<'a> {
    /// The kernel's command line, from `BootArgs`, or as OpenCore keeps it,
    /// from `NVRAM` > `Add` > [`APPLE_BOOT_VARIABLE_GUID`] > `boot-args`.
    pub command_line: String,
    /// The guest's ECID, from `Misc` > `Security` > `ApECID`, where OpenCore
    /// keeps the identifier Apple secure boot personalizes for; `None` when
    /// absent or 0, OpenCore's "none".
    pub ecid: Option<u64>,
    /// The machine's serial number, from `PlatformInfo` > `Generic` >
    /// `SystemSerialNumber`, as OpenCore keeps it; `None` when absent or
    /// empty.
    pub serial: Option<String>,
    /// The enabled kexts of `Kernel` > `Add`, in order.
    pub kexts: Vec<Kext<'a>>,
    /// The enabled patches of `Kernel` > `Patch`, in order.
    pub patches: Vec<Patch>,
    /// The enabled redirects of `Kernel` > `Redirect`, in order.
    pub redirects: Vec<Redirect>,
    /// The graphics driver module `Graphics` > `Driver` names, if any.
    pub driver: Option<Driver<'a>>,
    /// The names of the displays' device tree nodes, from `Graphics` >
    /// `DisplayNode`, display 0's first: each not empty, without a `/`, and
    /// different from the others. Empty when the key is absent.
    pub display_nodes: Vec<String>,
    /// The enabled nodes of `DeviceTree` > `Add`, in order.
    pub tree_nodes: Vec<TreeNode>,
    /// The donor vtable symbols of `Kernel` > `ExportVtableDiscriminators`,
    /// whose per-slot PAC discriminators Ambrosia hands over for injected code.
    pub export_vtable_disc: Vec<String>,
    /// OpenCore's `NVRAM` > `Add` > [`APPLE_BOOT_VARIABLE_GUID`] >
    /// `csr-active-config` (4 bytes, little-endian), the System Integrity
    /// Protection flags an x86 Mac keeps in NVRAM. An Apple silicon kernel
    /// takes them from the LocalPolicy instead, as `/chosen/asmb` `lp-sip0`,
    /// which Ambrosia then writes; `None` leaves the guest's policy as it is
    /// (Full Security). Userland checks these too: bluetoothd reads its
    /// firmware override directory only with `CSR_ALLOW_UNRESTRICTED_FS`.
    pub csr_active_config: Option<u32>,
}

/// The vendor GUID of Apple's boot variables, under which OpenCore's
/// `NVRAM` > `Add` keeps `boot-args`.
pub const APPLE_BOOT_VARIABLE_GUID: &str = "7C436110-AB2A-4BBB-A880-FE41995C9F82";

/// Why the configuration can't be used, with the file, key or path that is
/// wrong.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// A file that doesn't parse as a property list: its path in the bundle,
    /// `config.plist` or a kext's Info.plist, and why.
    Plist(String, plist::Error),
    /// `config.plist`'s top level is not a dictionary.
    NotADict,
    /// A key holds the wrong type, or a required key is missing.
    Key {
        /// The property list's path in the bundle: `config.plist`, or a
        /// kext's Info.plist.
        file: String,
        /// The key's path in it, such as `Kernel.Add[0].BundlePath`.
        key: String,
    },
    /// A patch whose `Find` is empty, or not as long as its `Replace`: its
    /// index in `Kernel` > `Patch`.
    PatchLength(usize),
    /// A name in `Graphics` > `DisplayNode` is empty or holds a `/`, or the
    /// array is empty: the key's path, such as `Graphics.DisplayNode[1]`.
    DisplayNode(String),
    /// `Graphics` > `DisplayNode` gives two displays this name.
    DisplayNodeTwice(String),
    /// A node of `DeviceTree` > `Add` whose `Path` is not a node's path: its
    /// index.
    TreePath(usize),
    /// A property of a `DeviceTree` > `Add` node whose name is empty, longer
    /// than the tree's 31 bytes, or `name`, which comes from the path, or
    /// whose value is neither a string nor data: its key path, such as
    /// `DeviceTree.Add[0].Properties.compatible`.
    TreeProperty(String),
    /// A key of a `DeviceTree` > `Add` node's `PciFunction` whose number is
    /// out of range, a `Bars` that is empty, or a range whose `Size` is 0 or
    /// whose end overflows: its key path, such as
    /// `DeviceTree.Add[0].PciFunction.Device`.
    TreePci(String),
    /// A `DeviceTree` > `Add` node that gives `reg` both in its `Properties`
    /// and through its `PciFunction`: its index.
    TreeRegTwice(usize),
    /// A kext whose Info.plist is not in the bundle: its `BundlePath`.
    NoKext(String),
    /// A kext's executable, which its Info.plist names, is not in the bundle:
    /// the executable's path.
    NoExecutable(String),
    /// The graphics driver module `Graphics` > `Driver` names is not in the
    /// bundle: its path.
    NoDriver(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let config = bundle::CONFIG;
        match self {
            Error::Plist(file, e) => write!(f, "{file} doesn't parse as a property list: {e}"),
            Error::NotADict => write!(f, "{config}: its top level is not a dictionary"),
            Error::Key { file, key } => {
                write!(f, "{file}: {key} is missing or has the wrong type")
            }
            Error::PatchLength(i) => write!(
                f,
                "{config}: Kernel.Patch[{i}]: Find is empty or not as long as Replace"
            ),
            Error::DisplayNode(key) => write!(f, "{config}: {key} is empty or holds a /"),
            Error::DisplayNodeTwice(name) => {
                write!(f, "{config}: Graphics.DisplayNode names {name} twice")
            }
            Error::TreePath(i) => write!(
                f,
                "{config}: DeviceTree.Add[{i}].Path is not a node's path, a / and names, \
                 none empty, such as /arm-io/example"
            ),
            Error::TreeProperty(key) => write!(
                f,
                "{config}: {key} is not a property Ambrosia adds: a name of 1 to 31 bytes \
                 other than name, with a string or data"
            ),
            Error::TreePci(key) => write!(
                f,
                "{config}: {key} is out of range: Bus 0 to 255, Device 0 to 31, Function 0 to 7, \
                 Bars not empty, Bar 0 to 5, and a Size not 0 whose end from Offset fits"
            ),
            Error::TreeRegTwice(i) => write!(
                f,
                "{config}: DeviceTree.Add[{i}] gives reg both in Properties and through \
                 PciFunction"
            ),
            Error::NoKext(path) => write!(
                f,
                "{config}: Kernel.Add names {path}, but the bundle has no \
                 {path}/Contents/Info.plist"
            ),
            Error::NoExecutable(path) => write!(
                f,
                "the bundle has no {path}, which a kext's CFBundleExecutable names"
            ),
            Error::NoDriver(path) => write!(
                f,
                "{config}: Graphics.Driver names {path}, but the bundle has no such file"
            ),
        }
    }
}

/// The key path `key` in `config.plist`.
fn config_key(key: String) -> Error {
    Error::Key {
        file: bundle::CONFIG.into(),
        key,
    }
}

/// Where a key is: the property list's path in the bundle, and the key path
/// to the dictionary that holds it, with its separator, such as
/// `Kernel.Add[0].`.
struct At<'p> {
    file: &'p str,
    path: String,
}

impl At<'_> {
    /// The error for `key`, here.
    fn key(&self, key: &str) -> Error {
        Error::Key {
            file: self.file.into(),
            key: format!("{}{key}", self.path),
        }
    }
}

/// The value under `key` in `dict`, as `as_type` reads it, or `None` if
/// `dict` has no `key`. A value `as_type` can't read is an error, named by
/// `at` and `key`.
fn optional<'v, T>(
    dict: &'v Value,
    at: &At<'_>,
    key: &str,
    as_type: impl FnOnce(&'v Value) -> Option<T>,
) -> Result<Option<T>, Error> {
    match dict.get(key) {
        None => Ok(None),
        Some(v) => as_type(v).map(Some).ok_or_else(|| at.key(key)),
    }
}

/// As [`optional`], for a key `dict` must have.
fn required<'v, T>(
    dict: &'v Value,
    at: &At<'_>,
    key: &str,
    as_type: impl FnOnce(&'v Value) -> Option<T>,
) -> Result<T, Error> {
    optional(dict, at, key, as_type)?.ok_or_else(|| at.key(key))
}

/// `v`, if it is a dictionary.
fn dict(v: &Value) -> Option<&Value> {
    matches!(v, Value::Dict(_)).then_some(v)
}

/// The names `Graphics` > `DisplayNode`, `v`, gives the displays' device tree
/// nodes, display 0's first: one string, or an array of them. Each must be a
/// node's name, not empty and without a `/`, which would make it a path, and
/// no name may come twice, since each display has a node of its own.
fn display_nodes(v: &Value) -> Result<Vec<String>, Error> {
    const KEY: &str = "Graphics.DisplayNode";
    let names = match v {
        Value::String(s) => alloc::vec![(String::from(KEY), s.as_str())],
        Value::Array(a) if a.is_empty() => return Err(Error::DisplayNode(KEY.into())),
        Value::Array(a) => a
            .iter()
            .enumerate()
            .map(|(i, e)| {
                let key = format!("{KEY}[{i}]");
                match e.as_str() {
                    Some(s) => Ok((key, s)),
                    None => Err(config_key(key)),
                }
            })
            .collect::<Result<Vec<_>, _>>()?,
        _ => return Err(config_key(KEY.into())),
    };
    let mut out: Vec<String> = Vec::with_capacity(names.len());
    for (key, name) in names {
        if name.is_empty() || name.contains('/') {
            return Err(Error::DisplayNode(key));
        }
        if out.iter().any(|n| n == name) {
            return Err(Error::DisplayNodeTwice(name.into()));
        }
        out.push(name.into());
    }
    Ok(out)
}

/// The nodes of `DeviceTree` > `Add`, `add`, that are enabled, in order.
fn tree_nodes(add: &[Value]) -> Result<Vec<TreeNode>, Error> {
    let mut out = Vec::with_capacity(add.len());
    for (i, e) in add.iter().enumerate() {
        let at = At {
            file: bundle::CONFIG,
            path: format!("DeviceTree.Add[{i}]."),
        };
        if optional(e, &at, "Enabled", Value::as_bool)? == Some(false) {
            continue;
        }
        let path = required(e, &at, "Path", Value::as_str)?;
        let names = path.strip_prefix('/').ok_or(Error::TreePath(i))?;
        if names.split('/').any(str::is_empty) {
            return Err(Error::TreePath(i));
        }
        let mut properties = Vec::new();
        if let Some(Value::Dict(props)) = optional(e, &at, "Properties", dict)? {
            for (name, v) in props {
                let key = format!("DeviceTree.Add[{i}].Properties.{name}");
                if name.is_empty() || name.len() > 31 || name == "name" {
                    return Err(Error::TreeProperty(key));
                }
                let value = match v {
                    Value::String(s) => [s.as_bytes(), &[0]].concat(),
                    Value::Data(d) => d.clone(),
                    _ => return Err(Error::TreeProperty(key)),
                };
                properties.push((name.clone(), value));
            }
        }
        let pci = pci_function(e, &at, i)?;
        if pci.is_some() && properties.iter().any(|(k, _)| k == "reg") {
            return Err(Error::TreeRegTwice(i));
        }
        out.push(TreeNode {
            path: path.into(),
            properties,
            pci,
            reg: None,
        });
    }
    Ok(out)
}

/// The `PciFunction` of `DeviceTree` > `Add` node `i`, `e`, if it has one.
fn pci_function(e: &Value, at: &At<'_>, i: usize) -> Result<Option<PciFunction>, Error> {
    let Some(p) = optional(e, at, "PciFunction", dict)? else {
        return Ok(None);
    };
    let base = format!("DeviceTree.Add[{i}].PciFunction.");
    let pat = At {
        file: bundle::CONFIG,
        path: base.clone(),
    };
    let number =
        |v: &Value, at: &At<'_>, key: &str, default: Option<u64>, max: u64| -> Result<u64, Error> {
            let n = match default {
                Some(d) => optional(v, at, key, Value::as_u64)?.unwrap_or(d),
                None => required(v, at, key, Value::as_u64)?,
            };
            if n > max {
                return Err(Error::TreePci(format!("{}{key}", at.path)));
            }
            Ok(n)
        };
    let bus = number(p, &pat, "Bus", Some(0), 255)? as u8;
    let device = number(p, &pat, "Device", None, 31)? as u8;
    let function = number(p, &pat, "Function", Some(0), 7)? as u8;
    let list = required(p, &pat, "Bars", Value::as_array)?;
    if list.is_empty() {
        return Err(Error::TreePci(format!("{base}Bars")));
    }
    let mut bars = Vec::with_capacity(list.len());
    for (j, b) in list.iter().enumerate() {
        let bat = At {
            file: bundle::CONFIG,
            path: format!("{base}Bars[{j}]."),
        };
        if dict(b).is_none() {
            return Err(Error::Key {
                file: bundle::CONFIG.into(),
                key: format!("{base}Bars[{j}]"),
            });
        }
        let bar = number(b, &bat, "Bar", None, 5)? as u8;
        let offset = number(b, &bat, "Offset", Some(0), u64::MAX)?;
        let size = number(b, &bat, "Size", None, u64::MAX)?;
        if size == 0 || offset.checked_add(size).is_none() {
            return Err(Error::TreePci(format!("{}Size", bat.path)));
        }
        bars.push(PciRange { bar, offset, size });
    }
    Ok(Some(PciFunction {
        bus,
        device,
        function,
        bars,
    }))
}

impl<'a> Config<'a> {
    /// Reads the configuration in `bundle`, and each kext it names.
    pub fn read(bundle: &Bundle<'a>) -> Result<Config<'a>, Error> {
        let root =
            plist::parse(bundle.config()).map_err(|e| Error::Plist(bundle::CONFIG.into(), e))?;
        if dict(&root).is_none() {
            return Err(Error::NotADict);
        }
        let config_at = |path: &str| At {
            file: bundle::CONFIG,
            path: path.into(),
        };
        let (top, kernel_at, graphics_at) =
            (config_at(""), config_at("Kernel."), config_at("Graphics."));
        // A missing Kernel or Graphics reads as an empty dictionary.
        let empty = Value::Dict(Vec::new());
        let kernel = optional(&root, &top, "Kernel", dict)?.unwrap_or(&empty);
        let mut config = Config {
            command_line: match optional(&root, &top, "BootArgs", Value::as_str)? {
                Some(a) => a.to_string(),
                None => oc_boot_args(&root, &config_at)?
                    .unwrap_or_default()
                    .to_string(),
            },
            ecid: oc_ecid(&root, &config_at)?,
            csr_active_config: oc_csr(&root, &config_at)?,
            serial: oc_serial(&root, &config_at)?,
            ..Config::default()
        };

        let add = optional(kernel, &kernel_at, "Add", Value::as_array)?.unwrap_or_default();
        for (i, e) in add.iter().enumerate() {
            let at = config_at(&format!("Kernel.Add[{i}]."));
            if optional(e, &at, "Enabled", Value::as_bool)? == Some(false) {
                continue;
            }
            // An OpenCore entry for Intel only.
            if matches!(
                optional(e, &at, "Arch", Value::as_str)?,
                Some("i386" | "x86_64")
            ) {
                continue;
            }
            let path = required(e, &at, "BundlePath", Value::as_str)?;
            let mut k = kext(bundle, path.trim_end_matches('/'))?;
            k.early = optional(e, &at, "Early", Value::as_bool)?.unwrap_or(false);
            config.kexts.push(k);
        }

        let patches = optional(kernel, &kernel_at, "Patch", Value::as_array)?.unwrap_or_default();
        for (i, e) in patches.iter().enumerate() {
            let at = config_at(&format!("Kernel.Patch[{i}]."));
            if optional(e, &at, "Enabled", Value::as_bool)? == Some(false) {
                continue;
            }
            let identifier = required(e, &at, "Identifier", Value::as_str)?.to_string();
            let find = required(e, &at, "Find", Value::as_data)?.to_vec();
            let replace = required(e, &at, "Replace", Value::as_data)?.to_vec();
            if find.is_empty() || find.len() != replace.len() {
                return Err(Error::PatchLength(i));
            }
            let count = optional(e, &at, "Count", Value::as_u64)?.unwrap_or(0);
            let expect = optional(e, &at, "Expect", Value::as_u64)?;
            config.patches.push(Patch {
                identifier,
                find,
                replace,
                count,
                expect,
            });
        }

        let redirects =
            optional(kernel, &kernel_at, "Redirect", Value::as_array)?.unwrap_or_default();
        for (i, e) in redirects.iter().enumerate() {
            let at = config_at(&format!("Kernel.Redirect[{i}]."));
            if optional(e, &at, "Enabled", Value::as_bool)? == Some(false) {
                continue;
            }
            config.redirects.push(Redirect {
                identifier: required(e, &at, "Identifier", Value::as_str)?.to_string(),
                symbol: required(e, &at, "Symbol", Value::as_str)?.to_string(),
                to: required(e, &at, "To", Value::as_str)?.to_string(),
            });
        }

        let graphics = optional(&root, &top, "Graphics", dict)?.unwrap_or(&empty);
        if let Some(path) = optional(graphics, &graphics_at, "Driver", Value::as_str)? {
            let elf = bundle
                .file(path)
                .ok_or_else(|| Error::NoDriver(path.to_string()))?;
            config.driver = Some(Driver {
                path: path.to_string(),
                elf,
            });
        }
        if let Some(v) = graphics.get("DisplayNode") {
            config.display_nodes = display_nodes(v)?;
        }

        let tree = optional(&root, &top, "DeviceTree", dict)?.unwrap_or(&empty);
        let add = optional(tree, &config_at("DeviceTree."), "Add", Value::as_array)?;
        config.tree_nodes = tree_nodes(add.unwrap_or_default())?;

        let exports = optional(
            kernel,
            &kernel_at,
            "ExportVtableDiscriminators",
            Value::as_array,
        )?
        .unwrap_or_default();
        for (i, e) in exports.iter().enumerate() {
            let sym = e
                .as_str()
                .ok_or_else(|| config_key(format!("Kernel.ExportVtableDiscriminators[{i}]")))?;
            config.export_vtable_disc.push(sym.to_string());
        }
        Ok(config)
    }
}

/// OpenCore's `NVRAM` > `Add` > [`APPLE_BOOT_VARIABLE_GUID`] > `boot-args`, if
/// the configuration has it.
fn oc_boot_args<'v>(
    root: &'v Value,
    config_at: &dyn Fn(&str) -> At<'static>,
) -> Result<Option<&'v str>, Error> {
    let Some(nvram) = optional(root, &config_at(""), "NVRAM", dict)? else {
        return Ok(None);
    };
    let Some(add) = optional(nvram, &config_at("NVRAM."), "Add", dict)? else {
        return Ok(None);
    };
    let at = config_at("NVRAM.Add.");
    let Some(vars) = optional(add, &at, APPLE_BOOT_VARIABLE_GUID, dict)? else {
        return Ok(None);
    };
    optional(
        vars,
        &config_at(&format!("NVRAM.Add.{APPLE_BOOT_VARIABLE_GUID}.")),
        "boot-args",
        Value::as_str,
    )
}

/// OpenCore's `NVRAM` > `Add` > [`APPLE_BOOT_VARIABLE_GUID`] >
/// `csr-active-config`, 4 bytes little-endian, if the configuration has it.
fn oc_csr(root: &Value, config_at: &dyn Fn(&str) -> At<'static>) -> Result<Option<u32>, Error> {
    let Some(nvram) = optional(root, &config_at(""), "NVRAM", dict)? else {
        return Ok(None);
    };
    let Some(add) = optional(nvram, &config_at("NVRAM."), "Add", dict)? else {
        return Ok(None);
    };
    let Some(vars) = optional(
        add,
        &config_at("NVRAM.Add."),
        APPLE_BOOT_VARIABLE_GUID,
        dict,
    )?
    else {
        return Ok(None);
    };
    let at = config_at(&format!("NVRAM.Add.{APPLE_BOOT_VARIABLE_GUID}."));
    let Some(d) = optional(vars, &at, "csr-active-config", Value::as_data)? else {
        return Ok(None);
    };
    let b: [u8; 4] = d.try_into().map_err(|_| at.key("csr-active-config"))?;
    Ok(Some(u32::from_le_bytes(b)))
}

/// OpenCore's `Misc` > `Security` > `ApECID`, if set and not 0.
fn oc_ecid(root: &Value, config_at: &dyn Fn(&str) -> At<'static>) -> Result<Option<u64>, Error> {
    let Some(misc) = optional(root, &config_at(""), "Misc", dict)? else {
        return Ok(None);
    };
    let Some(security) = optional(misc, &config_at("Misc."), "Security", dict)? else {
        return Ok(None);
    };
    Ok(optional(
        security,
        &config_at("Misc.Security."),
        "ApECID",
        Value::as_u64,
    )?
    .filter(|&e| e != 0))
}

/// OpenCore's `PlatformInfo` > `Generic` > `SystemSerialNumber`, if set.
fn oc_serial(
    root: &Value,
    config_at: &dyn Fn(&str) -> At<'static>,
) -> Result<Option<String>, Error> {
    let Some(info) = optional(root, &config_at(""), "PlatformInfo", dict)? else {
        return Ok(None);
    };
    let Some(generic) = optional(info, &config_at("PlatformInfo."), "Generic", dict)? else {
        return Ok(None);
    };
    Ok(optional(
        generic,
        &config_at("PlatformInfo.Generic."),
        "SystemSerialNumber",
        Value::as_str,
    )?
    .filter(|s| !s.is_empty())
    .map(String::from))
}

/// The kext whose bundle directory is `path` in `bundle`.
fn kext<'a>(bundle: &Bundle<'a>, path: &str) -> Result<Kext<'a>, Error> {
    let info_path = format!("{path}/Contents/Info.plist");
    let info = bundle
        .file(&info_path)
        .ok_or_else(|| Error::NoKext(path.to_string()))?;
    let plist = plist::parse(info).map_err(|e| Error::Plist(info_path.clone(), e))?;
    let at = At {
        file: &info_path,
        path: String::new(),
    };
    let id = required(&plist, &at, "CFBundleIdentifier", Value::as_str)?.to_string();
    let executable = match optional(&plist, &at, "CFBundleExecutable", Value::as_str)? {
        None => None,
        Some(name) => {
            let exe = format!("{path}/Contents/MacOS/{name}");
            Some(bundle.file(&exe).ok_or(Error::NoExecutable(exe))?)
        }
    };
    Ok(Kext {
        path: path.to_string(),
        id,
        info,
        executable,
        early: false,
    })
}

/// Applies `patch` to `bytes`, part of the entry it names, replacing at most
/// `limit` matches, or all of them if `limit` is 0, and returns how many it
/// replaced. A patch whose `find` is empty, or not as long as its `replace`,
/// which [`Config::read`] never gives, replaces nothing.
pub fn apply(patch: &Patch, bytes: &mut [u8], limit: u64) -> u64 {
    let n = patch.find.len();
    // An empty `find` would match at every byte without moving past it.
    if n == 0 || patch.replace.len() != n {
        return 0;
    }
    let mut done = 0;
    let mut at = 0;
    while at + n <= bytes.len() && (limit == 0 || done < limit) {
        if bytes[at..at + n] == patch.find[..] {
            bytes[at..at + n].copy_from_slice(&patch.replace);
            done += 1;
            at += n;
        } else {
            at += 1;
        }
    }
    done
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bundle::tests::archive;

    const KEXT_INFO: &[u8] = br#"<plist version="1.0"><dict>
        <key>CFBundleIdentifier</key><string>org.example.T</string>
        <key>CFBundleExecutable</key><string>T</string>
    </dict></plist>"#;

    fn config(text: &str, extra: &[(&str, u32, &[u8])]) -> Vec<u8> {
        let mut m: Vec<(&str, u32, &[u8])> = vec![("config.plist", 0o100644, text.as_bytes())];
        m.extend_from_slice(extra);
        archive(&m)
    }

    #[test]
    fn reads_early_kexts_and_redirects() {
        let a = config(
            r#"<dict><key>Kernel</key><dict>
            <key>Add</key><array>
              <dict><key>BundlePath</key><string>Kexts/T.kext</string><key>Early</key><true/></dict>
            </array>
            <key>Redirect</key><array>
              <dict><key>Identifier</key><string>com.apple.kernel</string>
                <key>Symbol</key><string>_f</string><key>To</key><string>_g</string></dict>
              <dict><key>Identifier</key><string>com.apple.kernel</string>
                <key>Symbol</key><string>_h</string><key>To</key><string>_i</string>
                <key>Enabled</key><false/></dict>
            </array></dict></dict>"#,
            &[
                ("Kexts/T.kext/Contents/Info.plist", 0o100644, KEXT_INFO),
                ("Kexts/T.kext/Contents/MacOS/T", 0o100755, b"MACHO"),
            ],
        );
        let b = Bundle::parse(&a).unwrap();
        let c = Config::read(&b).unwrap();
        assert!(c.kexts[0].early);
        assert_eq!(
            c.redirects,
            [Redirect {
                identifier: "com.apple.kernel".into(),
                symbol: "_f".into(),
                to: "_g".into(),
            }]
        );
    }

    #[test]
    fn reads_opencore_keys() {
        let a = config(
            r#"<dict>
            <key>NVRAM</key><dict><key>Add</key><dict>
              <key>7C436110-AB2A-4BBB-A880-FE41995C9F82</key><dict>
                <key>boot-args</key><string>-v keepsyms=1</string></dict>
            </dict></dict>
            <key>Misc</key><dict><key>Security</key><dict>
              <key>ApECID</key><integer>17687196700730813018</integer></dict></dict>
            <key>PlatformInfo</key><dict><key>Generic</key><dict>
              <key>SystemSerialNumber</key><string>ZXCV1234</string></dict></dict>
            <key>Kernel</key><dict><key>Add</key><array>
              <dict><key>BundlePath</key><string>Lilu.kext</string><key>Arch</key><string>x86_64</string></dict>
              <dict><key>BundlePath</key><string>T.kext</string><key>Arch</key><string>Any</string></dict>
            </array></dict></dict>"#,
            &[
                ("T.kext/Contents/Info.plist", 0o100644, KEXT_INFO),
                ("T.kext/Contents/MacOS/T", 0o100755, b"MACHO"),
            ],
        );
        let b = Bundle::parse(&a).unwrap();
        let c = Config::read(&b).unwrap();
        assert_eq!(c.command_line, "-v keepsyms=1");
        assert_eq!(c.ecid, Some(17687196700730813018));
        assert_eq!(c.serial.as_deref(), Some("ZXCV1234"));
        assert_eq!(c.kexts.len(), 1);
        assert_eq!(c.kexts[0].path, "T.kext");

        // BootArgs wins over NVRAM, and an ApECID of 0 is none.
        let a = config(
            r#"<dict><key>BootArgs</key><string>-s</string>
            <key>NVRAM</key><dict><key>Add</key><dict>
              <key>7C436110-AB2A-4BBB-A880-FE41995C9F82</key><dict>
                <key>boot-args</key><string>-v</string></dict></dict></dict>
            <key>Misc</key><dict><key>Security</key><dict>
              <key>ApECID</key><integer>0</integer></dict></dict></dict>"#,
            &[],
        );
        let b = Bundle::parse(&a).unwrap();
        let c = Config::read(&b).unwrap();
        assert_eq!((c.command_line.as_str(), c.ecid), ("-s", None));
    }

    #[test]
    fn reads_kexts_and_patches() {
        let a = config(
            r#"<dict><key>BootArgs</key><string>serial=3 -v</string><key>Kernel</key><dict>
            <key>Add</key><array>
              <dict><key>BundlePath</key><string>Kexts/T.kext/</string></dict>
              <dict><key>BundlePath</key><string>Kexts/Off.kext</string><key>Enabled</key><false/></dict>
            </array>
            <key>Patch</key><array>
              <dict><key>Identifier</key><string>com.apple.kernel</string>
                <key>Find</key><data>AQID</data><key>Replace</key><data>BAUG</data>
                <key>Count</key><integer>1</integer><key>Expect</key><integer>1</integer></dict>
            </array></dict></dict>"#,
            &[
                ("Kexts/T.kext/Contents/Info.plist", 0o100644, KEXT_INFO),
                ("Kexts/T.kext/Contents/MacOS/T", 0o100755, b"MACHO"),
            ],
        );
        let b = Bundle::parse(&a).unwrap();
        let c = Config::read(&b).unwrap();
        assert_eq!(c.command_line, "serial=3 -v");
        assert_eq!(c.kexts.len(), 1);
        assert_eq!(c.kexts[0].path, "Kexts/T.kext");
        assert_eq!(c.kexts[0].id, "org.example.T");
        assert_eq!(c.kexts[0].executable, Some(&b"MACHO"[..]));
        assert_eq!(
            c.patches,
            [Patch {
                identifier: "com.apple.kernel".into(),
                find: vec![1, 2, 3],
                replace: vec![4, 5, 6],
                count: 1,
                expect: Some(1)
            }]
        );
    }

    #[test]
    fn reads_export_vtable_discriminators() {
        let a = config(
            r#"<dict><key>Kernel</key><dict>
            <key>ExportVtableDiscriminators</key><array>
              <string>__ZTV25IOMobileFramebufferLegacy</string>
              <string>__ZTV9IOService</string>
            </array></dict></dict>"#,
            &[],
        );
        let c = Config::read(&Bundle::parse(&a).unwrap()).unwrap();
        assert_eq!(
            c.export_vtable_disc,
            ["__ZTV25IOMobileFramebufferLegacy", "__ZTV9IOService"].map(|s| s.to_string())
        );
    }

    #[test]
    fn empty_and_wrong() {
        let a = config("<dict/>", &[]);
        assert_eq!(
            Config::read(&Bundle::parse(&a).unwrap()).unwrap(),
            Config::default()
        );
        let a = config("<array/>", &[]);
        assert_eq!(
            Config::read(&Bundle::parse(&a).unwrap()).unwrap_err(),
            Error::NotADict
        );
        for (text, want) in [
            ("<dict><key>Kernel</key><array/></dict>", "Kernel"),
            (
                "<dict><key>BootArgs</key><integer>1</integer></dict>",
                "BootArgs",
            ),
            (
                "<dict><key>Kernel</key><dict><key>Add</key><dict/></dict></dict>",
                "Kernel.Add",
            ),
            (
                "<dict><key>Kernel</key><dict><key>Add</key><array><dict><key>Enabled</key><string>no</string></dict></array></dict></dict>",
                "Kernel.Add[0].Enabled",
            ),
            (
                "<dict><key>Kernel</key><dict><key>Patch</key><array><dict><key>Identifier</key><string>x</string></dict></array></dict></dict>",
                "Kernel.Patch[0].Find",
            ),
            (
                "<dict><key>Kernel</key><dict><key>Patch</key><array><dict><key>Identifier</key><string>x</string><key>Find</key><data>AQ==</data><key>Replace</key><data>Ag==</data><key>Count</key><true/></dict></array></dict></dict>",
                "Kernel.Patch[0].Count",
            ),
            (
                "<dict><key>Kernel</key><dict><key>Add</key><array><dict/></array></dict></dict>",
                "Kernel.Add[0].BundlePath",
            ),
        ] {
            let a = config(text, &[]);
            assert_eq!(
                Config::read(&Bundle::parse(&a).unwrap()).unwrap_err(),
                config_key(want.into())
            );
        }
        let a = config(
            "<dict><key>Kernel</key><dict><key>Patch</key><array><dict><key>Identifier</key><string>x</string><key>Find</key><data>AQ==</data><key>Replace</key><data>AQI=</data></dict></array></dict></dict>",
            &[],
        );
        assert_eq!(
            Config::read(&Bundle::parse(&a).unwrap()).unwrap_err(),
            Error::PatchLength(0)
        );
        let a = config(
            "<dict><key>Kernel</key><dict><key>Add</key><array><dict><key>BundlePath</key><string>K.kext</string></dict></array></dict></dict>",
            &[],
        );
        assert_eq!(
            Config::read(&Bundle::parse(&a).unwrap()).unwrap_err(),
            Error::NoKext("K.kext".into())
        );
        let info = b"<dict><key>CFBundleIdentifier</key><string>T</string>\
                     <key>CFBundleExecutable</key><true/></dict>";
        let a = config(
            "<dict><key>Kernel</key><dict><key>Add</key><array><dict><key>BundlePath</key><string>K.kext</string></dict></array></dict></dict>",
            &[("K.kext/Contents/Info.plist", 0o100644, info)],
        );
        assert_eq!(
            Config::read(&Bundle::parse(&a).unwrap()).unwrap_err(),
            Error::Key {
                file: "K.kext/Contents/Info.plist".into(),
                key: "CFBundleExecutable".into()
            }
        );
        let info = b"<dict><key>CFBundleIdentifier</key><string>T</string>\
                     <key>CFBundleExecutable</key><string>T</string></dict>";
        let a = config(
            "<dict><key>Kernel</key><dict><key>Add</key><array><dict><key>BundlePath</key><string>K.kext</string></dict></array></dict></dict>",
            &[("K.kext/Contents/Info.plist", 0o100644, info)],
        );
        assert_eq!(
            Config::read(&Bundle::parse(&a).unwrap()).unwrap_err(),
            Error::NoExecutable("K.kext/Contents/MacOS/T".into())
        );
        let a = config(
            "<dict><key>Kernel</key><dict><key>Add</key><array><dict><key>BundlePath</key><string>K.kext</string></dict></array></dict></dict>",
            &[("K.kext/Contents/Info.plist", 0o100644, b"<dict>")],
        );
        assert!(matches!(
            Config::read(&Bundle::parse(&a).unwrap()).unwrap_err(),
            Error::Plist(file, _) if file == "K.kext/Contents/Info.plist"
        ));
    }

    #[test]
    fn reads_the_display_nodes() {
        let read = |value: &str| {
            let text = format!(
                "<dict><key>Graphics</key><dict><key>DisplayNode</key>{value}</dict></dict>"
            );
            Config::read(&Bundle::parse(&config(&text, &[])).unwrap()).map(|c| c.display_nodes)
        };
        let names = |n: &[&str]| Ok(n.iter().map(|s| String::from(*s)).collect::<Vec<_>>());
        // One name, or an array of them, display 0's first.
        assert_eq!(read("<string>display0</string>"), names(&["display0"]));
        assert_eq!(
            read("<array><string>d0</string><string>d1</string><string>d2</string></array>"),
            names(&["d0", "d1", "d2"])
        );
        assert_eq!(
            Config::read(&Bundle::parse(&config("<dict/>", &[])).unwrap()).map(|c| c.display_nodes),
            names(&[])
        );
        let key = |k: &str| String::from(k);
        for (value, want) in [
            // Neither a string nor an array of strings.
            ("<true/>", config_key(key("Graphics.DisplayNode"))),
            (
                "<array><string>d0</string><integer>1</integer></array>",
                config_key(key("Graphics.DisplayNode[1]")),
            ),
            // Empty, or with a `/`, which would make it a path.
            (
                "<string></string>",
                Error::DisplayNode(key("Graphics.DisplayNode")),
            ),
            (
                "<string>a/b</string>",
                Error::DisplayNode(key("Graphics.DisplayNode")),
            ),
            ("<array/>", Error::DisplayNode(key("Graphics.DisplayNode"))),
            (
                "<array><string>d0</string><string></string></array>",
                Error::DisplayNode(key("Graphics.DisplayNode[1]")),
            ),
            (
                "<array><string>a/b</string></array>",
                Error::DisplayNode(key("Graphics.DisplayNode[0]")),
            ),
            // One node for two displays.
            (
                "<array><string>d0</string><string>d1</string><string>d0</string></array>",
                Error::DisplayNodeTwice(key("d0")),
            ),
        ] {
            assert_eq!(read(value).unwrap_err(), want, "{value}");
        }
        assert_eq!(
            Error::DisplayNode(key("Graphics.DisplayNode[1]")).to_string(),
            "config.plist: Graphics.DisplayNode[1] is empty or holds a /"
        );
        assert_eq!(
            Error::DisplayNodeTwice(key("d0")).to_string(),
            "config.plist: Graphics.DisplayNode names d0 twice"
        );
    }

    #[test]
    fn reads_the_tree_nodes() {
        let read = |add: &str| {
            let text =
                format!("<dict><key>DeviceTree</key><dict><key>Add</key>{add}</dict></dict>");
            Config::read(&Bundle::parse(&config(&text, &[])).unwrap()).map(|c| c.tree_nodes)
        };
        // A string's value takes its NUL, data's is as it is, and the order
        // is the configuration's; a disabled node is left out.
        assert_eq!(
            read(
                "<array><dict><key>Path</key><string>/arm-io/example</string>\
                 <key>Properties</key><dict>\
                   <key>compatible</key><string>example,device</string>\
                   <key>reg</key><data>AQIDBA==</data></dict></dict>\
                 <dict><key>Path</key><string>/arm-io/off</string>\
                   <key>Enabled</key><false/></dict>\
                 <dict><key>Path</key><string>/bare</string></dict></array>"
            ),
            Ok(vec![
                TreeNode {
                    path: "/arm-io/example".into(),
                    properties: vec![
                        ("compatible".into(), b"example,device\0".to_vec()),
                        ("reg".into(), vec![1, 2, 3, 4]),
                    ],
                    pci: None,
                    reg: None,
                },
                TreeNode {
                    path: "/bare".into(),
                    properties: vec![],
                    pci: None,
                    reg: None,
                },
            ])
        );
        assert_eq!(
            Config::read(&Bundle::parse(&config("<dict/>", &[])).unwrap()).map(|c| c.tree_nodes),
            Ok(vec![])
        );
        let key = |k: &str| String::from(k);
        let node = |path: &str, props: &str| {
            format!(
                "<array><dict><key>Path</key><string>{path}</string>\
                 <key>Properties</key><dict>{props}</dict></dict></array>"
            )
        };
        let long = "p".repeat(32);
        for (add, want) in [
            ("<dict/>", config_key(key("DeviceTree.Add"))),
            (
                "<array><dict/></array>",
                config_key(key("DeviceTree.Add[0].Path")),
            ),
            (
                "<array><dict><key>Path</key><string>/a</string>\
                 <key>Properties</key><array/></dict></array>",
                config_key(key("DeviceTree.Add[0].Properties")),
            ),
            // Not a path from the root, or with an empty name in it.
            (&node("arm-io/x", ""), Error::TreePath(0)),
            (&node("/", ""), Error::TreePath(0)),
            (&node("/arm-io//x", ""), Error::TreePath(0)),
            (&node("/arm-io/x/", ""), Error::TreePath(0)),
            // `name` comes from the path; a name must fit the tree's 31 bytes;
            // a value is a string or data.
            (
                &node("/a", "<key>name</key><string>b</string>"),
                Error::TreeProperty(key("DeviceTree.Add[0].Properties.name")),
            ),
            (
                &node("/a", &format!("<key>{long}</key><string>b</string>")),
                Error::TreeProperty(format!("DeviceTree.Add[0].Properties.{long}")),
            ),
            (
                &node("/a", "<key>count</key><integer>1</integer>"),
                Error::TreeProperty(key("DeviceTree.Add[0].Properties.count")),
            ),
        ] {
            assert_eq!(read(add).unwrap_err(), want, "{add}");
        }
        let p31 = "p".repeat(31);
        assert!(read(&node("/a", &format!("<key>{p31}</key><data></data>"))).is_ok());
        assert_eq!(
            Error::TreePath(1).to_string(),
            "config.plist: DeviceTree.Add[1].Path is not a node's path, a / and names, none \
             empty, such as /arm-io/example"
        );
        assert_eq!(
            Error::TreeProperty(key("DeviceTree.Add[0].Properties.name")).to_string(),
            "config.plist: DeviceTree.Add[0].Properties.name is not a property Ambrosia adds: \
             a name of 1 to 31 bytes other than name, with a string or data"
        );
    }

    /// A node's `PciFunction`: Bus and Function default to 0, Offset to 0;
    /// every range is kept in order; numbers out of range, an empty `Bars`, a
    /// `Size` of 0 or an end that overflows, and a `reg` also in
    /// `Properties` are refused with the key that is wrong.
    #[test]
    fn reads_a_nodes_pci_function() {
        let read = |pci: &str, props: &str| {
            let text = format!(
                "<dict><key>DeviceTree</key><dict><key>Add</key><array><dict>\
                 <key>Path</key><string>/arm-io/x</string>\
                 <key>Properties</key><dict>{props}</dict>\
                 <key>PciFunction</key>{pci}</dict></array></dict></dict>"
            );
            Config::read(&Bundle::parse(&config(&text, &[])).unwrap())
                .map(|c| c.tree_nodes.into_iter().next().unwrap())
        };
        let bar = |b: u64, o: Option<u64>, s: u64| {
            let o = o.map_or(String::new(), |o| {
                format!("<key>Offset</key><integer>{o}</integer>")
            });
            format!(
                "<dict><key>Bar</key><integer>{b}</integer>{o}<key>Size</key><integer>{s}</integer></dict>"
            )
        };
        let pci = |head: &str, bars: &str| {
            format!("<dict>{head}<key>Bars</key><array>{bars}</array></dict>")
        };
        let two = format!("{}{}", bar(0, None, 0x4000), bar(0, Some(0x230), 0x1038));
        let n = read(&pci("<key>Device</key><integer>2</integer>", &two), "").unwrap();
        assert_eq!(
            n.pci,
            Some(PciFunction {
                bus: 0,
                device: 2,
                function: 0,
                bars: vec![
                    PciRange {
                        bar: 0,
                        offset: 0,
                        size: 0x4000
                    },
                    PciRange {
                        bar: 0,
                        offset: 0x230,
                        size: 0x1038
                    },
                ],
            })
        );
        assert_eq!(n.reg, None, "the firmware fills it, not the configuration");
        let n = read(
            &pci(
                "<key>Bus</key><integer>1</integer><key>Device</key><integer>31</integer>\
                 <key>Function</key><integer>7</integer>",
                &bar(5, Some(8), 8),
            ),
            "",
        )
        .unwrap();
        let f = n.pci.unwrap();
        assert_eq!((f.bus, f.device, f.function), (1, 31, 7));

        let key = |k: &str| String::from(k);
        let dev2 = "<key>Device</key><integer>2</integer>";
        let one = bar(0, None, 4);
        for (pci, props, want) in [
            (
                pci("", &one),
                "",
                config_key(key("DeviceTree.Add[0].PciFunction.Device")),
            ),
            (
                pci("<key>Device</key><integer>32</integer>", &one),
                "",
                Error::TreePci(key("DeviceTree.Add[0].PciFunction.Device")),
            ),
            (
                pci(
                    &format!("{dev2}<key>Function</key><integer>8</integer>"),
                    &one,
                ),
                "",
                Error::TreePci(key("DeviceTree.Add[0].PciFunction.Function")),
            ),
            (
                pci(&format!("{dev2}<key>Bus</key><integer>256</integer>"), &one),
                "",
                Error::TreePci(key("DeviceTree.Add[0].PciFunction.Bus")),
            ),
            (
                pci(dev2, ""),
                "",
                Error::TreePci(key("DeviceTree.Add[0].PciFunction.Bars")),
            ),
            (
                pci(dev2, &bar(6, None, 4)),
                "",
                Error::TreePci(key("DeviceTree.Add[0].PciFunction.Bars[0].Bar")),
            ),
            (
                pci(dev2, &format!("{one}{}", bar(0, None, 0))),
                "",
                Error::TreePci(key("DeviceTree.Add[0].PciFunction.Bars[1].Size")),
            ),
            (
                pci(dev2, &bar(0, Some(u64::MAX), 1)),
                "",
                Error::TreePci(key("DeviceTree.Add[0].PciFunction.Bars[0].Size")),
            ),
            (
                pci(dev2, "<string>0</string>"),
                "",
                config_key(key("DeviceTree.Add[0].PciFunction.Bars[0]")),
            ),
            (
                "<array/>".into(),
                "",
                config_key(key("DeviceTree.Add[0].PciFunction")),
            ),
            (
                pci(dev2, &one),
                "<key>reg</key><data>AA==</data>",
                Error::TreeRegTwice(0),
            ),
        ] {
            assert_eq!(read(&pci, props).unwrap_err(), want, "{pci} {props}");
        }
        assert_eq!(
            Error::TreeRegTwice(0).to_string(),
            "config.plist: DeviceTree.Add[0] gives reg both in Properties and through PciFunction"
        );
    }

    #[test]
    fn reads_the_driver() {
        let text = "<dict><key>Graphics</key><dict><key>Driver</key><string>Drivers/d.elf</string></dict></dict>";
        let a = config(text, &[("Drivers/d.elf", 0o100644, b"\x7fELF")]);
        let b = Bundle::parse(&a).unwrap();
        assert_eq!(
            Config::read(&b).unwrap().driver,
            Some(Driver {
                path: "Drivers/d.elf".into(),
                elf: b"\x7fELF"
            })
        );
        let a = config(text, &[]);
        assert_eq!(
            Config::read(&Bundle::parse(&a).unwrap()).unwrap_err(),
            Error::NoDriver("Drivers/d.elf".into())
        );
        let a = config("<dict><key>Graphics</key><dict/></dict>", &[]);
        assert_eq!(
            Config::read(&Bundle::parse(&a).unwrap()).unwrap().driver,
            None
        );
        for (text, want) in [
            (
                "<dict><key>Graphics</key><string>x</string></dict>",
                "Graphics",
            ),
            (
                "<dict><key>Graphics</key><dict><key>Driver</key><true/></dict></dict>",
                "Graphics.Driver",
            ),
        ] {
            let a = config(text, &[]);
            assert_eq!(
                Config::read(&Bundle::parse(&a).unwrap()).unwrap_err(),
                config_key(want.into())
            );
        }
    }

    #[test]
    fn patches_count() {
        let p = Patch {
            identifier: String::new(),
            find: vec![1, 1],
            replace: vec![2, 2],
            count: 0,
            expect: None,
        };
        let mut b = [1, 1, 1, 0, 1, 1];
        assert_eq!(apply(&p, &mut b, 0), 2);
        assert_eq!(b, [2, 2, 1, 0, 2, 2]);
        let mut b = [1, 1, 1, 0, 1, 1];
        assert_eq!(apply(&p, &mut b, 1), 1);
        assert_eq!(b, [2, 2, 1, 0, 1, 1]);
        for (find, replace) in [(vec![], vec![]), (vec![1], vec![2, 2])] {
            let p = Patch {
                find,
                replace,
                ..p.clone()
            };
            let mut b = [1, 1];
            assert_eq!(apply(&p, &mut b, 0), 0);
            assert_eq!(b, [1, 1]);
        }
    }
}
