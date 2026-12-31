//! The configuration, as OpenCore keeps it: `\EFI\OC\config.plist` on the
//! volume the application was loaded from, with each kext of `Kernel` >
//! `Add` under `\EFI\OC\Kexts`. It is read into a [`Bundle`], laid out as
//! `ambrosia-bundle` lays one out, so that [`ambrosia::config::Config::read`]
//! reads it as it reads a bundle in RAM.

use crate::efi::{self, BootServices, Handle, Status};
use alloc::boxed::Box;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use ambrosia::bundle::{self, Bundle, File};
use ambrosia::plist::{self, Value};
use core::ptr;

/// Where OpenCore keeps its files on the ESP.
const OC: &str = "\\EFI\\OC\\";

/// The volume's root directory.
struct Volume(*mut efi::File);

impl Volume {
    /// The volume `image` was loaded from.
    fn of(bs: &BootServices, image: Handle) -> Result<Volume, String> {
        let mut li: *mut core::ffi::c_void = ptr::null_mut();
        // SAFETY: the image's Loaded Image protocol, which the firmware
        // installs for every image it starts.
        let s = unsafe { (bs.handle_protocol)(image, &efi::LOADED_IMAGE, &mut li) };
        if s != efi::SUCCESS {
            return Err(format!("no Loaded Image protocol: {s:#x}"));
        }
        // SAFETY: as above.
        let device = unsafe { (*li.cast::<efi::LoadedImage>()).device_handle };
        let mut fs: *mut core::ffi::c_void = ptr::null_mut();
        // SAFETY: the protocol, if the device has a file system.
        let s = unsafe { (bs.handle_protocol)(device, &efi::SIMPLE_FILE_SYSTEM, &mut fs) };
        if s != efi::SUCCESS {
            return Err(format!("the boot device has no file system: {s:#x}"));
        }
        let fs = fs.cast::<efi::SimpleFileSystem>();
        let mut root = ptr::null_mut();
        // SAFETY: the file system protocol found above.
        let s = unsafe { ((*fs).open_volume)(fs, &mut root) };
        if s != efi::SUCCESS {
            return Err(format!("can't open the boot volume: {s:#x}"));
        }
        Ok(Volume(root))
    }

    /// The whole file at `path`, a path from the volume's root with `\`
    /// between its parts, or `None` if there is no such file.
    fn read(&self, path: &str) -> Result<Option<Vec<u8>>, String> {
        let name: Vec<u16> = path.encode_utf16().chain([0]).collect();
        let mut f = ptr::null_mut();
        // SAFETY: the root directory's protocol and a NUL-terminated name.
        let s = unsafe { ((*self.0).open)(self.0, &mut f, name.as_ptr(), efi::FILE_READ, 0) };
        if s == efi::NOT_FOUND {
            return Ok(None);
        }
        if s != efi::SUCCESS {
            return Err(format!("can't open {path}: {s:#x}"));
        }
        let r = read_file(f).map_err(|s| format!("can't read {path}: {s:#x}"));
        // SAFETY: the file opened above, closed once.
        unsafe { ((*f).close)(f) };
        r.map(Some)
    }

    fn need(&self, path: &str) -> Result<Vec<u8>, String> {
        self.read(path)?.ok_or_else(|| format!("no {path}"))
    }
}

impl Drop for Volume {
    fn drop(&mut self) {
        // SAFETY: the root directory, closed once.
        unsafe { ((*self.0).close)(self.0) };
    }
}

fn read_file(f: *mut efi::File) -> Result<Vec<u8>, Status> {
    let mut size = 0;
    // SAFETY: an open file: the end-of-file position is its size.
    unsafe {
        check(((*f).set_position)(f, u64::MAX))?;
        check(((*f).get_position)(f, &mut size))?;
        check(((*f).set_position)(f, 0))?;
    }
    let mut data = vec![0u8; size as usize];
    let mut done = 0;
    while done < data.len() {
        let mut n = data.len() - done;
        // SAFETY: `n` bytes of `data` from `done` on.
        check(unsafe { ((*f).read)(f, &mut n, data[done..].as_mut_ptr()) })?;
        if n == 0 {
            return Err(efi::LOAD_ERROR);
        }
        done += n;
    }
    Ok(data)
}

fn check(s: Status) -> Result<(), Status> {
    if s == efi::SUCCESS { Ok(()) } else { Err(s) }
}

/// A kext executable as the kernel linker wants it: a thin arm64e Mach-O. A
/// universal binary (one archive for x86_64 and Apple silicon guests, as
/// v-aux ships it) gives its arm64e slice; a thin file is returned as is.
fn arm64e_slice(data: Vec<u8>) -> Result<Vec<u8>, String> {
    const CPU_TYPE_ARM64: u32 = 0x0100_000c;
    const CPU_SUBTYPE_ARM64E: u32 = 2;
    let be = |o: usize| -> Option<u32> {
        Some(u32::from_be_bytes(data.get(o..o + 4)?.try_into().ok()?))
    };
    let (fat64, n) = match be(0) {
        Some(0xcafe_babe) => (false, be(4)),
        Some(0xcafe_babf) => (true, be(4)),
        _ => return Ok(data),
    };
    let n = n.ok_or("a truncated universal header")? as usize;
    let size = if fat64 { 32 } else { 20 };
    for i in 0..n.min(16) {
        let a = 8 + i * size;
        let (Some(ct), Some(cs)) = (be(a), be(a + 4)) else {
            break;
        };
        if ct != CPU_TYPE_ARM64 || cs & 0x00ff_ffff != CPU_SUBTYPE_ARM64E {
            continue;
        }
        let (off, len) = if fat64 {
            let be64 = |o: usize| -> Option<u64> {
                Some(u64::from_be_bytes(data.get(o..o + 8)?.try_into().ok()?))
            };
            (
                be64(a + 8).map(|v| v as usize),
                be64(a + 16).map(|v| v as usize),
            )
        } else {
            (
                be(a + 8).map(|v| v as usize),
                be(a + 12).map(|v| v as usize),
            )
        };
        let (Some(off), Some(len)) = (off, len) else {
            break;
        };
        return data
            .get(off..off.checked_add(len).ok_or("a slice past the file")?)
            .map(<[u8]>::to_vec)
            .ok_or_else(|| "a slice past the file".into());
    }
    Err("a universal binary without an arm64e slice".into())
}

/// The ESP path of a kext bundle `BundlePath` names: under `Kexts`, as
/// OpenCore has it, unless the path already starts there, as in a
/// configuration written for `ambrosia-bundle`.
fn kext_dir(bundle_path: &str) -> String {
    let p = bundle_path.trim_end_matches('/');
    let p = if p.starts_with("Kexts/") {
        p.to_string()
    } else {
        format!("Kexts/{p}")
    };
    format!("{OC}{}", p.replace('/', "\\"))
}

/// A kernel collection on the ESP, `\EFI\OC\kernelcache` (an IM4P or IMG4 as
/// Preboot has it), which then boots in place of Preboot's: for a kernel built
/// from source, such as one for a CPU without the 16 KiB translation granule.
pub fn kernelcache(bs: &BootServices, image: Handle) -> Result<Option<Vec<u8>>, String> {
    Volume::of(bs, image)?.read(&format!("{OC}kernelcache"))
}

/// Reads the configuration and the files it names into a bundle. The bytes
/// live as long as the boot: nothing frees them.
pub fn bundle(bs: &BootServices, image: Handle) -> Result<Bundle<'static>, String> {
    let vol = Volume::of(bs, image)?;
    let mut files: Vec<File<'static>> = Vec::new();
    let keep = |data: Vec<u8>| -> &'static [u8] { Box::leak(data.into_boxed_slice()) };
    let config = keep(vol.need(&format!("{OC}config.plist"))?);
    files.push(File {
        path: bundle::CONFIG,
        data: config,
    });
    let root = plist::parse(config).map_err(|e| format!("config.plist: {e}"))?;

    let add = root
        .get("Kernel")
        .and_then(|k| k.get("Add"))
        .and_then(Value::as_array)
        .unwrap_or_default();
    for e in add {
        if e.get("Enabled").and_then(Value::as_bool) == Some(false) {
            continue;
        }
        let Some(path) = e.get("BundlePath").and_then(Value::as_str) else {
            continue; // Config::read reports it
        };
        let path = path.trim_end_matches('/');
        let dir = kext_dir(path);
        let plist_path = e
            .get("PlistPath")
            .and_then(Value::as_str)
            .filter(|p| !p.is_empty())
            .unwrap_or("Contents/Info.plist");
        let Some(info) = vol.read(&format!("{dir}\\{}", plist_path.replace('/', "\\")))? else {
            continue; // Config::read reports the missing kext
        };
        let info = keep(info);
        let exe_name = plist::parse(info).ok().and_then(|p| {
            p.get("CFBundleExecutable")
                .and_then(Value::as_str)
                .map(String::from)
        });
        files.push(File {
            path: Box::leak(format!("{path}/Contents/Info.plist").into_boxed_str()),
            data: info,
        });
        if let Some(name) = exe_name {
            let exe = e
                .get("ExecutablePath")
                .and_then(Value::as_str)
                .filter(|p| !p.is_empty())
                .map_or_else(|| format!("Contents/MacOS/{name}"), String::from);
            if let Some(data) = vol.read(&format!("{dir}\\{}", exe.replace('/', "\\")))? {
                let data = arm64e_slice(data).map_err(|e| format!("{path}: {e}"))?;
                files.push(File {
                    path: Box::leak(format!("{path}/Contents/MacOS/{name}").into_boxed_str()),
                    data: keep(data),
                });
            }
        }
    }

    if let Some(driver) = root
        .get("Graphics")
        .and_then(|g| g.get("Driver"))
        .and_then(Value::as_str)
        && let Some(data) = vol.read(&format!("{OC}{}", driver.replace('/', "\\")))?
    {
        files.push(File {
            path: Box::leak(driver.to_string().into_boxed_str()),
            data: keep(data),
        });
    }
    Ok(Bundle { files, len: 0 })
}
