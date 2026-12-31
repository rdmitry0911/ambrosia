//! Writes a guest's kernel collection, unpacked, from its disks:
//! `cargo run -p ambrosia --example dump-kc -- disk.img aux.img out.kc`.

use ambrosia::block::BlockDevice;
use ambrosia::{files, img4};
use std::fs::File;
use std::os::unix::fs::FileExt;

struct Image(File);

impl BlockDevice for Image {
    type Error = std::io::Error;
    fn read(&mut self, sector: u64, buf: &mut [u8]) -> Result<(), std::io::Error> {
        self.0.read_exact_at(buf, sector * 512)
    }
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let mut root = Image(File::open(&a[1]).expect("disk"));
    let mut aux = Image(File::open(&a[2]).expect("aux"));
    let f = files::read_all(&mut root, &mut aux, &mut |m| eprintln!("{m}")).expect("boot objects");
    let p = img4::parse(&f.kernel).expect("img4");
    let mut out = vec![0u8; p.size.expect("size")];
    let n = p.unpack_into(&mut out).expect("unpack");
    std::fs::write(&a[3], &out[..n]).expect("write");
    eprintln!("{} bytes", n);
}
