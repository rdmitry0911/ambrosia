//! Prints a guest's device tree template, as Ambrosia reads it from the
//! guest's disks: `cargo run -p ambrosia --example dump-tree -- disk.img aux.img`
//! (aux.img as the firmware reads it: without its first 16 KiB block).

use ambrosia::adt::Node;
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

fn show(v: &[u8]) -> String {
    let printable = v.len() > 1
        && v.iter().position(|&c| c == 0).map_or(true, |n| n > 0 && v[n..].iter().all(|&c| c == 0))
        && v.iter().take_while(|&&c| c != 0).all(|&c| (0x20..0x7f).contains(&c));
    if printable {
        let end = v.iter().position(|&c| c == 0).unwrap_or(v.len());
        return format!("\"{}\"", String::from_utf8_lossy(&v[..end]));
    }
    let words: Vec<String> = v
        .chunks(4)
        .take(24)
        .map(|c| {
            let mut b = [0u8; 4];
            b[..c.len()].copy_from_slice(c);
            format!("{:#x}", u32::from_le_bytes(b))
        })
        .collect();
    format!("<{}>{}", words.join(" "), if v.len() > 96 { " ..." } else { "" })
}

fn dump(n: &Node, depth: usize) {
    let pad = "  ".repeat(depth);
    let name = n.properties.iter().find(|p| p.name == "name").map(|p| show(&p.value)).unwrap_or_default();
    println!("{pad}{name}");
    for p in &n.properties {
        if p.name != "name" {
            println!("{pad}  {}{} = {}", p.name, if p.flag { " (flag)" } else { "" }, show(&p.value));
        }
    }
    for c in &n.children {
        dump(c, depth + 1);
    }
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let mut root = Image(File::open(&a[1]).expect("disk"));
    let mut aux = Image(File::open(&a[2]).expect("aux"));
    let f = files::read_all(&mut root, &mut aux, &mut |m| eprintln!("{m}")).expect("boot objects");
    let p = img4::parse(&f.device_tree).expect("img4");
    let mut out = vec![0u8; p.size.expect("size")];
    let n = p.unpack_into(&mut out).expect("unpack");
    let (tree, _) = Node::parse(&out[..n]).expect("adt");
    dump(&tree, 0);
}
