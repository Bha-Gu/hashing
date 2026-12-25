mod md5;

use md5::md5;

use md5::md5_const;

fn main() {
    let digest = md5(b"abc");

    let digest_c = md5_const(b"abc");

    for byte in digest {
        print!("{byte:02x}");
    }

    println!();

    for byte in digest_c {
        print!("{byte:02x}");
    }

    println!();
}
