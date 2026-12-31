mod md5;
mod sha1;

use md5::Md5Hasher;
use sha1::Sha1Hasher;

fn main() {
    let mut hasher = Sha1Hasher::new();
    hasher.insert(b"ckczppom117946");
    let hash = hasher.finalize();
    let bytes = hash.as_bytes();
    let sting = hash.as_str();
    print!("{sting}");

    println!("\n{bytes:?}");
}
