mod md5;

use md5::Md5Hasher;

fn main() {
    let mut hasher = Md5Hasher::new();
    hasher.insert(b"ckczppom117946");
    let hash = hasher.finalize();
    let bytes = hash.as_bytes();
    let sting = hash.as_str();
    print!("{sting}");

    println!("\n{bytes:?}");
}
