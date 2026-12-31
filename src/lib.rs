pub mod md5;
pub mod sha1;

#[cfg(target_arch = "wasm32")]
pub use md5::{Md5Hash, Md5Hasher};

#[cfg(target_arch = "wasm32")]
pub use sha1::{Sha1Hash, Sha1Hasher};
