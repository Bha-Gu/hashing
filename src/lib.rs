pub mod md5;

#[cfg(target_arch = "wasm32")]
pub use md5::{Md5Hash, Md5Hasher};
