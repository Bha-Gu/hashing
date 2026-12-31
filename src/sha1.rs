//! # SHA-1
//!
//! An implementation of the SHA-1 (Secure Hash Algorithm 1)
//! hash function.
//!
//! This module provides an incremental, allocation-free SHA-1 hasher
//! that supports compile-time evaluation through `const fn`.
//!
//! ## Features
//!
//! - Incremental hashing through multiple input chunks.
//! - Compile-time hashing using constant evaluation.
//! - No heap allocations in the core hashing implementation.
//! - Binary and hexadecimal digest representations.
//! - WebAssembly bindings through `wasm-bindgen`.
//!
//! ## Usage
//!
//! ```rust
//! use your_crate::sha1::Sha1Hasher;
//!
//! let mut hasher = Sha1Hasher::new();
//! hasher.insert(b"Hello ");
//! hasher.insert(b"World!");
//!
//! let digest = hasher.finalize();
//!
//! assert_eq!(
//!     digest.as_str(),
//!     "2ef7bde608ce5404e97d5f042f95f89f1c232871"
//! );
//! ```
//!
//! ## WebAssembly
//!
//! The hasher can also be exposed to JavaScript through `wasm-bindgen`.
//!
//! ```javascript
//! const hasher = new Sha1Hasher();
//! hasher.insert(new TextEncoder().encode("Hello World!"));
//! const digest = hasher.finalize();
//! console.log(digest.as_str());
//! ```
//!
//! ## Security
//!
//! SHA-1 is cryptographically broken and should not be used for
//! security-sensitive applications such as digital signatures,
//! password hashing, or collision-resistant identification.

use wasm_bindgen::prelude::*;

/// An incremental SHA-1 hasher.
///
/// `Sha1Hasher` accepts input in multiple chunks and maintains its internal
/// state until [`finalize`](Sha1Hasher::finalize) is called.
///
/// # Example
///
/// ```
/// let mut hasher = Sha1Hasher::new();
/// hasher.insert(b"Hello ");
/// hasher.insert(b"World!");
/// let hash = hasher.finalize();
/// ```
#[wasm_bindgen]
pub struct Sha1Hasher {
    /// The five 32-bit words representing the internal SHA-1 state.
    ///
    /// Initialized to the standard SHA-1 initialization vectors.
    state: [u32; 5],

    /// The 64-byte buffer used to accumulate input for compression.
    buffer: [u8; 64],

    /// The number of bytes currently stored in the buffer.
    buffer_len: usize,

    /// The total number of input bytes processed so far.
    ///
    /// This value is used to calculate the original message length
    /// during finalization.
    total_len: u64,
}

/// The result of a SHA-1 hash operation.
///
/// Stores the 160-bit digest in binary form and its 40-character
/// lowercase hexadecimal representation.
#[wasm_bindgen]
pub struct Sha1Hash {
    /// The 160-bit SHA-1 digest represented as 20 bytes.
    ///
    /// The bytes are stored in big-endian order, as specified by SHA-1.
    state: [u8; 20],

    /// The 40-character lowercase hexadecimal representation of the digest.
    str: [u8; 40],
}

/// JavaScript bindings for [`Sha1Hasher`].
///
/// Exposes the constructor, input insertion, and finalization operations
/// to JavaScript through `wasm-bindgen`.
#[wasm_bindgen]
impl Sha1Hasher {
    /// Creates a new SHA-1 hasher.
    ///
    /// JavaScript equivalent:
    ///
    /// ```javascript
    /// const hasher = new Sha1Hasher();
    /// ```
    #[wasm_bindgen(constructor)]
    pub fn init() -> Self {
        Self::new()
    }

    /// Inserts a chunk of input data into the hasher.
    ///
    /// This method can be called multiple times to hash incrementally.
    ///
    /// JavaScript equivalent:
    ///
    /// ```javascript
    /// hasher.insert(new Uint8Array([1, 2, 3]));
    /// ```
    ///
    /// # Arguments
    ///
    /// * `input` - A byte slice containing the input data.
    #[wasm_bindgen(js_name = insert)]
    pub fn insert_wasm(&mut self, input: &[u8]) {
        self.insert(input);
    }

    /// Finalizes the hashing operation and returns the SHA-1 digest.
    ///
    /// Performs SHA-1 padding, processes the final block, and produces
    /// the binary and hexadecimal representations of the digest.
    ///
    /// JavaScript equivalent:
    ///
    /// ```javascript
    /// const digest = hasher.finalize();
    /// console.log(digest.as_str());
    /// ```
    ///
    /// # Returns
    ///
    /// A [`Sha1Hash`] containing the 20-byte digest and its hexadecimal
    /// representation.
    #[wasm_bindgen(js_name = finalize)]
    pub fn finalize_wasm(self) -> Sha1Hash {
        self.finalize()
    }
}

impl Sha1Hasher {
    /// Creates a new SHA-1 hasher with the standard initialization vectors.
    ///
    /// This is a `const fn`, allowing the hasher to be initialized
    /// in compile-time contexts.
    ///
    /// # Initial state
    ///
    /// | Word | Initial value |
    /// |---|---|
    /// | H0 | `0x67452301` |
    /// | H1 | `0xefcdab89` |
    /// | H2 | `0x98badcfe` |
    /// | H3 | `0x10325476` |
    /// | H4 | `0xc3d2e1f0` |
    ///
    /// The input buffer and message length are initialized to zero.
    pub const fn new() -> Self {
        Self {
            state: [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0],
            buffer: [0; 64],
            buffer_len: 0,
            total_len: 0,
        }
    }

    /// Inserts input bytes into the hasher.
    ///
    /// Input can be supplied in multiple calls. Bytes are accumulated
    /// in the internal 64-byte buffer. Whenever the buffer becomes full,
    /// the SHA-1 compression function is executed and the buffer is reused.
    ///
    /// # Arguments
    ///
    /// * `input` - The input bytes to incorporate into the hash.
    ///
    /// # Notes
    ///
    /// This method does not allocate memory and can be evaluated in
    /// compile-time contexts.
    pub const fn insert(&mut self, input: &[u8]) {
        let mut i = 0;

        while i < input.len() {
            self.buffer[self.buffer_len] = input[i];
            self.buffer_len += 1;

            self.total_len = self.total_len.wrapping_add(1);

            if self.buffer_len == 64 {
                self.compress();
                self.buffer_len = 0;
            }

            i += 1;
        }
    }

    /// Finalizes the SHA-1 computation and produces the digest.
    ///
    /// The finalization process consists of:
    ///
    /// 1. Calculating the original message length in bits.
    /// 2. Appending the `0x80` padding byte.
    /// 3. Appending zero bytes until the message length is 56 modulo 64.
    /// 4. Appending the original message length as a 64-bit big-endian integer.
    /// 5. Processing the final block through the compression function.
    /// 6. Converting the resulting state into a 20-byte digest.
    /// 7. Converting the binary digest into a 40-character hexadecimal string.
    ///
    /// # Returns
    ///
    /// A [`Sha1Hash`] containing both representations of the digest.
    ///
    /// # Notes
    ///
    /// This method consumes the internal state and can only be called
    /// once per hashing operation.
    ///
    /// This is a `const fn`, allowing SHA-1 computations in
    /// compile-time contexts.
    pub const fn finalize(mut self) -> Sha1Hash {
        // 1. Calculating the original message length in bits.
        let bit_len = self.total_len.wrapping_mul(8);

        // 2. Appending the 0x80 padding byte.
        self.buffer[self.buffer_len] = 0x80;
        self.buffer_len += 1;

        // 3. Appending zero bytes until the message length is 56 modulo 64.
        if self.buffer_len > 56 {
            while self.buffer_len < 64 {
                self.buffer[self.buffer_len] = 0;
                self.buffer_len += 1;
            }

            self.compress();
            self.buffer_len = 0;
        }

        while self.buffer_len < 56 {
            self.buffer[self.buffer_len] = 0;
            self.buffer_len += 1;
        }

        // 4. Appending the original message length as a 64-bit big-endian integer.
        let mut i = 0;

        while i < 8 {
            self.buffer[56 + i] = (bit_len >> ((7 - i) * 8)) as u8;
            i += 1;
        }

        // 5. Processing the final block through the compression function.
        self.compress();

        // 6. Converting the resulting state into a 20-byte digest.
        let mut digest = [0u8; 20];

        let mut i = 0;

        while i < 5 {
            let word = self.state[i];

            digest[i * 4] = (word >> 24) as u8;
            digest[i * 4 + 1] = (word >> 16) as u8;
            digest[i * 4 + 2] = (word >> 8) as u8;
            digest[i * 4 + 3] = word as u8;

            i += 1;
        }

        // 7. Converting the binary digest into a 40-character hexadecimal string.
        let mut string = [0u8; 40];

        let mut i = 0;

        while i < 20 {
            string[2 * i] = match digest[i] / 16 {
                a if a < 10 => a + 48,
                a => a + 87,
            };

            string[2 * i + 1] = match digest[i] % 16 {
                a if a < 10 => a + 48,
                a => a + 87,
            };

            i += 1;
        }

        Sha1Hash {
            state: digest,
            str: string,
        }
    }

    /// Processes a single 512-bit (64-byte) message block.
    ///
    /// Implements the 80 transformation operations of the SHA-1
    /// compression function.
    ///
    /// The process consists of:
    ///
    /// 1. Decoding the 64-byte buffer into sixteen 32-bit big-endian words.
    /// 2. Expanding the sixteen words into an 80-word message schedule.
    /// 3. Initializing the working variables `a`, `b`, `c`, `d`, and `e`
    ///    from the current hash state.
    /// 4. Performing 80 transformation operations across four rounds.
    /// 5. Adding the resulting working variables back into the hash state.
    ///
    /// Each operation uses:
    ///
    /// - A nonlinear auxiliary function.
    /// - A message schedule word.
    /// - A predefined additive constant.
    /// - A left-rotation operation.
    ///
    /// All arithmetic uses wrapping 32-bit operations.
    ///
    /// This is an internal implementation detail and is not exposed
    /// through the public API.
    const fn compress(&mut self) {
        let mut w = [0u32; 80];

        // 1. Decoding the 64-byte buffer into sixteen 32-bit big-endian words.
        let mut i = 0;

        while i < 16 {
            let offset = i * 4;

            w[i] = ((self.buffer[offset] as u32) << 24)
                | ((self.buffer[offset + 1] as u32) << 16)
                | ((self.buffer[offset + 2] as u32) << 8)
                | (self.buffer[offset + 3] as u32);

            i += 1;
        }

        // 2. Expanding the sixteen words into an 80-word message schedule.
        while i < 80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);

            i += 1;
        }

        // 3. Initializing the working variables from the current hash state.
        let mut a = self.state[0];
        let mut b = self.state[1];
        let mut c = self.state[2];
        let mut d = self.state[3];
        let mut e = self.state[4];

        // 4. Performing 80 transformation operations across four rounds.
        let mut i = 0;

        while i < 80 {
            let (f, k) = match i {
                // Round 1: 0..=19
                0..=19 => ((b & c) | ((!b) & d), 0x5a827999),

                // Round 2: 20..=39
                20..=39 => (b ^ c ^ d, 0x6ed9eba1),

                // Round 3: 40..=59
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8f1bbcdc),

                // Round 4: 60..=79
                60..=79 => (b ^ c ^ d, 0xca62c1d6),

                _ => unreachable!(),
            };

            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(w[i]);

            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;

            i += 1;
        }

        // 5. Adding the resulting working variables back into the hash state.
        self.state[0] = self.state[0].wrapping_add(a);
        self.state[1] = self.state[1].wrapping_add(b);
        self.state[2] = self.state[2].wrapping_add(c);
        self.state[3] = self.state[3].wrapping_add(d);
        self.state[4] = self.state[4].wrapping_add(e);
    }
}

/// JavaScript bindings for [`Sha1Hash`].
///
/// Provides access to the binary and hexadecimal representations
/// of the computed SHA-1 digest.
#[wasm_bindgen]
impl Sha1Hash {
    /// Returns the binary SHA-1 digest as a JavaScript `Uint8Array`.
    ///
    /// The returned array contains 20 bytes in big-endian digest order.
    ///
    /// This method allocates a new vector for the JavaScript binding.
    ///
    /// JavaScript equivalent:
    ///
    /// ```javascript
    /// const bytes = digest.as_bytes();
    /// ```
    #[wasm_bindgen(js_name = as_bytes)]
    pub fn bytes(&self) -> Vec<u8> {
        self.as_bytes().to_vec()
    }

    /// Returns the SHA-1 digest as a lowercase hexadecimal string.
    ///
    /// The returned string contains exactly 40 ASCII characters.
    ///
    /// JavaScript equivalent:
    ///
    /// ```javascript
    /// const hex = digest.as_str();
    /// ```
    #[wasm_bindgen(js_name = as_str)]
    pub fn hex(&self) -> String {
        self.as_str().to_owned()
    }
}

impl Sha1Hash {
    /// Returns the binary SHA-1 digest.
    ///
    /// # Returns
    ///
    /// A 20-byte array containing the digest in big-endian order.
    ///
    /// This method is allocation-free and can be evaluated in
    /// compile-time contexts.
    pub const fn as_bytes(&self) -> [u8; 20] {
        self.state
    }

    /// Returns the SHA-1 digest as a lowercase hexadecimal string.
    ///
    /// # Returns
    ///
    /// A reference to the 40-character hexadecimal representation.
    ///
    /// The underlying byte array contains only ASCII hexadecimal
    /// characters, making it valid UTF-8.
    ///
    /// This method is allocation-free and can be evaluated in
    /// compile-time contexts.
    pub const fn as_str<'a>(&'a self) -> &'a str {
        unsafe { core::str::from_utf8_unchecked(&self.str) }
    }
}
