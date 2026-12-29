//! # MD5
//!
//! An implementation of the MD5 (Message-Digest Algorithm 5)
//! hash function.
//!
//! This module provides an incremental, allocation-free MD5 hasher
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
//! Create a hasher, insert input data, and finalize the computation:
//!
//! ```rust
//! use your_crate::md5::Md5Hasher;
//!
//! let mut hasher = Md5Hasher::new();
//! hasher.insert(b"Hello ");
//! hasher.insert(b"World!");
//!
//! let digest = hasher.finalize();
//!
//! assert_eq!(
//!     digest.as_str(),
//!     "86fb269d190d2c85f6e0468ceca42a20"
//! );
//! ```
//!
//! ## WebAssembly
//!
//! The hasher can also be exposed to JavaScript through `wasm-bindgen`.
//!
//! ```javascript
//! const hasher = new Md5Hasher();
//! hasher.insert(new TextEncoder().encode("Hello World!"));
//! const digest = hasher.finalize();
//! console.log(digest.as_str());
//! ```
//!
//! ## Security
//!
//! MD5 is cryptographically broken and should not be used for
//! security-sensitive applications such as password hashing,
//! digital signatures, or collision-resistant identification.

use wasm_bindgen::prelude::*;

/// An incremental MD5 hasher.
///
/// `Md5Hasher` accepts input in multiple chunks and maintains its internal
/// state until [`finalize`](Md5Hasher::finalize) is called.
///
/// # Example
///
/// ```
/// let mut hasher = Md5Hasher::new();
/// hasher.insert(b"Hello ");
/// hasher.insert(b"World!");
/// let hash = hasher.finalize();
/// ```
#[wasm_bindgen]
pub struct Md5Hasher {
    /// The four 32-bit words representing the internal MD5 state.
    ///
    /// Initialized to the standard MD5 initialization vectors.    
    state: [u32; 4],

    /// The 64-byte buffer used to accumulate input for compression.    
    buffer: [u8; 64],

    /// The number of bytes currently stored in [`buffer`](Self::buffer).    
    buffer_len: usize,

    /// The total number of input bytes processed so far.
    ///
    /// This value is used to calculate the original message length
    /// during finalization.
    total_len: u64,
}

/// The result of an MD5 hash operation.
///
/// Stores the 128-bit digest in binary form and its 32-character
/// lowercase hexadecimal representation.
#[wasm_bindgen]
pub struct Md5Hash {
    /// The 128-bit MD5 digest represented as 16 bytes.
    ///
    /// The bytes are stored in little-endian order, as specified by MD5.
    state: [u8; 16],

    /// The 32-character lowercase hexadecimal representation of the digest.
    ///
    /// Each byte of the binary digest is represented by two hexadecimal
    /// characters.
    str: [u8; 32],
}

/// JavaScript bindings for [`Md5Hasher`].
///
/// Exposes the constructor, input insertion, and finalization operations
/// to JavaScript through `wasm-bindgen`.
#[wasm_bindgen]
impl Md5Hasher {
    /// Creates a new MD5 hasher.
    ///
    /// JavaScript constructor equivalent:
    ///
    /// ```javascript
    /// const hasher = new Md5Hasher();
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

    /// Finalizes the hashing operation and returns the MD5 digest.
    ///
    /// Performs MD5 padding, processes the final block, and produces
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
    /// An [`Md5Hash`] containing the 16-byte digest and its hexadecimal
    /// representation.
    #[wasm_bindgen(js_name = finalize)]
    pub fn finalize_wasm(self) -> Md5Hash {
        self.finalize()
    }
}

impl Md5Hasher {
    /// Creates a new MD5 hasher with the standard initialization vectors.
    ///
    /// This is a `const fn`, allowing the hasher to be initialized
    /// in compile-time contexts.
    ///
    /// # Initial state
    ///
    /// | Word | Initial value |
    /// |---|---|
    /// | A | `0x67452301` |
    /// | B | `0xefcdab89` |
    /// | C | `0x98badcfe` |
    /// | D | `0x10325476` |
    ///
    /// The input buffer and message length are initialized to zero.
    pub const fn new() -> Self {
        Self {
            state: [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476],
            buffer: [0; 64],
            buffer_len: 0,
            total_len: 0,
        }
    }

    /// Inserts input bytes into the hasher.
    ///
    /// Input can be supplied in multiple calls. Bytes are accumulated
    /// in the internal 64-byte buffer. Whenever the buffer becomes full,
    /// the MD5 compression function is executed and the buffer is reused.
    ///
    /// # Arguments
    ///
    /// * `input` - The input bytes to incorporate into the hash.
    ///
    /// # Notes
    ///
    /// This method does not allocate memory (except for inout indexing variable) and can be evaluated in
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

    /// Finalizes the MD5 computation and produces the digest.
    ///
    /// The finalization process consists of:
    ///
    /// 1. Calculating the original message length in bits.
    /// 2. Appending the `0x80` padding byte.
    /// 3. Appending zero bytes until the message length is 56 modulo 64.
    /// 4. Appending the original message length as a 64-bit little-endian integer.
    /// 5. Processing the final block through the compression function.
    /// 6. Converting the resulting state into a 16-byte digest.
    /// 7. Converting the binary digest into a 32-character hexadecimal string.
    ///
    /// # Returns
    ///
    /// An [`Md5Hash`] containing both representations of the digest.
    ///
    /// # Notes
    ///
    /// This method consumes the internal state and can only be called
    /// once per hashing operation.
    ///
    /// This is a `const fn`, allowing MD5 computations in compile-time
    /// contexts.
    pub const fn finalize(mut self) -> Md5Hash {
        // 1. Calculating the original message length in bits.
        let bit_len = self.total_len.wrapping_mul(8);

        // 2. Appending the `0x80` padding byte.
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

        // 4. Appending the original message length as a 64-bit little-endian integer.
        let mut i = 0;

        while i < 8 {
            self.buffer[56 + i] = (bit_len >> (i * 8)) as u8;
            i += 1;
        }

        // 5. Processing the final block through the compression function.
        self.compress();

        // 6. Converting the resulting state into a 16-byte digest.
        let mut digest = [0u8; 16];

        let mut i = 0;

        while i < 4 {
            let word = self.state[i];

            digest[i * 4] = word as u8;
            digest[i * 4 + 1] = (word >> 8) as u8;
            digest[i * 4 + 2] = (word >> 16) as u8;
            digest[i * 4 + 3] = (word >> 24) as u8;

            i += 1;
        }

        // 7. Converting the binary digest into a 32-character hexadecimal string.
        let mut string = [0; 32];

        let mut i = 0;
        while i < 16 {
            string[2 * i] = match digest[i] / 16 {
                a if a < 10 => a + 48,
                a => a + 87,
            };
            string[2 * i + 1] = match digest[i] % 16 {
                a if a < 10 => a + 48,
                a => a + 87,
            };

            i += 1
        }
        Md5Hash {
            state: digest,
            str: string,
        }
    }

    /// Processes a single 512-bit (64-byte) message block.
    ///
    /// Implements the four rounds of the MD5 compression function.
    ///
    /// The process consists of:
    ///
    /// 1. Decoding the 64-byte buffer into sixteen 32-bit little-endian words.
    /// 2. Initializing the working variables `a`, `b`, `c`, and `d`
    ///    from the current hash state.
    /// 3. Performing 64 transformation operations across four rounds.
    /// 4. Adding the resulting working variables back into the hash state.
    ///
    /// Each operation uses:
    ///
    /// - A nonlinear auxiliary function (`F`, `G`, `H`, or `I`).
    /// - One message word.
    /// - A predefined additive constant.
    /// - A predefined left-rotation amount.
    ///
    /// All arithmetic uses wrapping 32-bit operations.
    ///
    /// # Notes
    ///
    /// This is an internal implementation detail and is not exposed
    /// through the public API.
    const fn compress(&mut self) {
        let mut m = [0u32; 16];

        let mut j = 0;

        // 1. Decoding the 64-byte buffer into sixteen 32-bit little-endian words.
        while j < 16 {
            let offset = j * 4;

            m[j] = (self.buffer[offset] as u32)
                | ((self.buffer[offset + 1] as u32) << 8)
                | ((self.buffer[offset + 2] as u32) << 16)
                | ((self.buffer[offset + 3] as u32) << 24);

            j += 1;
        }

        // 2. Initializing the working variables `a`, `b`, `c`, and `d`
        //    from the current hash state.
        let mut a = self.state[0];
        let mut b = self.state[1];
        let mut c = self.state[2];
        let mut d = self.state[3];

        let mut i = 0;

        // 3. Performing 64 transformation operations across four rounds.
        while i < 64 {
            // - A nonlinear auxiliary function (`F`, `G`, `H`, or `I`).
            let (f, g) = match i {
                0..=15 => ((b & c) | ((!b) & d), i),
                16..=31 => ((d & b) | ((!d) & c), (5 * i + 1) % 16),
                32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
                48..=63 => (c ^ (b | (!d)), (7 * i) % 16),
                _ => unreachable!(),
            };

            // - A predefined additive constant.
            let f = f.wrapping_add(a).wrapping_add(K[i]).wrapping_add(m[g]);

            a = d;
            d = c;
            c = b;

            // - A predefined left-rotation amount.
            b = b.wrapping_add(f.rotate_left(S[i]));

            i += 1;
        }

        // 4. Adding the resulting working variables back into the hash state.
        self.state[0] = self.state[0].wrapping_add(a);
        self.state[1] = self.state[1].wrapping_add(b);
        self.state[2] = self.state[2].wrapping_add(c);
        self.state[3] = self.state[3].wrapping_add(d);
    }
}

/// JavaScript bindings for [`Md5Hash`].
///
/// Provides access to the binary and hexadecimal representations
/// of the computed MD5 digest.
#[wasm_bindgen]
impl Md5Hash {
    /// Returns the binary MD5 digest as a JavaScript `Uint8Array`.
    ///
    /// The returned array contains 16 bytes in little-endian digest order.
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

    /// Returns the MD5 digest as a lowercase hexadecimal string.
    ///
    /// The returned string contains exactly 32 ASCII characters.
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

impl Md5Hash {
    /// Returns the binary MD5 digest.
    ///
    /// # Returns
    ///
    /// A 16-byte array containing the digest in little-endian order.
    ///
    /// This method is allocation-free and can be evaluated in
    /// compile-time contexts.
    pub const fn as_bytes(&self) -> [u8; 16] {
        self.state
    }

    /// Returns the MD5 digest as a lowercase hexadecimal string.
    ///
    /// # Returns
    ///
    /// A reference to the 32-character hexadecimal representation.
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

/// Per-round left-rotation amounts used by the MD5 compression function.
///
/// Each of the four MD5 rounds uses a repeating sequence of four
/// rotation amounts, repeated four times per round.
const S: [u32; 64] = [
    7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9,
    14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10, 15,
    21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
];

/// Additive constants used by the MD5 compression function.
///
/// Each constant is derived from the sine function:
///
/// \[
/// K[i] = \lfloor 2^{32} \times |\sin(i + 1)| \rfloor
/// \]
///
/// These constants are used to introduce nonlinearity into the
/// compression process.
const K: [u32; 64] = [
    0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
    0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
    0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
    0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed, 0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
    0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
    0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
    0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
    0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391,
];
