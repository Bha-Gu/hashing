use wasm_bindgen::prelude::*;

#[wasm_bindgen]
pub struct Md5Hasher {
    state: [u32; 4],
    buffer: [u8; 64],
    buffer_len: usize,
    total_len: u64,
}

#[wasm_bindgen]
pub struct Md5Hash {
    state: [u8; 16],
    str: [u8; 32],
}

#[wasm_bindgen]
impl Md5Hasher {
    #[wasm_bindgen(constructor)]
    pub fn init() -> Self {
        Self::new()
    }

    #[wasm_bindgen(js_name = insert)]
    pub fn insert_wasm(&mut self, input: &[u8]) {
        self.insert(input);
    }

    #[wasm_bindgen(js_name = finalize)]
    pub fn finalize_wasm(&mut self) -> Md5Hash {
        self.finalize()
    }
}

impl Md5Hasher {
    pub const fn new() -> Self {
        Self {
            state: [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476],
            buffer: [0; 64],
            buffer_len: 0,
            total_len: 0,
        }
    }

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

    pub const fn finalize(&mut self) -> Md5Hash {
        let bit_len = self.total_len.wrapping_mul(8);

        // Append the 1 bit (0x80)
        self.buffer[self.buffer_len] = 0x80;
        self.buffer_len += 1;

        // If there isn't room for the length,
        // process this block and use another.
        if self.buffer_len > 56 {
            while self.buffer_len < 64 {
                self.buffer[self.buffer_len] = 0;
                self.buffer_len += 1;
            }

            self.compress();
            self.buffer_len = 0;
        }

        // Pad with zeroes until byte 56
        while self.buffer_len < 56 {
            self.buffer[self.buffer_len] = 0;
            self.buffer_len += 1;
        }

        // Append original message length in bits (little-endian)
        let mut i = 0;

        while i < 8 {
            self.buffer[56 + i] = (bit_len >> (i * 8)) as u8;
            i += 1;
        }

        // Process final block
        self.compress();

        // Produce digest in little-endian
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

    const fn compress(&mut self) {
        let mut m = [0u32; 16];

        let mut j = 0;

        // Decode 16 little-endian words
        while j < 16 {
            let offset = j * 4;

            m[j] = (self.buffer[offset] as u32)
                | ((self.buffer[offset + 1] as u32) << 8)
                | ((self.buffer[offset + 2] as u32) << 16)
                | ((self.buffer[offset + 3] as u32) << 24);

            j += 1;
        }

        let mut a = self.state[0];
        let mut b = self.state[1];
        let mut c = self.state[2];
        let mut d = self.state[3];

        let mut i = 0;

        while i < 64 {
            let (f, g) = match i {
                0..=15 => ((b & c) | ((!b) & d), i),
                16..=31 => ((d & b) | ((!d) & c), (5 * i + 1) % 16),
                32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
                48..=63 => (c ^ (b | (!d)), (7 * i) % 16),
                _ => unreachable!(),
            };

            let f = f.wrapping_add(a).wrapping_add(K[i]).wrapping_add(m[g]);

            a = d;
            d = c;
            c = b;

            b = b.wrapping_add(f.rotate_left(S[i]));

            i += 1;
        }

        self.state[0] = self.state[0].wrapping_add(a);
        self.state[1] = self.state[1].wrapping_add(b);
        self.state[2] = self.state[2].wrapping_add(c);
        self.state[3] = self.state[3].wrapping_add(d);
    }
}

#[wasm_bindgen]
impl Md5Hash {
    // Rust's as_bytes() returns [u8; 16].
    // wasm-bindgen exports the Vec<u8> as Uint8Array.
    #[wasm_bindgen(js_name = as_bytes)]
    pub fn bytes(&self) -> Vec<u8> {
        self.as_bytes().to_vec()
    }

    // Rust's as_str() returns &str.
    // JavaScript gets an owned String.
    #[wasm_bindgen(js_name = as_str)]
    pub fn hex(&self) -> String {
        self.as_str().to_owned()
    }
}

impl Md5Hash {
    pub const fn as_bytes(&self) -> [u8; 16] {
        self.state
    }

    pub const fn as_str<'a>(&'a self) -> &'a str {
        match core::str::from_utf8(&self.str) {
            Ok(a) => a,
            Err(_) => "",
        }
    }
}

// s specifies the per-round shift amounts
const S: [u32; 64] = [
    7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9,
    14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10, 15,
    21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
];

// Use binary integer part of the sines of integers (Radians) as constants:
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
