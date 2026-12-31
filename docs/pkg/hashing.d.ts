/* tslint:disable */
/* eslint-disable */

/**
 * The result of an MD5 hash operation.
 *
 * Stores the 128-bit digest in binary form and its 32-character
 * lowercase hexadecimal representation.
 */
export class Md5Hash {
    private constructor();
    free(): void;
    [Symbol.dispose](): void;
    /**
     * Returns the binary MD5 digest as a JavaScript `Uint8Array`.
     *
     * The returned array contains 16 bytes in little-endian digest order.
     *
     * This method allocates a new vector for the JavaScript binding.
     *
     * JavaScript equivalent:
     *
     * ```javascript
     * const bytes = digest.as_bytes();
     * ```
     */
    as_bytes(): Uint8Array;
    /**
     * Returns the MD5 digest as a lowercase hexadecimal string.
     *
     * The returned string contains exactly 32 ASCII characters.
     *
     * JavaScript equivalent:
     *
     * ```javascript
     * const hex = digest.as_str();
     * ```
     */
    as_str(): string;
}

/**
 * An incremental MD5 hasher.
 *
 * `Md5Hasher` accepts input in multiple chunks and maintains its internal
 * state until [`finalize`](Md5Hasher::finalize) is called.
 *
 * # Example
 *
 * ```
 * let mut hasher = Md5Hasher::new();
 * hasher.insert(b"Hello ");
 * hasher.insert(b"World!");
 * let hash = hasher.finalize();
 * ```
 */
export class Md5Hasher {
    free(): void;
    [Symbol.dispose](): void;
    /**
     * Finalizes the hashing operation and returns the MD5 digest.
     *
     * Performs MD5 padding, processes the final block, and produces
     * the binary and hexadecimal representations of the digest.
     *
     * JavaScript equivalent:
     *
     * ```javascript
     * const digest = hasher.finalize();
     * console.log(digest.as_str());
     * ```
     *
     * # Returns
     *
     * An [`Md5Hash`] containing the 16-byte digest and its hexadecimal
     * representation.
     */
    finalize(): Md5Hash;
    /**
     * Creates a new MD5 hasher.
     *
     * JavaScript constructor equivalent:
     *
     * ```javascript
     * const hasher = new Md5Hasher();
     * ```
     */
    constructor();
    /**
     * Inserts a chunk of input data into the hasher.
     *
     * This method can be called multiple times to hash incrementally.
     *
     * JavaScript equivalent:
     *
     * ```javascript
     * hasher.insert(new Uint8Array([1, 2, 3]));
     * ```
     *
     * # Arguments
     *
     * * `input` - A byte slice containing the input data.
     */
    insert(input: Uint8Array | number[]): void;
}

/**
 * The result of a SHA-1 hash operation.
 *
 * Stores the 160-bit digest in binary form and its 40-character
 * lowercase hexadecimal representation.
 */
export class Sha1Hash {
    private constructor();
    free(): void;
    [Symbol.dispose](): void;
    /**
     * Returns the binary SHA-1 digest as a JavaScript `Uint8Array`.
     *
     * The returned array contains 20 bytes in big-endian digest order.
     *
     * This method allocates a new vector for the JavaScript binding.
     *
     * JavaScript equivalent:
     *
     * ```javascript
     * const bytes = digest.as_bytes();
     * ```
     */
    as_bytes(): Uint8Array;
    /**
     * Returns the SHA-1 digest as a lowercase hexadecimal string.
     *
     * The returned string contains exactly 40 ASCII characters.
     *
     * JavaScript equivalent:
     *
     * ```javascript
     * const hex = digest.as_str();
     * ```
     */
    as_str(): string;
}

/**
 * An incremental SHA-1 hasher.
 *
 * `Sha1Hasher` accepts input in multiple chunks and maintains its internal
 * state until [`finalize`](Sha1Hasher::finalize) is called.
 *
 * # Example
 *
 * ```
 * let mut hasher = Sha1Hasher::new();
 * hasher.insert(b"Hello ");
 * hasher.insert(b"World!");
 * let hash = hasher.finalize();
 * ```
 */
export class Sha1Hasher {
    free(): void;
    [Symbol.dispose](): void;
    /**
     * Finalizes the hashing operation and returns the SHA-1 digest.
     *
     * Performs SHA-1 padding, processes the final block, and produces
     * the binary and hexadecimal representations of the digest.
     *
     * JavaScript equivalent:
     *
     * ```javascript
     * const digest = hasher.finalize();
     * console.log(digest.as_str());
     * ```
     *
     * # Returns
     *
     * A [`Sha1Hash`] containing the 20-byte digest and its hexadecimal
     * representation.
     */
    finalize(): Sha1Hash;
    /**
     * Creates a new SHA-1 hasher.
     *
     * JavaScript equivalent:
     *
     * ```javascript
     * const hasher = new Sha1Hasher();
     * ```
     */
    constructor();
    /**
     * Inserts a chunk of input data into the hasher.
     *
     * This method can be called multiple times to hash incrementally.
     *
     * JavaScript equivalent:
     *
     * ```javascript
     * hasher.insert(new Uint8Array([1, 2, 3]));
     * ```
     *
     * # Arguments
     *
     * * `input` - A byte slice containing the input data.
     */
    insert(input: Uint8Array | number[]): void;
}

export type InitInput = RequestInfo | URL | Response | BufferSource | WebAssembly.Module;

export interface InitOutput {
    readonly memory: WebAssembly.Memory;
    readonly __wbg_md5hash_free: (a: number, b: number) => void;
    readonly __wbg_md5hasher_free: (a: number, b: number) => void;
    readonly __wbg_sha1hash_free: (a: number, b: number) => void;
    readonly __wbg_sha1hasher_free: (a: number, b: number) => void;
    readonly md5hash_as_bytes: (a: number) => [number, number];
    readonly md5hash_as_str: (a: number) => [number, number];
    readonly md5hasher_finalize: (a: number) => number;
    readonly md5hasher_init: () => number;
    readonly md5hasher_insert: (a: number, b: number, c: number) => void;
    readonly sha1hash_as_bytes: (a: number) => [number, number];
    readonly sha1hash_as_str: (a: number) => [number, number];
    readonly sha1hasher_finalize: (a: number) => number;
    readonly sha1hasher_init: () => number;
    readonly sha1hasher_insert: (a: number, b: number, c: number) => void;
    readonly __wbindgen_externrefs: WebAssembly.Table;
    readonly __wbindgen_free: (a: number, b: number, c: number) => void;
    readonly __wbindgen_malloc: (a: number, b: number) => number;
    readonly __wbindgen_start: () => void;
}

export type SyncInitInput = BufferSource | WebAssembly.Module;

/**
 * Instantiates the given `module`, which can either be bytes or
 * a precompiled `WebAssembly.Module`.
 *
 * @param {{ module: SyncInitInput }} module - Passing `SyncInitInput` directly is deprecated.
 *
 * @returns {InitOutput}
 */
export function initSync(module: { module: SyncInitInput } | SyncInitInput): InitOutput;

/**
 * If `module_or_path` is {RequestInfo} or {URL}, makes a request and
 * for everything else, calls `WebAssembly.instantiate` directly.
 *
 * @param {{ module_or_path: InitInput | Promise<InitInput> }} module_or_path - Passing `InitInput` directly is deprecated.
 *
 * @returns {Promise<InitOutput>}
 */
export default function __wbg_init (module_or_path?: { module_or_path: InitInput | Promise<InitInput> } | InitInput | Promise<InitInput>): Promise<InitOutput>;
