/* @ts-self-types="./hashing.d.ts" */

/**
 * The result of an MD5 hash operation.
 *
 * Stores the 128-bit digest in binary form and its 32-character
 * lowercase hexadecimal representation.
 */
export class Md5Hash {
    static __wrap(ptr) {
        const obj = Object.create(Md5Hash.prototype);
        obj.__wbg_ptr = ptr;
        Md5HashFinalization.register(obj, obj.__wbg_ptr, obj);
        return obj;
    }
    __destroy_into_raw() {
        const ptr = this.__wbg_ptr;
        this.__wbg_ptr = 0;
        Md5HashFinalization.unregister(this);
        return ptr;
    }
    free() {
        const ptr = this.__destroy_into_raw();
        wasm.__wbg_md5hash_free(ptr, 0);
    }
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
     * @returns {Uint8Array}
     */
    as_bytes() {
        const ret = wasm.md5hash_as_bytes(this.__wbg_ptr);
        var v1 = getArrayU8FromWasm0(ret[0], ret[1]).slice();
        wasm.__wbindgen_free(ret[0], ret[1] * 1, 1);
        return v1;
    }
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
     * @returns {string}
     */
    as_str() {
        let deferred1_0;
        let deferred1_1;
        try {
            const ret = wasm.md5hash_as_str(this.__wbg_ptr);
            deferred1_0 = ret[0];
            deferred1_1 = ret[1];
            return getStringFromWasm0(ret[0], ret[1]);
        } finally {
            wasm.__wbindgen_free(deferred1_0, deferred1_1, 1);
        }
    }
}
if (Symbol.dispose) Md5Hash.prototype[Symbol.dispose] = Md5Hash.prototype.free;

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
    __destroy_into_raw() {
        const ptr = this.__wbg_ptr;
        this.__wbg_ptr = 0;
        Md5HasherFinalization.unregister(this);
        return ptr;
    }
    free() {
        const ptr = this.__destroy_into_raw();
        wasm.__wbg_md5hasher_free(ptr, 0);
    }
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
     * @returns {Md5Hash}
     */
    finalize() {
        const ptr = this.__destroy_into_raw();
        const ret = wasm.md5hasher_finalize(ptr);
        return Md5Hash.__wrap(ret);
    }
    /**
     * Creates a new MD5 hasher.
     *
     * JavaScript constructor equivalent:
     *
     * ```javascript
     * const hasher = new Md5Hasher();
     * ```
     */
    constructor() {
        const ret = wasm.md5hasher_init();
        this.__wbg_ptr = ret;
        Md5HasherFinalization.register(this, this.__wbg_ptr, this);
        return this;
    }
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
     * @param {Uint8Array | number[]} input
     */
    insert(input) {
        const ptr0 = passArray8ToWasm0(input, wasm.__wbindgen_malloc);
        const len0 = WASM_VECTOR_LEN;
        wasm.md5hasher_insert(this.__wbg_ptr, ptr0, len0);
    }
}
if (Symbol.dispose) Md5Hasher.prototype[Symbol.dispose] = Md5Hasher.prototype.free;

/**
 * The result of a SHA-1 hash operation.
 *
 * Stores the 160-bit digest in binary form and its 40-character
 * lowercase hexadecimal representation.
 */
export class Sha1Hash {
    static __wrap(ptr) {
        const obj = Object.create(Sha1Hash.prototype);
        obj.__wbg_ptr = ptr;
        Sha1HashFinalization.register(obj, obj.__wbg_ptr, obj);
        return obj;
    }
    __destroy_into_raw() {
        const ptr = this.__wbg_ptr;
        this.__wbg_ptr = 0;
        Sha1HashFinalization.unregister(this);
        return ptr;
    }
    free() {
        const ptr = this.__destroy_into_raw();
        wasm.__wbg_sha1hash_free(ptr, 0);
    }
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
     * @returns {Uint8Array}
     */
    as_bytes() {
        const ret = wasm.sha1hash_as_bytes(this.__wbg_ptr);
        var v1 = getArrayU8FromWasm0(ret[0], ret[1]).slice();
        wasm.__wbindgen_free(ret[0], ret[1] * 1, 1);
        return v1;
    }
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
     * @returns {string}
     */
    as_str() {
        let deferred1_0;
        let deferred1_1;
        try {
            const ret = wasm.sha1hash_as_str(this.__wbg_ptr);
            deferred1_0 = ret[0];
            deferred1_1 = ret[1];
            return getStringFromWasm0(ret[0], ret[1]);
        } finally {
            wasm.__wbindgen_free(deferred1_0, deferred1_1, 1);
        }
    }
}
if (Symbol.dispose) Sha1Hash.prototype[Symbol.dispose] = Sha1Hash.prototype.free;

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
    __destroy_into_raw() {
        const ptr = this.__wbg_ptr;
        this.__wbg_ptr = 0;
        Sha1HasherFinalization.unregister(this);
        return ptr;
    }
    free() {
        const ptr = this.__destroy_into_raw();
        wasm.__wbg_sha1hasher_free(ptr, 0);
    }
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
     * @returns {Sha1Hash}
     */
    finalize() {
        const ptr = this.__destroy_into_raw();
        const ret = wasm.sha1hasher_finalize(ptr);
        return Sha1Hash.__wrap(ret);
    }
    /**
     * Creates a new SHA-1 hasher.
     *
     * JavaScript equivalent:
     *
     * ```javascript
     * const hasher = new Sha1Hasher();
     * ```
     */
    constructor() {
        const ret = wasm.sha1hasher_init();
        this.__wbg_ptr = ret;
        Sha1HasherFinalization.register(this, this.__wbg_ptr, this);
        return this;
    }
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
     * @param {Uint8Array | number[]} input
     */
    insert(input) {
        const ptr0 = passArray8ToWasm0(input, wasm.__wbindgen_malloc);
        const len0 = WASM_VECTOR_LEN;
        wasm.sha1hasher_insert(this.__wbg_ptr, ptr0, len0);
    }
}
if (Symbol.dispose) Sha1Hasher.prototype[Symbol.dispose] = Sha1Hasher.prototype.free;
function __wbg_get_imports() {
    const import0 = {
        __proto__: null,
        __wbg___wbindgen_throw_a69a1cfc42edeaa0: function(arg0, arg1) {
            throw new Error(getStringFromWasm0(arg0, arg1));
        },
        __wbindgen_init_externref_table: function() {
            const table = wasm.__wbindgen_externrefs;
            table.set(0, undefined);
            table.set(1024, undefined);
            table.set(1025, null);
            table.set(1026, true);
            table.set(1027, false);
        },
    };
    return {
        __proto__: null,
        "./hashing_bg.js": import0,
    };
}

const Md5HashFinalization = (typeof FinalizationRegistry === 'undefined')
    ? { register: () => {}, unregister: () => {} }
    : new FinalizationRegistry(ptr => wasm.__wbg_md5hash_free(ptr, 1));
const Md5HasherFinalization = (typeof FinalizationRegistry === 'undefined')
    ? { register: () => {}, unregister: () => {} }
    : new FinalizationRegistry(ptr => wasm.__wbg_md5hasher_free(ptr, 1));
const Sha1HashFinalization = (typeof FinalizationRegistry === 'undefined')
    ? { register: () => {}, unregister: () => {} }
    : new FinalizationRegistry(ptr => wasm.__wbg_sha1hash_free(ptr, 1));
const Sha1HasherFinalization = (typeof FinalizationRegistry === 'undefined')
    ? { register: () => {}, unregister: () => {} }
    : new FinalizationRegistry(ptr => wasm.__wbg_sha1hasher_free(ptr, 1));

function getArrayU8FromWasm0(ptr, len) {
    ptr = ptr >>> 0;
    return getUint8ArrayMemory0().subarray(ptr / 1, ptr / 1 + len);
}

function getStringFromWasm0(ptr, len) {
    ptr = ptr >>> 0;
    if (len <= 12) {
        const mem = getUint8ArrayMemory0();
        const end = ptr + len;
        let str = '';
        let i = ptr;
        for (; i + 4 <= end; i += 4) {
            const a = mem[i], b = mem[i + 1], c = mem[i + 2], d = mem[i + 3];
            if ((a | b | c | d) > 0x7F) break;
            str += String.fromCharCode(a, b, c, d);
        }
        for (; i < end; i++) {
            if (mem[i] > 0x7F) break;
            str += String.fromCharCode(mem[i]);
        }
        if (i === end) return str;
    }
    return decodeText(getUint8ArrayMemory0().subarray(ptr, ptr + len));
}

let cachedUint8ArrayMemory0 = null;
function getUint8ArrayMemory0() {
    if (cachedUint8ArrayMemory0 === null || cachedUint8ArrayMemory0.byteLength === 0) {
        cachedUint8ArrayMemory0 = new Uint8Array(wasm.memory.buffer);
    }
    return cachedUint8ArrayMemory0;
}

function passArray8ToWasm0(arg, malloc) {
    const ptr = malloc(arg.length * 1, 1) >>> 0;
    getUint8ArrayMemory0().set(arg, ptr / 1);
    WASM_VECTOR_LEN = arg.length;
    return ptr;
}

let cachedTextDecoder = new TextDecoder('utf-8', { ignoreBOM: true });
cachedTextDecoder.decode();
const MAX_SAFARI_DECODE_BYTES = 2146435072;
let numBytesDecoded = 0;
function decodeText(bytes) {
    numBytesDecoded += bytes.length;
    if (numBytesDecoded >= MAX_SAFARI_DECODE_BYTES) {
        cachedTextDecoder = new TextDecoder('utf-8', { ignoreBOM: true });
        cachedTextDecoder.decode();
        numBytesDecoded = bytes.length;
    }
    return cachedTextDecoder.decode(bytes);
}

let WASM_VECTOR_LEN = 0;

let wasmModule, wasmInstance, wasm;
function __wbg_finalize_init(instance, module) {
    wasmInstance = instance;
    wasm = instance.exports;
    wasmModule = module;
    cachedUint8ArrayMemory0 = null;
    wasm.__wbindgen_start();
    return wasm;
}

async function __wbg_load(module, imports) {
    if (typeof Response === 'function' && module instanceof Response) {
        if (!module.ok) {
            throw new Error(`failed to fetch Wasm: ${module.status} ${module.statusText} fetching '${module.url}'`);
        }

        if (typeof WebAssembly.instantiateStreaming === 'function') {
            try {
                return await WebAssembly.instantiateStreaming(module, imports);
            } catch (e) {
                const validResponse = expectedResponseType(module.type);

                if (validResponse && module.headers.get('Content-Type') !== 'application/wasm') {
                    console.warn("`WebAssembly.instantiateStreaming` failed because your server does not serve Wasm with `application/wasm` MIME type. Falling back to `WebAssembly.instantiate` which is slower. Original error:\n", e);

                } else { throw e; }
            }
        }

        const bytes = await module.arrayBuffer();
        return await WebAssembly.instantiate(bytes, imports);
    } else {
        const instance = await WebAssembly.instantiate(module, imports);

        if (instance instanceof WebAssembly.Instance) {
            return { instance, module };
        } else {
            return instance;
        }
    }

    function expectedResponseType(type) {
        switch (type) {
            case 'basic': case 'cors': case 'default': return true;
        }
        return false;
    }
}

function initSync(module) {
    if (wasm !== undefined) return wasm;


    if (module !== undefined) {
        if (Object.getPrototypeOf(module) === Object.prototype) {
            ({module} = module)
        } else {
            console.warn('using deprecated parameters for `initSync()`; pass a single object instead')
        }
    }

    const imports = __wbg_get_imports();
    if (!(module instanceof WebAssembly.Module)) {
        module = new WebAssembly.Module(module);
    }
    const instance = new WebAssembly.Instance(module, imports);
    return __wbg_finalize_init(instance, module);
}

let __wbg_init_promise;
async function __wbg_init(module_or_path) {
    if (wasm !== undefined) return wasm;
    if (__wbg_init_promise === undefined) {
        __wbg_init_promise = __wbg_init_once(module_or_path);
        __wbg_init_promise.catch(() => { __wbg_init_promise = undefined; });
    }
    return __wbg_init_promise;
}

async function __wbg_init_once(module_or_path) {

    if (module_or_path !== undefined) {
        if (Object.getPrototypeOf(module_or_path) === Object.prototype) {
            ({module_or_path} = module_or_path)
        } else {
            console.warn('using deprecated parameters for the initialization function; pass a single object instead')
        }
    }

    if (module_or_path === undefined) {
        module_or_path = new URL('hashing_bg.wasm', import.meta.url);
    }
    const imports = __wbg_get_imports();

    if (typeof module_or_path === 'string' || (typeof Request === 'function' && module_or_path instanceof Request) || (typeof URL === 'function' && module_or_path instanceof URL)) {
        module_or_path = fetch(module_or_path);
    }

    const { instance, module } = await __wbg_load(await module_or_path, imports);

    return __wbg_finalize_init(instance, module);
}

export { initSync, __wbg_init as default };
