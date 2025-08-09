const { createHash, createHmac } = require('crypto');
const fs = require('fs');
const { ensureBuffer: utilsEnsureBuffer, logger = console } = require('../core/utils');

/**
 * Converts input data to a Buffer with flexible type handling.
 * @private
 * @param {*} input - Input data to convert (string, Buffer, Uint8Array, array, object, etc.)
 * @param {Object} [options] - Configuration options
 * @param {boolean} [options.strict=false] - If true, throws TypeError for unsupported types
 * @returns {Buffer} Converted Buffer
 * @throws {TypeError} When strict mode is enabled and conversion fails
 */

function ensureBufferSafe(input, { strict = false } = {}) {
    if (Buffer.isBuffer(input)) return input;
    if (typeof input === 'string') return Buffer.from(input, 'utf8');
    if (input instanceof Uint8Array) return Buffer.from(input);
    if (Array.isArray(input)) return Buffer.from(input);

    if (strict) throw new TypeError('data must be string or buffer');

    if (typeof input === 'number') return Buffer.from(String(input), 'utf8');
    if (typeof input === 'object' && input !== null) return Buffer.from(JSON.stringify(input), 'utf8');
    if (input === null || input === undefined) return Buffer.alloc(0);

    try {
        if (utilsEnsureBuffer) {
            const out = utilsEnsureBuffer(input);
            if (Buffer.isBuffer(out)) return out;
            if (out instanceof Uint8Array) return Buffer.from(out);
            if (typeof out === 'string') return Buffer.from(out, 'utf8');
        }
    } catch (e) {
        if (strict) throw new TypeError('data must be string or buffer');
    }

    if (strict) throw new TypeError('data must be string or buffer');
    return Buffer.from(String(input), 'utf8');
}

/**
 * Formats hash output based on specified encoding options.
 * @private
 * @param {Buffer} buffer - Hash result buffer
 * @param {string|Object} [outputOpt='hex'] - Output specification
 * @returns {string|Buffer|Array|number|boolean} Formatted result
 */

function formatOutput(buffer, outputOpt = 'hex') {
    const encoding = (typeof outputOpt === 'object' && outputOpt !== null)
        ? (outputOpt.encoding || 'hex')
        : outputOpt || 'hex';

    switch (encoding) {
        case 'hex': return buffer.toString('hex');
        case 'base64': return buffer.toString('base64');
        case 'buffer': return buffer;
        case 'binary': return buffer.toString('binary');
        case 'utf8': return buffer.toString('utf8');
        case 'array': return Array.from(buffer);
        case 'int': return buffer.readUIntBE(0, Math.min(6, buffer.length));
        case 'boolean': return !!(buffer[0] % 2 === 0);
        case 'url': return buffer.toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
        case 'auto': return buffer.length > 16 ? buffer.toString('hex') : buffer.toString('base64');
        default: return buffer.toString('hex');
    }
}

/**
 * MD5 Hashing Utilities.
 * Provides synchronous/asynchronous hashing, HMAC, file/stream processing,
 * and type conversion with configurable output formats.
 * @class
 * @static
 */

class MD5 {
    /**
  * Generates MD5 hash (strict mode).
  * @param {*} data - Input data (string/Buffer/Uint8Array/array/object)
  * @param {string|Object} [outputOpt='hex'] - Output format specification
  * @returns {string|Buffer|Array|number|boolean} Formatted hash
  * @throws {TypeError} On invalid input data
  * @example
  * MD5.hash('hello'); // '5d41402abc4b2a76b9719d911017c592'
  * MD5.hash({ foo: 'bar' }, 'base64');
  */

    static hash(data, outputOpt = 'hex') {
        const bufferData = ensureBufferSafe(data, { strict: true });
        const hash = createHash('md5');
        hash.update(bufferData);
        const result = hash.digest();
        return formatOutput(result, outputOpt);
    }

    /**
   * Generates MD5 hash (safe mode). Returns empty string on error.
   * @param {*} data - Input data
   * @param {string|Object} [outputOpt='hex'] - Output format
   * @returns {string|Buffer|Array|number|boolean} Formatted hash or empty string
   * @example
   * MD5.hashSafe(invalidData); // ''
   */

    static hashSafe(data, outputOpt = 'hex') {
        try {
            return MD5.hash(data, outputOpt);
        } catch (err) {
            logger && typeof logger.error === 'function' && logger.error('MD5.hashSafe error', err);
            return '';
        }
    }
    /**
   * Generates HMAC-MD5 signature (strict mode).
   * @param {*} data - Input data
   * @param {string|Buffer} key - HMAC secret key
   * @param {string|Object} [outputOpt='hex'] - Output format
   * @returns {string|Buffer|Array|number|boolean} Formatted HMAC
   * @throws {TypeError} On invalid input/key
   */

    static hmac(data, key, outputOpt = 'hex') {
        const bufferData = ensureBufferSafe(data, { strict: true });
        const bufferKey = ensureBufferSafe(key, { strict: true });
        const h = createHmac('md5', bufferKey);
        h.update(bufferData);
        const result = h.digest();
        return formatOutput(result, outputOpt);
    }

    /**
   * Generates HMAC-MD5 signature (safe mode). Returns empty string on error.
   * @param {*} data - Input data
   * @param {string|Buffer} key - HMAC secret key
   * @param {string|Object} [outputOpt='hex'] - Output format
   * @returns {string|Buffer|Array|number|boolean} Formatted HMAC or empty string
   */

    static hmacSafe(data, key, outputOpt = 'hex') {
        try {
            return MD5.hmac(data, key, outputOpt);
        } catch (err) {
            logger && typeof logger.error === 'function' && logger.error('MD5.hmacSafe error', err);
            return '';
        }
    }

    /**
   * Synchronously hashes file contents.
   * @param {string} path - File system path
   * @param {string|Object} [outputOpt='hex'] - Output format
   * @returns {string|Buffer|Array|number|boolean} File hash
   * @throws {Error} On file read errors
   */

    static hashFileSync(path, outputOpt = 'hex') {
        const data = fs.readFileSync(path);
        return MD5.hash(data, outputOpt);
    }

    /**
   * Asynchronously hashes file contents.
   * @async
   * @param {string} path - File system path
   * @param {string|Object} [outputOpt='hex'] - Output format
   * @returns {Promise<string|Buffer|Array|number|boolean>} File hash
   * @throws {Error} On file read errors
   */

    static async hashFile(path, outputOpt = 'hex') {
        const data = await fs.promises.readFile(path);
        return MD5.hash(data, outputOpt);
    }

    /**
   * Hashes data from a stream.
   * @param {stream.Readable} stream - Input stream
   * @param {string|Object} [outputOpt='hex'] - Output format
   * @returns {Promise<string|Buffer|Array|number|boolean>} Stream hash
   */

    static hashStream(stream, outputOpt = 'hex') {
        return new Promise((resolve, reject) => {
            try {
                const h = createHash('md5');
                stream.on('data', chunk => h.update(chunk));
                stream.on('end', () => {
                    const result = h.digest();
                    try {
                        resolve(formatOutput(result, outputOpt));
                    } catch (e) { reject(e); }
                });
                stream.on('error', err => reject(err));
            } catch (err) {
                reject(err);
            }
        });
    }

    /**
   * Hashes array values. Auto-detects number arrays.
   * @param {Array} arr - Input array
   * @param {string|Object} [outputOpt='hex'] - Output format
   * @returns {string|Buffer|Array|number|boolean} Array hash
   * @throws {TypeError} When non-array input is provided
   */

    static hashArray(arr, outputOpt = 'hex') {
        if (!Array.isArray(arr)) throw new TypeError('arr must be an array');
        const isNumbers = arr.every(x => typeof x === 'number');
        const data = isNumbers ? Buffer.from(arr) : arr.join(',');
        return MD5.hash(data, outputOpt);
    }

    /**
   * Hashes JSON-serialized objects.
   * @param {Object} obj - Input object
   * @param {string|Object} [outputOpt='hex'] - Output format
   * @returns {string|Buffer|Array|number|boolean} Object hash
   * @throws {TypeError} When non-object input is provided
   */

    static hashObject(obj, outputOpt = 'hex') {
        if (typeof obj !== 'object' || obj === null) throw new TypeError('obj must be an object');
        return MD5.hash(JSON.stringify(obj), outputOpt);
    }

    /**
   * Synchronous HMAC for files.
   * @param {string} path - File system path
   * @param {string|Buffer} key - HMAC secret key
   * @param {string|Object} [outputOpt='hex'] - Output format
   * @returns {string|Buffer|Array|number|boolean} File HMAC
   */

    static hmacFileSync(path, key, outputOpt = 'hex') {
        const data = fs.readFileSync(path);
        return MD5.hmac(data, key, outputOpt);
    }

    /**
   * HMAC for JSON-serialized objects.
   * @param {Object} obj - Input object
   * @param {string|Buffer} key - HMAC secret key
   * @param {string|Object} [outputOpt='hex'] - Output format
   * @returns {string|Buffer|Array|number|boolean} Object HMAC
   * @throws {TypeError} When non-object input is provided
   */

    static hmacObject(obj, key, outputOpt = 'hex') {
        if (typeof obj !== 'object' || obj === null) throw new TypeError('obj must be an object');
        return MD5.hmac(JSON.stringify(obj), key, outputOpt);
    }
}

module.exports = MD5;
