const { createCipheriv, createDecipheriv, randomBytes, scryptSync } = require('crypto');
const { promisify } = require('util');
const pbkdf2 = promisify(require('crypto').pbkdf2);
const fs = require('fs');
const stream = require('stream');
const { isBuffer, ensureBuffer } = require('../core/utils');
const ErrorManager = require('../managers/error-manager');

function normalizeInput(data) {
  if (isBuffer(data)) return data;
  if (typeof data === 'string') return Buffer.from(data, 'utf8');
  if (typeof data === 'object' && data !== null) return Buffer.from(JSON.stringify(data), 'utf8');
  if (typeof data === 'number') return Buffer.from(data.toString(), 'utf8');
  if (data === null || data === undefined) throw new ErrorManager.CryptoOperationError('Input data is null or undefined');
  return ensureBuffer(data);
}

function formatOutput(buffer, outputType) {
  switch (outputType) {
    case 'base64': return buffer.toString('base64');
    case 'hex': return buffer.toString('hex');
    case 'utf8': return buffer.toString('utf8');
    case 'buffer': return buffer;
    case 'binary': return buffer.toString('binary');
    case 'array': return Array.from(buffer);
    default: return buffer;
  }
}

function parseOutput(data, outputType) {
  if (outputType === 'buffer') return Buffer.isBuffer(data) ? data : Buffer.from(data, 'base64');
  if (outputType === 'hex') return Buffer.from(data, 'hex');
  if (outputType === 'base64') return Buffer.from(data, 'base64');
  return data;
}

class AES {
  // --- UNIVERSAL ENCRYPT ---
  static async encrypt(data, options = {}) {
    try {
      const {
        algorithm = 'aes-256-gcm',
        password = options.config?.get('MASTER_KEY') || options.password,
        salt = options.config?.get('SALT') || options.salt || randomBytes(16),
        iterations = options.config?.get('PBKDF2_ITERATIONS') || options.iterations || 100000,
        digest = options.digest || 'sha512',
        outputType = options.outputType || 'base64',
        iv = options.iv || randomBytes(algorithm.includes('gcm') ? 12 : 16),
        aad = options.aad,
        tagLength = options.tagLength || 16,
        key = options.key, // direct key (Buffer)
        kdf = options.kdf || 'pbkdf2', // pbkdf2 | scrypt
        autoMeta = options.autoMeta !== false, // prepend IV/tag as header
        padding = options.padding !== false,
        asObject = options.asObject || false
      } = options;

      if (!password && !key) throw new ErrorManager.CryptoKeyError('Encryption password or key is required');
      let usedSalt = salt;
      let usedKey = key;
      if (!usedKey) {
        if (kdf === 'pbkdf2') {
          const keyLength = parseInt(algorithm.split('-')[1]) / 8;
          usedKey = await AES.deriveKeyPBKDF2(password, usedSalt, iterations, keyLength, digest);
        } else if (kdf === 'scrypt') {
          const keyLength = parseInt(algorithm.split('-')[1]) / 8;
          usedKey = scryptSync(password, usedSalt, keyLength);
        } else {
          throw new ErrorManager.CryptoConfigError('Unsupported KDF');
        }
      }

      const cipher = createCipheriv(algorithm, usedKey, iv, algorithm.includes('gcm') || algorithm.includes('ccm') ? { authTagLength: tagLength } : undefined);
      if (aad && cipher.setAAD) cipher.setAAD(normalizeInput(aad));
      if (padding === false && cipher.setAutoPadding) cipher.setAutoPadding(false);

      const bufferData = normalizeInput(data);
      let encrypted = Buffer.concat([cipher.update(bufferData), cipher.final()]);
      let tag = null;
      if (cipher.getAuthTag) tag = cipher.getAuthTag();

      // Output with metadata (IV + tag + salt)
      let out;
      if (autoMeta) {
        // [salt][iv][tag][data]
        out = Buffer.concat([
          Buffer.from(usedSalt), // 16
          Buffer.from(iv), // 12/16
          tag ? Buffer.from(tag) : Buffer.alloc(0), // 16
          encrypted
        ]);
      } else {
        out = encrypted;
      }

      if (asObject) {
        return {
          salt: Buffer.from(usedSalt).toString('hex'),
          iv: Buffer.from(iv).toString('hex'),
          tag: tag ? Buffer.from(tag).toString('hex') : undefined,
          data: formatOutput(encrypted, outputType)
        };
      }
      return formatOutput(out, outputType);
    } catch (err) {
      throw new ErrorManager.CryptoOperationError(`AES encryption failed: ${err.message}`);
    }
  }

  // --- UNIVERSAL DECRYPT ---
  static async decrypt(data, options = {}) {
    try {
      const {
        algorithm = 'aes-256-gcm',
        password = options.config?.get('MASTER_KEY') || options.password,
        salt = options.config?.get('SALT') || options.salt,
        iterations = options.config?.get('PBKDF2_ITERATIONS') || options.iterations || 100000,
        digest = options.digest || 'sha512',
        outputType = options.outputType || 'string',
        iv = options.iv,
        aad = options.aad,
        tagLength = options.tagLength || 16,
        key = options.key,
        kdf = options.kdf || 'pbkdf2',
        autoMeta = options.autoMeta !== false,
        padding = options.padding !== false,
        asObject = options.asObject || false
      } = options;

      let bufferData = isBuffer(data) ? data : Buffer.from(data, 'base64');
      let usedSalt = salt;
      let usedIv = iv;
      let tag = null;
      let encryptedData = bufferData;

      // Parse metadata if autoMeta
      if (autoMeta) {
        usedSalt = bufferData.slice(0, 16);
        usedIv = bufferData.slice(16, 16 + (algorithm.includes('gcm') ? 12 : 16));
        if (algorithm.includes('gcm') || algorithm.includes('ccm')) {
          tag = bufferData.slice(16 + (algorithm.includes('gcm') ? 12 : 16), 16 + (algorithm.includes('gcm') ? 12 : 16) + tagLength);
          encryptedData = bufferData.slice(16 + (algorithm.includes('gcm') ? 12 : 16) + tagLength);
        } else {
          encryptedData = bufferData.slice(16 + (algorithm.includes('gcm') ? 12 : 16));
        }
      }

      if (!password && !key) throw new ErrorManager.CryptoKeyError('Decryption password or key is required');
      let usedKey = key;
      if (!usedKey) {
        if (kdf === 'pbkdf2') {
          const keyLength = parseInt(algorithm.split('-')[1]) / 8;
          usedKey = await AES.deriveKeyPBKDF2(password, usedSalt, iterations, keyLength, digest);
        } else if (kdf === 'scrypt') {
          const keyLength = parseInt(algorithm.split('-')[1]) / 8;
          usedKey = scryptSync(password, usedSalt, keyLength);
        } else {
          throw new ErrorManager.CryptoConfigError('Unsupported KDF');
        }
      }

      const decipher = createDecipheriv(algorithm, usedKey, usedIv, algorithm.includes('gcm') || algorithm.includes('ccm') ? { authTagLength: tagLength } : undefined);
      if (aad && decipher.setAAD) decipher.setAAD(normalizeInput(aad));
      if (tag && decipher.setAuthTag) decipher.setAuthTag(tag);
      if (padding === false && decipher.setAutoPadding) decipher.setAutoPadding(false);

      const decrypted = Buffer.concat([decipher.update(encryptedData), decipher.final()]);
      if (outputType === 'json') return JSON.parse(decrypted.toString('utf8'));
      return formatOutput(decrypted, outputType);
    } catch (err) {
      throw new ErrorManager.CryptoOperationError(`AES decryption failed: ${err.message}`);
    }
  }

  // --- FILE ENCRYPTION ---
  static async encryptFile(inputPath, outputPath, options = {}) {
    const data = await fs.promises.readFile(inputPath);
    const encrypted = await this.encrypt(data, options);
    await fs.promises.writeFile(outputPath, encrypted, typeof encrypted === 'string' ? undefined : null);
    return true;
  }

  static async decryptFile(inputPath, outputPath, options = {}) {
    const data = await fs.promises.readFile(inputPath);
    const decrypted = await this.decrypt(data, options);
    await fs.promises.writeFile(outputPath, typeof decrypted === 'string' ? decrypted : Buffer.from(decrypted));
    return true;
  }

  // --- STREAM ENCRYPTION ---
  static encryptStream(readable, writable, options = {}) {
    return new Promise(async (resolve, reject) => {
      try {
        const {
          algorithm = 'aes-256-gcm',
          password = options.config?.get('MASTER_KEY') || options.password,
          salt = options.config?.get('SALT') || options.salt || randomBytes(16),
          iterations = options.config?.get('PBKDF2_ITERATIONS') || options.iterations || 100000,
          digest = options.digest || 'sha512',
          iv = options.iv || randomBytes(algorithm.includes('gcm') ? 12 : 16),
          aad = options.aad,
          tagLength = options.tagLength || 16,
          key = options.key,
          kdf = options.kdf || 'pbkdf2',
          autoMeta = options.autoMeta !== false,
          padding = options.padding !== false
        } = options;

        if (!password && !key) throw new ErrorManager.CryptoKeyError('Encryption password or key is required');
        let usedSalt = salt;
        let usedKey = key;
        if (!usedKey) {
          if (kdf === 'pbkdf2') {
            const keyLength = parseInt(algorithm.split('-')[1]) / 8;
            usedKey = await AES.deriveKeyPBKDF2(password, usedSalt, iterations, keyLength, digest);
          } else if (kdf === 'scrypt') {
            const keyLength = parseInt(algorithm.split('-')[1]) / 8;
            usedKey = scryptSync(password, usedSalt, keyLength);
          } else {
            throw new ErrorManager.CryptoConfigError('Unsupported KDF');
          }
        }

        const cipher = createCipheriv(algorithm, usedKey, iv, algorithm.includes('gcm') || algorithm.includes('ccm') ? { authTagLength: tagLength } : undefined);
        if (aad && cipher.setAAD) cipher.setAAD(normalizeInput(aad));
        if (padding === false && cipher.setAutoPadding) cipher.setAutoPadding(false);

        writable.write(Buffer.concat([Buffer.from(usedSalt), Buffer.from(iv)]));
        readable.pipe(cipher).pipe(writable);
        writable.on('finish', resolve);
        writable.on('error', reject);
      } catch (err) {
        reject(new ErrorManager.CryptoOperationError(`AES stream encryption failed: ${err.message}`));
      }
    });
  }

  static decryptStream(readable, writable, options = {}) {
    return new Promise(async (resolve, reject) => {
      try {
        const {
          algorithm = 'aes-256-gcm',
          password = options.config?.get('MASTER_KEY') || options.password,
          salt = options.config?.get('SALT') || options.salt,
          iterations = options.config?.get('PBKDF2_ITERATIONS') || options.iterations || 100000,
          digest = options.digest || 'sha512',
          iv = options.iv,
          aad = options.aad,
          tagLength = options.tagLength || 16,
          key = options.key,
          kdf = options.kdf || 'pbkdf2',
          autoMeta = options.autoMeta !== false,
          padding = options.padding !== false
        } = options;

        let usedSalt = salt;
        let usedIv = iv;
        let tag = null;
        let headerRead = false;
        let header = Buffer.alloc(0);
        let usedKey = key;

        if (!password && !key) throw new ErrorManager.CryptoKeyError('Decryption password or key is required');

        const keyLength = parseInt(algorithm.split('-')[1]) / 8;
        let decipher;

        const decipherStream = new stream.Transform({
          transform(chunk, encoding, callback) {
            if (!headerRead) {
              header = Buffer.concat([header, chunk]);
              if (header.length >= 16 + (algorithm.includes('gcm') ? 12 : 16)) {
                usedSalt = header.slice(0, 16);
                usedIv = header.slice(16, 16 + (algorithm.includes('gcm') ? 12 : 16));
                chunk = header.slice(16 + (algorithm.includes('gcm') ? 12 : 16));
                headerRead = true;
                (async () => {
                  if (!usedKey) {
                    if (kdf === 'pbkdf2') {
                      usedKey = await AES.deriveKeyPBKDF2(password, usedSalt, iterations, keyLength, digest);
                    } else if (kdf === 'scrypt') {
                      usedKey = scryptSync(password, usedSalt, keyLength);
                    } else {
                      throw new ErrorManager.CryptoConfigError('Unsupported KDF');
                    }
                  }
                  decipher = createDecipheriv(algorithm, usedKey, usedIv, algorithm.includes('gcm') || algorithm.includes('ccm') ? { authTagLength: tagLength } : undefined);
                  if (aad && decipher.setAAD) decipher.setAAD(normalizeInput(aad));
                  if (padding === false && decipher.setAutoPadding) decipher.setAutoPadding(false);
                  if (chunk.length > 0) {
                    const decrypted = decipher.update(chunk);
                    callback(null, decrypted);
                  } else {
                    callback();
                  }
                })().catch(callback);
              } else {
                callback();
              }
            } else {
              try {
                const decrypted = decipher.update(chunk);
                callback(null, decrypted);
              } catch (e) {
                callback(e);
              }
            }
          },
          flush(callback) {
            try {
              if (decipher) callback(null, decipher.final());
              else callback();
            } catch (e) {
              callback(e);
            }
          }
        });

        readable.pipe(decipherStream).pipe(writable);
        writable.on('finish', resolve);
        writable.on('error', reject);
      } catch (err) {
        reject(new ErrorManager.CryptoOperationError(`AES stream decryption failed: ${err.message}`));
      }
    });
  }

  // --- KEY DERIVATION ---
  static async deriveKeyPBKDF2(password, salt, iterations, keyLength, digest) {
    return pbkdf2(password, salt, iterations, keyLength, digest);
  }

  // --- EXPORT/IMPORT KEY ---
  static exportKey(key) {
    return Buffer.isBuffer(key) ? key.toString('hex') : Buffer.from(key).toString('hex');
  }
  static importKey(hex) {
    return Buffer.from(hex, 'hex');
  }
}

module.exports = AES;