const { createCipheriv, createDecipheriv, createHash, randomBytes } = require('crypto');
const { promisify } = require('util');
const pbkdf2 = promisify(require('crypto').pbkdf2);
const AES = require('../algorithms/aes');
const SHA = require('../algorithms/sha');
const MD5 = require('../algorithms/md5');
const Base64 = require('../algorithms/base64');
const ChaCha20 = require('../algorithms/chacha');
const { isBuffer, isString, ensureBuffer, logger } = require('./utils');
const ErrorManager = require('../managers/error-manager');

class CryptoEngine {
  constructor(configManager) {
    this.config = configManager;
    if (this.config.get('DEBUG')) {
      logger.info('Crypto engine initialized');
    }
  }

  async encrypt(data, options = {}) {
    try {
      const algorithm = options.algorithm || this.config.get('DEFAULT_ALGORITHM') || 'aes-256-cbc';
      const inputType = options.inputType || (isBuffer(data) ? 'buffer' : 'string');
      const outputType = options.outputType || 'base64';
      
      let bufferData = ensureBuffer(data, inputType);
      
      switch (algorithm.toLowerCase()) {
        case 'aes-256-cbc':
        case 'aes-192-cbc':
        case 'aes-128-cbc':
          return AES.encrypt(bufferData, {
            ...options,
            algorithm,
            outputType,
            config: this.config
          });
        
        case 'chacha20':
        case 'chacha20-poly1305':
          return ChaCha20.encrypt(bufferData, {
            ...options,
            outputType,
            config: this.config
          });
        
        case 'base64':
          return Base64.encrypt(bufferData, outputType);
          
        default:
          throw new ErrorManager.CryptoAlgorithmError(`Unsupported encryption algorithm: ${algorithm}`);
      }
    } catch (error) {
      logger.error('Encryption failed', error);
      throw new ErrorManager.CryptoOperationError(`Encryption failed: ${error.message}`);
    }
  }

  async decrypt(data, options = {}) {
    try {
      const algorithm = options.algorithm || this.config.get('DEFAULT_ALGORITHM') || 'aes-256-cbc';
      const inputType = options.inputType || 'base64';
      const outputType = options.outputType || 'string';
      
      let bufferData = ensureBuffer(data, inputType);
      
      switch (algorithm.toLowerCase()) {
        case 'aes-256-cbc':
        case 'aes-192-cbc':
        case 'aes-128-cbc':
          return AES.decrypt(bufferData, {
            ...options,
            algorithm,
            outputType,
            config: this.config
          });
          
        case 'chacha20':
        case 'chacha20-poly1305':
          return ChaCha20.decrypt(bufferData, {
            ...options,
            outputType,
            config: this.config
          });
          
        case 'base64':
          return Base64.decrypt(bufferData, outputType);
          
        default:
          throw new ErrorManager.CryptoAlgorithmError(`Unsupported decryption algorithm: ${algorithm}`);
      }
    } catch (error) {
      logger.error('Decryption failed', error);
      throw new ErrorManager.CryptoOperationError(`Decryption failed: ${error.message}`);
    }
  }

  async hash(data, algorithm, options = {}) {
    try {
      algorithm = algorithm || this.config.get('DEFAULT_HASH_ALGORITHM') || 'sha256';
      const inputType = options.inputType || (isBuffer(data) ? 'buffer' : 'string');
      const outputType = options.outputType || 'hex';
      
      let bufferData = ensureBuffer(data, inputType);
      
      switch (algorithm.toLowerCase()) {
        case 'sha256':
        case 'sha512':
        case 'sha3-256':
        case 'sha3-512':
          return SHA.hash(bufferData, algorithm, outputType);
          
        case 'md5':
          return MD5.hash(bufferData, outputType);
          
        default:
          throw new ErrorManager.CryptoAlgorithmError(`Unsupported hash algorithm: ${algorithm}`);
      }
    } catch (error) {
      logger.error('Hashing failed', error);
      throw new ErrorManager.CryptoOperationError(`Hashing failed: ${error.message}`);
    }
  }
  
  async hmac(data, key, algorithm, options = {}) {
    try {
      algorithm = algorithm || this.config.get('DEFAULT_HASH_ALGORITHM') || 'sha256';
      const inputType = options.inputType || (isBuffer(data) ? 'buffer' : 'string');
      const outputType = options.outputType || 'hex';
      
      let bufferData = ensureBuffer(data, inputType);
      let bufferKey = ensureBuffer(key, 'string');
      
      switch (algorithm.toLowerCase()) {
        case 'sha256':
        case 'sha512':
        case 'sha3-256':
        case 'sha3-512':
          return SHA.hmac(bufferData, bufferKey, algorithm, outputType);
          
        case 'md5':
          return MD5.hmac(bufferData, bufferKey, outputType);
          
        default:
          throw new ErrorManager.CryptoAlgorithmError(`Unsupported HMAC algorithm: ${algorithm}`);
      }
    } catch (error) {
      logger.error('HMAC generation failed', error);
      throw new ErrorManager.CryptoOperationError(`HMAC generation failed: ${error.message}`);
    }
  }
}

module.exports = CryptoEngine;