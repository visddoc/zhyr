const { createHash } = require('crypto');
const { ensureBuffer, logger } = require('../core/utils');
const ErrorManager = require('../managers/error-manager');

class SHA {
  static hash(data, algorithm, outputType = 'hex') {
    try {
      const validAlgorithms = ['sha256', 'sha512', 'sha3-256', 'sha3-512'];
      if (!validAlgorithms.includes(algorithm.toLowerCase())) {
        throw new ErrorManager.CryptoAlgorithmError(`Unsupported SHA algorithm: ${algorithm}`);
      }
      
      const bufferData = ensureBuffer(data);
      const hash = createHash(algorithm);
      hash.update(bufferData);
      const result = hash.digest();
      
      if (outputType === 'hex') return result.toString('hex');
      if (outputType === 'base64') return result.toString('base64');
      if (outputType === 'buffer') return result;
      
      throw new ErrorManager.CryptoConfigError(`Unsupported output type: ${outputType}`);
    } catch (error) {
      logger.error(`SHA-${algorithm} hashing failed`, error);
      throw new ErrorManager.CryptoOperationError(`SHA hashing failed: ${error.message}`);
    }
  }
  
  static hmac(data, key, algorithm, outputType = 'hex') {
    try {
      const validAlgorithms = ['sha256', 'sha512', 'sha3-256', 'sha3-512'];
      if (!validAlgorithms.includes(algorithm.toLowerCase())) {
        throw new ErrorManager.CryptoAlgorithmError(`Unsupported HMAC algorithm: ${algorithm}`);
      }
      
      const bufferData = ensureBuffer(data);
      const bufferKey = ensureBuffer(key);
      const hmac = createHmac(algorithm, bufferKey);
      hmac.update(bufferData);
      const result = hmac.digest();
      
      if (outputType === 'hex') return result.toString('hex');
      if (outputType === 'base64') return result.toString('base64');
      if (outputType === 'buffer') return result;
      
      throw new ErrorManager.CryptoConfigError(`Unsupported output type: ${outputType}`);
    } catch (error) {
      logger.error(`HMAC-${algorithm} generation failed`, error);
      throw new ErrorManager.CryptoOperationError(`HMAC generation failed: ${error.message}`);
    }
  }
}

module.exports = SHA;