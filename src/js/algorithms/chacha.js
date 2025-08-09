const crypto = require('crypto');
const { ensureBuffer, logger } = require('../core/utils');
const ErrorManager = require('../managers/error-manager');

class ChaCha20 {
  static encrypt(data, options) {
    try {
      const {
        password = options.config.get('MASTER_KEY'),
        salt = options.config.get('SALT'),
        outputType = 'base64'
      } = options;

      if (!password) throw new ErrorManager.CryptoKeyError('Encryption password is required');
      if (!salt) throw new ErrorManager.CryptoKeyError('Salt is required');

      const bufferData = ensureBuffer(data);
      const iv = crypto.randomBytes(12);
      const key = crypto.createHash('sha256').update(Buffer.concat([
        Buffer.from(password),
        Buffer.from(salt)
      ])).digest();
      
      const cipher = crypto.createCipheriv('chacha20-poly1305', key, iv, {
        authTagLength: 16
      });
      
      const encrypted = Buffer.concat([
        iv,
        cipher.update(bufferData),
        cipher.final(),
        cipher.getAuthTag()
      ]);

      return outputType === 'base64' ? encrypted.toString('base64') : encrypted;
    } catch (error) {
      logger.error('ChaCha20 encryption failed', error);
      throw new ErrorManager.CryptoOperationError(`ChaCha20 encryption failed: ${error.message}`);
    }
  }

  static decrypt(data, options) {
    try {
      const {
        password = options.config.get('MASTER_KEY'),
        salt = options.config.get('SALT'),
        inputType = 'base64',
        outputType = 'buffer'
      } = options;

      if (!password) throw new ErrorManager.CryptoKeyError('Decryption password is required');
      if (!salt) throw new ErrorManager.CryptoKeyError('Salt is required');

      const bufferData = inputType === 'binary' ? data : Buffer.from(data, 'base64');
      const iv = bufferData.slice(0, 12);
      const authTag = bufferData.slice(-16);
      const encryptedData = bufferData.slice(12, -16);
      
      const key = crypto.createHash('sha256').update(Buffer.concat([
        Buffer.from(password),
        Buffer.from(salt)
      ])).digest();
      
      const decipher = crypto.createDecipheriv('chacha20-poly1305', key, iv, {
        authTagLength: 16
      });
      
      decipher.setAuthTag(authTag);
      
      const decrypted = Buffer.concat([
        decipher.update(encryptedData),
        decipher.final()
      ]);

      return outputType === 'string' ? decrypted.toString('utf8') : decrypted;
    } catch (error) {
      logger.error('ChaCha20 decryption failed', error);
      throw new ErrorManager.CryptoOperationError(`ChaCha20 decryption failed: ${error.message}`);
    }
  }
}

module.exports = ChaCha20;