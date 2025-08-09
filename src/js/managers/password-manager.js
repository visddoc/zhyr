const crypto = require('crypto');
const { logger } = require('../core/utils');
const ErrorManager = require('./error-manager');

class PasswordManager {
  generate(length = 16, options = {}) {
    try {
      const {
        numbers = true,
        symbols = true,
        uppercase = true,
        lowercase = true,
        excludeSimilar = true,
        excludeAmbiguous = false
      } = options;

      let charset = '';
      if (lowercase) charset += 'abcdefghjkmnpqrstuvwxyz';
      if (uppercase) charset += 'ABCDEFGHJKMNPQRSTUVWXYZ';
      if (numbers) charset += '23456789';
      if (symbols) charset += '!@#$%^&*()-_=+[]{}|;:,.<>?';

      if (excludeSimilar) {
        charset = charset.replace(/[il1Lo0O]/g, '');
      }
      
      if (excludeAmbiguous) {
        charset = charset.replace(/[{}[\]()/\\'"`~,;:.<>]/g, '');
      }

      if (!charset) {
        throw new ErrorManager.CryptoConfigError('At least one character set must be included');
      }

      let password = '';
      for (let i = 0; i < length; i++) {
        const randomIndex = crypto.randomInt(0, charset.length);
        password += charset[randomIndex];
      }

      return password;
    } catch (error) {
      logger.error('Password generation failed', error);
      throw new ErrorManager.CryptoOperationError(`Password generation failed: ${error.message}`);
    }
  }

  strengthCheck(password) {
    try {
      let strength = 0;
      const length = password.length;
      
      // Length check
      if (length >= 16) strength += 2;
      else if (length >= 12) strength += 1;
      else if (length >= 8) strength += 0;
      else return 0; // Too short
      
      // Character diversity
      if (/[A-Z]/.test(password)) strength += 1;
      if (/[a-z]/.test(password)) strength += 1;
      if (/[0-9]/.test(password)) strength += 1;
      if (/[^A-Za-z0-9]/.test(password)) strength += 2;
      
      // Entropy calculation
      const charSetSize = this._getCharSetSize(password);
      const entropy = length * Math.log2(charSetSize);
      
      if (entropy > 100) strength += 2;
      else if (entropy > 70) strength += 1;
      
      return Math.min(strength, 10);
    } catch (error) {
      logger.error('Password strength check failed', error);
      return 0;
    }
  }
  
  _getCharSetSize(password) {
    let size = 0;
    if (/[a-z]/.test(password)) size += 26;
    if (/[A-Z]/.test(password)) size += 26;
    if (/[0-9]/.test(password)) size += 10;
    if (/[^A-Za-z0-9]/.test(password)) size += 32; // Approximate symbol count
    return size;
  }
  
  async createPasswordHash(password, algorithm = 'sha256', salt = null) {
    try {
      const actualSalt = salt || crypto.randomBytes(16).toString('hex');
      const iterations = 100000;
      const keyLength = 64;
      
      const hashBuffer = await new Promise((resolve, reject) => {
        crypto.pbkdf2(
          password,
          actualSalt,
          iterations,
          keyLength,
          algorithm,
          (err, derivedKey) => {
            if (err) reject(err);
            else resolve(derivedKey);
          }
        );
      });
      
      return {
        salt: actualSalt,
        hash: hashBuffer.toString('hex'),
        algorithm,
        iterations,
        keyLength
      };
    } catch (error) {
      logger.error('Password hashing failed', error);
      throw new ErrorManager.CryptoOperationError(`Password hashing failed: ${error.message}`);
    }
  }
}

module.exports = PasswordManager;